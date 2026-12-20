//! Operator-owned authority for the `gamespy-rsa1024-md5` compatibility profile.
//! Explicit key input only; no files, configuration, fallback or TLS keys.
use crate::observe::hex;
use gamespy_proto::authservice::{self, CertificateError, LoginCertificate};
use rsa::{
    Pkcs1v15Sign, PrivateKey, PublicKey,
    pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey, EncodeRsaPrivateKey},
    pkcs8::{DecodePublicKey, EncodePublicKey, SecretDocument, der::Decode},
    sha2::{Digest, Sha256},
    traits::{PrivateKeyParts, PublicKeyParts},
};
use std::{fmt, io::Read};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const MAX_KEY_PEM_BYTES: usize = 16 * 1024;

/// Redacted failures; no parser source errors or PEM bytes are retained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    KeyTooLarge,
    KeyRead,
    EncryptedKeyUnsupported,
    UnsupportedKeyFormat,
    InvalidKey,
    WrongModulusSize,
    WrongExponent,
    Crypto,
    Certificate(CertificateError),
    InvalidSignature,
    CredentialMismatch,
    Expired,
    AuthorityUsedAsPeer,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AuthService: {self:?}")
    }
}
impl std::error::Error for Error {}
impl From<CertificateError> for Error {
    fn from(value: CertificateError) -> Self {
        Self::Certificate(value)
    }
}

/// Required before constructing an AuthService runtime. There is no Default.
pub struct Authority {
    key: PrivateKey,
    verifier: Verifier,
}
impl Authority {
    /// Load one unencrypted PKCS#8 or PKCS#1 PEM, 1024 bits / exponent 65537.
    /// All private components including supplied CRT values are checked.
    /// The caller owns and clears the original PEM buffer.
    pub fn from_pem(pem: &[u8]) -> Result<Self, Error> {
        let key = private_key(pem)?;
        let verifier = Verifier::new(key.to_public_key())?;
        Ok(Self { key, verifier })
    }
    /// Read at most MAX_KEY_PEM_BYTES + 1 bytes from an explicit source.
    /// File/secret selection belongs to the application. Temporary private
    /// buffers are zeroized, and read errors never include private paths.
    pub fn from_reader(reader: impl Read) -> Result<Self, Error> {
        let mut pem = Zeroizing::new(Vec::new());
        reader
            .take((MAX_KEY_PEM_BYTES + 1) as u64)
            .read_to_end(&mut pem)
            .map_err(|_| Error::KeyRead)?;
        Self::from_pem(&pem)
    }
    pub fn verifier(&self) -> &Verifier {
        &self.verifier
    }

    /// Issue only for an identity already authenticated by the application.
    /// The application binds token/challenge, PS3 ticket policy and GP identity,
    /// and supplies all policy values. Retain the binding before replying.
    pub fn issue(&self, login: Login) -> Result<IssuedCredential, Error> {
        if self.key.n() == login.peer_key.key.n() {
            return Err(Error::AuthorityUsedAsPeer);
        }
        let Login {
            game_id,
            identity,
            policy,
            peer_key,
        } = login;
        let mut certificate = LoginCertificate {
            length: policy.length,
            version: policy.version,
            partner_code: identity.partner_code,
            namespace_id: identity.namespace_id,
            user_id: identity.user_id,
            profile_id: identity.profile_id,
            expire_time: policy.expire_time,
            profile_nick: identity.profile_nick,
            unique_nick: identity.unique_nick,
            cdkey_hash: identity.cdkey_hash,
            peer_key_modulus: hex(&peer_key.key.n_bytes()),
            peer_key_exponent: hex(&peer_key.key.e_bytes()),
            server_data: hex(&policy.server_data),
            signature: String::new(),
        };
        let transcript = certificate.transcript()?;
        let signature = self
            .key
            .sign(md5_padding(), &md5::compute(&transcript).0)
            .map_err(|_| Error::Crypto)?;
        if signature.len() != 128 {
            return Err(Error::Crypto);
        }
        certificate.signature = hex(&signature);
        let private_bytes = Zeroizing::new(peer_key.key.d().to_be_bytes());
        let private_bytes = minimal(&private_bytes);
        let binding = CredentialBinding {
            id: CredentialId(certificate_id(&certificate)?),
            issuer: self.verifier.fingerprint,
            game_id,
            proof: Zeroizing::new(md5::compute(private_bytes).0),
        };
        Ok(IssuedCredential {
            certificate,
            binding,
            peer_private_hex: Zeroizing::new(hex(private_bytes)),
        })
    }
}

/// The application's authenticated identity, not request claims.
pub struct Identity {
    pub partner_code: u32,
    pub namespace_id: u32,
    pub user_id: u32,
    pub profile_id: u32,
    pub profile_nick: String,
    pub unique_nick: String,
    pub cdkey_hash: String,
}
/// No defaults: downstream meaning must be established by the application.
/// Expiry and verification time must use the same units.
pub struct CertificatePolicy {
    pub length: u32,
    pub version: u32,
    pub expire_time: u32,
    pub server_data: [u8; 128],
}
pub struct Login {
    pub game_id: u32,
    pub identity: Identity,
    pub policy: CertificatePolicy,
    pub peer_key: PeerKey,
}

/// Separate per-login key; never the authority or HTTPS key.
pub struct PeerKey {
    key: PrivateKey,
}
impl PeerKey {
    pub fn from_pem(pem: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            key: private_key(pem)?,
        })
    }
    /// Explicit generation using caller-supplied cryptographic randomness.
    /// RNG failures propagate; the library never seeds or substitutes an RNG.
    pub fn generate<R: rsa::rand_core::TryCryptoRng + ?Sized>(rng: &mut R) -> Result<Self, Error> {
        let key = PrivateKey::new(rng, 1024).map_err(|_| Error::Crypto)?;
        validate_profile(key.as_public_key())?;
        Ok(Self { key })
    }
}

/// Cryptographic certificate verification; application policy is separate.
#[derive(Clone)]
pub struct Verifier {
    key: PublicKey,
    fingerprint: [u8; 32],
}
impl Verifier {
    fn new(key: PublicKey) -> Result<Self, Error> {
        validate_profile(&key)?;
        let der = key.to_public_key_der().map_err(|_| Error::Crypto)?;
        let fingerprint = Sha256::digest(der.as_bytes()).into();
        Ok(Self { key, fingerprint })
    }
    pub fn from_public_pem(pem: &[u8]) -> Result<Self, Error> {
        let pem = bounded_pem(pem)?;
        let key = if pem.starts_with("-----BEGIN PUBLIC KEY-----") {
            PublicKey::from_public_key_pem(pem).map_err(|_| Error::InvalidKey)?
        } else if pem.starts_with("-----BEGIN RSA PUBLIC KEY-----") {
            PublicKey::from_pkcs1_pem(pem).map_err(|_| Error::InvalidKey)?
        } else {
            return Err(Error::UnsupportedKeyFormat);
        };
        Self::new(key)
    }
    /// Valid signature only; does not establish lifetime, membership or proof.
    pub fn verify(&self, certificate: &LoginCertificate) -> Result<VerifiedCertificate, Error> {
        let transcript = certificate.transcript()?;
        let signature = certificate.signature_bytes()?;
        self.key
            .verify(md5_padding(), &md5::compute(&transcript).0, &signature)
            .map_err(|_| Error::InvalidSignature)?;
        Ok(VerifiedCertificate {
            certificate: certificate.clone(),
            id: CredentialId(certificate_id(certificate)?),
            issuer: self.fingerprint,
        })
    }
    /// Bind a signature to retained issuance state and peer-private proof.
    /// Look up an active (not revoked) binding and enforce title membership,
    /// session policy and any additional lifetime rules in the application.
    pub fn authenticate(
        &self,
        certificate: &LoginCertificate,
        proof: &[u8; 16],
        binding: &CredentialBinding,
        context: VerificationContext,
    ) -> Result<VerifiedCredential, Error> {
        let verified = self.verify(certificate)?;
        self.authenticate_verified(verified, proof, binding, context)
    }
    /// Bind an already signature-verified certificate to retained issuance
    /// state and peer-private proof without re-running RSA verification.
    pub fn authenticate_verified(
        &self,
        verified: VerifiedCertificate,
        proof: &[u8; 16],
        binding: &CredentialBinding,
        context: VerificationContext,
    ) -> Result<VerifiedCredential, Error> {
        if verified.id != binding.id
            || verified.issuer != self.fingerprint
            || self.fingerprint != binding.issuer
            || context.game_id != binding.game_id
            || context.partner_code != verified.certificate.partner_code
            || context.namespace_id != verified.certificate.namespace_id
            || !bool::from(proof.ct_eq(binding.proof.as_ref()))
        {
            return Err(Error::CredentialMismatch);
        }
        if context.now >= verified.certificate.expire_time {
            return Err(Error::Expired);
        }
        Ok(VerifiedCredential {
            verified,
            game_id: binding.game_id,
        })
    }
    /// Parse full SOAP/DIME so inherited certificate prefixes remain available.
    /// Recheck the dispatcher's claims against the original request.
    pub fn authenticate_competition(
        &self,
        credentials: &crate::competition::Credentials<'_>,
        binding: &CredentialBinding,
        context: VerificationContext,
    ) -> Result<VerifiedCredential, Error> {
        let request = gamespy_proto::competition::parse_request(
            credentials.content_type,
            credentials.request_body,
        )
        .map_err(|_| Error::CredentialMismatch)?;
        if request.game_id != Some(i64::from(context.game_id))
            || context.game_id != credentials.game_id
            || request.proof.as_ref() != Some(credentials.proof)
            || request.certificate_xml != Some(credentials.certificate)
        {
            return Err(Error::CredentialMismatch);
        }
        let media = credentials
            .content_type
            .unwrap_or("text/xml")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let records;
        let xml = if media.eq_ignore_ascii_case("application/dime") {
            records = gamespy_proto::competition::parse_dime(credentials.request_body)
                .map_err(|_| Error::CredentialMismatch)?;
            records.first().ok_or(Error::CredentialMismatch)?.data
        } else {
            credentials.request_body
        };
        let xml = std::str::from_utf8(xml).map_err(|_| Error::CredentialMismatch)?;
        self.authenticate(
            &authservice::parse_certificate(xml)?,
            credentials.proof,
            binding,
            context,
        )
    }
}

/// Lookup key over a domain-separated, length-delimited certificate encoding.
/// This is not a bearer credential or authentication result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CredentialId(pub [u8; 32]);

/// Server-side issuance state. Store privately; absence/revocation must fail.
/// No public proof getter or serialization is provided.
#[derive(Clone)]
pub struct CredentialBinding {
    id: CredentialId,
    issuer: [u8; 32],
    game_id: u32,
    proof: Zeroizing<[u8; 16]>,
}
impl CredentialBinding {
    pub fn id(&self) -> CredentialId {
        self.id
    }
    pub fn game_id(&self) -> u32 {
        self.game_id
    }
}
pub struct IssuedCredential {
    certificate: LoginCertificate,
    binding: CredentialBinding,
    peer_private_hex: Zeroizing<String>,
}
impl IssuedCredential {
    pub fn certificate(&self) -> &LoginCertificate {
        &self.certificate
    }
    pub fn binding(&self) -> &CredentialBinding {
        &self.binding
    }
    /// Contains private peer d. Send on the protected login transport only;
    /// never log/cache publicly. The returned buffer is zeroized on drop.
    pub fn response_xml(&self) -> Zeroizing<String> {
        Zeroizing::new(authservice::build_remote_auth_response(
            &self.certificate,
            &self.peer_private_hex,
        ))
    }
}
pub struct VerifiedCertificate {
    certificate: LoginCertificate,
    id: CredentialId,
    issuer: [u8; 32],
}
impl VerifiedCertificate {
    pub fn certificate(&self) -> &LoginCertificate {
        &self.certificate
    }
    pub fn id(&self) -> CredentialId {
        self.id
    }
    pub fn issuer_fingerprint(&self) -> [u8; 32] {
        self.issuer
    }
}
/// Application-supplied expected scope and current certificate time.
#[derive(Debug, Clone, Copy)]
pub struct VerificationContext {
    pub game_id: u32,
    pub partner_code: u32,
    pub namespace_id: u32,
    pub now: u32,
}
/// Suitable as Competition Backend::Principal after application policy checks.
pub struct VerifiedCredential {
    verified: VerifiedCertificate,
    game_id: u32,
}
impl VerifiedCredential {
    pub fn certificate(&self) -> &LoginCertificate {
        self.verified.certificate()
    }
    pub fn id(&self) -> CredentialId {
        self.verified.id()
    }
    pub fn issuer_fingerprint(&self) -> [u8; 32] {
        self.verified.issuer_fingerprint()
    }
    pub fn game_id(&self) -> u32 {
        self.game_id
    }
}

fn bounded_pem(pem: &[u8]) -> Result<&str, Error> {
    if pem.len() > MAX_KEY_PEM_BYTES {
        return Err(Error::KeyTooLarge);
    }
    let pem = std::str::from_utf8(pem)
        .map_err(|_| Error::UnsupportedKeyFormat)?
        .trim();
    if pem.contains("ENCRYPTED") || pem.contains("Proc-Type:") || pem.contains("DEK-Info:") {
        return Err(Error::EncryptedKeyUnsupported);
    }
    if pem.matches("-----BEGIN ").count() != 1 || pem.matches("-----END ").count() != 1 {
        return Err(Error::UnsupportedKeyFormat);
    }
    Ok(pem)
}
fn private_key(pem: &[u8]) -> Result<PrivateKey, Error> {
    let pem = bounded_pem(pem)?;
    let (label, doc) = SecretDocument::from_pem(pem).map_err(|_| Error::InvalidKey)?;
    let info;
    let der = match label {
        "RSA PRIVATE KEY" => doc.as_bytes(),
        "PRIVATE KEY" => {
            info = rsa::pkcs8::PrivateKeyInfoRef::from_der(doc.as_bytes())
                .map_err(|_| Error::InvalidKey)?;
            if info.algorithm != rsa::pkcs1::ALGORITHM_ID || info.public_key.is_some() {
                return Err(Error::UnsupportedKeyFormat);
            }
            info.private_key.as_bytes()
        }
        _ => return Err(Error::UnsupportedKeyFormat),
    };
    // Bound the expensive math before constructing an RSA object.
    let fields = rsa::pkcs1::RsaPrivateKeyRef::from_der(der).map_err(|_| Error::InvalidKey)?;
    let n = fields.modulus.as_bytes();
    if n.len() != 128 || n[0] & 0x80 == 0 {
        return Err(Error::WrongModulusSize);
    }
    if fields.public_exponent.as_bytes() != [1, 0, 1] {
        return Err(Error::WrongExponent);
    }
    let key = PrivateKey::from_pkcs1_der(der).map_err(|_| Error::InvalidKey)?;
    key.validate().map_err(|_| Error::InvalidKey)?;
    validate_profile(key.as_public_key())?;
    // Upstream reconstructs CRT values; reject corrupt supplied values rather
    // than silently accepting repaired private components.
    let canonical = key.to_pkcs1_der().map_err(|_| Error::InvalidKey)?;
    if !bool::from(canonical.as_bytes().ct_eq(der)) {
        return Err(Error::InvalidKey);
    }
    Ok(key)
}
fn validate_profile(key: &PublicKey) -> Result<(), Error> {
    if key.n().bit_width() != 1024 {
        return Err(Error::WrongModulusSize);
    }
    if key.e_bytes().as_ref() != [1, 0, 1] {
        return Err(Error::WrongExponent);
    }
    Ok(())
}
fn md5_padding() -> Pkcs1v15Sign {
    // RFC 8017 section 9.2: DER DigestInfo for id-md5, NULL parameters,
    // OCTET STRING length 16. RSA/padding operations are entirely upstream.
    Pkcs1v15Sign {
        hash_len: Some(16),
        prefix: Box::new([
            0x30, 0x20, 0x30, 0x0c, 0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05,
            0x05, 0x00, 0x04, 0x10,
        ]),
    }
}
fn certificate_id(certificate: &LoginCertificate) -> Result<[u8; 32], Error> {
    let mut hash = Sha256::new();
    hash.update(b"gamespy-credential-v1\0");
    hash.update(certificate.transcript()?);
    // SDK signatures concatenate variable fields without lengths. Bind their
    // boundaries separately so moving bytes between nicknames cannot reuse
    // retained credentials even if the legacy signature still verifies.
    for len in [
        certificate.profile_nick.len(),
        certificate.unique_nick.len(),
        certificate.cdkey_hash.len(),
        certificate
            .peer_key_modulus
            .trim_start_matches('0')
            .len()
            .div_ceil(2),
        certificate
            .peer_key_exponent
            .trim_start_matches('0')
            .len()
            .div_ceil(2),
    ] {
        hash.update((len as u32).to_le_bytes());
    }
    hash.update(certificate.signature_bytes()?);
    Ok(hash.finalize().into())
}
fn minimal(bytes: &[u8]) -> &[u8] {
    &bytes[bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len())..]
}
macro_rules! redacted_debug {
    ($($ty:ty),+ $(,)?) => { $(
        impl fmt::Debug for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($ty), "([redacted])"))
            }
        }
    )+ };
}
redacted_debug!(
    Authority,
    Verifier,
    PeerKey,
    Identity,
    CertificatePolicy,
    Login,
    IssuedCredential,
    CredentialBinding,
    VerifiedCertificate,
    VerifiedCredential
);

#[cfg(test)]
pub(crate) mod tests;
