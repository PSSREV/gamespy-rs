use super::LoginCertificate;
use crate::xml::{decode_hex_vec, is_container, scalar_text};

pub const MAX_CERTIFICATE_XML_BYTES: usize = 8192;

/// Field names only: errors never contain credentials or XML.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateError {
    TooLarge,
    MalformedXml,
    InvalidNamespace,
    MissingField(&'static str),
    DuplicateField,
    UnexpectedField,
    InvalidField(&'static str),
}

impl std::fmt::Display for CertificateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid login certificate: {self:?}")
    }
}
impl std::error::Error for CertificateError {}

impl LoginCertificate {
    /// SDK digest input, not XML canonicalization. The seven integers are LE;
    /// strings have no terminators; peer integers are minimal unsigned BE.
    /// This checks wire shape only, not signature, identity or issuer policy.
    pub fn transcript(&self) -> Result<Vec<u8>, CertificateError> {
        let mut bytes = Vec::with_capacity(512);
        for n in [
            self.length,
            self.version,
            self.partner_code,
            self.namespace_id,
            self.user_id,
            self.profile_id,
            self.expire_time,
        ] {
            bytes.extend_from_slice(&n.to_le_bytes());
        }
        for (value, name, max) in [
            (&self.profile_nick, "profilenick", 30),
            (&self.unique_nick, "uniquenick", 20),
            (&self.cdkey_hash, "cdkeyhash", 32),
        ] {
            if value.len() > max || !value.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
                return Err(CertificateError::InvalidField(name));
            }
            bytes.extend_from_slice(value.as_bytes());
        }
        for (value, name) in [
            (&self.peer_key_modulus, "peerkeymodulus"),
            (&self.peer_key_exponent, "peerkeyexponent"),
        ] {
            let decoded = decode_hex(value, name, 128)?;
            let start = decoded
                .iter()
                .position(|&b| b != 0)
                .ok_or(CertificateError::InvalidField(name))?;
            bytes.extend_from_slice(&decoded[start..]);
        }
        bytes.extend_from_slice(&self.server_data_bytes()?);
        Ok(bytes)
    }

    pub fn signature_bytes(&self) -> Result<[u8; 128], CertificateError> {
        decode_hex(&self.signature, "signature", 128)?
            .try_into()
            .map_err(|_| CertificateError::InvalidField("signature"))
    }

    pub fn server_data_bytes(&self) -> Result<[u8; 128], CertificateError> {
        decode_hex(&self.server_data, "serverdata", 128)?
            .try_into()
            .map_err(|_| CertificateError::InvalidField("serverdata"))
    }
}

fn decode_hex(value: &str, name: &'static str, max: usize) -> Result<Vec<u8>, CertificateError> {
    decode_hex_vec(value, max).ok_or(CertificateError::InvalidField(name))
}

/// Parse a certificate or a complete SOAP document, retaining inherited XML
/// namespaces. Exactly one certificate is allowed. AuthService, Competition,
/// and standalone unqualified certificate elements are supported. DTDs are not.
/// Parsing is not authentication; use the runtime's authority verifier.
pub fn parse_certificate(xml: &str) -> Result<LoginCertificate, CertificateError> {
    if xml.len() > crate::competition::MAX_REQUEST_BYTES {
        return Err(CertificateError::TooLarge);
    }
    let doc = roxmltree::Document::parse(xml).map_err(|_| CertificateError::MalformedXml)?;
    let mut certificates = doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "certificate");
    let cert = certificates
        .next()
        .ok_or(CertificateError::MissingField("certificate"))?;
    if certificates.next().is_some() {
        return Err(CertificateError::DuplicateField);
    }
    if cert.range().len() > MAX_CERTIFICATE_XML_BYTES {
        return Err(CertificateError::TooLarge);
    }
    if cert
        .tag_name()
        .namespace()
        .is_some_and(|ns| ns != super::SOAP_NAMESPACE && ns != crate::competition::NAMESPACE)
    {
        return Err(CertificateError::InvalidNamespace);
    }
    if !is_container(cert) {
        return Err(CertificateError::MalformedXml);
    }
    const FIELDS: [&str; 14] = [
        "length",
        "version",
        "partnercode",
        "namespaceid",
        "userid",
        "profileid",
        "expiretime",
        "profilenick",
        "uniquenick",
        "cdkeyhash",
        "peerkeymodulus",
        "peerkeyexponent",
        "serverdata",
        "signature",
    ];
    let mut seen = std::collections::HashSet::new();
    for field in cert.children().filter(|n| n.is_element()) {
        if field.tag_name().namespace() != cert.tag_name().namespace() {
            return Err(CertificateError::InvalidNamespace);
        }
        if !FIELDS.contains(&field.tag_name().name()) {
            return Err(CertificateError::UnexpectedField);
        }
        if !seen.insert(field.tag_name().name()) {
            return Err(CertificateError::DuplicateField);
        }
    }
    let field = |name: &'static str| -> Result<String, CertificateError> {
        let node = cert
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == name)
            .ok_or(CertificateError::MissingField(name))?;
        scalar_text(node)
            .map(str::to_owned)
            .ok_or(CertificateError::InvalidField(name))
    };
    let int = |name| -> Result<u32, CertificateError> {
        let s = field(name)?;
        let s = s.trim();
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(CertificateError::InvalidField(name));
        }
        s.parse().map_err(|_| CertificateError::InvalidField(name))
    };
    let cert = LoginCertificate {
        length: int("length")?,
        version: int("version")?,
        partner_code: int("partnercode")?,
        namespace_id: int("namespaceid")?,
        user_id: int("userid")?,
        profile_id: int("profileid")?,
        expire_time: int("expiretime")?,
        profile_nick: field("profilenick")?,
        unique_nick: field("uniquenick")?,
        cdkey_hash: field("cdkeyhash")?,
        peer_key_modulus: field("peerkeymodulus")?,
        peer_key_exponent: field("peerkeyexponent")?,
        server_data: field("serverdata")?,
        signature: field("signature")?,
    };
    cert.transcript()?;
    cert.signature_bytes()?;
    Ok(cert)
}
