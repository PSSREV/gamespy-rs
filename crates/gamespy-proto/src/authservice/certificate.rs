use super::LoginCertificate;
use crate::wire::parse_ascii_digits;
use crate::xml::{
    ChildError, collect_children, decode_hex_fixed, decode_hex_vec, is_container, scalar_text,
};

fn is_printable_ascii(value: &str) -> bool {
    value.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

pub const MAX_CERTIFICATE_XML_BYTES: usize = 8192;
/// Maximum byte length of the optional unsigned `<timestamp>` certificate
/// element (matches the SDK bounded string reader's 64-character limit).
pub const MAX_TIMESTAMP_LEN: usize = 64;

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
            if value.len() > max || !is_printable_ascii(value) {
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
        decode_hex_fixed(&self.signature).ok_or(CertificateError::InvalidField("signature"))
    }

    pub fn server_data_bytes(&self) -> Result<[u8; 128], CertificateError> {
        decode_hex_fixed(&self.server_data).ok_or(CertificateError::InvalidField("serverdata"))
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
    const FIELDS: [&str; 15] = [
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
        "timestamp",
    ];
    let slots = collect_children::<15>(cert, cert.tag_name().namespace(), &FIELDS).map_err(
        |e| match e {
            ChildError::InvalidNamespace => CertificateError::InvalidNamespace,
            ChildError::UnexpectedField => CertificateError::UnexpectedField,
            ChildError::DuplicateField => CertificateError::DuplicateField,
        },
    )?;
    let field = |index: usize| -> Result<String, CertificateError> {
        let name = FIELDS[index];
        let node = slots[index].ok_or(CertificateError::MissingField(name))?;
        scalar_text(node)
            .map(str::to_owned)
            .ok_or(CertificateError::InvalidField(name))
    };
    let int = |index: usize| -> Result<u32, CertificateError> {
        let name = FIELDS[index];
        let node = slots[index].ok_or(CertificateError::MissingField(name))?;
        let s = scalar_text(node).ok_or(CertificateError::InvalidField(name))?;
        parse_ascii_digits(s.trim()).ok_or(CertificateError::InvalidField(name))
    };
    let timestamp = slots[14]
        .map(|node| {
            let value = scalar_text(node).ok_or(CertificateError::InvalidField("timestamp"))?;
            if value.len() > MAX_TIMESTAMP_LEN || !is_printable_ascii(value) {
                return Err(CertificateError::InvalidField("timestamp"));
            }
            Ok(value.to_owned())
        })
        .transpose()?;
    let cert = LoginCertificate {
        length: int(0)?,
        version: int(1)?,
        partner_code: int(2)?,
        namespace_id: int(3)?,
        user_id: int(4)?,
        profile_id: int(5)?,
        expire_time: int(6)?,
        profile_nick: field(7)?,
        unique_nick: field(8)?,
        cdkey_hash: field(9)?,
        peer_key_modulus: field(10)?,
        peer_key_exponent: field(11)?,
        server_data: field(12)?,
        signature: field(13)?,
        timestamp,
    };
    cert.transcript()?;
    cert.signature_bytes()?;
    Ok(cert)
}
