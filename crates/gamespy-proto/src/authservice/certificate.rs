use super::LoginCertificate;
use crate::wire::parse_ascii_digits;
use crate::xml::{
    XmlDeError, decode_hex_fixed, decode_hex_vec, deserialize_node, parse_scalar, static_field_name,
};
use serde::{Deserialize, Deserializer};

fn is_printable_ascii(value: &str) -> bool {
    value.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

pub const MAX_CERTIFICATE_XML_BYTES: usize = 8192;
/// Maximum byte length of the optional unsigned `<timestamp>` certificate
/// element (matches the SDK bounded string reader's 64-character limit).
pub const MAX_TIMESTAMP_LEN: usize = 64;

/// Field names only: errors never contain credentials or XML.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid login certificate: {self:?}")]
pub enum CertificateError {
    TooLarge,
    MalformedXml,
    InvalidNamespace,
    MissingField(&'static str),
    DuplicateField,
    UnexpectedField,
    InvalidField(&'static str),
}

const KNOWN_CERT_FIELDS: &[&str] = &[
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

impl From<XmlDeError> for CertificateError {
    fn from(err: XmlDeError) -> Self {
        match err {
            XmlDeError::InvalidContainer => Self::MalformedXml,
            XmlDeError::InvalidNamespace => Self::InvalidNamespace,
            XmlDeError::UnexpectedField => Self::UnexpectedField,
            XmlDeError::DuplicateField(_) => Self::DuplicateField,
            XmlDeError::MissingField(name) => Self::MissingField(name),
            XmlDeError::InvalidField(name)
            | XmlDeError::InvalidInteger(name)
            | XmlDeError::FieldTooLong(name) => {
                Self::InvalidField(static_field_name(&name, KNOWN_CERT_FIELDS, "certificate"))
            }
            XmlDeError::StringTooLong
            | XmlDeError::TooManyItems
            | XmlDeError::DuplicateItem
            | XmlDeError::InvalidProof
            | XmlDeError::Custom => Self::InvalidField("certificate"),
        }
    }
}

fn de_cert_u32<'de, D: Deserializer<'de>>(
    deserializer: D,
    name: &'static str,
) -> Result<u32, D::Error> {
    parse_scalar(deserializer, |raw| {
        parse_ascii_digits(raw.trim()).ok_or_else(|| format!("@invalid_field:{name}"))
    })
}

fn de_length<'de, D: Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    de_cert_u32(d, "length")
}
fn de_version<'de, D: Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    de_cert_u32(d, "version")
}
fn de_partner_code<'de, D: Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    de_cert_u32(d, "partnercode")
}
fn de_namespace_id<'de, D: Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    de_cert_u32(d, "namespaceid")
}
fn de_user_id<'de, D: Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    de_cert_u32(d, "userid")
}
fn de_profile_id<'de, D: Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    de_cert_u32(d, "profileid")
}
fn de_expire_time<'de, D: Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    de_cert_u32(d, "expiretime")
}

fn de_opt_timestamp<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    parse_scalar(d, |value| {
        if value.len() > MAX_TIMESTAMP_LEN || !is_printable_ascii(value) {
            return Err("@invalid_field:timestamp");
        }
        Ok(Some(value.to_owned()))
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireCertificate {
    #[serde(deserialize_with = "de_length")]
    length: u32,
    #[serde(deserialize_with = "de_version")]
    version: u32,
    #[serde(rename = "partnercode", deserialize_with = "de_partner_code")]
    partner_code: u32,
    #[serde(rename = "namespaceid", deserialize_with = "de_namespace_id")]
    namespace_id: u32,
    #[serde(rename = "userid", deserialize_with = "de_user_id")]
    user_id: u32,
    #[serde(rename = "profileid", deserialize_with = "de_profile_id")]
    profile_id: u32,
    #[serde(rename = "expiretime", deserialize_with = "de_expire_time")]
    expire_time: u32,
    #[serde(rename = "profilenick")]
    profile_nick: String,
    #[serde(rename = "uniquenick")]
    unique_nick: String,
    #[serde(rename = "cdkeyhash")]
    cdkey_hash: String,
    #[serde(rename = "peerkeymodulus")]
    peer_key_modulus: String,
    #[serde(rename = "peerkeyexponent")]
    peer_key_exponent: String,
    #[serde(rename = "serverdata")]
    server_data: String,
    signature: String,
    #[serde(default, deserialize_with = "de_opt_timestamp")]
    timestamp: Option<String>,
}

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
    let wire: WireCertificate = deserialize_node(xml, cert, cert.tag_name().namespace())?;
    let cert = LoginCertificate {
        length: wire.length,
        version: wire.version,
        partner_code: wire.partner_code,
        namespace_id: wire.namespace_id,
        user_id: wire.user_id,
        profile_id: wire.profile_id,
        expire_time: wire.expire_time,
        profile_nick: wire.profile_nick,
        unique_nick: wire.unique_nick,
        cdkey_hash: wire.cdkey_hash,
        peer_key_modulus: wire.peer_key_modulus,
        peer_key_exponent: wire.peer_key_exponent,
        server_data: wire.server_data,
        signature: wire.signature,
        timestamp: wire.timestamp,
    };
    cert.transcript()?;
    cert.signature_bytes()?;
    Ok(cert)
}
