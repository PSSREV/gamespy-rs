use super::*;
use crate::wire::parse_ascii_digits;
use crate::xml::{XmlDeError, deserialize_node, parse_scalar, soap_envelope_op, static_field_name};
use serde::{Deserialize, Deserializer};

const KNOWN_AUTH_FIELDS: &[&str] = &[
    "version",
    "gameid",
    "partnercode",
    "namespaceid",
    "npticket",
    "Value",
    "authtoken",
    "challenge",
];

impl From<XmlDeError> for AuthError {
    fn from(err: XmlDeError) -> Self {
        match err {
            XmlDeError::InvalidContainer => Self::MalformedXml,
            XmlDeError::InvalidNamespace
            | XmlDeError::UnexpectedField
            | XmlDeError::DuplicateField(_) => Self::InvalidField("request"),
            XmlDeError::MissingField(name) => Self::MissingField(name),
            XmlDeError::InvalidInteger(name) => {
                Self::InvalidInteger(static_field_name(&name, KNOWN_AUTH_FIELDS, "request"))
            }
            XmlDeError::FieldTooLong(name) => {
                Self::FieldTooLong(static_field_name(&name, KNOWN_AUTH_FIELDS, "request"))
            }
            XmlDeError::InvalidField(name) => {
                Self::InvalidField(static_field_name(&name, KNOWN_AUTH_FIELDS, "request"))
            }
            XmlDeError::StringTooLong
            | XmlDeError::TooManyItems
            | XmlDeError::DuplicateItem
            | XmlDeError::InvalidProof
            | XmlDeError::Custom => Self::InvalidField("request"),
        }
    }
}

fn de_u32_as_i64<'de, D: Deserializer<'de>>(
    deserializer: D,
    name: &'static str,
) -> Result<i64, D::Error> {
    parse_scalar(deserializer, |raw| {
        parse_ascii_digits::<u32>(raw)
            .map(i64::from)
            .ok_or_else(|| format!("@invalid_int:{name}"))
    })
}

fn de_nonempty_bounded<'de, D: Deserializer<'de>>(
    deserializer: D,
    name: &'static str,
    max: usize,
) -> Result<String, D::Error> {
    parse_scalar(deserializer, |value| {
        if value.len() > max {
            return Err(format!("@field_too_long:{name}"));
        }
        if value.is_empty() {
            return Err(format!("@invalid_field:{name}"));
        }
        Ok(value.to_owned())
    })
}

fn de_version<'de, D: Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
    de_u32_as_i64(d, "version")
}
fn de_game_id<'de, D: Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
    de_u32_as_i64(d, "gameid")
}
fn de_partner_code<'de, D: Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
    de_u32_as_i64(d, "partnercode")
}
fn de_namespace_id<'de, D: Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
    de_u32_as_i64(d, "namespaceid")
}
fn de_ticket_value<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    de_nonempty_bounded(d, "Value", 16 * 1024)
}
fn de_auth_token<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    de_nonempty_bounded(d, "authtoken", STRING_FIELD_MAX)
}
fn de_challenge<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    de_nonempty_bounded(d, "challenge", STRING_FIELD_MAX)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireNpTicket {
    #[serde(rename = "Value", deserialize_with = "de_ticket_value")]
    value: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireCertLogin {
    #[serde(deserialize_with = "de_version")]
    version: i64,
    #[serde(rename = "gameid", deserialize_with = "de_game_id")]
    game_id: i64,
    #[serde(rename = "partnercode", deserialize_with = "de_partner_code")]
    partner_code: i64,
    #[serde(rename = "namespaceid", deserialize_with = "de_namespace_id")]
    namespace_id: i64,
    npticket: WireNpTicket,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRemoteAuthStandard {
    #[serde(deserialize_with = "de_version")]
    version: i64,
    #[serde(rename = "partnercode", deserialize_with = "de_partner_code")]
    partner_code: i64,
    #[serde(rename = "namespaceid", deserialize_with = "de_namespace_id")]
    namespace_id: i64,
    #[serde(rename = "authtoken", deserialize_with = "de_auth_token")]
    auth_token: String,
    #[serde(deserialize_with = "de_challenge")]
    challenge: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRemoteAuthWithGameId {
    #[serde(deserialize_with = "de_version")]
    version: i64,
    #[serde(rename = "gameid", deserialize_with = "de_game_id")]
    game_id: i64,
    #[serde(rename = "partnercode", deserialize_with = "de_partner_code")]
    partner_code: i64,
    #[serde(rename = "namespaceid", deserialize_with = "de_namespace_id")]
    namespace_id: i64,
    #[serde(rename = "authtoken", deserialize_with = "de_auth_token")]
    auth_token: String,
    #[serde(deserialize_with = "de_challenge")]
    challenge: String,
}

/// Bounded namespace-aware request parser for the issuing runtime. Required
/// fields, duplicates, integer widths and scalar shapes are checked before
/// application authentication. Tickets remain opaque, unverified data.
pub fn parse_request_strict(xml: &str) -> Result<AuthRequest, AuthError> {
    if xml.len() > 64 * 1024 {
        return Err(AuthError::TooLarge);
    }
    let doc = roxmltree::Document::parse(xml).map_err(|_| AuthError::MalformedXml)?;
    let op = soap_envelope_op(doc.root_element()).ok_or(AuthError::InvalidEnvelope)?;
    if op.tag_name().namespace() != Some(SOAP_NAMESPACE) {
        return Err(AuthError::InvalidEnvelope);
    }
    let (kind, dialect) =
        AuthDialect::from_method_name(op.tag_name().name()).ok_or(AuthError::UnknownMethod)?;
    match kind {
        AuthMethodKind::CertLogin => {
            let wire: WireCertLogin = deserialize_node(xml, op, Some(SOAP_NAMESPACE))?;
            Ok(AuthRequest::CertLogin(CertLoginRequest {
                dialect,
                version: Some(wire.version),
                game_id: Some(wire.game_id),
                partner_code: Some(wire.partner_code),
                namespace_id: Some(wire.namespace_id),
                account_ticket_base64: Some(wire.npticket.value),
            }))
        }
        AuthMethodKind::RemoteAuth if dialect.remote_auth_requires_game_id() => {
            let wire: WireRemoteAuthWithGameId = deserialize_node(xml, op, Some(SOAP_NAMESPACE))?;
            Ok(AuthRequest::RemoteAuth(RemoteAuthRequest {
                dialect,
                version: Some(wire.version),
                game_id: Some(wire.game_id),
                partner_code: Some(wire.partner_code),
                namespace_id: Some(wire.namespace_id),
                auth_token: Some(wire.auth_token),
                challenge: Some(wire.challenge),
            }))
        }
        AuthMethodKind::RemoteAuth => {
            let wire: WireRemoteAuthStandard = deserialize_node(xml, op, Some(SOAP_NAMESPACE))?;
            Ok(AuthRequest::RemoteAuth(RemoteAuthRequest {
                dialect,
                version: Some(wire.version),
                game_id: None,
                partner_code: Some(wire.partner_code),
                namespace_id: Some(wire.namespace_id),
                auth_token: Some(wire.auth_token),
                challenge: Some(wire.challenge),
            }))
        }
    }
}
