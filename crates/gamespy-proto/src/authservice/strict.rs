use super::*;
use crate::xml::{SOAP_ENVELOPE_NS, is_container, only_element, scalar_text};
use roxmltree::Node;

/// Bounded namespace-aware request parser for the issuing runtime. Required
/// fields, duplicates, integer widths and scalar shapes are checked before
/// application authentication. Tickets remain opaque, unverified data.
pub fn parse_request_strict(xml: &str) -> Result<AuthRequest, AuthError> {
    if xml.len() > 64 * 1024 {
        return Err(AuthError::TooLarge);
    }
    let doc = roxmltree::Document::parse(xml).map_err(|_| AuthError::MalformedXml)?;
    let root = doc.root_element();
    if !root.has_tag_name((SOAP_ENVELOPE_NS, "Envelope")) {
        return Err(AuthError::InvalidEnvelope);
    }
    let body = only_element(root).ok_or(AuthError::InvalidEnvelope)?;
    if !body.has_tag_name((SOAP_ENVELOPE_NS, "Body")) {
        return Err(AuthError::InvalidEnvelope);
    }
    let op = only_element(body).ok_or(AuthError::InvalidEnvelope)?;
    if op.tag_name().namespace() != Some(SOAP_NAMESPACE) {
        return Err(AuthError::InvalidEnvelope);
    }
    if !is_container(op) {
        return Err(AuthError::MalformedXml);
    }
    let allowed: &[&str] = match op.tag_name().name() {
        CERT_LOGIN_METHOD => &[
            "version",
            "gameid",
            "partnercode",
            "namespaceid",
            "npticket",
        ],
        REMOTE_AUTH_METHOD => &[
            "version",
            "partnercode",
            "namespaceid",
            "authtoken",
            "challenge",
        ],
        _ => return Err(AuthError::UnknownMethod),
    };
    let mut seen = std::collections::HashSet::new();
    for field in op.children().filter(|n| n.is_element()) {
        if field.tag_name().namespace() != Some(SOAP_NAMESPACE)
            || !allowed.contains(&field.tag_name().name())
            || !seen.insert(field.tag_name().name())
        {
            return Err(AuthError::InvalidField("request"));
        }
    }
    let field = |name: &'static str| {
        op.children()
            .find(|n| n.has_tag_name((SOAP_NAMESPACE, name)))
            .ok_or(AuthError::MissingField(name))
    };
    let int = |name| -> Result<Option<i64>, AuthError> {
        let s = scalar_text(field(name)?).ok_or(AuthError::InvalidField(name))?;
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(AuthError::InvalidInteger(name));
        }
        let n: u32 = s.parse().map_err(|_| AuthError::InvalidInteger(name))?;
        Ok(Some(i64::from(n)))
    };
    if op.tag_name().name() == CERT_LOGIN_METHOD {
        let ticket = field("npticket")?;
        let value = only_element(ticket).ok_or_else(|| {
            if ticket.children().any(|n| n.is_element()) {
                AuthError::InvalidField("npticket")
            } else {
                AuthError::MissingField("Value")
            }
        })?;
        if !value.has_tag_name((SOAP_NAMESPACE, "Value")) {
            return Err(AuthError::InvalidField("npticket"));
        }
        Ok(AuthRequest::CertLogin(CertLoginRequest {
            version: int("version")?,
            game_id: int("gameid")?,
            partner_code: int("partnercode")?,
            namespace_id: int("namespaceid")?,
            account_ticket_base64: Some(text(value, "Value", 16 * 1024)?),
        }))
    } else {
        Ok(AuthRequest::RemoteAuth(RemoteAuthRequest {
            version: int("version")?,
            partner_code: int("partnercode")?,
            namespace_id: int("namespaceid")?,
            auth_token: Some(text(field("authtoken")?, "authtoken", STRING_FIELD_MAX)?),
            challenge: Some(text(field("challenge")?, "challenge", STRING_FIELD_MAX)?),
        }))
    }
}

fn text(node: Node<'_, '_>, name: &'static str, max: usize) -> Result<String, AuthError> {
    let value = scalar_text(node).ok_or(AuthError::InvalidField(name))?;
    if value.len() > max {
        return Err(AuthError::FieldTooLong(name));
    }
    if value.is_empty() {
        return Err(AuthError::InvalidField(name));
    }
    Ok(value.to_owned())
}
