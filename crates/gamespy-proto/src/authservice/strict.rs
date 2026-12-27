use super::*;
use crate::wire::parse_ascii_digits;
use crate::xml::{collect_children, is_container, only_element, scalar_text, soap_envelope_op};
use roxmltree::Node;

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
    if !is_container(op) {
        return Err(AuthError::MalformedXml);
    }
    let (kind, dialect) =
        AuthDialect::from_method_name(op.tag_name().name()).ok_or(AuthError::UnknownMethod)?;
    let allowed = dialect.allowed_request_fields(kind);
    let slots = collect_children::<6>(op, Some(SOAP_NAMESPACE), allowed)
        .map_err(|_| AuthError::InvalidField("request"))?;
    let field = |name: &'static str| {
        allowed
            .iter()
            .position(|&known| known == name)
            .and_then(|idx| slots[idx])
            .ok_or(AuthError::MissingField(name))
    };
    let int = |name| -> Result<Option<i64>, AuthError> {
        let s = scalar_text(field(name)?).ok_or(AuthError::InvalidField(name))?;
        let n: u32 = parse_ascii_digits(s).ok_or(AuthError::InvalidInteger(name))?;
        Ok(Some(i64::from(n)))
    };
    match kind {
        AuthMethodKind::CertLogin => {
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
                dialect,
                version: int("version")?,
                game_id: int("gameid")?,
                partner_code: int("partnercode")?,
                namespace_id: int("namespaceid")?,
                account_ticket_base64: Some(text(value, "Value", 16 * 1024)?),
            }))
        }
        AuthMethodKind::RemoteAuth => {
            let game_id = if dialect.remote_auth_requires_game_id() {
                int("gameid")?
            } else {
                None
            };
            Ok(AuthRequest::RemoteAuth(RemoteAuthRequest {
                dialect,
                version: int("version")?,
                game_id,
                partner_code: int("partnercode")?,
                namespace_id: int("namespaceid")?,
                auth_token: Some(text(field("authtoken")?, "authtoken", STRING_FIELD_MAX)?),
                challenge: Some(text(field("challenge")?, "challenge", STRING_FIELD_MAX)?),
            }))
        }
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
