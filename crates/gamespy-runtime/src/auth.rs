//! AuthService runtime with a mandatory operator-owned signing authority.
//! Applications own transport, token/ticket authentication, GP identity and
//! credential storage. Construction performs no network or filesystem access.
use gamespy_proto::{
    authservice::{self, AuthRequest, CertLoginResponse},
    http,
};

pub mod authority;
use authority::{Authority, CredentialBinding, Login};

/// Construct before starting the authentication transport. No keyless or
/// default constructor exists; Authority validates explicit private key input.
pub struct Runtime {
    authority: Authority,
}
impl Runtime {
    pub fn new(authority: Authority) -> Self {
        Self { authority }
    }
    pub fn from_private_key_pem(pem: &[u8]) -> Result<Self, authority::Error> {
        Ok(Self::new(Authority::from_pem(pem)?))
    }
    pub fn authority(&self) -> &Authority {
        &self.authority
    }
    /// Callbacks authenticate first and persist the binding before success.
    /// A persistence failure refuses without exposing the issued credential.
    pub fn handle_request(
        &self,
        request: &http::Request,
        cert_login: impl FnOnce(&authservice::CertLoginRequest) -> Result<CertLoginResponse, Refusal>,
        remote_auth: impl FnOnce(&authservice::RemoteAuthRequest) -> Result<Login, Refusal>,
        retain: impl FnOnce(&CredentialBinding) -> Result<(), Refusal>,
    ) -> Handled {
        handle_request(self, request, cert_login, remote_auth, retain)
    }

    /// Like [`Self::handle_request`], using an already-parsed [`AuthRequest`]
    /// to avoid parsing the same SOAP body multiple times.
    pub fn handle_parsed_request(
        &self,
        parsed: Result<&AuthRequest, authservice::AuthError>,
        keep_alive: bool,
        cert_login: impl FnOnce(&authservice::CertLoginRequest) -> Result<CertLoginResponse, Refusal>,
        remote_auth: impl FnOnce(&authservice::RemoteAuthRequest) -> Result<Login, Refusal>,
        retain: impl FnOnce(&CredentialBinding) -> Result<(), Refusal>,
    ) -> Handled {
        let reply = |body, summary: &str| Handled {
            outcome: Outcome::Reply { body, keep_alive },
            summary: summary.into(),
        };
        match parsed {
            Ok(AuthRequest::CertLogin(login)) => {
                let dialect = login.dialect;
                match cert_login(login) {
                    Ok(answer)
                        if valid_token(&answer.auth_token)
                            && valid_token(&answer.partner_challenge) =>
                    {
                        reply(
                            authservice::build_cert_login_response_for(dialect, &answer),
                            "LoginPs3Cert: issued",
                        )
                    }
                    _ => reply(
                        authservice::build_cert_login_error_for(
                            dialect,
                            authservice::response_code::SERVER_ERROR,
                        ),
                        "LoginPs3Cert: refused",
                    ),
                }
            }
            Ok(AuthRequest::RemoteAuth(request_login)) => {
                let dialect = request_login.dialect;
                let issue = || {
                    let login = remote_auth(request_login)?;
                    let expected_game_id = dialect
                        .remote_auth_requires_game_id()
                        .then_some(i64::from(login.game_id));
                    if request_login.partner_code != Some(i64::from(login.identity.partner_code))
                        || request_login.namespace_id
                            != Some(i64::from(login.identity.namespace_id))
                        || request_login.game_id != expected_game_id
                    {
                        return Err(Refusal::Authentication);
                    }
                    let issued = self.authority.issue(login).map_err(|_| Refusal::Policy)?;
                    retain(issued.binding())?;
                    Ok::<_, Refusal>(issued)
                };
                match issue() {
                    Ok(issued) => reply(
                        issued.response_xml_for(dialect).to_string(),
                        "LoginRemoteAuth: issued",
                    ),
                    Err(_) => reply(
                        authservice::build_remote_auth_error_for(
                            dialect,
                            authservice::response_code::SERVER_ERROR,
                        ),
                        "LoginRemoteAuth: refused",
                    ),
                }
            }
            Err(error) => Handled {
                outcome: Outcome::Drop,
                summary: format!("AuthService: malformed request ({error:?})"),
            },
        }
    }
}
impl std::fmt::Debug for Runtime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Runtime([redacted])")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Authentication,
    Policy,
    Persistence,
}

/// Contains response credentials. Do not log the body. The application owns
/// the final HTTP buffer and should clear it after sending over protected TLS.
pub enum Outcome {
    Reply { body: String, keep_alive: bool },
    Drop,
}
pub struct Handled {
    pub outcome: Outcome,
    pub summary: String,
}

/// Dispatch requests for
/// `https://{game}.auth.pubsvs.gamespy.com/AuthService/AuthService.asmx`.
/// The mandatory runtime is built from a validated private key before serving.
/// No callback may inject arbitrary success XML. Applications validate ticket/
/// token ownership and GP identity; parsing is never authentication.
pub fn handle_request(
    runtime: &Runtime,
    request: &http::Request,
    cert_login: impl FnOnce(&authservice::CertLoginRequest) -> Result<CertLoginResponse, Refusal>,
    remote_auth: impl FnOnce(&authservice::RemoteAuthRequest) -> Result<Login, Refusal>,
    retain: impl FnOnce(&CredentialBinding) -> Result<(), Refusal>,
) -> Handled {
    let parsed = authservice::parse_request_strict(&request.body);
    runtime.handle_parsed_request(
        parsed.as_ref().map_err(|error| *error),
        request.keep_alive,
        cert_login,
        remote_auth,
        retain,
    )
}

fn valid_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= authservice::STRING_FIELD_MAX
        && value.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

#[cfg(test)]
mod tests;
