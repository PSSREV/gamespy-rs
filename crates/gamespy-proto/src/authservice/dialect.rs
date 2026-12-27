//! AuthService SOAP dialect descriptors.
//!
//! Centralizes the wire differences between GameSpy's standard AuthService
//! methods (`LoginPs3Cert` / `LoginRemoteAuth`) and the later `WithGameId`
//! revision (`LoginPs3CertWithGameId` / `LoginRemoteAuthWithGameId`).

pub const CERT_LOGIN_METHOD: &str = "LoginPs3Cert";
pub const REMOTE_AUTH_METHOD: &str = "LoginRemoteAuth";
pub const SOAP_ACTION_CERT_LOGIN: &str = "http://gamespy.net/AuthService/LoginPs3Cert";
pub const SOAP_ACTION_REMOTE_AUTH: &str = "http://gamespy.net/AuthService/LoginRemoteAuth";

pub const CERT_LOGIN_METHOD_WITH_GAME_ID: &str = "LoginPs3CertWithGameId";
pub const REMOTE_AUTH_METHOD_WITH_GAME_ID: &str = "LoginRemoteAuthWithGameId";
pub const SOAP_ACTION_CERT_LOGIN_WITH_GAME_ID: &str =
    "http://gamespy.net/AuthService/LoginPs3CertWithGameId";
pub const SOAP_ACTION_REMOTE_AUTH_WITH_GAME_ID: &str =
    "http://gamespy.net/AuthService/LoginRemoteAuthWithGameId";

const CERT_LOGIN_FIELDS: &[&str] = &[
    "version",
    "gameid",
    "partnercode",
    "namespaceid",
    "npticket",
];
const REMOTE_AUTH_FIELDS_STANDARD: &[&str] = &[
    "version",
    "partnercode",
    "namespaceid",
    "authtoken",
    "challenge",
];
const REMOTE_AUTH_FIELDS_WITH_GAME_ID: &[&str] = &[
    "version",
    "gameid",
    "partnercode",
    "namespaceid",
    "authtoken",
    "challenge",
];

/// Unsigned extra certificate fields emitted by the `WithGameId` dialect.
///
/// The `timestamp` element is required by `WithGameId` certificate parsers
/// (`maxLen` 64 ASCII chars) and is **not** hashed by the SDK signature
/// verifier (`LoginCertificate::transcript()` and `certificate_id()` exclude
/// it).
const CERTIFICATE_EXTRA_FIELDS_WITH_GAME_ID: &[(&str, &str)] = &[("timestamp", "0")];

/// Wire dialect of a GameSpy AuthService SOAP request/response pair.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AuthDialect {
    #[default]
    Standard,
    WithGameId,
}

/// Which AuthService SOAP operation a request or response carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthMethodKind {
    CertLogin,
    RemoteAuth,
}

struct MethodSpec(
    AuthDialect,
    AuthMethodKind,
    &'static str,
    &'static str,
    &'static [&'static str],
);

const SPECS: [MethodSpec; 4] = [
    MethodSpec(
        AuthDialect::Standard,
        AuthMethodKind::CertLogin,
        CERT_LOGIN_METHOD,
        "LoginPs3CertResult",
        CERT_LOGIN_FIELDS,
    ),
    MethodSpec(
        AuthDialect::Standard,
        AuthMethodKind::RemoteAuth,
        REMOTE_AUTH_METHOD,
        "LoginRemoteAuthResult",
        REMOTE_AUTH_FIELDS_STANDARD,
    ),
    MethodSpec(
        AuthDialect::WithGameId,
        AuthMethodKind::CertLogin,
        CERT_LOGIN_METHOD_WITH_GAME_ID,
        "LoginPs3CertWithGameIdResult",
        CERT_LOGIN_FIELDS,
    ),
    MethodSpec(
        AuthDialect::WithGameId,
        AuthMethodKind::RemoteAuth,
        REMOTE_AUTH_METHOD_WITH_GAME_ID,
        "LoginRemoteAuthWithGameIdResult",
        REMOTE_AUTH_FIELDS_WITH_GAME_ID,
    ),
];

impl AuthDialect {
    /// All known dialects in matching order for legacy lookup.
    pub(crate) const ALL: [Self; 2] = [Self::WithGameId, Self::Standard];

    fn spec(self, kind: AuthMethodKind) -> &'static MethodSpec {
        match (self, kind) {
            (Self::Standard, AuthMethodKind::CertLogin) => &SPECS[0],
            (Self::Standard, AuthMethodKind::RemoteAuth) => &SPECS[1],
            (Self::WithGameId, AuthMethodKind::CertLogin) => &SPECS[2],
            (Self::WithGameId, AuthMethodKind::RemoteAuth) => &SPECS[3],
        }
    }

    /// Resolve a SOAP operation local element name into its operation kind and dialect.
    pub fn from_method_name(name: &str) -> Option<(AuthMethodKind, Self)> {
        SPECS.iter().find(|s| s.2 == name).map(|s| (s.1, s.0))
    }

    /// Request SOAP operation local element name.
    pub fn method_name(self, kind: AuthMethodKind) -> &'static str {
        self.spec(kind).2
    }

    /// Allowed child element local names for a strict request body.
    pub fn allowed_request_fields(self, kind: AuthMethodKind) -> &'static [&'static str] {
        self.spec(kind).4
    }

    /// Whether remote-auth requests in this dialect carry and require `<gameid>`.
    pub fn remote_auth_requires_game_id(self) -> bool {
        matches!(self, Self::WithGameId)
    }

    /// Response SOAP result root local element name (`{method_name}Result`).
    pub fn result_root_name(self, kind: AuthMethodKind) -> &'static str {
        self.spec(kind).3
    }

    /// Extra unsigned elements emitted inside `<certificate>` after `<signature>`
    /// as `(element_name, default_value)` pairs.
    pub fn certificate_extra_fields(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Standard => &[],
            Self::WithGameId => CERTIFICATE_EXTRA_FIELDS_WITH_GAME_ID,
        }
    }
}
