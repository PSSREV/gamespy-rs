//! Shared, strongly-typed, redacted wire and RPC error types for `gamespy-frontend/1`.

use crate::{CLOSE_ERROR_CODE, Refusal, RefusalCode};
use std::fmt;

/// Wire-level or transport-level RPC failure category.
///
/// Fatal failures are signaled out-of-band on the QUIC `APPLICATION_CLOSE` frame using
/// [`CLOSE_ERROR_CODE`] and [`Failure::category`] as UTF-8 reason bytes. Local
/// [`Failure::Capacity`] and pre-send [`Failure::MessageTooLarge`] rejections do not
/// close the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Failure {
    Timeout,
    Protocol,
    /// An encoded protobuf exceeds the per-message byte limit.
    MessageTooLarge,
    Transport,
    Capacity,
}

impl Failure {
    /// Returns the canonical ASCII wire and structured-log category name.
    pub const fn category(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Protocol => "protocol",
            Self::MessageTooLarge => "message_too_large",
            Self::Transport => "transport",
            Self::Capacity => "capacity",
        }
    }

    /// Parses a canonical category string back into a [`Failure`].
    pub fn from_category(category: &str) -> Option<Self> {
        match category {
            "timeout" => Some(Self::Timeout),
            "protocol" => Some(Self::Protocol),
            "message_too_large" => Some(Self::MessageTooLarge),
            "transport" => Some(Self::Transport),
            "capacity" => Some(Self::Capacity),
            _ => None,
        }
    }

    /// Parses a QUIC `APPLICATION_CLOSE` frame's error code and reason bytes into a fatal wire
    /// [`Failure`].
    ///
    /// Returns `None` for non-matching error codes, unrecognized or non-UTF-8 reasons, and
    /// non-fatal local categories such as `"capacity"` (a remote close frame always means the
    /// connection is dead and must not be reported as local capacity backpressure).
    pub fn from_close_reason(error_code: u64, reason: &[u8]) -> Option<Self> {
        if error_code != u64::from(CLOSE_ERROR_CODE) {
            return None;
        }
        let category = std::str::from_utf8(reason).ok()?;
        match Self::from_category(category)? {
            Self::Capacity => None,
            fatal => Some(fatal),
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.category())
    }
}

impl std::error::Error for Failure {}

/// A validated, non-fatal business refusal returned inside a Protobuf RPC response.
///
/// Unlike [`RefusalCode`], this enum excludes the proto3 sentinel `RefusalCode::Unspecified`,
/// guaranteeing that parsed refusals are always valid wire outcomes that keep the registration
/// alive.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RefusalReason {
    Rejected,
    NotFound,
    InvalidState,
    InvalidRegistration,
    Conflict,
    Capacity,
}

macro_rules! refusal_reasons {
    ($($variant:ident => $label:literal,)*) => {
        impl RefusalReason {
            /// Returns the canonical lowercase category name for logging and diagnostics.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $label,)*
                }
            }

            /// Returns the corresponding Protobuf [`RefusalCode`].
            pub const fn code(self) -> RefusalCode {
                match self {
                    $(Self::$variant => RefusalCode::$variant,)*
                }
            }
        }

        impl TryFrom<RefusalCode> for RefusalReason {
            type Error = WireError;

            fn try_from(code: RefusalCode) -> Result<Self, Self::Error> {
                match code {
                    RefusalCode::Unspecified => Err(WireError::InvalidRefusalCode(code as i32)),
                    $(RefusalCode::$variant => Ok(Self::$variant),)*
                }
            }
        }
    };
}

refusal_reasons! {
    Rejected => "rejected",
    NotFound => "not_found",
    InvalidState => "invalid_state",
    InvalidRegistration => "invalid_registration",
    Conflict => "conflict",
    Capacity => "capacity",
}

impl From<RefusalReason> for RefusalCode {
    fn from(reason: RefusalReason) -> Self {
        reason.code()
    }
}

impl From<RefusalReason> for Refusal {
    fn from(reason: RefusalReason) -> Self {
        Self {
            code: reason.code() as i32,
        }
    }
}

impl TryFrom<Refusal> for RefusalReason {
    type Error = WireError;

    fn try_from(refusal: Refusal) -> Result<Self, Self::Error> {
        let code = RefusalCode::try_from(refusal.code)
            .map_err(|_| WireError::InvalidRefusalCode(refusal.code))?;
        Self::try_from(code)
    }
}

impl PartialEq<RefusalCode> for RefusalReason {
    fn eq(&self, other: &RefusalCode) -> bool {
        self.code() == *other
    }
}

impl PartialEq<RefusalReason> for RefusalCode {
    fn eq(&self, other: &RefusalReason) -> bool {
        *self == other.code()
    }
}

impl fmt::Display for RefusalReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for RefusalReason {}

impl fmt::Display for RefusalCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match RefusalReason::try_from(*self) {
            Ok(reason) => f.write_str(reason.as_str()),
            Err(_) => f.write_str("unspecified"),
        }
    }
}

/// Redacted protocol-violation error produced while decoding or validating a wire message.
///
/// Every variant maps to [`Failure::Protocol`] at the QUIC RPC layer and never includes
/// untrusted payload strings, tickets, tokens, nicks, or access keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WireError {
    InvalidMethod(i32),
    Decode(prost::DecodeError),
    MissingOutcome,
    MissingResult,
    InvalidRefusalCode(i32),
    InvalidAccount,
    InvalidCredentialPrincipal,
    InvalidIpAddress,
    InvalidSocketAddress,
    InvalidHostInstanceLength { actual: usize },
    InvalidCredentialIdLength { actual: usize },
}

impl From<prost::DecodeError> for WireError {
    fn from(error: prost::DecodeError) -> Self {
        Self::Decode(error)
    }
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMethod(raw) => write!(f, "invalid RPC method id {raw}"),
            Self::Decode(error) => write!(f, "malformed protobuf payload: {error}"),
            Self::MissingOutcome => f.write_str("missing response outcome"),
            Self::MissingResult => f.write_str("missing response result"),
            Self::InvalidRefusalCode(code) => write!(f, "invalid refusal code {code}"),
            Self::InvalidAccount => f.write_str("invalid account payload"),
            Self::InvalidCredentialPrincipal => f.write_str("invalid credential principal payload"),
            Self::InvalidIpAddress => f.write_str("invalid IP address payload"),
            Self::InvalidSocketAddress => f.write_str("invalid socket address payload"),
            Self::InvalidHostInstanceLength { actual } => {
                write!(f, "invalid host instance length {actual} (expected 4)")
            }
            Self::InvalidCredentialIdLength { actual } => {
                write!(f, "invalid credential_id length {actual} (expected 32)")
            }
        }
    }
}

impl std::error::Error for WireError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Decode(error) => Some(error),
            _ => None,
        }
    }
}

/// Unified outcome error for frontend RPC calls, separating non-fatal business refusals
/// from wire/transport failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CallError {
    /// Valid business refusal returned in-band by the peer; the registration remains active.
    Refused(RefusalReason),
    /// Wire, transport, timeout, size-limit, or capacity failure.
    Failure(Failure),
}

impl CallError {
    /// Returns the business refusal reason when the call was validly refused.
    pub const fn refusal(self) -> Option<RefusalReason> {
        match self {
            Self::Refused(reason) => Some(reason),
            Self::Failure(_) => None,
        }
    }

    /// Returns the wire/transport failure category when the call failed at the RPC layer.
    pub const fn failure(self) -> Option<Failure> {
        match self {
            Self::Refused(_) => None,
            Self::Failure(failure) => Some(failure),
        }
    }

    /// Returns a canonical static category name suitable for structured logs.
    pub const fn category(self) -> &'static str {
        match self {
            Self::Refused(reason) => reason.as_str(),
            Self::Failure(failure) => failure.category(),
        }
    }
}

impl From<RefusalReason> for CallError {
    fn from(reason: RefusalReason) -> Self {
        Self::Refused(reason)
    }
}

impl From<Failure> for CallError {
    fn from(failure: Failure) -> Self {
        Self::Failure(failure)
    }
}

impl fmt::Display for CallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(reason) => write!(f, "refused: {reason}"),
            Self::Failure(failure) => fmt::Display::fmt(failure, f),
        }
    }
}

impl std::error::Error for CallError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Refused(reason) => Some(reason),
            Self::Failure(failure) => Some(failure),
        }
    }
}
