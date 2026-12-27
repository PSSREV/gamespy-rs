//! Competition dispatch on application-owned HTTP transports.
//! No listener, signing implementation, session store or title policy is supplied.
//! See [`Backend`] for the verification and durable-effect boundary.
use gamespy_proto::{competition as wire, http};
use std::{future::Future, net::SocketAddr};

const ZERO_GUID: [u8; 16] = [0; 16];

fn parse_nonzero_guid(raw: &str, field: &'static str) -> Result<[u8; 16], Error> {
    let parsed = wire::parse_guid(raw).map_err(Error::Codec)?;
    if parsed == ZERO_GUID {
        return Err(Error::InvalidField(field));
    }
    Ok(parsed)
}

/// A refusal always produces wire result 7, never a fabricated success.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Authentication,
    Session,
    Unsupported,
    Persistence,
}

/// Untrusted inputs for the application's RSA verifier/credential store.
/// No Debug implementation: certificates and proofs must not enter logs.
pub struct Credentials<'a> {
    pub game_id: u32,
    pub certificate: &'a str,
    /// Original SOAP/DIME body for verifiers needing XML namespace declarations
    /// inherited from outside the certificate fragment. Never log this body.
    pub request_body: &'a [u8],
    pub content_type: Option<&'a str>,
    pub proof: &'a [u8; 16],
    pub peer: SocketAddr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Session {
    pub session_id: [u8; 16],
    /// All zeroes represents an initial `SetReportIntention` with empty ccid.
    /// It is a request for a principal-bound connection ID, never membership.
    /// The backend must allocate or recover a nonzero ID before success.
    pub connection_id: [u8; 16],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Submission {
    /// Effects have been committed before this value is returned.
    Committed,
    /// A previously committed identical report; no effects applied twice.
    Duplicate,
}

/// Application-owned authentication and state transitions.
///
/// authenticate must verify certificate signature, issuer/expiry/title policy
/// and the associated peer-private proof using the shared authority verifier
/// and credential store. Principal must bind game, profile, issuer and peer
/// key; parsing a claimed profile or a valid report checksum is insufficient.
///
/// create allocates unpredictable IDs and persists their principal binding.
/// intend/submit must validate session existence, lifetime, participant/key
/// binding, connection membership and authoritative policy on every call.
/// An initial intention has a zero connection_id sentinel; authenticate the
/// principal and authorize admission before allocating/reusing its binding.
/// submit additionally checks roster and supported keys, commits effects, and
/// handles replay atomically. Clock, entropy, expiry, recovery and storage all
/// belong to the application. Futures may be dropped on cancellation: do not
/// leave partially committed effects; a committed but unsent reply may retry.
pub trait Backend: Sync {
    type Principal: Send + Sync;

    fn authenticate(
        &self,
        credentials: Credentials<'_>,
    ) -> impl Future<Output = Result<Self::Principal, Refusal>> + Send;

    fn create(
        &self,
        principal: &Self::Principal,
        operation: wire::Operation,
        platform_id: Option<u32>,
    ) -> impl Future<Output = Result<Session, Refusal>> + Send;

    fn intend(
        &self,
        principal: &Self::Principal,
        session: Session,
        authoritative: bool,
    ) -> impl Future<Output = Result<[u8; 16], Refusal>> + Send;

    /// Explicit opt-in after independent validation of this report dialect.
    /// The default rejects all reports, including unverified F.E.A.R. 2 shapes.
    /// Check protocol/developer version and scalar/header layout, not just MD5.
    fn supports_report(&self, _principal: &Self::Principal, _report: &wire::Report) -> bool {
        false
    }

    fn submit(
        &self,
        principal: &Self::Principal,
        session: Session,
        authoritative: Option<bool>,
        report: &wire::Report,
        raw: &[u8],
    ) -> impl Future<Output = Result<Submission, Refusal>> + Send;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Endpoint,
    Codec(wire::Error),
    MissingField(&'static str),
    InvalidField(&'static str),
    UnsupportedOperation,
}

/// SOAP response plus a safe diagnostic reason. Refusals use operation-specific
/// envelopes, including ccid on intention errors. Malformed requests return Err.
pub struct Reply {
    pub body: String,
    pub refusal: Option<Refusal>,
}

/// Dispatch a binary-preserving HTTP request. The caller validates Host and
/// SOAPAction routing if needed, supplies timeouts/cancellation, and writes
/// `http::soap_response(&reply.body, false)` only after this future completes.
/// Atlas methods remain unsupported. No network I/O occurs in this function.
pub async fn handle_request(
    request: &http::RawRequest<'_>,
    peer: SocketAddr,
    backend: &impl Backend,
) -> Result<Reply, Error> {
    if request.method != "POST" || request.target != wire::PATH {
        return Err(Error::Endpoint);
    }
    let request_body = request.body;
    let content_type = request.content_type;
    let request = wire::parse_request(content_type, request_body).map_err(Error::Codec)?;
    let game_id = request.game_id.ok_or(Error::MissingField("gameid"))?;
    let game_id = u32::try_from(game_id)
        .ok()
        .filter(|&n| n <= i32::MAX as u32)
        .ok_or(Error::InvalidField("gameid"))?;
    let certificate = request
        .certificate_xml
        .ok_or(Error::MissingField("certificate"))?;
    let proof = request.proof.as_ref().ok_or(Error::MissingField("proof"))?;
    enum ParsedOp<'a> {
        Create(wire::Operation),
        Intend {
            session: Session,
            authoritative: bool,
        },
        Submit {
            session: Session,
            raw: &'a [u8],
        },
    }

    let parse_session = |allow_empty_ccid: bool| -> Result<Session, Error> {
        let connection_id = request
            .connection_id
            .as_deref()
            .ok_or(Error::MissingField("ccid"))?;
        let session_id = parse_nonzero_guid(
            request
                .session_id
                .as_deref()
                .ok_or(Error::MissingField("csid"))?,
            "csid",
        )?;
        let connection_id = if allow_empty_ccid && connection_id.is_empty() {
            ZERO_GUID
        } else {
            parse_nonzero_guid(connection_id, "ccid")?
        };
        Ok(Session {
            session_id,
            connection_id,
        })
    };
    let parsed_op = match request.operation {
        op @ (wire::Operation::CreateSession | wire::Operation::CreateMatchlessSession) => {
            ParsedOp::Create(op)
        }
        wire::Operation::SetReportIntention => ParsedOp::Intend {
            session: parse_session(true)?,
            authoritative: request
                .authoritative
                .ok_or(Error::MissingField("authoritative"))?,
        },
        wire::Operation::SubmitReport => ParsedOp::Submit {
            session: parse_session(false)?,
            raw: request.report.ok_or(Error::MissingField("report"))?,
        },
        wire::Operation::CheckProfileOnBanList => return Err(Error::UnsupportedOperation),
    };
    let principal = match backend
        .authenticate(Credentials {
            game_id,
            certificate,
            request_body,
            content_type,
            proof,
            peer,
        })
        .await
    {
        Ok(principal) => principal,
        Err(reason) => return refusal(&request, reason),
    };
    let result = match parsed_op {
        ParsedOp::Create(operation) => {
            match backend
                .create(&principal, operation, request.platform_id)
                .await
            {
                Ok(session)
                    if session.session_id == ZERO_GUID || session.connection_id == ZERO_GUID =>
                {
                    Err(Refusal::Session)
                }
                Ok(session) => Ok(wire::build_create_response(
                    operation,
                    0,
                    &wire::format_guid(&session.session_id),
                    &wire::format_guid(&session.connection_id),
                )
                .map_err(Error::Codec)?),
                Err(reason) => Err(reason),
            }
        }
        ParsedOp::Intend {
            session,
            authoritative,
        } => backend
            .intend(&principal, session, authoritative)
            .await
            .and_then(|id| {
                if id == ZERO_GUID {
                    Err(Refusal::Session)
                } else {
                    Ok(wire::build_intention_response(0, &wire::format_guid(&id)))
                }
            }),
        ParsedOp::Submit { session, raw } => {
            let report = wire::parse_report(raw).map_err(Error::Codec)?;
            if !backend.supports_report(&principal, &report) {
                Err(Refusal::Unsupported)
            } else {
                backend
                    .submit(&principal, session, request.authoritative, &report, raw)
                    .await
                    .map(|_| wire::build_submit_response(0))
            }
        }
    };
    match result {
        Ok(body) => Ok(Reply {
            body,
            refusal: None,
        }),
        Err(reason) => refusal(&request, reason),
    }
}

fn refusal(request: &wire::Request<'_>, reason: Refusal) -> Result<Reply, Error> {
    let body = match request.operation {
        operation @ (wire::Operation::CreateSession | wire::Operation::CreateMatchlessSession) => {
            wire::build_create_response(operation, 7, "", "").map_err(Error::Codec)?
        }
        wire::Operation::SetReportIntention => {
            let ccid = request.connection_id.as_deref().unwrap_or("");
            // Some SDK callbacks read ccid before checking the failure result.
            // An initial request has no ID; provide a syntactically valid,
            // explicitly unassigned value without authorizing membership.
            let ccid = if ccid.is_empty() {
                wire::format_guid(&ZERO_GUID)
            } else {
                ccid.to_owned()
            };
            wire::build_intention_response(7, &ccid)
        }
        wire::Operation::SubmitReport => wire::build_submit_response(7),
        _ => return Err(Error::UnsupportedOperation),
    };
    Ok(Reply {
        body,
        refusal: Some(reason),
    })
}

#[cfg(test)]
mod tests;
