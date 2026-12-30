//! GP presence listener and login helpers.
//!
//! [`SessionSocket`] documents the SDK endpoint and port. Configuration,
//! backend traits, login results and message helpers belong to that service;
//! none adds an endpoint. Backend token resolution is unrelated to DNS.

#[cfg(test)]
mod tests;
mod trace;

use std::net::{IpAddr, SocketAddr, TcpListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use gamespy_proto::gp;

use crate::net::IpLimiter;
use crate::observe;

pub use crate::session::SessionEndReason;

/// Server challenge length in bytes before hex encoding.
pub const SERVER_CHALLENGE_BYTES: usize = 10;
/// How long a connection may sit at the login stage (absolute Phase 1 deadline).
pub const LOGIN_TIMEOUT: Duration = Duration::from_secs(60);
/// Idle limit once logged in (360 s = 3 × 120 s client keep-alive interval).
pub const SESSION_TIMEOUT: Duration = Duration::from_secs(360);

const SUPERSEDED_WRITE_TIMEOUT: Duration = Duration::from_secs(1);

/// Timing parameters for GP login and post-login presence sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionTiming {
    /// Maximum time allowed to complete the `\login\` exchange.
    pub login_timeout: Duration,
    /// Maximum post-login silence before ending the session with
    /// [`SessionEndReason::IdleTimeout`].
    pub session_timeout: Duration,
}

impl Default for SessionTiming {
    fn default() -> Self {
        Self {
            login_timeout: LOGIN_TIMEOUT,
            session_timeout: SESSION_TIMEOUT,
        }
    }
}

/// Presence protocol configuration; it does not select a DNS endpoint.
#[derive(Clone)]
pub struct Config {
    /// Expected game name in login messages; does not prefix the GP hostname.
    pub game_name: String,
    /// Title identifier used for token lookup; does not select a DNS endpoint.
    pub game_id: i64,
}
pub trait Record: Clone {
    fn partner_challenge(&self) -> &str;
    fn user_id(&self) -> u32;
    fn profile_id(&self) -> u32;
    fn nick(&self) -> &str;
}
/// An issued GP login ticket guard prior to `\lc\2` delivery.
///
/// Dropping an undelivered ticket MUST revoke it immediately without
/// superseding existing sessions, detaching, or extending auth-token TTLs.
pub trait Ticket: Sized {
    /// RAII guard for the active presence session once `\lc\2` is delivered.
    type Active: ActiveTicket;

    fn value(&self) -> &str;

    /// Consume this undelivered guard once the `\lc\2` login reply carrying
    /// this ticket has been written to the client stream, transitioning it into
    /// an active session guard.
    fn deliver(self) -> Self::Active;
}

/// RAII guard for a delivered, active GP presence session.
///
/// Normal session completion calls [`Self::finish`], consuming the guard with
/// the observed [`SessionEndReason`]. Dropping the guard without calling
/// `finish` (for example, on scope revocation, task cancellation, or unwind) is
/// an abnormal termination and MUST revoke the ticket immediately as
/// [`SessionEndReason::Revoked`] without detaching or sliding token TTLs.
pub trait ActiveTicket: Sized {
    /// Optional signal fired when a newer delivered login supersedes this ticket.
    fn superseded(&self) -> Option<crate::listener::StopSignal> {
        None
    }
    /// Called on inbound post-login GP frames to update liveness/idle metrics.
    fn record_activity(&self) {}
    /// Explicitly conclude the post-login session with its observed end reason.
    fn finish(self, _reason: SessionEndReason) {}
}
pub struct Profile {
    pub profile_id: u32,
    pub nick: String,
}
/// Identity, ticket and entropy callbacks for [`SessionSocket`].
/// `resolve` looks up an authentication token, not a hostname.
pub trait Backend: crate::observe::Observer + Sync {
    type Record: Record;
    type Ticket<'a>: Ticket
    where
        Self: 'a;
    /// Optional application checks for title-specific numeric login identifiers.
    fn accepts_login(&self, _login: &gp::LoginRequest<'_>, _game_id: i64) -> bool {
        true
    }
    fn resolve(&self, token: &str, game_id: i64) -> Option<Self::Record>;
    fn issue_login_ticket_for_peer(
        &self,
        record: Self::Record,
        peer: std::net::IpAddr,
    ) -> Result<Self::Ticket<'_>, String>;
    /// Bind application credentials to the ticket guard for this exact login.
    fn issue_login_ticket_for_preauth(
        &self,
        record: Self::Record,
        peer: std::net::IpAddr,
        _auth_token: &str,
    ) -> Result<Self::Ticket<'_>, String> {
        self.issue_login_ticket_for_peer(record, peer)
    }
    fn account_for_profile(&self, profile_id: u32) -> Option<Profile>;
    /// Remote adapters override this; embedded backends retain their sync API.
    fn account_for_profile_async(
        &self,
        profile_id: u32,
    ) -> impl std::future::Future<Output = Option<Profile>> + Send {
        async move { self.account_for_profile(profile_id) }
    }
    /// Optional async notification invoked immediately after a GP `\lc\2` login
    /// response has been written and the ticket transitioned to active.
    fn on_login_delivered(
        &self,
        _profile_id: u32,
        _auth_token: Option<&str>,
    ) -> impl std::future::Future<Output = ()> + Send {
        async {}
    }
    fn fill_random(&self, bytes: &mut [u8]) -> Result<(), String>;
}

/// One title registration. A scoped route never keeps its owner alive.
pub struct Route<B> {
    pub config: Config,
    pub backend: Arc<B>,
    pub scope: Option<crate::lifecycle::ScopeHandle>,
}

impl<B> Route<B> {
    fn unscoped(config: Config, backend: Arc<B>) -> Self {
        Self {
            config,
            backend,
            scope: None,
        }
    }
}

/// Caller-owned GP connection execution. Drop releases the connection and leases.
/// Use `close` when explicit write-side shutdown is desired.
pub struct Session<B> {
    connection: crate::tcp::Connection,
    routes: Vec<Route<B>>,
    lease: Option<crate::lifecycle::OperationLease>,
    timing: SessionTiming,
    ip_limiter: Option<IpLimiter>,
}

impl<B: Backend> Session<B> {
    pub fn new(connection: crate::tcp::Connection, routes: Vec<Route<B>>) -> Self {
        Self {
            connection,
            routes,
            lease: None,
            timing: SessionTiming::default(),
            ip_limiter: None,
        }
    }

    /// Override login and idle timeout parameters for this session.
    pub fn with_timing(mut self, timing: SessionTiming) -> Self {
        self.timing = timing;
        self
    }

    /// Attach an optional per-IP rate limiter checked on inbound GP frames.
    pub fn with_ip_limiter(mut self, limiter: Arc<dyn Fn(IpAddr) -> bool + Send + Sync>) -> Self {
        self.ip_limiter = Some(limiter);
        self
    }

    /// Remote peer address of the underlying TCP connection.
    pub fn peer_addr(&self) -> std::io::Result<SocketAddr> {
        self.connection.peer_addr()
    }

    /// Drive the protocol without transferring socket ownership.
    /// `Err(Revoked)` indicates registration cancellation.
    ///
    /// # Cancellation safety
    /// Not cancellation-safe: partial frames, backend effects and local protocol
    /// state cannot be resumed or rolled back. After cancellation, close this
    /// session and perform any application-specific recovery; do not rerun it.
    pub async fn run(&mut self) -> Result<(), crate::lifecycle::Revoked> {
        static SESSIONS: AtomicU32 = AtomicU32::new(1);
        if self.routes.is_empty() {
            return Ok(());
        }
        serve_scoped_connection(
            &self.routes,
            &SESSIONS,
            &mut self.connection,
            &mut self.lease,
            self.timing,
            self.ip_limiter.as_ref(),
        )
        .await
    }
    /// Finish write-side shutdown and release the connection before its
    /// registration lease. Not cancellation-safe: await completion explicitly.
    pub async fn close(self) -> std::io::Result<()> {
        let Self {
            connection, lease, ..
        } = self;
        let _lease = lease;
        connection.close().await
    }
}

/// A GP presence endpoint (`gpcm.gamespy.com`, TCP 29900).
/// Construction requires the caller's Tokio I/O context but starts no work.
/// Accept sessions and choose how to execute their `run` futures.
/// Drop closes only the listener; accepted sessions retain their own lifetime.
pub struct SessionSocket<B> {
    listener: crate::tcp::ManagedListener,
    routes: Box<dyn Fn() -> Vec<Route<B>> + Send + Sync>,
    timing: SessionTiming,
    ip_limiter: Option<IpLimiter>,
}
impl<B: Backend> SessionSocket<B> {
    pub fn new(config: Config, backend: Arc<B>, listener: TcpListener) -> Result<Self, String> {
        Self::multi(vec![(config, backend)], listener)
    }
    pub fn multi(routes: Vec<(Config, Arc<B>)>, listener: TcpListener) -> Result<Self, String> {
        if routes.is_empty() {
            return Err("GP needs at least one title".into());
        }
        crate::distinct_titles(
            "gp",
            routes.iter().map(|(config, _)| config.game_name.as_str()),
        )?;
        let mut ids: Vec<i64> = routes.iter().map(|(config, _)| config.game_id).collect();
        ids.sort_unstable();
        if let Some(duplicate) = ids.windows(2).find(|pair| pair[0] == pair[1]) {
            return Err(format!(
                "gp has more than one route for game id {}; a token resolving on either would be answered by whichever route is tried first",
                duplicate[0]
            ));
        }
        routes[0].1.event(
            "gp",
            &format!(
                "listening on {} (TCP; {} title routes)",
                listener.local_addr().map_err(|e| e.to_string())?,
                routes.len()
            ),
        );
        Self::dynamic(move || routes.clone(), listener)
    }
    pub fn dynamic(
        routes: impl Fn() -> Vec<(Config, Arc<B>)> + Send + Sync + 'static,
        listener: TcpListener,
    ) -> Result<Self, String> {
        Self::scoped_dynamic(
            move || {
                routes()
                    .into_iter()
                    .map(|(config, backend)| Route::unscoped(config, backend))
                    .collect()
            },
            listener,
        )
    }
    pub fn scoped_dynamic(
        routes: impl Fn() -> Vec<Route<B>> + Send + Sync + 'static,
        listener: TcpListener,
    ) -> Result<Self, String> {
        Ok(Self {
            listener: crate::tcp::ManagedListener::from_listener(listener)
                .map_err(|e| e.to_string())?,
            routes: Box::new(routes),
            timing: SessionTiming::default(),
            ip_limiter: None,
        })
    }
    /// Override login and idle timeout parameters for accepted sessions.
    pub fn with_timing(mut self, timing: SessionTiming) -> Self {
        self.timing = timing;
        self
    }
    /// Attach an optional per-IP rate limiter inherited by accepted sessions.
    pub fn with_ip_limiter(mut self, limiter: Arc<dyn Fn(IpAddr) -> bool + Send + Sync>) -> Self {
        self.ip_limiter = Some(limiter);
        self
    }
    /// Accept and pin the current routes without executing or throttling sessions.
    pub async fn accept(&self) -> std::io::Result<Session<B>> {
        let connection = self.listener.accept().await?;
        let session = Session::new(connection, (self.routes)()).with_timing(self.timing);
        Ok(match &self.ip_limiter {
            Some(limiter) => session.with_ip_limiter(limiter.clone()),
            None => session,
        })
    }
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }
}

#[cfg(test)]
async fn serve_connection<B: Backend>(
    routes: &[(Config, Arc<B>)],
    sessions: &AtomicU32,
    mut stream: crate::tcp::Connection,
) {
    let routes: Vec<_> = routes
        .iter()
        .map(|(config, backend)| Route::unscoped(config.clone(), backend.clone()))
        .collect();
    let mut lease = None;
    let _ = serve_scoped_connection(
        &routes,
        sessions,
        &mut stream,
        &mut lease,
        SessionTiming::default(),
        None,
    )
    .await;
    let _ = stream.close().await;
}

async fn wait_superseded(superseded: Option<&crate::listener::StopSignal>) {
    match superseded {
        Some(signal) => signal.cancelled().await,
        None => std::future::pending::<()>().await,
    }
}

async fn serve_scoped_connection<B: Backend>(
    routes: &[Route<B>],
    sessions: &AtomicU32,
    stream: &mut crate::tcp::Connection,
    lease: &mut Option<crate::lifecycle::OperationLease>,
    timing: SessionTiming,
    ip_limiter: Option<&IpLimiter>,
) -> Result<(), crate::lifecycle::Revoked> {
    let Some(first_active) = routes
        .iter()
        .find(|route| crate::lifecycle::is_active_opt(route.scope.as_ref()))
    else {
        return Ok(());
    };
    let tokens = first_active.backend.as_ref();
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(None);
    let peer = stream
        .peer_addr()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
    let login_deadline = tokio::time::Instant::now() + timing.login_timeout;
    tokens.peer_event("gp", peer, "connected");

    // A backend that cannot produce entropy must not be answered with a
    // predictable challenge, and must not take the process down either: refuse
    // the login and close. `fill_random` returning an error is a documented
    // outcome, so turning it into a panic would abort every process built with
    // `panic = "abort"`.
    let server_challenge = match random_hex(tokens, SERVER_CHALLENGE_BYTES) {
        Ok(challenge) => challenge,
        Err(error) => {
            tokens.peer_event(
                "gp",
                peer,
                &format!("no server challenge could be generated ({error}); closing without offering a login"),
            );
            return Ok(());
        }
    };
    let Ok(challenge) = gp::challenge_message(&server_challenge) else {
        return Ok(());
    };
    if !stream
        .write_all_until(login_deadline, challenge.as_bytes())
        .await
    {
        return Ok(());
    }

    let mut buffered = Vec::new();
    let message = match read_login_message_until(
        stream,
        &mut buffered,
        tokens,
        peer,
        login_deadline,
        ip_limiter,
    )
    .await
    {
        Ok(message) => message,
        Err(LoginReadError::RateLimited) => {
            tokens.peer_event("gp", peer, "presence session rate limited");
            return Ok(());
        }
        Err(reason) => {
            tokens.peer_event(
                "gp",
                peer,
                &format!(
                    "login wait ended: reason={reason:?} limit_seconds={} partial_bytes={}; closing",
                    timing.login_timeout.as_secs(),
                    buffered.len()
                ),
            );
            return Ok(());
        }
    };
    tokens.peer_event("gp", peer, &trace::login(&message));
    let parsed_login = gp::parse_login(&message).ok();
    let (route, accepted) =
        match select_login_route(routes, &server_challenge, parsed_login.as_ref()) {
            Ok(selected) => selected,
            Err(rejection) => {
                tokens.peer_event(
                    "gp",
                    peer,
                    &format!(
                        "login rejected: sent {}",
                        observe::printable(rejection.as_bytes())
                    ),
                );
                let _ = stream
                    .write_all_until(login_deadline, rejection.as_bytes())
                    .await;
                return Ok(());
            }
        };
    let tokens = route.backend.as_ref();
    let game_id = route.config.game_id;
    *lease = crate::lifecycle::admit_opt(route.scope.as_ref())?;
    let selected = async {
        tokens.peer_event(
            "gp",
            peer,
            &format!("connection bound to game_id={game_id}"),
        );
        let AcceptedLogin { record, login } = *accepted;
        let sess_key = next_session_key(sessions);
        let proof = gp::proof(
            record.partner_challenge(),
            login.auth_token,
            &server_challenge,
            login.user_challenge,
        );
        let login_ticket = match tokens.issue_login_ticket_for_preauth(
            record.clone(),
            peer.ip(),
            login.auth_token,
        ) {
            Ok(ticket) => ticket,
            Err(_) => {
                tokens.peer_event("gp", peer, "login ticket unavailable; closing");
                let err = gp::error_message(error_code::TIMEOUT, "Login ticket unavailable");
                let _ = stream.write_all_until(login_deadline, err.as_bytes()).await;
                return;
            }
        };
        let response = match gp::login_response(&gp::LoginSuccess {
            sess_key,
            user_id: record.user_id(),
            profile_id: record.profile_id(),
            unique_nick: record.nick(),
            login_ticket: login_ticket.value(),
            proof: &proof,
        }) {
            Ok(response) => response,
            Err(error) => {
                drop(login_ticket);
                tokens.peer_event(
                    "gp",
                    peer,
                    &format!(
                        "profile {} has a stored nickname this protocol cannot carry ({error:?}); closing",
                        record.profile_id()
                    ),
                );
                let err = gp::error_message(error_code::BAD_PROFILE, "Profile unavailable");
                let _ = stream.write_all_until(login_deadline, err.as_bytes()).await;
                return;
            }
        };
        if !stream
            .write_all_until(login_deadline, response.as_bytes())
            .await
        {
            return;
        }
        let active_ticket = login_ticket.deliver();
        tokens
            .on_login_delivered(record.profile_id(), Some(login.auth_token))
            .await;
        tokens.peer_event(
            "gp",
            peer,
            &format!(
                "login accepted: profileid {} uniquenick {} sesskey {}",
                record.profile_id(),
                record.nick(),
                sess_key,
            ),
        );
        tokens.peer_event(
            "gp",
            peer,
            "login ticket issued (SAKE should now send it as <loginTicket>)",
        );
        // Recorded because it is an independent check on the ticket
        // parse: if the client names itself here, that name and the
        // online id read from the ticket should agree. No console has
        // been observed sending it.
        if let Some(claimed) = login.unique_nick {
            tokens.peer_event(
                "gp",
                peer,
                &format!("client's login named uniquenick {claimed}"),
            );
        }
        let _record = record;

        let end_reason = serve_session(
            stream,
            &mut buffered,
            tokens,
            &active_ticket,
            sess_key,
            peer,
            timing,
            ip_limiter,
        )
        .await;
        active_ticket.finish(end_reason);
        let end_event = match end_reason {
            SessionEndReason::IdleTimeout => "presence session timed out",
            SessionEndReason::Superseded => "presence session superseded",
            SessionEndReason::ProtocolError => "presence session closed after protocol error",
            SessionEndReason::RateLimited => "presence session rate limited",
            SessionEndReason::Logout | SessionEndReason::PeerClosed | SessionEndReason::Revoked => {
                "presence session ended"
            }
        };
        tokens.peer_event("gp", peer, end_event);
    };
    crate::lifecycle::run_opt(route.scope.as_ref(), selected).await
}

#[derive(Debug, PartialEq, Eq)]
enum LoginReadError {
    ClosedOrIncomplete,
    Timeout,
    RateLimited,
}

#[cfg(test)]
async fn read_login_message(
    stream: &mut crate::tcp::Connection,
    buffered: &mut Vec<u8>,
    observer: &impl crate::observe::Observer,
    peer: SocketAddr,
    timeout: Duration,
) -> Result<String, LoginReadError> {
    read_login_message_until(
        stream,
        buffered,
        observer,
        peer,
        tokio::time::Instant::now() + timeout,
        None,
    )
    .await
}

async fn read_login_message_until(
    stream: &mut crate::tcp::Connection,
    buffered: &mut Vec<u8>,
    observer: &impl crate::observe::Observer,
    peer: SocketAddr,
    deadline: tokio::time::Instant,
    ip_limiter: Option<&IpLimiter>,
) -> Result<String, LoginReadError> {
    // One absolute deadline covers all frames, partial reads and keepalive writes.
    // Keepalives neither extend it nor authenticate the peer. Only the exact
    // empty keepalive frame is permitted before the normal login validator.
    if tokio::time::Instant::now() >= deadline {
        return Err(LoginReadError::Timeout);
    }
    let waiting = async {
        loop {
            let message = read_message(stream, buffered)
                .await
                .ok_or(LoginReadError::ClosedOrIncomplete)?;
            if ip_limiter.is_some_and(|allow| !allow(peer.ip())) {
                return Err(LoginReadError::RateLimited);
            }
            if message != gp::keepalive_message() {
                return Ok(message);
            }
            observer.peer_event(
                "gp",
                peer,
                "pre-login keepalive acknowledged; awaiting login",
            );
            stream
                .write_all(gp::keepalive_message().as_bytes())
                .await
                .map_err(|_| LoginReadError::ClosedOrIncomplete)?;
        }
    };
    tokio::time::timeout_at(deadline, waiting)
        .await
        .map_err(|_| LoginReadError::Timeout)?
}

async fn finish_superseded(stream: &mut crate::tcp::Connection) -> SessionEndReason {
    let error = gp::error_message(error_code::GENERAL, "Session replaced by newer login");
    let _ = stream
        .write_all_within(SUPERSEDED_WRITE_TIMEOUT, error.as_bytes())
        .await;
    SessionEndReason::Superseded
}

#[allow(clippy::too_many_arguments)]
async fn handle_get_profile<B: Backend>(
    stream: &mut crate::tcp::Connection,
    tokens: &B,
    superseded: Option<&crate::listener::StopSignal>,
    session_key: u32,
    peer: SocketAddr,
    write_timeout: Duration,
    message: &str,
) -> Option<SessionEndReason> {
    let Ok(request) = gp::parse_get_profile(message) else {
        tokens.peer_event("gp", peer, "malformed getprofile; closing");
        return Some(SessionEndReason::ProtocolError);
    };
    if request.session_key != session_key {
        let err = gp::profile_info_error(request.operation_id, "Invalid session key");
        return (!stream.write_all_within(write_timeout, err.as_bytes()).await)
            .then_some(SessionEndReason::PeerClosed);
    }
    // The nickname is the application's, and it may hold one this protocol
    // cannot carry: over 30 bytes, or containing a space or a backslash. That
    // is the backend's data to correct, not a reason to drop a logged-in
    // console, so it is answered as an error and recorded. The nickname itself
    // is not logged.
    let stored = tokio::select! {
        biased;
        () = wait_superseded(superseded) => return Some(finish_superseded(stream).await),
        profile = tokens.account_for_profile_async(request.profile_id) => profile,
    };
    let reply = match stored {
        Some(account) => {
            match gp::profile_info_response(account.profile_id, request.operation_id, &account.nick)
            {
                Ok(reply) => reply,
                Err(error) => {
                    tokens.peer_event(
                        "gp",
                        peer,
                        &format!(
                            "profile {} has a stored nickname this protocol cannot carry ({error:?}); answered with an error",
                            request.profile_id
                        ),
                    );
                    gp::profile_info_error(request.operation_id, "Profile unavailable")
                }
            }
        }
        None => gp::profile_info_error(request.operation_id, "Unknown profile"),
    };
    if !stream
        .write_all_within(write_timeout, reply.as_bytes())
        .await
    {
        return Some(SessionEndReason::PeerClosed);
    }
    tokens.peer_event(
        "gp",
        peer,
        &format!(
            "profile info answered for profile {} operation {}",
            request.profile_id, request.operation_id
        ),
    );
    None
}

async fn reject_wrong_session_key<B: Backend>(
    stream: &mut crate::tcp::Connection,
    tokens: &B,
    peer: SocketAddr,
    write_timeout: Duration,
    command: &str,
) -> Option<SessionEndReason> {
    tokens.peer_event("gp", peer, &format!("{command} session key mismatch"));
    let err = gp::error_message_non_fatal(error_code::BAD_SESSKEY, "Invalid session key");
    (!stream.write_all_within(write_timeout, err.as_bytes()).await)
        .then_some(SessionEndReason::PeerClosed)
}

async fn handle_update_profile<B: Backend>(
    stream: &mut crate::tcp::Connection,
    tokens: &B,
    session_key: u32,
    peer: SocketAddr,
    write_timeout: Duration,
    message: &str,
) -> Option<SessionEndReason> {
    let Ok(request) = gp::parse_update_profile(message) else {
        tokens.peer_event("gp", peer, "malformed updatepro; closing");
        return Some(SessionEndReason::ProtocolError);
    };
    if request.session_key != session_key {
        return reject_wrong_session_key(stream, tokens, peer, write_timeout, "updatepro").await;
    }
    tokens.peer_event("gp", peer, "profile update accepted");
    None
}

async fn handle_status<B: Backend>(
    stream: &mut crate::tcp::Connection,
    tokens: &B,
    session_key: u32,
    peer: SocketAddr,
    write_timeout: Duration,
    message: &str,
) -> Option<SessionEndReason> {
    let Ok(request) = gp::parse_status(message) else {
        tokens.peer_event("gp", peer, "malformed status; closing");
        return Some(SessionEndReason::ProtocolError);
    };
    if request
        .session_key
        .is_some_and(|provided| provided != session_key)
    {
        return reject_wrong_session_key(stream, tokens, peer, write_timeout, "status").await;
    }
    tokens.peer_event("gp", peer, "status update accepted");
    None
}

async fn handle_update_ui<B: Backend>(
    stream: &mut crate::tcp::Connection,
    tokens: &B,
    session_key: u32,
    peer: SocketAddr,
    write_timeout: Duration,
    message: &str,
) -> Option<SessionEndReason> {
    let Ok(request) = gp::parse_update_ui(message) else {
        tokens.peer_event("gp", peer, "malformed updateui; closing");
        return Some(SessionEndReason::ProtocolError);
    };
    if request.session_key != session_key {
        return reject_wrong_session_key(stream, tokens, peer, write_timeout, "updateui").await;
    }
    tokens.peer_event("gp", peer, "user info update accepted");
    None
}

/// Post-login loop. Only the commands this service actually implements are
/// answered; the rest are read and ignored so the connection stays alive
/// instead of appearing to support features that are not here.
///
/// Liveness is purely passive: the server never initiates `\ka\\final\` probes,
/// and any valid parsed inbound GP frame resets the sliding idle deadline.
#[allow(clippy::too_many_arguments)]
async fn serve_session<B: Backend, T: ActiveTicket>(
    stream: &mut crate::tcp::Connection,
    buffered: &mut Vec<u8>,
    tokens: &B,
    ticket: &T,
    session_key: u32,
    peer: SocketAddr,
    timing: SessionTiming,
    ip_limiter: Option<&IpLimiter>,
) -> SessionEndReason {
    let _ = stream.set_read_timeout(None);
    let superseded = ticket.superseded();
    let write_timeout = timing
        .session_timeout
        .clamp(Duration::from_millis(250), Duration::from_secs(10));

    let mut idle_deadline = tokio::time::Instant::now() + timing.session_timeout;

    loop {
        let outcome = tokio::select! {
            biased;
            () = wait_superseded(superseded.as_ref()) => return finish_superseded(stream).await,
            () = tokio::time::sleep_until(idle_deadline) => return SessionEndReason::IdleTimeout,
            outcome = read_message_outcome(stream, buffered) => outcome,
        };

        let message = match outcome {
            ReadMessageOutcome::Message(message) => message,
            ReadMessageOutcome::Closed => return SessionEndReason::PeerClosed,
            ReadMessageOutcome::ProtocolError => {
                tokens.peer_event("gp", peer, "protocol error on presence stream; closing");
                return SessionEndReason::ProtocolError;
            }
        };

        if ip_limiter.is_some_and(|allow| !allow(peer.ip())) {
            return SessionEndReason::RateLimited;
        }

        tokens.peer_event("gp", peer, &trace::session(&message));
        let Ok(command) = gp::command_of(&message) else {
            tokens.peer_event(
                "gp",
                peer,
                &format!("unparsed message: {} bytes", message.len()),
            );
            continue;
        };

        idle_deadline = tokio::time::Instant::now() + timing.session_timeout;
        ticket.record_activity();

        match command {
            "getprofile" => {
                if let Some(reason) = handle_get_profile(
                    stream,
                    tokens,
                    superseded.as_ref(),
                    session_key,
                    peer,
                    write_timeout,
                    &message,
                )
                .await
                {
                    return reason;
                }
            }
            "updatepro" => {
                if let Some(reason) = handle_update_profile(
                    stream,
                    tokens,
                    session_key,
                    peer,
                    write_timeout,
                    &message,
                )
                .await
                {
                    return reason;
                }
            }
            "status" => {
                if let Some(reason) =
                    handle_status(stream, tokens, session_key, peer, write_timeout, &message).await
                {
                    return reason;
                }
            }
            "updateui" => {
                if let Some(reason) =
                    handle_update_ui(stream, tokens, session_key, peer, write_timeout, &message)
                        .await
                {
                    return reason;
                }
            }
            "ka" => {
                if !stream
                    .write_all_within(write_timeout, gp::keepalive_message().as_bytes())
                    .await
                {
                    return SessionEndReason::PeerClosed;
                }
            }
            "logout" => {
                tokens.peer_event("gp", peer, "client logged out");
                return SessionEndReason::Logout;
            }
            // Recorded, not answered: the log must show what this build does
            // not implement rather than implying it handled it. The structural
            // `trace::session` line above already records allowlisted command
            // names without exposing raw values or unknown tokens.
            _ => {
                tokens.peer_event(
                    "gp",
                    peer,
                    &format!("unimplemented command ({} bytes)", message.len()),
                );
            }
        }
    }
}

#[derive(Debug)]
pub enum LoginDecision<'a, R> {
    /// Boxed because the accepted identity and login are much larger than the
    /// rejection message.
    Accept(Box<AcceptedLogin<'a, R>>),
    Reject(String),
}

#[derive(Debug)]
pub struct AcceptedLogin<'a, R> {
    pub record: R,
    pub login: gp::LoginRequest<'a>,
}

/// GP error codes used here, from the SDK's `GPErrorCode` list.
pub mod error_code {
    /// `GP_BAD_SESSKEY`: invalid session key (non-fatal post-login command error).
    pub const BAD_SESSKEY: u16 = 3;
    /// `GP_GENERAL`: general fatal error (used when closing a superseded session).
    pub const GENERAL: u16 = 256;
    /// `GP_LOGIN_BAD_PASSWORD`: the client's response did not match.
    pub const BAD_PASSWORD: u16 = 262;
    /// `GP_LOGIN_BAD_PROFILE`: no live token for this identity.
    pub const BAD_PROFILE: u16 = 265;
    /// `GP_LOGIN_TIMEOUT`.
    pub const TIMEOUT: u16 = 267;
}

/// Decide a GP login using application callbacks; does not open a connection.
/// See [`SessionSocket`] for the associated presence endpoint.
pub fn decide_login<'a, B: Backend>(
    config: &Config,
    tokens: &B,
    server_challenge: &str,
    message: &'a str,
) -> LoginDecision<'a, B::Record> {
    let Ok(login) = gp::parse_login(message) else {
        return LoginDecision::Reject(gp::error_message(
            error_code::BAD_PROFILE,
            "malformed login",
        ));
    };
    match decide_route_login(config, tokens, server_challenge, &login) {
        Ok(accepted) => LoginDecision::Accept(accepted),
        Err((_, error)) => LoginDecision::Reject(error),
    }
}

/// Evaluate one route against a parsed login. Returns `Ok(accepted)` or
/// `Err((title_matched, wire_error))` without invoking `accepts_login` twice.
fn decide_route_login<'a, B: Backend>(
    config: &Config,
    tokens: &B,
    server_challenge: &str,
    login: &gp::LoginRequest<'a>,
) -> Result<Box<AcceptedLogin<'a, B::Record>>, (bool, String)> {
    if let Some(name) = login.game_name
        && !name.eq_ignore_ascii_case(&config.game_name)
    {
        return Err((
            false,
            gp::error_message(error_code::BAD_PROFILE, "wrong game name"),
        ));
    }
    if !tokens.accepts_login(login, config.game_id) {
        return Err((
            false,
            gp::error_message(error_code::BAD_PROFILE, "title identifiers disagree"),
        ));
    }
    let Some(record) = tokens.resolve(login.auth_token, config.game_id) else {
        return Err((
            true,
            gp::error_message(error_code::TIMEOUT, "token not recognised"),
        ));
    };
    let expected = gp::expected_client_response(
        record.partner_challenge(),
        login.auth_token,
        server_challenge,
        login.user_challenge,
    );
    match login.client_response {
        Some(response) if constant_time_eq(response.as_bytes(), expected.as_bytes()) => {
            Ok(Box::new(AcceptedLogin {
                record,
                login: *login,
            }))
        }
        _ => Err((
            true,
            gp::error_message(error_code::BAD_PASSWORD, "response mismatch"),
        )),
    }
}

type SelectedLogin<'a, B> = (&'a Route<B>, Box<AcceptedLogin<'a, <B as Backend>::Record>>);

fn select_login_route<'a, B: Backend>(
    routes: &'a [Route<B>],
    server_challenge: &str,
    parsed_login: Option<&gp::LoginRequest<'a>>,
) -> Result<SelectedLogin<'a, B>, String> {
    let Some(login) = parsed_login else {
        return Err(gp::error_message(
            error_code::BAD_PROFILE,
            "malformed login",
        ));
    };
    let ambiguous = || gp::error_message(error_code::BAD_PROFILE, "unknown or ambiguous title");
    let mut chosen = None;
    let mut active_routes = 0usize;
    let mut single_rejection = None;
    let mut matched_rejections = Vec::new();
    for route in routes
        .iter()
        .filter(|route| crate::lifecycle::is_active_opt(route.scope.as_ref()))
    {
        active_routes += 1;
        match decide_route_login(
            &route.config,
            route.backend.as_ref(),
            server_challenge,
            login,
        ) {
            Ok(accepted) => {
                if chosen.is_some() {
                    return Err(ambiguous());
                }
                chosen = Some((route, accepted));
            }
            Err((matched_title, error)) => {
                if matched_title {
                    matched_rejections.push(error.clone());
                }
                single_rejection = Some(error);
            }
        }
    }
    chosen.ok_or_else(|| {
        if active_routes == 1 {
            single_rejection.unwrap_or_else(ambiguous)
        } else if matched_rejections.len() == 1 {
            matched_rejections.pop().unwrap()
        } else {
            ambiguous()
        }
    })
}

/// Compare without leaking the position of the first difference. The values are
/// hex digests, so length is not secret.
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let diff = left
        .iter()
        .zip(right)
        .fold(0u8, |differences, (a, b)| differences | (a ^ b));
    std::hint::black_box(diff) == 0
}

enum ReadMessageOutcome {
    Message(String),
    Closed,
    ProtocolError,
}

async fn read_message_outcome(
    stream: &mut crate::tcp::Connection,
    buffered: &mut Vec<u8>,
) -> ReadMessageOutcome {
    let mut chunk = [0u8; 2048];
    let mut decoder = gp::FrameDecoder::new();
    let mut scanned = 0;
    loop {
        match decoder.feed(&buffered[scanned..]) {
            Ok(gp::FrameStep::Complete(consumed)) => {
                let frame_len = scanned + consumed;
                if frame_len == buffered.len() {
                    return match String::from_utf8(std::mem::take(buffered)) {
                        Ok(message) => ReadMessageOutcome::Message(message),
                        Err(error) => {
                            *buffered = error.into_bytes();
                            ReadMessageOutcome::ProtocolError
                        }
                    };
                }
                let Ok(text) = std::str::from_utf8(&buffered[..frame_len]) else {
                    return ReadMessageOutcome::ProtocolError;
                };
                let message = text.to_owned();
                buffered.drain(..frame_len);
                return ReadMessageOutcome::Message(message);
            }
            Ok(gp::FrameStep::Incomplete) => {
                scanned = buffered.len();
            }
            Err(_) => return ReadMessageOutcome::ProtocolError,
        }
        let read = match stream.read(&mut chunk).await {
            Ok(0) => return ReadMessageOutcome::Closed,
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return ReadMessageOutcome::Closed,
        };
        buffered.extend_from_slice(&chunk[..read]);
    }
}

/// Read a framed GP message from an existing connection. Endpoint selection
/// belongs to the caller; see [`SessionSocket`] for the SDK default.
pub async fn read_message(
    stream: &mut crate::tcp::Connection,
    buffered: &mut Vec<u8>,
) -> Option<String> {
    match read_message_outcome(stream, buffered).await {
        ReadMessageOutcome::Message(message) => Some(message),
        ReadMessageOutcome::Closed | ReadMessageOutcome::ProtocolError => None,
    }
}

/// Allocate the next non-zero session key within the signed 32-bit range the
/// GameSpy GP wire protocol carries (`1..=i32::MAX`).
fn next_session_key(counter: &AtomicU32) -> u32 {
    let mut current = counter.load(Ordering::Relaxed);
    loop {
        let valid = if current == 0 || current > i32::MAX as u32 {
            1
        } else {
            current
        };
        let next = if valid == i32::MAX as u32 {
            1
        } else {
            valid + 1
        };
        match counter.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return valid,
            Err(observed) => current = observed,
        }
    }
}

/// Lowercase hex from the backend's entropy source.
///
/// The backend's error is returned rather than panicked on: a predictable
/// challenge would let one console redeem another's login, so a failure has to
/// refuse the exchange — but a library cannot decide to end its caller's
/// process, which is what a panic means under `panic = "abort"`.
pub fn random_hex(tokens: &impl Backend, bytes: usize) -> Result<String, String> {
    let mut buffer = vec![0u8; bytes];
    tokens.fill_random(&mut buffer)?;
    Ok(observe::hex(&buffer))
}
