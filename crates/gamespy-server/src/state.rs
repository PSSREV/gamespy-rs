use crate::{
    api::{
        Account, Accounts, ActiveAccountsRequest, ActiveAccountsResponse, ActiveHostsRequest,
        ActiveHostsResponse, AuthDialect, AuthEventRequest, Capability, CredentialActiveRequest,
        CredentialActiveResponse, Host, HostKey, Hosts, HttpRequest, LoginRequest, Message, Method,
        Outcome, ProfilePeerRequest, ProfilePeerResponse, ProfileRequest, Refusal, RefusalCode,
        RefusalReason, Registration, RemoteAuthDecision, RemoteAuthRequest, Request, Response,
        TicketRequest, TicketResponse, VerifyCredentialRequest, VerifyCredentialResponse,
        WireError, active_accounts_response, active_hosts_response, profile_peer_response,
        ticket_response, verify_credential_response,
    },
    credentials::{Credentials, ParsedRemoteAuthPolicy},
    rpc::{self, Failure, Peer},
};
use gamespy_runtime::{
    auth::authority::Verifier, discovery, gp, lifecycle, observe::Observer, registry, session,
};
use rootcause::prelude::*;
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    num::NonZeroU16,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

const MAX_HOSTS: usize = 4096;
const MIN_REQUEST_BYTES: u32 = 1024;
const MAX_REQUEST_BYTES: u32 = 1024 * 1024;
const MAX_HTTP_HOSTS: usize = 16;
const MAX_BROWSER_FIELDS: usize = 64;
const MAX_REGISTERED_KEYS: usize = 256;
const MAX_DETACHED_SESSION_TTL_SECONDS: u64 = session::MAX_DETACHED_LIFETIME.as_secs();

pub(crate) fn exactly_one<T>(mut iter: impl Iterator<Item = T>) -> Option<T> {
    match (iter.next(), iter.next()) {
        (Some(item), None) => Some(item),
        _ => None,
    }
}

/// Normalize IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to IPv4 so
/// dual-stack listeners and IPv4 reverse-proxy headers agree on peer identity.
pub(crate) fn canonical_ip(ip: IpAddr) -> IpAddr {
    ip.to_canonical()
}

pub(crate) fn is_valid_title_id(title_id: &str) -> bool {
    (1..=64).contains(&title_id.len())
        && title_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

pub(crate) fn is_valid_game_name(name: &str) -> bool {
    (1..=63).contains(&name.len())
        && name
            .bytes()
            .all(gamespy_proto::natneg::is_routing_name_byte)
}

fn saturating_millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

pub(crate) fn canonical_socket_addr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(canonical_ip(addr.ip()), addr.port())
}

pub(crate) fn strip_host_port(host: &str) -> &str {
    if host.starts_with('[')
        && let Some(end) = host.find(']')
    {
        &host[..=end]
    } else {
        host.split_once(':').map_or(host, |(name, _)| name)
    }
}

fn is_valid_filter_field(field: &str) -> bool {
    (1..=64).contains(&field.len())
        && field
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Custom QR2 keys (`qr2_register_key`) are NUL-terminated on the wire and
/// backslash-delimited in ServerBrowser field lists, so some titles register
/// keys with internal spaces (e.g. `SERVER FLAGS`). Keep leading/trailing or
/// repeated spaces, punctuation, and control bytes rejected.
fn is_valid_qr2_registered_key(key: &str) -> bool {
    (1..=64).contains(&key.len())
        && !key.starts_with(' ')
        && !key.ends_with(' ')
        && !key.contains("  ")
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b' '))
}

pub(crate) struct TitleConfig {
    pub title_id: String,
    pub game_name: String,
    pub game_id: i64,
    pub product_id: i64,
    pub partner_code: i64,
    pub namespace_id: i64,
    pub gp_partner_id: i64,
    pub gp_namespace_id: i64,
    pub secret_key: String,
    pub query_port: NonZeroU16,
    pub max_request_bytes: usize,
    pub boolean_fields: HashSet<String>,
    pub deferred_fields: Vec<String>,
    /// Custom QR2 keys (`qr2_register_key`) accepted into `SessionData::custom`.
    pub registered_keys: HashSet<Arc<str>>,
    pub http_hosts: Vec<String>,
    pub http_enabled: bool,
    pub remote_auth_enabled: bool,
    pub admits_with_game_id: bool,
    pub detached_session: Option<session::DetachedPolicy>,
}

impl TryFrom<Registration> for TitleConfig {
    type Error = &'static str;

    fn try_from(reg: Registration) -> Result<Self, Self::Error> {
        if !is_valid_title_id(&reg.title_id) {
            return Err("invalid title_id");
        }
        if !is_valid_game_name(&reg.game_name) {
            return Err("invalid game name");
        }
        if reg.game_id <= 0
            || reg.product_id <= 0
            || reg.namespace_id < 0
            || reg.partner_code < 0
            || reg
                .gp_partner_id
                .is_some_and(|v| !(0..=i64::from(i32::MAX)).contains(&v))
            || reg
                .gp_namespace_id
                .is_some_and(|v| !(0..=i64::from(i32::MAX)).contains(&v))
            || !(1..=32).contains(&reg.secret_key.len())
            || !reg.secret_key.as_bytes().iter().all(u8::is_ascii_graphic)
        {
            return Err("invalid title identifiers or credential");
        }

        let mut capabilities = HashSet::with_capacity(reg.capabilities.len());
        for raw in reg.capabilities {
            let cap = Capability::try_from(raw)
                .ok()
                .filter(|cap| {
                    matches!(
                        cap,
                        Capability::Login
                            | Capability::Profile
                            | Capability::Http
                            | Capability::RemoteAuth
                    )
                })
                .ok_or("invalid frontend capabilities")?;
            if !capabilities.insert(cap) {
                return Err("invalid frontend capabilities");
            }
        }
        if !capabilities.contains(&Capability::Login)
            || !capabilities.contains(&Capability::Profile)
        {
            return Err("invalid frontend capabilities");
        }

        let mut auth_dialects = HashSet::with_capacity(reg.auth_dialects.len());
        for raw in reg.auth_dialects {
            let dialect = AuthDialect::try_from(raw)
                .ok()
                .filter(|dialect| {
                    matches!(dialect, AuthDialect::Standard | AuthDialect::WithGameId)
                })
                .ok_or("invalid auth dialects")?;
            if !auth_dialects.insert(dialect) {
                return Err("invalid auth dialects");
            }
        }

        if !(MIN_REQUEST_BYTES..=MAX_REQUEST_BYTES).contains(&reg.max_request_bytes)
            || reg.detached_session_ttl_seconds > MAX_DETACHED_SESSION_TTL_SECONDS
        {
            return Err("invalid title resource limits");
        }
        let detached_session =
            session::DetachedPolicy::sliding(Duration::from_secs(reg.detached_session_ttl_seconds));
        let query_port = u16::try_from(reg.query_port)
            .ok()
            .and_then(NonZeroU16::new)
            .ok_or("invalid title resource limits")?;
        let max_request_bytes =
            usize::try_from(reg.max_request_bytes).map_err(|_| "invalid title resource limits")?;

        if reg.http_hosts.len() > MAX_HTTP_HOSTS
            || reg.http_hosts.iter().any(|host| {
                !(1..=253).contains(&host.len())
                    || !host
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
            })
        {
            return Err("invalid HTTP host selectors");
        }
        if reg.boolean_fields.len() > MAX_BROWSER_FIELDS
            || reg.deferred_fields.len() > MAX_BROWSER_FIELDS
            || reg.registered_keys.len() > MAX_REGISTERED_KEYS
            || reg
                .boolean_fields
                .iter()
                .chain(&reg.deferred_fields)
                .any(|field| !is_valid_filter_field(field))
            || reg
                .registered_keys
                .iter()
                .any(|key| !is_valid_qr2_registered_key(key))
        {
            return Err("invalid browser field policy");
        }

        let registered_keys: HashSet<Arc<str>> = reg
            .registered_keys
            .iter()
            .chain(&reg.boolean_fields)
            .chain(&reg.deferred_fields)
            .filter(|field| !gamespy_proto::qr2::BaselineKeys::is_baseline_key(field))
            .map(|field| Arc::<str>::from(field.as_str()))
            .collect();

        Ok(Self {
            title_id: reg.title_id,
            game_name: reg.game_name,
            game_id: reg.game_id,
            product_id: reg.product_id,
            gp_partner_id: reg.gp_partner_id.unwrap_or(reg.partner_code),
            gp_namespace_id: reg.gp_namespace_id.unwrap_or(reg.namespace_id),
            partner_code: reg.partner_code,
            namespace_id: reg.namespace_id,
            secret_key: reg.secret_key,
            query_port,
            max_request_bytes,
            boolean_fields: reg.boolean_fields.into_iter().collect(),
            deferred_fields: reg.deferred_fields,
            registered_keys,
            http_hosts: reg.http_hosts,
            http_enabled: capabilities.contains(&Capability::Http),
            remote_auth_enabled: capabilities.contains(&Capability::RemoteAuth),
            admits_with_game_id: auth_dialects.contains(&AuthDialect::WithGameId),
            detached_session,
        })
    }
}

impl TitleConfig {
    pub(crate) fn admits_dialect(&self, dialect: gamespy_proto::authservice::AuthDialect) -> bool {
        match dialect {
            gamespy_proto::authservice::AuthDialect::Standard => true,
            gamespy_proto::authservice::AuthDialect::WithGameId => self.admits_with_game_id,
        }
    }

    pub(crate) fn conflicts_with(&self, other: &Self) -> bool {
        self.title_id == other.title_id
            || self.game_id == other.game_id
            || self.game_name.eq_ignore_ascii_case(&other.game_name)
            || other.http_hosts.iter().any(|host| self.allows_host(host))
    }

    pub(crate) fn allows_host(&self, host: &str) -> bool {
        self.http_hosts
            .iter()
            .any(|known| known.eq_ignore_ascii_case(host))
    }

    pub(crate) fn remote_auth_ids(&self) -> Option<(u32, u32, u32)> {
        Some((
            u32::try_from(self.game_id).ok()?,
            u32::try_from(self.partner_code).ok()?,
            u32::try_from(self.namespace_id).ok()?,
        ))
    }
}

pub struct Random;
impl session::Random for Random {
    fn fill(&self, bytes: &mut [u8]) {
        getrandom::fill(bytes).expect("OS entropy unavailable");
    }
}

#[derive(Clone)]
pub struct Player(pub Account);
impl session::Account for Player {
    fn profile_id(&self) -> u32 {
        self.0.profile_id
    }
}
impl session::ProfileAccount for Player {
    fn user_id(&self) -> u32 {
        self.0.user_id
    }
    fn nick(&self) -> &str {
        &self.0.nick
    }
}

#[derive(Default)]
struct Policy;
impl registry::Policy for Policy {
    type Preferences = ();
    fn heartbeat(&mut self, _: registry::SessionId, _: &mut registry::SessionData, _: Instant) {}
    fn keepalive(&mut self, _: registry::SessionId, _: &registry::SessionData, _: Instant) {}
}

pub struct Title {
    pub(crate) config: TitleConfig,
    enabled: AtomicBool,
    pub tokens: session::TokenAuthority<Player, Random>,
    pub(crate) credentials: Option<Credentials>,
    hosts: Mutex<registry::SessionRegistry<Policy>>,
    owner: lifecycle::ScopeOwner,
    pub peer: Peer,
}

impl Title {
    pub(crate) fn new(config: TitleConfig, peer: Peer, credentials: Option<Credentials>) -> Self {
        let owner = lifecycle::ScopeOwner::new();
        let tokens =
            session::TokenAuthority::new_scoped(Random, session::AUTH_TOKEN_TTL, owner.handle());
        Self {
            config,
            tokens,
            credentials,
            peer,
            owner,
            enabled: AtomicBool::new(true),
            hosts: Mutex::default(),
        }
    }

    pub fn active(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    pub fn scope(&self) -> lifecycle::ScopeHandle {
        self.owner.handle()
    }

    pub fn stop(&self) {
        if let Some(credentials) = &self.credentials {
            credentials.close();
        }
        if !self.enabled.swap(false, Ordering::AcqRel) {
            return;
        }
        // Scope cancellation may drop RPC futures. Their guards must not close
        // QUIC before an explicit Deregister response has been delivered.
        self.peer.begin_teardown();
        // No storage mutex is held while revoking: QR2 holds a scope lease/lock
        // while invoking callbacks. All storage mutations recheck enabled under
        // the same storage lock that clears the generation.
        self.owner.revoke();
        self.tokens.close();
        let old_hosts = { std::mem::take(&mut *self.hosts.lock().unwrap()) };
        drop(old_hosts);
    }

    pub async fn wait_closed(&self) {
        self.owner.waiter().wait().await;
    }

    pub async fn call<Q: Request>(&self, request: Q) -> Result<Q::Response, Report<Failure>> {
        if !self.active() {
            return Err(report!(Failure::Transport)
                .attach("reason=title_inactive")
                .attach(format!("title={}", self.config.title_id))
                .attach(format!("method={:?}", Q::METHOD)));
        }
        self.peer.call_report(request).await.map_err(|report| {
            let failure = *report.current_context();
            let report = report.attach(format!("title={}", self.config.title_id));
            if failure != Failure::Capacity {
                self.teardown(failure);
            }
            report
        })
    }

    fn teardown(&self, error: Failure) {
        self.stop();
        self.peer.close(error);
    }

    async fn invoke_report<Q: Request>(
        &self,
        request: Q,
    ) -> Result<Result<<Q::Response as Response>::Output, RefusalReason>, Report<Failure>> {
        let response = self.call(request).await?;
        match response.parse() {
            Ok(parsed) => Ok(parsed),
            Err(wire_error) => {
                let report = report!(wire_error)
                    .context(Failure::Protocol)
                    .attach(format!("title={}", self.config.title_id))
                    .attach(format!("method={:?}", Q::METHOD));
                self.teardown(Failure::Protocol);
                Err(report)
            }
        }
    }

    pub async fn login(&self, ticket: String) -> Result<Option<Account>, Report<Failure>> {
        match self.invoke_report(LoginRequest { ticket }).await? {
            Ok(account) => {
                tracing::info!(
                    service = "frontend",
                    event = "login_accepted",
                    assurance = "ClaimedUnverified"
                );
                Ok(Some(account))
            }
            Err(_) => {
                tracing::info!(service = "frontend", event = "login_refused");
                Ok(None)
            }
        }
    }

    async fn profile(&self, profile_id: u32) -> Result<Option<Account>, Report<Failure>> {
        match self.invoke_report(ProfileRequest { profile_id }).await? {
            Ok(account) if account.profile_id == profile_id => {
                tracing::info!(service = "frontend", event = "profile_found");
                Ok(Some(account))
            }
            Ok(_) => {
                let report = report!("profile_id mismatch")
                    .context(Failure::Protocol)
                    .attach(format!("title={}", self.config.title_id))
                    .attach("method=Profile");
                self.teardown(Failure::Protocol);
                Err(report)
            }
            Err(_) => {
                tracing::info!(service = "frontend", event = "profile_refused");
                Ok(None)
            }
        }
    }

    pub async fn http(
        &self,
        raw: Vec<u8>,
        peer: SocketAddr,
    ) -> Result<Option<Vec<u8>>, Report<Failure>> {
        if !self.config.http_enabled {
            return Ok(None);
        }
        Ok(self
            .invoke_report(HttpRequest {
                raw,
                peer: Some(peer.into()),
            })
            .await?
            .ok())
    }

    pub async fn remote_auth(
        &self,
        profile_id: u32,
        auth_token: String,
        dialect: gamespy_proto::authservice::AuthDialect,
        peer: IpAddr,
    ) -> Result<Option<RemoteAuthDecision>, Report<Failure>> {
        if !self.config.remote_auth_enabled {
            return Ok(Some(RemoteAuthDecision::IssueNormal));
        }
        let wire_dialect = match dialect {
            gamespy_proto::authservice::AuthDialect::Standard => AuthDialect::Standard,
            gamespy_proto::authservice::AuthDialect::WithGameId => AuthDialect::WithGameId,
        };
        match self
            .invoke_report(RemoteAuthRequest {
                profile_id,
                auth_token,
                dialect: wire_dialect as i32,
                peer: Some(canonical_ip(peer).into()),
            })
            .await?
        {
            Ok(decision) => Ok(Some(decision)),
            Err(_) => {
                tracing::info!(
                    service = "frontend",
                    title = %self.config.title_id,
                    event = "remote_auth_refused",
                );
                Ok(None)
            }
        }
    }

    async fn send_auth_event(&self, event: &'static str, request: AuthEventRequest) {
        if !self.config.remote_auth_enabled {
            return;
        }
        match self.invoke_report(request).await {
            Ok(Ok(())) => {}
            Ok(Err(reason)) => {
                tracing::info!(
                    service = "frontend",
                    title = %self.config.title_id,
                    event = "auth_event_refused",
                    auth_event = event,
                    reason = reason.as_str(),
                );
            }
            Err(report) => {
                if *report.current_context() != Failure::Capacity {
                    tracing::warn!(
                        service = "frontend",
                        event = "failure",
                        category = report.current_context().category(),
                        frontend = %self.config.title_id,
                        operation = ?Method::AuthEvent,
                        auth_event = event,
                        error = %crate::report::flatten(&report),
                    );
                }
            }
        }
    }

    pub async fn notify_remote_auth_issued(&self, profile_id: u32, auth_token: String) {
        self.send_auth_event(
            "remote_auth_issued",
            AuthEventRequest::remote_auth_issued(profile_id, auth_token),
        )
        .await;
    }

    pub async fn notify_gp_login_confirmed(&self, profile_id: u32, auth_token: Option<&str>) {
        self.send_auth_event(
            "gp_login_confirmed",
            AuthEventRequest::gp_login_confirmed(profile_id, auth_token.map(str::to_owned)),
        )
        .await;
    }

    pub fn query(
        title: Option<&Self>,
        method: Method,
        body: &[u8],
    ) -> Result<Vec<u8>, Report<Failure>> {
        let title = title.filter(|title| title.active());
        let refusal_code = if title.is_some() {
            RefusalCode::NotFound
        } else {
            RefusalCode::InvalidState
        };
        let refused = || Refusal {
            code: refusal_code as i32,
        };
        Ok(match method {
            Method::CredentialActive => {
                let request: CredentialActiveRequest = rpc::decode_report(body)?;
                let id: [u8; 32] = request
                    .credential_id
                    .try_into()
                    .map_err(|raw: Vec<u8>| WireError::InvalidCredentialIdLength {
                        actual: raw.len(),
                    })
                    .context(Failure::Protocol)?;
                let active = title.is_some_and(|title| {
                    title
                        .credentials
                        .as_ref()
                        .is_some_and(|credentials| credentials.active(id, &title.tokens))
                });
                CredentialActiveResponse {
                    outcome: Some(if active {
                        Outcome::accepted()
                    } else {
                        Outcome::refused(refusal_code)
                    }),
                }
                .encode_to_vec()
            }
            Method::VerifyCredential => {
                let request: VerifyCredentialRequest = rpc::decode_report(body)?;
                let peer = request
                    .peer
                    .ok_or(WireError::InvalidSocketAddress)
                    .and_then(SocketAddr::try_from)
                    .context(Failure::Protocol)?;
                let result = title.ok_or(RefusalCode::InvalidState).and_then(|title| {
                    title
                        .credentials
                        .as_ref()
                        .ok_or(RefusalCode::Rejected)?
                        .verify(
                            &title.config,
                            &request.request_body,
                            request.content_type.as_deref(),
                            peer,
                            &title.tokens,
                        )
                });
                VerifyCredentialResponse {
                    result: Some(match result {
                        Ok(principal) => verify_credential_response::Result::Principal(principal),
                        Err(code) => verify_credential_response::Result::Refused(Refusal {
                            code: code as i32,
                        }),
                    }),
                }
                .encode_to_vec()
            }
            Method::Ticket => {
                let request: TicketRequest = rpc::decode_report(body)?;
                let peer = request
                    .peer
                    .map(IpAddr::try_from)
                    .transpose()
                    .context(Failure::Protocol)?
                    .map(canonical_ip);
                let account = title
                    .and_then(|title| {
                        match peer {
                            Some(peer) => title.tokens.resolve_login_ticket_on_peer(
                                &request.ticket,
                                title.config.game_id,
                                peer,
                            ),
                            None => title
                                .tokens
                                .resolve_login_ticket(&request.ticket, title.config.game_id),
                        }
                        .ok()
                    })
                    .map(|record| record.account.0);
                TicketResponse {
                    result: Some(match account {
                        Some(account) => ticket_response::Result::Account(account),
                        None => ticket_response::Result::Refused(refused()),
                    }),
                }
                .encode_to_vec()
            }
            Method::ActiveAccounts => {
                let _: ActiveAccountsRequest = rpc::decode_report(body)?;
                ActiveAccountsResponse {
                    result: Some(match title {
                        Some(title) => active_accounts_response::Result::Accounts(Accounts {
                            accounts: title
                                .tokens
                                .active_accounts(title.config.game_id)
                                .into_iter()
                                .map(|player| player.0)
                                .collect(),
                        }),
                        None => active_accounts_response::Result::Refused(refused()),
                    }),
                }
                .encode_to_vec()
            }
            Method::ProfilePeer => {
                let request: ProfilePeerRequest = rpc::decode_report(body)?;
                let peer = canonical_ip(
                    request
                        .peer
                        .ok_or(WireError::InvalidIpAddress)
                        .and_then(IpAddr::try_from)
                        .context(Failure::Protocol)?,
                );
                let account = title.and_then(|title| {
                    title.tokens.active_profile_on_peer(
                        request.profile_id,
                        title.config.game_id,
                        peer,
                    )
                });
                ProfilePeerResponse {
                    result: Some(match account {
                        Some(player) => profile_peer_response::Result::Account(player.0),
                        None => profile_peer_response::Result::Refused(refused()),
                    }),
                }
                .encode_to_vec()
            }
            Method::ActiveHosts => {
                let _: ActiveHostsRequest = rpc::decode_report(body)?;
                ActiveHostsResponse {
                    result: Some(match title {
                        Some(title) => {
                            let now = Instant::now();
                            let hosts = title.hosts.lock().unwrap();
                            active_hosts_response::Result::Hosts(Hosts {
                                hosts: hosts
                                    .listable(now)
                                    .into_iter()
                                    .map(|(id, data)| {
                                        let mut keys = Vec::with_capacity(data.key_count());
                                        data.for_each_field(|name, value| {
                                            keys.push(HostKey {
                                                name: name.to_owned(),
                                                value: value.to_wire_string(),
                                            });
                                        });
                                        Host {
                                            peer: Some(data.source.into()),
                                            instance: id.instance_key.to_vec(),
                                            keys,
                                        }
                                    })
                                    .collect(),
                            })
                        }
                        None => active_hosts_response::Result::Refused(refused()),
                    }),
                }
                .encode_to_vec()
            }
            _ => {
                return Err(report!("unexpected frontend query method")
                    .context(Failure::Protocol)
                    .attach(format!("method={method:?}")));
            }
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum DiagnosticLevel {
    Debug,
    Info,
    Warn,
}

impl Title {
    fn emit_observer_event(&self, service: &str, message: &str) {
        // Runtime diagnostics can contain credentials, IPs, filters, and player
        // data. Map only known lifecycle/error messages to static labels; never
        // forward raw message text or peer addresses.
        let classified = match service {
            "gp" => gp_event(message).map(|event| ("gp", DiagnosticLevel::Info, event)),
            "qr2" => qr2_event(message).map(|(level, event)| ("qr2", level, event)),
            "browser" => browser_event(message).map(|(level, event)| ("browser", level, event)),
            "availability" => {
                availability_event(message).map(|(level, event)| ("availability", level, event))
            }
            _ => None,
        };
        if let Some((service, level, event)) = classified {
            match level {
                DiagnosticLevel::Debug => {
                    tracing::debug!(service, title = %self.config.title_id, event);
                }
                DiagnosticLevel::Info => {
                    tracing::info!(service, title = %self.config.title_id, event);
                }
                DiagnosticLevel::Warn => {
                    tracing::warn!(service, title = %self.config.title_id, event);
                }
            }
        }
    }
}

impl Observer for Title {
    fn event(&self, service: &str, message: &str) {
        self.emit_observer_event(service, message);
    }
    fn peer_event(&self, service: &str, _: SocketAddr, message: &str) {
        self.emit_observer_event(service, message);
    }
}

fn availability_event(message: &str) -> Option<(DiagnosticLevel, &'static str)> {
    match message {
        _ if message.starts_with("probe answer failed:") => {
            Some((DiagnosticLevel::Warn, "probe_answer_failed"))
        }
        _ if message.starts_with("datagram receive failed") => {
            Some((DiagnosticLevel::Warn, "datagram_receive_failed"))
        }
        _ => None,
    }
}

fn qr2_event(message: &str) -> Option<(DiagnosticLevel, &'static str)> {
    match message {
        _ if message.starts_with("session from ") && message.contains(" expired:") => {
            Some((DiagnosticLevel::Info, "session_expired"))
        }
        _ if message.starts_with("host is exiting (statechanged=2); session removed") => {
            Some((DiagnosticLevel::Info, "host_exit_removed"))
        }
        _ if message
            .starts_with("host is exiting (statechanged=2); session was not registered") =>
        {
            Some((DiagnosticLevel::Debug, "host_exit_unregistered"))
        }
        _ if message.starts_with("exit refused:") => Some((DiagnosticLevel::Warn, "exit_refused")),
        _ if message.starts_with("heartbeat key block refused:") => {
            Some((DiagnosticLevel::Warn, "heartbeat_malformed"))
        }
        _ if message.starts_with("heartbeat refused:") => {
            Some((DiagnosticLevel::Warn, "heartbeat_refused"))
        }
        _ if message.starts_with("cannot answer a heartbeat from an IPv6 peer") => {
            Some((DiagnosticLevel::Warn, "heartbeat_ipv6_unsupported"))
        }
        _ if message.starts_with("challenge sent (") => {
            Some((DiagnosticLevel::Debug, "challenge_sent"))
        }
        _ if message.starts_with("challenge could not be sent") => {
            Some((DiagnosticLevel::Warn, "challenge_send_failed"))
        }
        _ if message.starts_with("challenge response verified") => {
            Some((DiagnosticLevel::Info, "challenge_verified"))
        }
        _ if message.starts_with("challenge response refused:") => {
            Some((DiagnosticLevel::Warn, "challenge_refused"))
        }
        _ if message.starts_with("challenge response does not match") => {
            Some((DiagnosticLevel::Warn, "challenge_mismatch"))
        }
        _ if message.starts_with("keepalive: session deadline refreshed and answered") => {
            Some((DiagnosticLevel::Debug, "keepalive_refreshed"))
        }
        _ if message.starts_with(
            "keepalive: session deadline refreshed but the answer could not be sent",
        ) =>
        {
            Some((DiagnosticLevel::Warn, "keepalive_send_failed"))
        }
        _ if message.starts_with("keepalive for a session whose deadline had already passed") => {
            Some((DiagnosticLevel::Info, "keepalive_expired"))
        }
        _ if message.starts_with("keepalive for an instance with no heartbeat on record") => {
            Some((DiagnosticLevel::Debug, "keepalive_unknown"))
        }
        _ if message
            .starts_with("keepalive for an instance whose registration is still pending") =>
        {
            Some((DiagnosticLevel::Debug, "keepalive_pending"))
        }
        _ if message.starts_with("drop trace: not routable to a configured title:")
            && message
                .contains("already holds this instance key for a different source socket") =>
        {
            Some((DiagnosticLevel::Warn, "route_instance_held_by_other_source"))
        }
        _ if message.starts_with("drop trace: not routable to a configured title:")
            && message.contains("not a QR2 host packet:") =>
        {
            Some((DiagnosticLevel::Debug, "route_not_qr2"))
        }
        _ if message.starts_with("drop trace: not routable to a configured title:")
            && message.contains("no gamename to route on, and ") =>
        {
            Some((DiagnosticLevel::Debug, "route_no_session"))
        }
        _ if message.starts_with("drop trace: not routable to a configured title:") => {
            Some((DiagnosticLevel::Warn, "route_dropped"))
        }
        _ if message.starts_with("drop trace: host sent type ") => {
            Some((DiagnosticLevel::Warn, "unhandled_packet_type"))
        }
        _ if message.starts_with("anomaly:") => Some((DiagnosticLevel::Warn, "protocol_anomaly")),
        _ if message.starts_with("pending registration for instance ")
            && message.contains(" expired unanswered") =>
        {
            Some((DiagnosticLevel::Debug, "pending_expired"))
        }
        _ => None,
    }
}

fn browser_event(message: &str) -> Option<(DiagnosticLevel, &'static str)> {
    match message {
        _ if message.starts_with("list sent (") => Some((DiagnosticLevel::Debug, "list_sent")),
        _ if message.starts_with("empty list sent (") => {
            Some((DiagnosticLevel::Debug, "empty_list_sent"))
        }
        _ if message.starts_with("header sent (") => Some((DiagnosticLevel::Debug, "header_sent")),
        _ if message == "could not build a reply" => {
            Some((DiagnosticLevel::Warn, "reply_build_failed"))
        }
        _ if message.starts_with("server info sent (") => {
            Some((DiagnosticLevel::Debug, "server_info_sent"))
        }
        _ if message == "no registered session matches that address; nothing to answer with" => {
            Some((DiagnosticLevel::Warn, "server_info_not_found"))
        }
        _ if message.starts_with("could not build a server-info reply") => {
            Some((DiagnosticLevel::Warn, "server_info_build_failed"))
        }
        _ if message.starts_with("relay sent:") => Some((DiagnosticLevel::Debug, "relay_sent")),
        _ if message.starts_with("relay refused:") => {
            Some((DiagnosticLevel::Warn, "relay_refused"))
        }
        _ if message.starts_with("relay copy ") && message.contains(" failed:") => {
            Some((DiagnosticLevel::Warn, "relay_send_failed"))
        }
        _ if message.starts_with("drop trace: request searches title ")
            && message.contains("does not serve") =>
        {
            Some((DiagnosticLevel::Warn, "unserved_title_query"))
        }
        _ if message.starts_with("drop trace: request searches title ")
            && message.contains("more than one") =>
        {
            Some((DiagnosticLevel::Warn, "ambiguous_title_query"))
        }
        _ if message.starts_with("invalid follow-up frame") => {
            Some((DiagnosticLevel::Warn, "invalid_followup_frame"))
        }
        _ if message.starts_with("follow-up rate limited") => {
            Some((DiagnosticLevel::Warn, "followup_rate_limited"))
        }
        _ if message == "no title secret configured; cannot answer" => {
            Some((DiagnosticLevel::Warn, "missing_title_secret"))
        }
        _ if message.starts_with("request type ") && message.contains(" is not implemented") => {
            Some((DiagnosticLevel::Warn, "unsupported_request_type"))
        }
        _ if message.starts_with("follow-up request type ")
            && message.contains(" is not served") =>
        {
            Some((DiagnosticLevel::Warn, "unsupported_followup_type"))
        }
        _ => None,
    }
}

fn gp_event(message: &str) -> Option<&'static str> {
    match message {
        "connected" => Some("connected"),
        "presence session ended" => Some("session_ended"),
        "presence session timed out" => Some("session_timed_out"),
        "presence session superseded" => Some("session_superseded"),
        "presence session closed after protocol error" => Some("session_protocol_error"),
        "presence session rate limited" => Some("session_rate_limited"),
        "client logged out" => Some("logout"),
        "login ticket unavailable; closing" => Some("ticket_unavailable"),
        "malformed getprofile; closing" => Some("malformed_profile_request"),
        "malformed updatepro; closing" => Some("malformed_update_profile"),
        "malformed status; closing" => Some("malformed_status"),
        "malformed updateui; closing" => Some("malformed_update_ui"),
        "profile update accepted" => Some("profile_update_accepted"),
        "status update accepted" => Some("status_update_accepted"),
        "user info update accepted" => Some("user_info_update_accepted"),
        "updatepro session key mismatch"
        | "status session key mismatch"
        | "updateui session key mismatch" => Some("session_key_mismatch"),
        _ if message.starts_with("login accepted:") => Some("login_accepted"),
        _ if message.starts_with("login rejected:") => Some("login_rejected"),
        _ if message.starts_with("profile info answered for profile ") => {
            Some("profile_reply_sent")
        }
        _ if message.starts_with("unimplemented command ") => Some("unsupported_command"),
        _ if message.starts_with("unparsed message:") => Some("unparsed_message"),
        _ => None,
    }
}

pub struct TitleTicket<'a> {
    title: &'a Title,
    ticket: session::LoginTicket<'a, Player, Random>,
    auth_token: Option<String>,
}

pub struct ActiveTitleTicket<'a> {
    title: &'a Title,
    ticket: Option<session::DeliveredTicket<'a, Player, Random>>,
    auth_token: Option<String>,
}

impl<'a> gp::Ticket for TitleTicket<'a> {
    type Active = ActiveTitleTicket<'a>;

    fn value(&self) -> &str {
        self.ticket.value()
    }

    fn deliver(self) -> Self::Active {
        let (active, report) = self.ticket.deliver();
        if let Some(auth_token) = &self.auth_token {
            self.title.touch_credential_token(auth_token);
        }
        if let Some(credentials) = &self.title.credentials {
            // Purge RemoteAuth credentials belonging to any older distinct auth_token
            // superseded by this login.
            for old_token in &report.superseded_auth_tokens {
                credentials.revoke_token(old_token);
            }
        }
        if report.superseded_count > 0 {
            tracing::info!(
                service = "gp",
                title = %self.title.config.title_id,
                event = "login_superseded",
                superseded_count = report.superseded_count,
                logins_in_window = report.logins_in_window,
                since_last_login_ms = report.since_last_login.map(saturating_millis),
            );
        }
        ActiveTitleTicket {
            title: self.title,
            ticket: Some(active),
            auth_token: self.auth_token,
        }
    }
}

impl ActiveTitleTicket<'_> {
    fn conclude(
        &self,
        ticket: session::DeliveredTicket<'_, Player, Random>,
        reason: gp::SessionEndReason,
    ) {
        let effective_reason = if ticket.is_superseded() {
            gp::SessionEndReason::Superseded
        } else {
            reason
        };
        if matches!(
            effective_reason,
            gp::SessionEndReason::Logout
                | gp::SessionEndReason::PeerClosed
                | gp::SessionEndReason::IdleTimeout
        ) && let Some(auth_token) = &self.auth_token
        {
            self.title.touch_credential_token(auth_token);
        }
        let metrics = ticket.metrics();
        let detached =
            ticket.finish_with_policy(effective_reason, self.title.config.detached_session);
        let now = Instant::now();
        let session_age_ms = saturating_millis(metrics.session_age(now));
        let idle_ms = saturating_millis(metrics.idle_for(now));
        tracing::info!(
            service = "gp",
            title = %self.title.config.title_id,
            event = "session_metrics",
            end_reason = effective_reason.as_str(),
            detached,
            session_age_ms,
            idle_ms,
            gp_frames = metrics.gp_frames,
            auth_refreshes = metrics.auth_refreshes,
        );
    }
}

impl gp::ActiveTicket for ActiveTitleTicket<'_> {
    fn superseded(&self) -> Option<gamespy_runtime::listener::StopSignal> {
        self.ticket
            .as_ref()
            .map(session::DeliveredTicket::superseded)
    }

    fn record_activity(&self) {
        if let Some(ticket) = &self.ticket {
            ticket.record_gp_activity();
        }
    }

    fn finish(mut self, reason: gp::SessionEndReason) {
        if let Some(ticket) = self.ticket.take() {
            self.conclude(ticket, reason);
        }
    }
}

impl Drop for ActiveTitleTicket<'_> {
    fn drop(&mut self) {
        if let Some(ticket) = self.ticket.take() {
            self.conclude(ticket, gp::SessionEndReason::Revoked);
        }
    }
}

impl Title {
    fn touch_credential_token(&self, token: &str) {
        if let Some(credentials) = &self.credentials {
            credentials.touch_token(token);
        }
    }

    fn with_active_hosts<T>(
        &self,
        fallback: T,
        f: impl FnOnce(&mut registry::SessionRegistry<Policy>) -> T,
    ) -> T {
        let mut hosts = self.hosts.lock().unwrap();
        if !self.active() {
            return fallback;
        }
        f(&mut hosts)
    }

    fn new_ticket<'a>(
        &'a self,
        ticket: session::LoginTicket<'a, Player, Random>,
        auth_token: Option<String>,
    ) -> TitleTicket<'a> {
        TitleTicket {
            title: self,
            ticket,
            auth_token,
        }
    }
}

impl gp::Backend for Title {
    type Record = session::TokenRecord<Player>;
    type Ticket<'a> = TitleTicket<'a>;

    fn accepts_login(&self, login: &gamespy_proto::gp::LoginRequest<'_>, game: i64) -> bool {
        self.active()
            && game == self.config.game_id
            && [
                (login.product_id, self.config.product_id),
                (login.partner_id, self.config.gp_partner_id),
                (login.namespace_id, self.config.gp_namespace_id),
            ]
            .into_iter()
            .all(|(sent, expected)| sent.is_none_or(|value| i64::from(value) == expected))
    }

    fn resolve(&self, token: &str, game: i64) -> Option<Self::Record> {
        if !self.active() {
            return None;
        }
        let record = self.tokens.resolve(token, game).ok()?;
        self.touch_credential_token(token);
        Some(record)
    }

    fn issue_login_ticket_for_peer(
        &self,
        record: Self::Record,
        peer: IpAddr,
    ) -> Result<Self::Ticket<'_>, String> {
        let ticket = self
            .tokens
            .issue_login_ticket_for_peer(record, canonical_ip(peer))
            .map_err(|_| "ticket authority closed".to_owned())?;
        Ok(self.new_ticket(ticket, None))
    }

    fn issue_login_ticket_for_preauth(
        &self,
        record: Self::Record,
        peer: IpAddr,
        auth_token: &str,
    ) -> Result<Self::Ticket<'_>, String> {
        let peer = canonical_ip(peer);
        let ticket = self
            .tokens
            .issue_login_ticket_for_preauth(record, peer, auth_token)
            .map_err(|_| "ticket authority closed".to_owned())?;
        self.touch_credential_token(auth_token);
        Ok(self.new_ticket(ticket, Some(auth_token.to_owned())))
    }

    fn account_for_profile(&self, _: u32) -> Option<gp::Profile> {
        None
    }

    async fn account_for_profile_async(&self, profile_id: u32) -> Option<gp::Profile> {
        match self.profile(profile_id).await {
            Ok(Some(account)) => Some(gp::Profile {
                profile_id: account.profile_id,
                nick: account.nick,
            }),
            Ok(None) => None,
            Err(report) => {
                if *report.current_context() != Failure::Capacity {
                    tracing::warn!(
                        service = "frontend",
                        event = "failure",
                        category = report.current_context().category(),
                        frontend = %self.config.title_id,
                        operation = ?Method::Profile,
                        error = %crate::report::flatten(&report),
                    );
                }
                None
            }
        }
    }

    async fn on_login_delivered(&self, profile_id: u32, auth_token: Option<&str>) {
        self.notify_gp_login_confirmed(profile_id, auth_token).await;
    }

    fn fill_random(&self, bytes: &mut [u8]) -> Result<(), String> {
        getrandom::fill(bytes).map_err(|_| "entropy unavailable".into())
    }
}

impl discovery::Backend for Title {
    fn heartbeat(&self, id: registry::SessionId, data: registry::SessionData, now: Instant) {
        self.with_active_hosts((), |hosts| {
            if hosts.len() >= MAX_HOSTS
                && hosts.availability(&id, now) != registry::Availability::Listable
            {
                hosts.sweep(now);
                if hosts.len() >= MAX_HOSTS {
                    return;
                }
            }
            hosts.heartbeat(id, data, now);
        });
    }

    fn keepalive(&self, id: registry::SessionId, now: Instant) -> registry::KeepaliveOutcome {
        self.with_active_hosts(registry::KeepaliveOutcome::UnknownInstance, |hosts| {
            hosts.keepalive(id, now)
        })
    }

    fn refresh(&self, id: registry::SessionId, now: Instant) -> registry::KeepaliveOutcome {
        self.with_active_hosts(registry::KeepaliveOutcome::UnknownInstance, |hosts| {
            hosts.refresh(id, now)
        })
    }

    fn exit(&self, id: &registry::SessionId) -> bool {
        self.hosts.lock().unwrap().exit(id)
    }

    fn sweep(&self, now: Instant) -> Vec<registry::SessionId> {
        self.hosts.lock().unwrap().sweep(now)
    }

    fn availability(&self, id: &registry::SessionId, now: Instant) -> registry::Availability {
        self.hosts.lock().unwrap().availability(id, now)
    }

    fn live_source(
        &self,
        id: &registry::SessionId,
        peer: SocketAddr,
        now: Instant,
    ) -> discovery::LiveSource {
        self.with_active_hosts(discovery::LiveSource::None, |hosts| {
            match hosts.live_entry(id, now) {
                Some(data) if data.source == peer => discovery::LiveSource::SameSource,
                Some(_) => discovery::LiveSource::OtherSource,
                None => discovery::LiveSource::None,
            }
        })
    }

    fn matches_rebound_host(
        &self,
        id: &registry::SessionId,
        peer: SocketAddr,
        local_ip: std::net::Ipv4Addr,
        local_port: Option<u16>,
        now: Instant,
    ) -> bool {
        self.with_active_hosts(false, |hosts| {
            hosts
                .live_entry(id, now)
                .is_some_and(|data| data.matches_rebound_host(peer, local_ip, local_port))
        })
    }

    fn locate(
        &self,
        address: [u8; 4],
        port: Option<u16>,
        now: Instant,
    ) -> Option<(registry::SessionId, registry::SessionData)> {
        self.with_active_hosts(None, |hosts| {
            hosts
                .locate_ref(address, port, self.query_port(), now)
                .map(|(id, data)| (id, data.clone()))
        })
    }

    fn listable(&self, now: Instant) -> Vec<(registry::SessionId, registry::SessionData)> {
        self.with_active_hosts(Vec::new(), |hosts| {
            hosts
                .listable(now)
                .into_iter()
                .map(|(id, data)| (id, data.clone()))
                .collect()
        })
    }

    fn select(
        &self,
        text: &str,
        sessions: Vec<(registry::SessionId, registry::SessionData)>,
    ) -> Vec<(registry::SessionId, registry::SessionData)> {
        use gamespy_proto::browser_filter::Filter;
        let filter = match Filter::parse_with_preferences(text, |field| {
            self.config.boolean_fields.contains(field)
        }) {
            Ok(filter) => filter,
            Err(error) => {
                tracing::warn!(
                    service = "browser",
                    title = %self.config.title_id,
                    event = "filter_parse_error",
                    candidates = sessions.len(),
                    error,
                );
                return Vec::new();
            }
        };
        if self
            .config
            .deferred_fields
            .iter()
            .any(|field| filter.references_field(field))
        {
            tracing::debug!(
                service = "browser",
                title = %self.config.title_id,
                event = "filter_deferred",
                candidates = sessions.len(),
            );
            return Vec::new();
        }
        sessions
            .into_iter()
            .filter(|(_, data)| filter.matches_lookup(data))
            .collect()
    }

    fn fill_random(&self, bytes: &mut [u8]) -> Result<(), String> {
        gp::Backend::fill_random(self, bytes)
    }

    fn query_port(&self) -> u16 {
        self.config.query_port.get()
    }

    fn is_registered_key(&self, key: &str) -> bool {
        self.config.registered_keys.contains(key)
    }

    fn registered_key(&self, key: &str) -> Option<Arc<str>> {
        self.config.registered_keys.get(key).cloned()
    }
}

#[derive(Default)]
pub struct Registry {
    titles: Mutex<HashMap<String, Arc<Title>>>,
    remote_auth: Option<(Verifier, ParsedRemoteAuthPolicy)>,
}

impl Registry {
    pub(crate) fn new(remote_auth: Option<(Verifier, ParsedRemoteAuthPolicy)>) -> Self {
        Self {
            titles: Mutex::default(),
            remote_auth,
        }
    }

    pub fn snapshot(&self) -> Vec<Arc<Title>> {
        self.titles
            .lock()
            .unwrap()
            .values()
            .filter(|title| title.active())
            .cloned()
            .collect()
    }

    fn find_active(&self, mut predicate: impl FnMut(&Title) -> bool) -> Option<Arc<Title>> {
        self.titles
            .lock()
            .unwrap()
            .values()
            .find(|title| title.active() && predicate(title))
            .cloned()
    }

    fn find_unique_active(&self, mut predicate: impl FnMut(&Title) -> bool) -> Option<Arc<Title>> {
        let titles = self.titles.lock().unwrap();
        exactly_one(
            titles
                .values()
                .filter(|title| title.active() && predicate(title)),
        )
        .cloned()
    }

    pub fn by_game(&self, id: i64) -> Option<Arc<Title>> {
        self.find_active(|title| title.config.game_id == id)
    }

    pub fn by_game_name(&self, name: &str) -> Option<Arc<Title>> {
        self.find_active(|title| title.config.game_name.eq_ignore_ascii_case(name))
    }

    pub fn by_product_id(&self, product_id: i64) -> Option<Arc<Title>> {
        self.find_unique_active(|title| title.config.product_id == product_id)
    }

    pub fn by_http_host(&self, host: &str) -> Option<Arc<Title>> {
        self.find_unique_active(|title| title.config.allows_host(host))
    }

    pub fn host_agrees(&self, title: &Title, host: Option<&str>) -> bool {
        let host = host.map(strip_host_port);
        if let Some(host) = host {
            let claimed_by_other = self.titles.lock().unwrap().values().any(|other| {
                other.active()
                    && other.config.title_id != title.config.title_id
                    && other.config.allows_host(host)
            });
            if claimed_by_other {
                return false;
            }
        }
        title.config.http_hosts.is_empty() || host.is_some_and(|h| title.config.allows_host(h))
    }

    pub fn register(&self, config: Registration, peer: Peer) -> Result<Arc<Title>, RefusalCode> {
        let config = TitleConfig::try_from(config).map_err(|_| RefusalCode::InvalidRegistration)?;
        let mut titles = self.titles.lock().unwrap();
        if titles
            .values()
            .any(|existing| existing.config.conflicts_with(&config))
        {
            return Err(RefusalCode::Conflict);
        }
        let credentials = self
            .remote_auth
            .as_ref()
            .filter(|(_, policy)| {
                u32::try_from(config.game_id)
                    .is_ok_and(|game_id| policy.game_ids.contains(&game_id))
            })
            .map(|(verifier, policy)| {
                config
                    .remote_auth_ids()
                    .ok_or(RefusalCode::InvalidRegistration)?;
                Credentials::new(verifier.clone(), policy.clone())
            })
            .transpose()?;
        let title = Arc::new(Title::new(config, peer, credentials));
        titles.insert(title.config.title_id.clone(), title.clone());
        tracing::info!(service = "frontend", title = %title.config.title_id, event = "registered");
        Ok(title)
    }

    pub fn remove(&self, title: &Arc<Title>) {
        let removed = {
            let mut titles = self.titles.lock().unwrap();
            if titles
                .get(&title.config.title_id)
                .is_some_and(|current| Arc::ptr_eq(current, title))
            {
                titles.remove(&title.config.title_id);
                true
            } else {
                false
            }
        };
        title.stop();
        if removed {
            tracing::info!(service = "frontend", title = %title.config.title_id, event = "removed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_registration() -> Registration {
        Registration {
            title_id: "alpha".into(),
            game_name: "alpha".into(),
            game_id: 1,
            product_id: 1,
            secret_key: "secret".into(),
            query_port: 7777,
            max_tokens: 16,
            max_request_bytes: 4096,
            capabilities: vec![Capability::Login as i32, Capability::Profile as i32],
            ..Registration::default()
        }
    }

    #[test]
    fn gp_diagnostics_only_emit_static_labels() {
        for (message, expected) in [
            (
                "login accepted: profileid 123 uniquenick PRIVATE sesskey 456",
                Some("login_accepted"),
            ),
            (
                "unimplemented command \\secret\\: TOKEN",
                Some("unsupported_command"),
            ),
            ("client's login named uniquenick PRIVATE", None),
            ("unparsed message: TOKEN", Some("unparsed_message")),
            ("client logged out", Some("logout")),
            ("presence session timed out", Some("session_timed_out")),
            ("presence session superseded", Some("session_superseded")),
            (
                "presence session closed after protocol error",
                Some("session_protocol_error"),
            ),
            (
                "presence session rate limited",
                Some("session_rate_limited"),
            ),
            (
                "login ticket unavailable; closing",
                Some("ticket_unavailable"),
            ),
            ("profile update accepted", Some("profile_update_accepted")),
            ("status update accepted", Some("status_update_accepted")),
            (
                "user info update accepted",
                Some("user_info_update_accepted"),
            ),
            (
                "malformed updatepro; closing",
                Some("malformed_update_profile"),
            ),
            ("malformed status; closing", Some("malformed_status")),
            ("malformed updateui; closing", Some("malformed_update_ui")),
            (
                "updatepro session key mismatch",
                Some("session_key_mismatch"),
            ),
            ("login rate limit reached; closing", None),
        ] {
            assert_eq!(gp_event(message), expected);
        }
    }

    #[test]
    fn strip_host_port_handles_ipv4_hostname_and_bracketed_ipv6() {
        assert_eq!(strip_host_port("alpha.invalid"), "alpha.invalid");
        assert_eq!(strip_host_port("alpha.invalid:80"), "alpha.invalid");
        assert_eq!(strip_host_port("127.0.0.1:443"), "127.0.0.1");
        assert_eq!(strip_host_port("[::1]:80"), "[::1]");
        assert_eq!(strip_host_port("[::1]"), "[::1]");
    }

    #[test]
    fn exactly_one_accepts_only_singleton_iterators() {
        assert_eq!(exactly_one(std::iter::empty::<u8>()), None);
        assert_eq!(exactly_one([42].into_iter()), Some(42));
        assert_eq!(exactly_one([1, 2].into_iter()), None);
    }

    #[test]
    fn title_config_parses_typed_limits_and_rejects_invalid_capabilities() {
        let parsed = TitleConfig::try_from(valid_registration()).unwrap();
        assert_eq!(parsed.query_port.get(), 7777);
        assert!(!parsed.http_enabled);
        assert_eq!(parsed.detached_session, None);

        let mut detached = valid_registration();
        detached.detached_session_ttl_seconds = 1800;
        let parsed_detached = TitleConfig::try_from(detached).unwrap();
        assert_eq!(
            parsed_detached.detached_session,
            session::DetachedPolicy::sliding(Duration::from_secs(1800))
        );

        let mut with_http = valid_registration();
        with_http.capabilities.push(Capability::Http as i32);
        with_http.capabilities.push(Capability::RemoteAuth as i32);
        with_http.gp_partner_id = Some(33);
        with_http.gp_namespace_id = Some(40);
        with_http.auth_dialects = vec![AuthDialect::WithGameId as i32];
        let parsed_ext = TitleConfig::try_from(with_http).unwrap();
        assert!(parsed_ext.http_enabled);
        assert!(parsed_ext.remote_auth_enabled);
        assert_eq!(parsed_ext.gp_partner_id, 33);
        assert_eq!(parsed_ext.gp_namespace_id, 40);
        assert!(parsed_ext.admits_with_game_id);

        // Legacy `max_tokens` wire field is accepted regardless of value.
        for legacy_max_tokens in [0, 1, u32::MAX] {
            let mut reg = valid_registration();
            reg.max_tokens = legacy_max_tokens;
            assert!(TitleConfig::try_from(reg).is_ok());
        }

        let invalid_cases: [fn(&mut Registration); 12] = [
            |r| r.capabilities.push(Capability::Login as i32),
            |r| r.capabilities.push(Capability::Unspecified as i32),
            |r| r.capabilities = vec![Capability::Login as i32],
            |r| r.query_port = 0,
            |r| r.query_port = u32::from(u16::MAX) + 1,
            |r| r.detached_session_ttl_seconds = MAX_DETACHED_SESSION_TTL_SECONDS + 1,
            |r| r.gp_partner_id = Some(-1),
            |r| r.gp_partner_id = Some(i64::from(i32::MAX) + 1),
            |r| r.gp_namespace_id = Some(-1),
            |r| r.auth_dialects = vec![AuthDialect::Unspecified as i32],
            |r| r.auth_dialects = vec![99],
            |r| {
                r.auth_dialects = vec![
                    AuthDialect::WithGameId as i32,
                    AuthDialect::WithGameId as i32,
                ]
            },
        ];
        for mutate in invalid_cases {
            let mut reg = valid_registration();
            mutate(&mut reg);
            assert!(TitleConfig::try_from(reg).is_err());
        }

        // Game names match `gamespy_proto::natneg::is_routing_name_byte` (DNS label, max 63).
        for valid_name in ["bfbc2-ps3", "my_title", &"a".repeat(63)] {
            let mut reg = valid_registration();
            reg.game_name = valid_name.into();
            assert!(TitleConfig::try_from(reg).is_ok(), "{valid_name:?}");
        }
        for invalid_name in ["", "bad name", &"a".repeat(64)] {
            let mut reg = valid_registration();
            reg.game_name = invalid_name.into();
            assert!(TitleConfig::try_from(reg).is_err(), "{invalid_name:?}");
        }
    }

    #[test]
    fn title_config_registers_custom_qr2_keys_and_excludes_baseline_keys() {
        let mut reg = valid_registration();
        reg.boolean_fields = vec!["s11".into()];
        reg.deferred_fields = vec!["s18".into()];
        reg.registered_keys = vec![
            "PROPERTY_OPTION_1".into(),
            "SERVER FLAGS".into(),
            "hostname".into(), // baseline key; stays in typed BaselineKeys
        ];
        let parsed = TitleConfig::try_from(reg).unwrap();
        assert!(parsed.registered_keys.contains("PROPERTY_OPTION_1"));
        assert!(parsed.registered_keys.contains("SERVER FLAGS"));
        assert!(parsed.registered_keys.contains("s11"));
        assert!(parsed.registered_keys.contains("s18"));
        assert!(!parsed.registered_keys.contains("hostname"));
        assert!(!parsed.registered_keys.contains("unregistered"));

        // Filter-referenced fields still require strict SQL identifiers (no spaces).
        let mut bad_bool = valid_registration();
        bad_bool.boolean_fields = vec!["SERVER FLAGS".into()];
        assert!(TitleConfig::try_from(bad_bool).is_err());
        let mut bad_deferred = valid_registration();
        bad_deferred.deferred_fields = vec!["SERVER FLAGS".into()];
        assert!(TitleConfig::try_from(bad_deferred).is_err());

        for bad_key in [
            "",
            " leading",
            "trailing ",
            "two  spaces",
            "bad-key",
            "bad\\key",
            "bad\0key",
            &"k".repeat(65),
        ] {
            let mut bad = valid_registration();
            bad.registered_keys = vec![bad_key.into()];
            assert!(TitleConfig::try_from(bad).is_err(), "{bad_key:?}");
        }

        let mut too_many = valid_registration();
        too_many.registered_keys = (0..=MAX_REGISTERED_KEYS)
            .map(|i| format!("key_{i}"))
            .collect();
        assert!(TitleConfig::try_from(too_many).is_err());
    }

    #[test]
    fn discovery_diagnostics_only_emit_static_labels() {
        assert_eq!(
            qr2_event(
                "session from 203.0.113.5 instance [01, 02, 03, 04] expired: no keepalive within the deadline"
            ),
            Some((DiagnosticLevel::Info, "session_expired"))
        );
        assert_eq!(
            qr2_event("host is exiting (statechanged=2); session removed"),
            Some((DiagnosticLevel::Info, "host_exit_removed"))
        );
        assert_eq!(
            qr2_event(
                "drop trace: not routable to a configured title: title \"alpha\" already holds this instance key for a different source socket; ..."
            ),
            Some((DiagnosticLevel::Warn, "route_instance_held_by_other_source"))
        );
        assert_eq!(
            qr2_event(
                "drop trace: not routable to a configured title: not a QR2 host packet: packet shorter than a QR2 header"
            ),
            Some((DiagnosticLevel::Debug, "route_not_qr2"))
        );
        assert_eq!(
            qr2_event(
                "drop trace: not routable to a configured title: no gamename to route on, and 0 live session(s) and 0 pending registration(s) match this source and instance key, so there is no single title to attribute it to"
            ),
            Some((DiagnosticLevel::Debug, "route_no_session"))
        );
        assert_eq!(
            qr2_event(
                "drop trace: not routable to a configured title: heartbeat names title \"other\", which this listener does not serve"
            ),
            Some((DiagnosticLevel::Warn, "route_dropped"))
        );
        assert_eq!(
            qr2_event("session state: hostname=PRIVATE NpId=PRIVATE"),
            None
        );
        assert_eq!(
            browser_event("no registered session matches that address; nothing to answer with"),
            Some((DiagnosticLevel::Warn, "server_info_not_found"))
        );
        assert_eq!(
            browser_event("relay refused: no registered session at that address"),
            Some((DiagnosticLevel::Warn, "relay_refused"))
        );
        assert_eq!(
            browser_event("list request: filter \"OwningPlayerId!=100001\" fields 18"),
            None
        );
        assert_eq!(
            availability_event("datagram receive failed, packet lost: error"),
            Some((DiagnosticLevel::Warn, "datagram_receive_failed"))
        );
        assert_eq!(availability_event("probe answered available"), None);
    }
}
