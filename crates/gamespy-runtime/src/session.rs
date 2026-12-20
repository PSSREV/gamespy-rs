//! Account, authentication-token and login-ticket state.
//!
//! All public traits, records and authority methods here are state/policy
//! interfaces with no DNS endpoint. `resolve` methods look up tokens or tickets,
//! not hostnames. See the [crate endpoint table](crate) for network services.

use crate::net::lock_unpoisoned;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

pub trait Account: Clone {
    fn profile_id(&self) -> u32;
}
pub trait Random: Send + Sync {
    fn fill(&self, bytes: &mut [u8]);
}

/// Token and challenge length in bytes before hex encoding. The client caps
/// both fields at 255 characters, so 24 bytes (48 hex characters) is well
/// inside its limit.
pub const TOKEN_BYTES: usize = 24;
pub const CHALLENGE_BYTES: usize = 24;

/// Sliding inactivity lifetime for issued authentication tokens (24 hours).
pub const AUTH_TOKEN_TTL: Duration = Duration::from_secs(86_400);

/// Hard ceiling on total lifetime of a detached login ticket across sliding
/// refreshes (24 hours).
pub const MAX_DETACHED_LIFETIME: Duration = Duration::from_secs(86_400);

/// Minimum interval between passive sweeps of expired auth tokens.
const TOKEN_SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// Retention horizon for per-profile login history telemetry.
const DEFAULT_HISTORY_RETENTION: Duration = Duration::from_secs(300);

/// Classification of how a GP presence session ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionEndReason {
    /// Client sent an explicit `\logout\`.
    Logout,
    /// Underlying TCP connection closed (FIN/RST) or write failed.
    PeerClosed,
    /// Connection exceeded the post-login idle / keepalive timeout.
    IdleTimeout,
    /// Post-login protocol error (malformed or oversized frame).
    ProtocolError,
    /// Connection exceeded the global per-IP rate limit.
    RateLimited,
    /// Replaced by a newer delivered login for the same `(game_id, profile_id)`.
    Superseded,
    /// Authority closed or registration scope revoked.
    Revoked,
}

impl SessionEndReason {
    /// Static low-cardinality label suitable for structured telemetry.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Logout => "logout",
            Self::PeerClosed => "peer_closed",
            Self::IdleTimeout => "idle_timeout",
            Self::ProtocolError => "protocol_error",
            Self::RateLimited => "rate_limited",
            Self::Superseded => "superseded",
            Self::Revoked => "revoked",
        }
    }
}

/// Monotonic timing and activity snapshot for a single issued GP login ticket.
/// Contains no credentials, tokens, or account identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionMetrics {
    pub issued_at: Instant,
    pub delivered_at: Option<Instant>,
    pub last_activity_at: Instant,
    pub detached_at: Option<Instant>,
    pub gp_frames: u64,
    pub auth_refreshes: u64,
}

impl SessionMetrics {
    /// Elapsed duration since delivery (or issuance if not yet delivered).
    pub fn session_age(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.delivered_at.unwrap_or(self.issued_at))
    }

    /// Elapsed duration since the most recent GP frame or verified auth refresh.
    pub fn idle_for(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.last_activity_at)
    }
}

/// Summary returned by [`LoginTicket::deliver`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupersedeReport {
    /// Number of prior delivered tickets for `(game_id, profile_id)` revoked.
    pub superseded_count: usize,
    /// Older distinct `auth_token` values revoked for `(game_id, profile_id)` so
    /// callers can purge any associated RemoteAuth credentials.
    pub superseded_auth_tokens: Vec<String>,
    /// Number of delivered logins recorded for this profile in the active window.
    pub logins_in_window: u32,
    /// Elapsed time since this profile's previous delivered login, if any.
    pub since_last_login: Option<Duration>,
}

impl SupersedeReport {
    fn empty(logins_in_window: u32) -> Self {
        Self {
            superseded_count: 0,
            superseded_auth_tokens: Vec::new(),
            logins_in_window,
            since_last_login: None,
        }
    }
}

/// Monotonic login/logout history snapshot tracked per `(game_id, profile_id)`.
/// Contains no credentials, tokens, or account identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProfileHistorySnapshot {
    pub last_login_at: Instant,
    pub last_logout_at: Option<Instant>,
    pub last_end_reason: Option<SessionEndReason>,
    pub window_started_at: Instant,
    pub logins_in_window: u32,
    pub superseded_in_window: u32,
}

impl ProfileHistorySnapshot {
    fn is_recent(self, now: Instant) -> bool {
        let last_active = self
            .last_logout_at
            .map_or(self.last_login_at, |logout| logout.max(self.last_login_at));
        now.saturating_duration_since(last_active) < DEFAULT_HISTORY_RETENTION
    }
}

/// Sliding post-disconnect lifetime policy for a delivered GP login ticket.
///
/// When a [`DeliveredTicket`] finishes normally via
/// [`DeliveredTicket::finish_with_policy`] with a policy and eligible end
/// reason (`Logout`, `PeerClosed`, or `IdleTimeout`), the ticket and any
/// derived [`TicketLiveness`] remain active for `idle_ttl`. Authenticated
/// lookups (`resolve_login_ticket*` and [`TicketLiveness::refresh`]) slide the
/// deadline forward by `idle_ttl`, capped at `max_lifetime` after detachment.
/// Dropping a [`DeliveredTicket`] without calling a finishing transition,
/// closing the authority, or revoking its scope always revokes it immediately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetachedPolicy {
    pub idle_ttl: Duration,
    pub max_lifetime: Duration,
}

impl DetachedPolicy {
    /// Build a sliding idle policy capped at `max(idle_ttl, MAX_DETACHED_LIFETIME)`.
    /// Returns `None` for a zero `idle_ttl` (standard GP-connection-bound lifetime).
    pub fn sliding(idle_ttl: Duration) -> Option<Self> {
        if idle_ttl.is_zero() {
            return None;
        }
        Some(Self {
            idle_ttl,
            max_lifetime: idle_ttl.max(MAX_DETACHED_LIFETIME),
        })
    }

    /// Build a policy with explicit `idle_ttl` and `max_lifetime` (clamped to at
    /// least `idle_ttl`). Returns `None` for a zero `idle_ttl`.
    pub fn with_max_lifetime(idle_ttl: Duration, max_lifetime: Duration) -> Option<Self> {
        if idle_ttl.is_zero() {
            return None;
        }
        Some(Self {
            idle_ttl,
            max_lifetime: max_lifetime.max(idle_ttl),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedToken {
    pub auth_token: String,
    pub partner_challenge: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenRecord<A> {
    pub partner_challenge: String,
    pub account: A,
    pub game_id: i64,
    pub namespace_id: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenError {
    Unknown,
    Expired,
    WrongTitle,
    /// This authority has been permanently invalidated.
    Closed,
}

/// Credential storage with permanent closure and optional registration binding.
///
/// Account records are shared internally so application callbacks and account
/// destructors run outside state locks. Sharing this authority between threads
/// therefore requires `A: Send + Sync` (previous versions only required `Send`).
pub struct TokenAuthority<A: Account, R: Random> {
    random: R,
    ttl: Duration,
    state: Mutex<State<A>>,
    scope: Option<crate::lifecycle::ScopeHandle>,
}

impl<A: Account, R: Random> std::fmt::Debug for TokenAuthority<A, R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (closed, tokens, tickets) = {
            let state = self.lock();
            (state.closed, state.tokens.len(), state.tickets.len())
        };
        // Formatting account/RNG values would invoke application code while
        // Mutex's derived Debug holds the state lock. Report metadata only.
        f.debug_struct("TokenAuthority")
            .field("ttl", &self.ttl)
            .field("closed", &closed)
            .field("tokens", &tokens)
            .field("tickets", &tickets)
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct State<A> {
    closed: bool,
    tokens: HashMap<String, Entry<A>>,
    tickets: HashMap<String, TicketEntry<A>>,
    profile_history: HashMap<(i64, u32), ProfileHistorySnapshot>,
    last_token_sweep: Instant,
}

impl<A> State<A> {
    fn touch_token(&mut self, token: &str, ttl: Duration, now: Instant) {
        if let Some(entry) = self.tokens.get_mut(token)
            && now.saturating_duration_since(entry.last_used_at) < ttl
        {
            entry.last_used_at = entry.last_used_at.max(now);
        }
    }

    fn record_profile_delivery(
        &mut self,
        game_id: i64,
        profile_id: u32,
        superseded_count: usize,
        now: Instant,
    ) -> (u32, Option<Duration>) {
        let window = DEFAULT_HISTORY_RETENTION;
        let superseded_inc = u32::from(superseded_count > 0);
        match self.profile_history.get_mut(&(game_id, profile_id)) {
            Some(history) => {
                let since_last_login = Some(now.saturating_duration_since(history.last_login_at));
                if now.saturating_duration_since(history.window_started_at) >= window {
                    history.window_started_at = now;
                    history.logins_in_window = 1;
                    history.superseded_in_window = superseded_inc;
                } else {
                    history.logins_in_window = history.logins_in_window.saturating_add(1);
                    history.superseded_in_window =
                        history.superseded_in_window.saturating_add(superseded_inc);
                }
                history.last_login_at = now;
                (history.logins_in_window, since_last_login)
            }
            None => {
                self.profile_history.insert(
                    (game_id, profile_id),
                    ProfileHistorySnapshot {
                        last_login_at: now,
                        last_logout_at: None,
                        last_end_reason: None,
                        window_started_at: now,
                        logins_in_window: 1,
                        superseded_in_window: superseded_inc,
                    },
                );
                (1, None)
            }
        }
    }

    fn record_profile_end(
        &mut self,
        game_id: i64,
        profile_id: u32,
        now: Instant,
        reason: SessionEndReason,
    ) {
        if let Some(history) = self.profile_history.get_mut(&(game_id, profile_id)) {
            history.last_logout_at = Some(now);
            history.last_end_reason = Some(reason);
        }
    }

    fn prune_profile_history(&mut self, now: Instant) {
        self.profile_history
            .retain(|_, history| history.is_recent(now));
    }
}

#[derive(Debug, Clone, Copy)]
struct DetachedWindow {
    idle_ttl: Duration,
    expires_at: Instant,
    hard_deadline: Instant,
}

#[derive(Debug)]
struct TicketTelemetry {
    metrics: Mutex<SessionMetrics>,
    superseded: crate::listener::StopSignal,
}

impl TicketTelemetry {
    fn new(now: Instant) -> Self {
        Self {
            metrics: Mutex::new(SessionMetrics {
                issued_at: now,
                delivered_at: None,
                last_activity_at: now,
                detached_at: None,
                gp_frames: 0,
                auth_refreshes: 0,
            }),
            superseded: crate::listener::StopSignal::default(),
        }
    }

    fn is_superseded(&self) -> bool {
        self.superseded.is_stopped()
    }

    fn mark_superseded(&self) {
        self.superseded.stop();
    }

    fn superseded_signal(&self) -> crate::listener::StopSignal {
        self.superseded.clone()
    }

    fn record_gp_activity(&self, now: Instant) {
        let mut metrics = lock_unpoisoned(&self.metrics);
        metrics.last_activity_at = metrics.last_activity_at.max(now);
        metrics.gp_frames = metrics.gp_frames.saturating_add(1);
    }

    fn metrics(&self) -> SessionMetrics {
        *lock_unpoisoned(&self.metrics)
    }
}

#[derive(Debug)]
struct TicketState {
    scope: Option<crate::lifecycle::ScopeHandle>,
    detached: Mutex<Option<DetachedWindow>>,
    telemetry: Arc<TicketTelemetry>,
    delivered: AtomicBool,
}

impl TicketState {
    fn new(scope: Option<crate::lifecycle::ScopeHandle>) -> Self {
        let now = Instant::now();
        Self {
            scope,
            detached: Mutex::new(None),
            telemetry: Arc::new(TicketTelemetry::new(now)),
            delivered: AtomicBool::new(false),
        }
    }

    fn is_expired(&self, now: Instant) -> bool {
        lock_unpoisoned(&self.detached).is_some_and(|window| now >= window.expires_at)
    }

    fn is_delivered(&self) -> bool {
        self.delivered.load(Ordering::Acquire)
    }

    fn mark_delivered(&self, now: Instant) {
        self.delivered.store(true, Ordering::Release);
        let mut metrics = lock_unpoisoned(&self.telemetry.metrics);
        if metrics.delivered_at.is_none() {
            metrics.delivered_at = Some(now);
        }
        metrics.last_activity_at = metrics.last_activity_at.max(now);
    }

    fn mark_superseded(&self) {
        self.telemetry.mark_superseded();
    }

    fn set_detached_window(&self, anchor: Instant, policy: DetachedPolicy) {
        let expires_at = saturating_instant_add(anchor, policy.idle_ttl);
        let hard_deadline =
            saturating_instant_add(anchor, policy.max_lifetime.max(policy.idle_ttl));
        *lock_unpoisoned(&self.detached) = Some(DetachedWindow {
            idle_ttl: policy.idle_ttl,
            expires_at,
            hard_deadline,
        });
    }

    fn detach(&self, policy: DetachedPolicy, now: Instant) {
        lock_unpoisoned(&self.telemetry.metrics).detached_at = Some(now);
        self.set_detached_window(now, policy);
    }

    /// Anchor detached expiry to `last_activity_at + idle_ttl`. Returns `false`
    /// if the anchored idle window has already elapsed (caller should revoke).
    fn detach_from_last_activity(&self, policy: DetachedPolicy, now: Instant) -> bool {
        let anchor = {
            let mut metrics = lock_unpoisoned(&self.telemetry.metrics);
            let anchor = metrics.last_activity_at.min(now);
            if saturating_instant_add(anchor, policy.idle_ttl) <= now {
                return false;
            }
            metrics.detached_at = Some(now);
            anchor
        };
        self.set_detached_window(anchor, policy);
        true
    }

    fn refresh(&self, now: Instant) -> bool {
        {
            let mut detached = lock_unpoisoned(&self.detached);
            if let Some(window) = detached.as_mut() {
                if now >= window.expires_at {
                    return false;
                }
                let extended = now
                    .checked_add(window.idle_ttl)
                    .map_or(window.hard_deadline, |at| at.min(window.hard_deadline));
                window.expires_at = window.expires_at.max(extended);
            }
        }
        let mut metrics = lock_unpoisoned(&self.telemetry.metrics);
        metrics.last_activity_at = metrics.last_activity_at.max(now);
        metrics.auth_refreshes = metrics.auth_refreshes.saturating_add(1);
        true
    }
}

fn saturating_instant_add(now: Instant, duration: Duration) -> Instant {
    now.checked_add(duration)
        .or_else(|| now.checked_add(MAX_DETACHED_LIFETIME))
        .unwrap_or(now)
}

#[derive(Debug)]
struct TicketEntry<A> {
    record: Arc<TokenRecord<A>>,
    profile_id: u32,
    peer: Option<IpAddr>,
    auth_token: Option<String>,
    identity: Arc<TicketState>,
}

struct TicketHandle<'a, A: Account, R: Random> {
    authority: &'a TokenAuthority<A, R>,
    value: String,
    game_id: i64,
    profile_id: u32,
    identity: Weak<TicketState>,
    telemetry: Arc<TicketTelemetry>,
}

impl<A: Account, R: Random> TicketHandle<'_, A, R> {
    fn deliver_and_supersede(&self) -> SupersedeReport {
        let now = Instant::now();
        let (expired_tickets, superseded_entries, removed_tokens, report) = {
            let mut state = self.authority.lock();
            if state.closed {
                return SupersedeReport::empty(0);
            }
            let Some(current) = state
                .tickets
                .get(&self.value)
                .filter(|entry| self.identity.ptr_eq(&Arc::downgrade(&entry.identity)))
            else {
                return SupersedeReport::empty(0);
            };
            debug_assert!(
                !current.identity.is_delivered(),
                "LoginTicket::deliver consumes self and can run at most once"
            );
            current.identity.mark_delivered(now);
            let new_auth_token = current.auth_token.clone();

            // Slide the active auth_token's 24-hour inactivity window on delivery.
            if let Some(token) = new_auth_token.as_deref() {
                state.touch_token(token, self.authority.ttl, now);
            }

            // Prune expired detached tickets first so they are never counted as superseded.
            let expired_tickets = self.authority.remove_expired_tickets(&mut state, now);
            let superseded_entries: Vec<TicketEntry<A>> = state
                .tickets
                .extract_if(|key, entry| {
                    key != &self.value
                        && entry.record.game_id == self.game_id
                        && entry.profile_id == self.profile_id
                        && entry.identity.is_delivered()
                })
                .map(|(_, entry)| entry)
                .collect();

            let mut old_tokens: Vec<String> = Vec::new();
            for old in &superseded_entries {
                if let Some(old_token) = old.auth_token.as_deref()
                    && new_auth_token.as_deref() != Some(old_token)
                    && !state
                        .tickets
                        .values()
                        .any(|other| other.auth_token.as_deref() == Some(old_token))
                    && !old_tokens.iter().any(|seen| seen == old_token)
                {
                    old_tokens.push(old_token.to_owned());
                }
            }
            // Also purge any older distinct auth_token(s) left in memory for this
            // `(game_id, profile_id)` (for example, after a prior GP logout) once
            // a login with a different `auth_token` succeeds.
            if let Some(current_token) = new_auth_token.as_deref() {
                let stale_profile_tokens: Vec<String> = state
                    .tokens
                    .iter()
                    .filter(|(key, entry)| {
                        key.as_str() != current_token
                            && entry.record.game_id == self.game_id
                            && entry.profile_id == self.profile_id
                            && !state
                                .tickets
                                .values()
                                .any(|other| other.auth_token.as_deref() == Some(key.as_str()))
                    })
                    .map(|(key, _)| key.clone())
                    .collect();
                for stale in stale_profile_tokens {
                    if !old_tokens.iter().any(|seen| seen == &stale) {
                        old_tokens.push(stale);
                    }
                }
            }

            let mut removed_tokens = Vec::new();
            for old_token in &old_tokens {
                if let Some(entry) = state.tokens.remove(old_token) {
                    removed_tokens.push(entry);
                }
            }

            let superseded_count = superseded_entries.len();
            let (logins_in_window, since_last_login) =
                state.record_profile_delivery(self.game_id, self.profile_id, superseded_count, now);
            state.prune_profile_history(now);
            (
                expired_tickets,
                superseded_entries,
                removed_tokens,
                SupersedeReport {
                    superseded_count,
                    superseded_auth_tokens: old_tokens,
                    logins_in_window,
                    since_last_login,
                },
            )
        };
        for old in &superseded_entries {
            old.identity.mark_superseded();
        }
        drop(expired_tickets);
        drop(superseded_entries);
        drop(removed_tokens);
        report
    }

    fn revoke_undelivered(self) {
        // Affect only this exact issuance, even if a key has been reused.
        let removed_ticket = {
            let mut state = self.authority.lock();
            if state
                .tickets
                .get(&self.value)
                .is_some_and(|entry| self.identity.ptr_eq(&Arc::downgrade(&entry.identity)))
            {
                state.tickets.remove(&self.value)
            } else {
                None
            }
        };
        drop(removed_ticket);
    }

    fn conclude(self, reason: SessionEndReason, detached: Option<DetachedPolicy>) -> bool {
        let now = Instant::now();
        // Affect only this exact issuance, even if a key has been reused.
        let (removed_ticket, is_detached) = {
            let mut state = self.authority.lock();
            if state
                .tickets
                .get(&self.value)
                .is_some_and(|entry| self.identity.ptr_eq(&Arc::downgrade(&entry.identity)))
            {
                let entry_identity = state.tickets[&self.value].identity.clone();
                let auth_token = state.tickets[&self.value].auth_token.clone();
                state.record_profile_end(self.game_id, self.profile_id, now, reason);
                // Preserve `auth_token` across GP logout / disconnect / idle timeout
                // and slide its 24-hour inactivity window if still unexpired.
                if matches!(
                    reason,
                    SessionEndReason::Logout
                        | SessionEndReason::PeerClosed
                        | SessionEndReason::IdleTimeout
                ) && let Some(auth_token) = auth_token.as_deref()
                {
                    state.touch_token(auth_token, self.authority.ttl, now);
                }
                let detached_policy = detached.filter(|p| !p.idle_ttl.is_zero() && !state.closed);
                match (reason, detached_policy) {
                    (SessionEndReason::Logout | SessionEndReason::PeerClosed, Some(policy)) => {
                        entry_identity.detach(policy, now);
                        (None, true)
                    }
                    (SessionEndReason::IdleTimeout, Some(policy)) => {
                        if entry_identity.detach_from_last_activity(policy, now) {
                            (None, true)
                        } else {
                            (state.tickets.remove(&self.value), false)
                        }
                    }
                    _ => (state.tickets.remove(&self.value), false),
                }
            } else {
                (None, false)
            }
        };
        drop(removed_ticket);
        is_detached
    }
}

/// An issued, undelivered GP login ticket guard.
///
/// Dropping before [`Self::deliver`] revokes the ticket immediately without
/// recording a session end, detaching, or sliding `auth_token` TTLs. Once
/// `\lc\2` has been written to the client stream, call [`Self::deliver`] to
/// transition into a [`DeliveredTicket`] guard.
#[must_use = "dropping an undelivered LoginTicket revokes it immediately"]
pub struct LoginTicket<'a, A: Account, R: Random> {
    inner: Option<TicketHandle<'a, A, R>>,
}

/// An active, delivered GP login ticket guard.
///
/// Conclude a normal session by consuming this guard with [`Self::finish`] or
/// [`Self::finish_with_policy`]. Dropping a `DeliveredTicket` without calling
/// a finishing transition (for example, on scope revocation, task cancellation,
/// or unwind) fails closed: it immediately revokes the ticket as
/// [`SessionEndReason::Revoked`] (or [`SessionEndReason::Superseded`] if
/// already replaced) without detaching or sliding `auth_token` TTLs.
#[must_use = "dropping a DeliveredTicket without finish revokes it immediately"]
pub struct DeliveredTicket<'a, A: Account, R: Random> {
    inner: Option<TicketHandle<'a, A, R>>,
}

/// A non-owning reference to the exact GP login that issued a ticket.
#[derive(Clone)]
pub struct TicketLiveness(Weak<TicketState>);

impl TicketLiveness {
    pub fn active(&self) -> bool {
        let Some(state) = self.0.upgrade() else {
            return false;
        };
        if state.scope.as_ref().is_some_and(|scope| !scope.is_active()) {
            return false;
        }
        !state.is_expired(Instant::now())
    }

    /// Slide a detached ticket's idle deadline forward on authenticated use and
    /// update activity metrics. Returns `false` if the ticket has been revoked,
    /// closed, or expired.
    pub fn refresh(&self) -> bool {
        let Some(state) = self.0.upgrade() else {
            return false;
        };
        if state.scope.as_ref().is_some_and(|scope| !scope.is_active()) {
            return false;
        }
        state.refresh(Instant::now())
    }

    /// True if both handles refer to the same issued GP login ticket.
    pub fn same_ticket(&self, other: &Self) -> bool {
        Weak::ptr_eq(&self.0, &other.0)
    }
}

impl<'a, A: Account, R: Random> LoginTicket<'a, A, R> {
    fn handle(&self) -> &TicketHandle<'a, A, R> {
        self.inner
            .as_ref()
            .expect("LoginTicket handle present until consumed or dropped")
    }

    pub fn value(&self) -> &str {
        &self.handle().value
    }

    pub fn liveness(&self) -> TicketLiveness {
        TicketLiveness(self.handle().identity.clone())
    }

    /// Snapshot monotonic timing and activity metrics for this ticket.
    pub fn metrics(&self) -> SessionMetrics {
        self.handle().telemetry.metrics()
    }

    /// Consume this undelivered draft once `\lc\2` has been written, record it
    /// in per-profile login history, atomically supersede any prior delivered
    /// ticket(s) for `(game_id, profile_id)`, and return the active
    /// [`DeliveredTicket`] guard.
    pub fn deliver(mut self) -> (DeliveredTicket<'a, A, R>, SupersedeReport) {
        let handle = self
            .inner
            .take()
            .expect("LoginTicket handle present until consumed or dropped");
        let report = handle.deliver_and_supersede();
        (DeliveredTicket { inner: Some(handle) }, report)
    }
}

impl<A: Account, R: Random> Drop for LoginTicket<'_, A, R> {
    fn drop(&mut self) {
        if let Some(handle) = self.inner.take() {
            handle.revoke_undelivered();
        }
    }
}

impl<'a, A: Account, R: Random> DeliveredTicket<'a, A, R> {
    fn handle(&self) -> &TicketHandle<'a, A, R> {
        self.inner
            .as_ref()
            .expect("DeliveredTicket handle present until consumed or dropped")
    }

    pub fn value(&self) -> &str {
        &self.handle().value
    }

    pub fn liveness(&self) -> TicketLiveness {
        TicketLiveness(self.handle().identity.clone())
    }

    /// Signal fired if a newer delivered login for the same `(game_id, profile_id)`
    /// supersedes this ticket.
    pub fn superseded(&self) -> crate::listener::StopSignal {
        self.handle().telemetry.superseded_signal()
    }

    /// True if a newer delivered login has superseded this ticket.
    pub fn is_superseded(&self) -> bool {
        self.handle().telemetry.is_superseded()
    }

    /// Record an inbound post-login GP frame on this ticket's activity metrics.
    pub fn record_gp_activity(&self) {
        self.handle().telemetry.record_gp_activity(Instant::now());
    }

    /// Snapshot monotonic timing and activity metrics for this ticket.
    pub fn metrics(&self) -> SessionMetrics {
        self.handle().telemetry.metrics()
    }

    /// Conclude this session with `reason` and revoke the ticket immediately.
    /// Slides the linked `auth_token` window only for `Logout`, `PeerClosed`,
    /// or `IdleTimeout`.
    pub fn finish(self, reason: SessionEndReason) {
        let _ = self.finish_with_policy(reason, None);
    }

    /// Conclude this session with `reason` and an optional detached post-logout
    /// policy. Returns `true` if the ticket transitioned into a live detached
    /// window, or `false` if it was revoked (or already superseded/closed).
    ///
    /// Detachment is only permitted for `Logout`, `PeerClosed` (anchored to
    /// `now`), and `IdleTimeout` (anchored to `last_activity_at`). Abnormal
    /// endings (`Superseded`, `ProtocolError`, `RateLimited`, `Revoked`) always
    /// revoke immediately without sliding `auth_token` TTLs.
    pub fn finish_with_policy(
        mut self,
        reason: SessionEndReason,
        detached: Option<DetachedPolicy>,
    ) -> bool {
        let handle = self
            .inner
            .take()
            .expect("DeliveredTicket handle present until consumed or dropped");
        handle.conclude(reason, detached)
    }
}

impl<A: Account, R: Random> Drop for DeliveredTicket<'_, A, R> {
    fn drop(&mut self) {
        if let Some(handle) = self.inner.take() {
            let reason = if handle.telemetry.is_superseded() {
                SessionEndReason::Superseded
            } else {
                SessionEndReason::Revoked
            };
            let _ = handle.conclude(reason, None);
        }
    }
}

#[derive(Debug)]
struct Entry<A> {
    record: Arc<TokenRecord<A>>,
    profile_id: u32,
    last_used_at: Instant,
}

impl<A: Account, R: Random> TokenAuthority<A, R> {
    pub fn new(random: R, ttl: Duration) -> Self {
        Self {
            random,
            ttl,
            scope: None,
            state: Mutex::new(State {
                closed: false,
                tokens: HashMap::new(),
                tickets: HashMap::new(),
                profile_history: HashMap::new(),
                last_token_sweep: Instant::now(),
            }),
        }
    }

    /// Bind this authority to a registration generation. Revoking its owner
    /// immediately makes all authority operations closed; retained handles and
    /// ticket guards cannot keep credentials usable. In-memory records are
    /// purged on the next authority access or explicit `close()`.
    ///
    /// State operations share the scope's synchronous admission gate. A paused
    /// issuer cannot insert after revocation. Previously returned records remain
    /// ordinary account snapshots and do not carry admission permission.
    pub fn new_scoped(random: R, ttl: Duration, scope: crate::lifecycle::ScopeHandle) -> Self {
        Self {
            scope: Some(scope),
            ..Self::new(random, ttl)
        }
    }

    /// Snapshot per-profile monotonic login/logout history for `(game_id, profile_id)`,
    /// if a recent delivered login has been recorded.
    pub fn profile_history(&self, game_id: i64, profile_id: u32) -> Option<ProfileHistorySnapshot> {
        let now = Instant::now();
        self.lock()
            .profile_history
            .get(&(game_id, profile_id))
            .copied()
            .filter(|history| history.is_recent(now))
    }

    /// Permanently reject issuance and invalidate every token, ticket and peer
    /// binding. Closure and insertion share one lock, so an issuer paused in
    /// its RNG cannot publish state after this returns. Idempotent, synchronous,
    /// and safe outside a Tokio runtime.
    ///
    /// Previously returned account records are ordinary snapshots, not proof
    /// of continued permission to use a registration's resources.
    pub fn close(&self) {
        let removed = {
            let mut state = self.lock();
            state.closed = true;
            state.profile_history.clear();
            (
                std::mem::take(&mut state.tokens),
                std::mem::take(&mut state.tickets),
            )
        };
        // Account destructors, like RNG and account callbacks, run unlocked.
        drop(removed);
    }

    pub fn is_closed(&self) -> bool {
        self.lock().closed
    }

    /// Called only after GP has checked the login response. The 24-character
    /// opaque value fits the client's 25-byte buffer including its terminator.
    pub fn issue_login_ticket(
        &self,
        record: TokenRecord<A>,
    ) -> Result<LoginTicket<'_, A, R>, TokenError> {
        self.issue_ticket(record, None, None)
    }

    pub fn issue_login_ticket_for_peer(
        &self,
        record: TokenRecord<A>,
        peer: IpAddr,
    ) -> Result<LoginTicket<'_, A, R>, TokenError> {
        self.issue_ticket(record, Some(crate::net::canonical_ip(peer)), None)
    }

    /// Issue a peer-scoped login ticket linked to its `auth_token` so
    /// new-token superseding can revoke superseded tokens automatically while
    /// preserving the active `auth_token` across GP reconnects.
    pub fn issue_login_ticket_for_preauth(
        &self,
        record: TokenRecord<A>,
        peer: IpAddr,
        auth_token: &str,
    ) -> Result<LoginTicket<'_, A, R>, TokenError> {
        self.issue_ticket(
            record,
            Some(crate::net::canonical_ip(peer)),
            Some(auth_token.to_owned()),
        )
    }

    /// Whether this authority currently holds a live GP login ticket (connected
    /// or within its detached idle TTL) bound to `(auth_token, peer)`.
    ///
    /// Read-only with respect to detached idle deadlines: unlike
    /// [`Self::refresh_preauth_ticket`], this does not slide the ticket's idle
    /// window.
    pub fn has_live_preauth_ticket(&self, auth_token: &str, peer: IpAddr) -> bool {
        let peer = crate::net::canonical_ip(peer);
        let now = Instant::now();
        let (expired, live) = {
            let mut state = self.lock();
            if state.closed {
                return false;
            }
            let expired = self.remove_expired_tickets(&mut state, now);
            let live = state.tickets.values().any(|entry| {
                entry.auth_token.as_deref() == Some(auth_token)
                    && entry.peer == Some(peer)
                    && !entry.identity.is_expired(now)
            });
            (expired, live)
        };
        drop(expired);
        live
    }

    /// Slide the detached idle deadline of a live GP login ticket bound to
    /// `(auth_token, peer)` (preferring a delivered ticket over an undelivered
    /// draft) and slide the `auth_token`'s inactivity window. Returns `false`
    /// if no live ticket exists for `(auth_token, peer)`.
    pub fn refresh_preauth_ticket(&self, auth_token: &str, peer: IpAddr) -> bool {
        let peer = crate::net::canonical_ip(peer);
        let now = Instant::now();
        let (expired, refreshed) = {
            let mut state = self.lock();
            if state.closed {
                return false;
            }
            let expired = self.remove_expired_tickets(&mut state, now);
            let mut chosen: Option<&TicketEntry<A>> = None;
            for entry in state.tickets.values() {
                if entry.auth_token.as_deref() == Some(auth_token)
                    && entry.peer == Some(peer)
                    && !entry.identity.is_expired(now)
                {
                    let delivered = entry.identity.is_delivered();
                    if chosen.is_none() || delivered {
                        chosen = Some(entry);
                        if delivered {
                            break;
                        }
                    }
                }
            }
            let refreshed = chosen.is_some_and(|entry| entry.identity.refresh(now));
            if refreshed {
                state.touch_token(auth_token, self.ttl, now);
            }
            (expired, refreshed)
        };
        drop(expired);
        refreshed
    }

    fn issue_ticket(
        &self,
        record: TokenRecord<A>,
        peer: Option<IpAddr>,
        auth_token: Option<String>,
    ) -> Result<LoginTicket<'_, A, R>, TokenError> {
        let game_id = record.game_id;
        let profile_id = record.account.profile_id();
        let record = Arc::new(record);
        loop {
            if self.is_closed() {
                return Err(TokenError::Closed);
            }
            let value = random_hex(&self.random, gamespy_proto::gp::MAX_LOGIN_TICKET_BYTES / 2);
            // Declared before the lock so expired account destructors run unlocked.
            let expired_tickets;
            let expired_tokens;
            let mut state = self.lock();
            if state.closed {
                return Err(TokenError::Closed);
            }
            let now = Instant::now();
            expired_tickets = self.remove_expired_tickets(&mut state, now);
            expired_tokens = self.maybe_sweep_expired_tokens(&mut state, now);
            if state.tickets.contains_key(&value) {
                drop(state);
                drop(expired_tickets);
                drop(expired_tokens);
                continue;
            }
            let identity = Arc::new(TicketState::new(self.scope.clone()));
            let telemetry = identity.telemetry.clone();
            let liveness = Arc::downgrade(&identity);
            state.tickets.insert(
                value.clone(),
                TicketEntry {
                    record,
                    profile_id,
                    peer,
                    auth_token,
                    identity,
                },
            );
            drop(state);
            drop(expired_tickets);
            drop(expired_tokens);
            return Ok(LoginTicket {
                inner: Some(TicketHandle {
                    authority: self,
                    value,
                    game_id,
                    profile_id,
                    identity: liveness,
                    telemetry,
                }),
            });
        }
    }

    /// Routing/account sanity for Competition, whose SOAP carries a claimed
    /// profile rather than the GP token. This is NOT platform authentication:
    /// accounts and report contents retain ClaimedUnverified assurance.
    pub fn active_profile_on_peer(&self, profile_id: u32, game_id: i64, peer: IpAddr) -> Option<A> {
        let (expired, records): (Vec<_>, Vec<_>) = {
            let mut state = self.lock();
            let expired = self.remove_expired_tickets(&mut state, Instant::now());
            let records = state
                .tickets
                .values()
                .filter(|entry| {
                    entry.record.game_id == game_id
                        && entry.peer == Some(peer)
                        && entry.profile_id == profile_id
                })
                .map(|entry| entry.record.clone())
                .collect();
            (expired, records)
        };
        drop(expired);
        records
            .into_iter()
            .find(|record| record.account.profile_id() == profile_id)
            .map(|record| record.account.clone())
    }

    pub fn resolve_login_ticket(
        &self,
        ticket: &str,
        game_id: i64,
    ) -> Result<TokenRecord<A>, TokenError> {
        self.resolve_ticket(ticket, game_id, None)
    }

    pub fn resolve_login_ticket_on_peer(
        &self,
        ticket: &str,
        game_id: i64,
        peer: IpAddr,
    ) -> Result<TokenRecord<A>, TokenError> {
        self.resolve_ticket(ticket, game_id, Some(peer))
    }

    fn resolve_ticket(
        &self,
        ticket: &str,
        game_id: i64,
        peer: Option<IpAddr>,
    ) -> Result<TokenRecord<A>, TokenError> {
        let record = {
            let mut state = self.lock();
            if state.closed {
                return Err(TokenError::Closed);
            }
            let now = Instant::now();
            let entry = state.tickets.get(ticket).ok_or(TokenError::Unknown)?;
            if entry.identity.is_expired(now) {
                let expired = state.tickets.remove(ticket);
                drop(state);
                drop(expired);
                return Err(TokenError::Expired);
            }
            if entry.record.game_id != game_id {
                return Err(TokenError::WrongTitle);
            }
            if peer.is_some() && entry.peer != peer {
                return Err(TokenError::Unknown);
            }
            if !entry.identity.refresh(now) {
                let expired = state.tickets.remove(ticket);
                drop(state);
                drop(expired);
                return Err(TokenError::Expired);
            }
            entry.record.clone()
        };
        Ok((*record).clone())
    }

    pub fn active_accounts(&self, game_id: i64) -> Vec<A> {
        let (expired, records): (Vec<_>, Vec<_>) = {
            let mut state = self.lock();
            let expired = self.remove_expired_tickets(&mut state, Instant::now());
            let mut by_profile: HashMap<u32, (bool, Arc<TokenRecord<A>>)> = HashMap::new();
            for entry in state
                .tickets
                .values()
                .filter(|entry| entry.record.game_id == game_id)
            {
                let delivered = entry.identity.is_delivered();
                match by_profile.get_mut(&entry.profile_id) {
                    Some((existing_delivered, existing_record)) => {
                        if delivered && !*existing_delivered {
                            *existing_delivered = true;
                            *existing_record = entry.record.clone();
                        }
                    }
                    None => {
                        by_profile.insert(entry.profile_id, (delivered, entry.record.clone()));
                    }
                }
            }
            let records = by_profile.into_values().map(|(_, record)| record).collect();
            (expired, records)
        };
        drop(expired);
        records
            .into_iter()
            .map(|record| record.account.clone())
            .collect()
    }

    pub fn live_tickets(&self) -> usize {
        let (expired, count) = {
            let mut state = self.lock();
            let expired = self.remove_expired_tickets(&mut state, Instant::now());
            (expired, state.tickets.len())
        };
        drop(expired);
        count
    }

    fn remove_expired_tickets(&self, state: &mut State<A>, now: Instant) -> Vec<TicketEntry<A>> {
        state
            .tickets
            .extract_if(|_, entry| entry.identity.is_expired(now))
            .map(|(_, entry)| entry)
            .collect()
    }

    pub fn live_tokens(&self) -> usize {
        let now = Instant::now();
        let (expired, count) = {
            let mut state = self.lock();
            state.last_token_sweep = now;
            let expired = self.remove_expired(&mut state, now);
            (expired, state.tokens.len())
        };
        drop(expired);
        count
    }

    /// Issue a pair for an account, bound to the requesting title.
    pub fn issue(
        &self,
        account: A,
        game_id: i64,
        namespace_id: i64,
    ) -> Result<IssuedToken, TokenError> {
        let profile_id = account.profile_id();
        loop {
            if self.is_closed() {
                return Err(TokenError::Closed);
            }
            let auth_token = random_hex(&self.random, TOKEN_BYTES);
            let partner_challenge = random_hex(&self.random, CHALLENGE_BYTES);
            // Declared before the lock so account destructors run unlocked on
            // every exit path, including a collision or closure refusal.
            let expired;
            let mut state = self.lock();
            if state.closed {
                return Err(TokenError::Closed);
            }
            let now = Instant::now();
            expired = self.maybe_sweep_expired_tokens(&mut state, now);
            if state.tokens.contains_key(&auth_token) {
                continue;
            }
            state.tokens.insert(
                auth_token.clone(),
                Entry {
                    record: Arc::new(TokenRecord {
                        partner_challenge: partner_challenge.clone(),
                        account,
                        game_id,
                        namespace_id,
                    }),
                    profile_id,
                    last_used_at: now,
                },
            );
            drop(state);
            drop(expired);
            return Ok(IssuedToken {
                auth_token,
                partner_challenge,
            });
        }
    }

    /// Slide an active auth token's inactivity window without resolving it.
    pub fn touch_token(&self, auth_token: &str) {
        let mut state = self.lock();
        if !state.closed {
            state.touch_token(auth_token, self.ttl, Instant::now());
        }
    }

    /// Revoke a previously issued authentication token immediately.
    pub fn revoke(&self, auth_token: &str) {
        let removed = {
            let mut state = self.lock();
            state.tokens.remove(auth_token)
        };
        drop(removed);
    }

    /// Resolve a token for a title, sliding its inactivity deadline on a valid
    /// hit and passively sweeping expired tokens at most once per sweep interval.
    pub fn resolve(&self, auth_token: &str, game_id: i64) -> Result<TokenRecord<A>, TokenError> {
        let now = Instant::now();
        let (expired, result) = {
            let mut state = self.lock();
            if state.closed {
                return Err(TokenError::Closed);
            }
            let mut expired = Vec::new();
            let result = match state.tokens.get_mut(auth_token) {
                None => Err(TokenError::Unknown),
                Some(entry) if now.saturating_duration_since(entry.last_used_at) >= self.ttl => {
                    if let Some(removed) = state.tokens.remove(auth_token) {
                        expired.push(removed);
                    }
                    Err(TokenError::Expired)
                }
                Some(entry) if entry.record.game_id != game_id => Err(TokenError::WrongTitle),
                Some(entry) => {
                    entry.last_used_at = entry.last_used_at.max(now);
                    Ok(entry.record.clone())
                }
            };
            expired.extend(self.maybe_sweep_expired_tokens(&mut state, now));
            (expired, result)
        };
        drop(expired);
        result.map(|record| (*record).clone())
    }

    fn maybe_sweep_expired_tokens(&self, state: &mut State<A>, now: Instant) -> Vec<Entry<A>> {
        let interval = TOKEN_SWEEP_INTERVAL.min(self.ttl);
        if now.saturating_duration_since(state.last_token_sweep) < interval {
            return Vec::new();
        }
        state.last_token_sweep = now;
        self.remove_expired(state, now)
    }

    fn remove_expired(&self, state: &mut State<A>, now: Instant) -> Vec<Entry<A>> {
        state
            .tokens
            .extract_if(|_, entry| now.saturating_duration_since(entry.last_used_at) >= self.ttl)
            .map(|(_, entry)| entry)
            .collect()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State<A>> {
        let mut state = lock_unpoisoned(&self.state);
        if self.scope.as_ref().is_some_and(|scope| !scope.is_active()) {
            state.closed = true;
            state.profile_history.clear();
            let removed = (
                std::mem::take(&mut state.tokens),
                std::mem::take(&mut state.tickets),
            );
            drop(state);
            drop(removed);
            return lock_unpoisoned(&self.state);
        }
        state
    }
}

/// Lowercase hex from the caller's CSPRNG. A token that is predictable would
/// let one console redeem another's login, so this must not fall back to a
/// weaker source: an RNG failure panics rather than issuing a guessable value.
fn random_hex(random: &impl Random, bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    random.fill(&mut buffer);
    crate::observe::hex(&buffer)
}

pub trait ProfileAccount: Account {
    fn user_id(&self) -> u32;
    fn nick(&self) -> &str;
}
impl<A: Account + ProfileAccount> crate::gp::Record for TokenRecord<A> {
    fn partner_challenge(&self) -> &str {
        &self.partner_challenge
    }
    fn user_id(&self) -> u32 {
        self.account.user_id()
    }
    fn profile_id(&self) -> u32 {
        self.account.profile_id()
    }
    fn nick(&self) -> &str {
        self.account.nick()
    }
}
impl<'a, A: Account, R: Random> crate::gp::Ticket for LoginTicket<'a, A, R> {
    type Active = DeliveredTicket<'a, A, R>;

    fn value(&self) -> &str {
        self.value()
    }

    fn deliver(self) -> Self::Active {
        self.deliver().0
    }
}

impl<A: Account, R: Random> crate::gp::ActiveTicket for DeliveredTicket<'_, A, R> {
    fn superseded(&self) -> Option<crate::listener::StopSignal> {
        Some(self.superseded())
    }

    fn record_activity(&self) {
        self.record_gp_activity();
    }

    fn finish(self, reason: SessionEndReason) {
        self.finish(reason);
    }
}

#[cfg(test)]
mod tests;
