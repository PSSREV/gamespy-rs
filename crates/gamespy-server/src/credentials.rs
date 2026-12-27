//! Registration-scoped RemoteAuth issuance state; never a platform-ticket verifier.

use crate::{
    api::{Account, CredentialPrincipal, RefusalCode},
    state::{Player, Random, TitleConfig},
};
use gamespy_proto::authservice::AuthDialect;
use gamespy_runtime::{
    auth::{
        self,
        authority::{self, CredentialBinding, CredentialId, Verifier},
    },
    session::{AUTH_TOKEN_TTL, TokenAuthority},
};
use rootcause::prelude::*;
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const PRUNE_INTERVAL: Duration = Duration::from_secs(10);

// The certificate wire format includes an absolute timestamp. Use the maximum
// signed 32-bit UTC timestamp for legacy clients that parse it as an integer.
// The live GP ticket governs server-side acceptance.
const CERTIFICATE_WIRE_EXPIRY: u32 = i32::MAX.cast_unsigned();
const MAX_REMOTE_AUTH_GAMES: usize = 256;
const SERVER_DATA_BYTES: usize = 128;

/// Explicit operator issuer metadata. Absence disables RemoteAuth issuance.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteAuthPolicy {
    pub game_ids: Vec<u32>,
    pub length: u32,
    pub version: u32,
    #[serde(default, rename = "lifetime_seconds")]
    pub(crate) _legacy_lifetime_seconds: Option<u32>,
    /// Opaque signed 128 bytes; no title-specific meaning is inferred.
    pub server_data_hex: String,
}

#[derive(Clone, Debug)]
pub(crate) struct ParsedRemoteAuthPolicy {
    pub game_ids: HashSet<u32>,
    pub length: u32,
    pub version: u32,
    pub server_data: [u8; SERVER_DATA_BYTES],
}

impl RemoteAuthPolicy {
    pub fn validate(&self) -> rootcause::Result<()> {
        self.parse().map(|_| ())
    }

    pub(crate) fn parse(&self) -> rootcause::Result<ParsedRemoteAuthPolicy> {
        const INVALID: &str = "invalid remote_auth issuer policy";
        if self.game_ids.is_empty() || self.game_ids.len() > MAX_REMOTE_AUTH_GAMES {
            bail!("{INVALID}");
        }
        let mut game_ids = HashSet::with_capacity(self.game_ids.len());
        for &game_id in &self.game_ids {
            if game_id == 0 || !game_ids.insert(game_id) {
                bail!("{INVALID}");
            }
        }
        let server_data: [u8; SERVER_DATA_BYTES] = decode_hex(&self.server_data_hex)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| report!("{INVALID}"))?;
        Ok(ParsedRemoteAuthPolicy {
            game_ids,
            length: self.length,
            version: self.version,
            server_data,
        })
    }
}

struct Preauth {
    peer: IpAddr,
    dialect: AuthDialect,
    expires: Instant,
    remote_started: bool,
}

struct Retained {
    binding: CredentialBinding,
    account: Account,
    peer: IpAddr,
    token: String,
    pending_expires: Instant,
}

struct State {
    closed: bool,
    last_prune: Instant,
    last_retained_prune: Instant,
    pending: HashMap<String, Preauth>,
    retained: HashMap<CredentialId, Retained>,
    by_token: HashMap<String, Vec<CredentialId>>,
}

impl State {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            closed: false,
            last_prune: now,
            last_retained_prune: now,
            pending: HashMap::new(),
            retained: HashMap::new(),
            by_token: HashMap::new(),
        }
    }

    fn maybe_prune_pending(&mut self, now: Instant) -> bool {
        if now.saturating_duration_since(self.last_prune) < PRUNE_INTERVAL {
            return false;
        }
        self.last_prune = now;
        self.pending.retain(|_, preauth| preauth.expires > now);
        true
    }

    fn collect_stale_for_prune(&mut self, now: Instant) -> Vec<(CredentialId, String, IpAddr)> {
        self.maybe_prune_pending(now);
        if now.saturating_duration_since(self.last_retained_prune) < PRUNE_INTERVAL {
            return Vec::new();
        }
        self.last_retained_prune = now;
        self.retained
            .iter()
            .filter(|(_, credential)| credential.pending_expires <= now)
            .map(|(id, credential)| (*id, credential.token.clone(), credential.peer))
            .collect()
    }

    fn remove_retained_if_expired(&mut self, id: &CredentialId, now: Instant) {
        if self
            .retained
            .get(id)
            .is_some_and(|retained| retained.pending_expires <= now)
        {
            self.remove_retained_entry(id);
        }
    }

    fn remove_retained_entry(&mut self, id: &CredentialId) {
        if let Some(removed) = self.retained.remove(id)
            && let Some(ids) = self.by_token.get_mut(&removed.token)
        {
            ids.retain(|held| held != id);
            if ids.is_empty() {
                self.by_token.remove(&removed.token);
            }
        }
    }
}

pub(crate) struct Prepared {
    pub login: authority::Login,
    pub account: Account,
    pub peer: IpAddr,
    pub token: String,
}

pub(crate) struct Credentials {
    verifier: Verifier,
    policy: ParsedRemoteAuthPolicy,
    registration: [u8; 16],
    state: Mutex<State>,
}

impl Credentials {
    pub fn new(verifier: Verifier, policy: ParsedRemoteAuthPolicy) -> Result<Self, RefusalCode> {
        let mut registration = [0; 16];
        getrandom::fill(&mut registration).map_err(|_| RefusalCode::Capacity)?;
        Ok(Self {
            verifier,
            policy,
            registration,
            state: Mutex::new(State::new()),
        })
    }

    pub fn close(&self) {
        let mut state = self.state.lock().unwrap();
        state.closed = true;
        state.pending.clear();
        state.retained.clear();
        state.by_token.clear();
    }

    /// Passively sweep expired pending and retained credentials (throttled to
    /// `PRUNE_INTERVAL`) so non-Competition `[remote_auth]` titles do not retain
    /// expired entries indefinitely.
    pub(crate) fn prune(&self, tokens: &TokenAuthority<Player, Random>) {
        self.prune_if_due(Instant::now(), tokens);
    }

    fn prune_if_due(&self, now: Instant, tokens: &TokenAuthority<Player, Random>) {
        let stale = self.state.lock().unwrap().collect_stale_for_prune(now);
        if stale.is_empty() {
            return;
        }
        let dead: Vec<CredentialId> = stale
            .into_iter()
            .filter(|(_, token, peer)| !tokens.has_live_preauth_ticket(token, *peer))
            .map(|(id, _, _)| id)
            .collect();
        if dead.is_empty() {
            return;
        }
        let mut state = self.state.lock().unwrap();
        for id in dead {
            state.remove_retained_if_expired(&id, now);
        }
    }

    fn resolve_live_retained<T>(
        &self,
        id: &CredentialId,
        now: Instant,
        tokens: &TokenAuthority<Player, Random>,
        extract: impl FnOnce(&Retained) -> T,
    ) -> Result<(String, IpAddr, T), RefusalCode> {
        self.prune_if_due(now, tokens);
        let (token, peer, pending_expires, extracted) = {
            let state = self.state.lock().unwrap();
            if state.closed {
                return Err(RefusalCode::InvalidState);
            }
            let retained = state.retained.get(id).ok_or(RefusalCode::NotFound)?;
            (
                retained.token.clone(),
                retained.peer,
                retained.pending_expires,
                extract(retained),
            )
        };
        if tokens.has_live_preauth_ticket(&token, peer) {
            return Ok((token, peer, extracted));
        }
        if pending_expires <= now {
            self.state
                .lock()
                .unwrap()
                .remove_retained_if_expired(id, now);
            return Err(RefusalCode::NotFound);
        }
        Err(RefusalCode::Rejected)
    }

    pub fn remember(
        &self,
        token: &str,
        peer: IpAddr,
        dialect: AuthDialect,
    ) -> Result<(), auth::Refusal> {
        let peer = crate::state::canonical_ip(peer);
        let mut state = self.state.lock().unwrap();
        let now = Instant::now();
        state.maybe_prune_pending(now);
        if state.closed
            || state
                .pending
                .get(token)
                .is_some_and(|preauth| preauth.expires > now)
        {
            return Err(auth::Refusal::Persistence);
        }
        state.pending.insert(
            token.to_owned(),
            Preauth {
                peer,
                dialect,
                expires: now + AUTH_TOKEN_TTL,
                remote_started: false,
            },
        );
        Ok(())
    }

    /// Slide the 24-hour inactivity expiry of any pending or retained entries
    /// associated with `token`.
    pub fn touch_token(&self, token: &str) {
        let mut guard = self.state.lock().unwrap();
        let state = &mut *guard;
        let now = Instant::now();
        state.maybe_prune_pending(now);
        if state.closed {
            return;
        }
        let extended = now + AUTH_TOKEN_TTL;
        if let Some(preauth) = state.pending.get_mut(token)
            && preauth.expires > now
        {
            preauth.expires = preauth.expires.max(extended);
        }
        if let Some(ids) = state.by_token.get(token) {
            for id in ids {
                if let Some(credential) = state.retained.get_mut(id) {
                    credential.pending_expires = credential.pending_expires.max(extended);
                }
            }
        }
    }

    /// Immediately purge all pending and retained credentials bound to `token`
    /// (for example, when superseded by a login using a different `auth_token`).
    pub fn revoke_token(&self, token: &str) {
        let mut state = self.state.lock().unwrap();
        state.pending.remove(token);
        if let Some(ids) = state.by_token.remove(token) {
            for id in ids {
                state.retained.remove(&id);
            }
        }
    }

    pub fn owns(&self, token: &str, peer: IpAddr) -> bool {
        let peer = crate::state::canonical_ip(peer);
        let state = self.state.lock().unwrap();
        !state.closed
            && state.pending.get(token).is_some_and(|pending| {
                pending.peer == peer && !pending.remote_started && pending.expires > Instant::now()
            })
    }

    pub fn active(&self, id: [u8; 32], tokens: &TokenAuthority<Player, Random>) -> bool {
        self.resolve_live_retained(&CredentialId(id), Instant::now(), tokens, |_| ())
            .is_ok()
    }

    #[cfg(test)]
    pub(crate) fn retained_len(&self) -> usize {
        self.state.lock().unwrap().retained.len()
    }

    /// Validate and consume the one-use pending RemoteAuth marker for `token`
    /// from `peer` using the same [`AuthDialect`] that issued it, returning the
    /// canonicalized peer IP.
    pub(crate) fn claim_pending(
        &self,
        token: &str,
        peer: IpAddr,
        dialect: AuthDialect,
    ) -> Result<IpAddr, auth::Refusal> {
        let peer = crate::state::canonical_ip(peer);
        let mut state = self.state.lock().unwrap();
        let now = Instant::now();
        state.maybe_prune_pending(now);
        if state.closed {
            return Err(auth::Refusal::Authentication);
        }
        let pending = state
            .pending
            .get_mut(token)
            .ok_or(auth::Refusal::Authentication)?;
        if pending.peer != peer
            || pending.dialect != dialect
            || pending.remote_started
            || pending.expires <= now
        {
            return Err(auth::Refusal::Authentication);
        }
        pending.expires = pending.expires.max(now + AUTH_TOKEN_TTL);
        pending.remote_started = true;
        Ok(peer)
    }

    /// Generate a fresh per-login RSA peer key and build an issuance request
    /// for a pending token already claimed via [`Self::claim_pending`].
    pub(crate) fn prepare_claimed(
        &self,
        config: &TitleConfig,
        token: &str,
        account: Account,
        peer: IpAddr,
    ) -> Result<Prepared, auth::Refusal> {
        let mut rng = getrandom::SysRng;
        let peer_key =
            authority::PeerKey::generate(&mut rng).map_err(|_| auth::Refusal::Persistence)?;
        let (game_id, partner_code, namespace_id) =
            config.remote_auth_ids().ok_or(auth::Refusal::Policy)?;
        let login = authority::Login {
            game_id,
            identity: authority::Identity {
                partner_code,
                namespace_id,
                user_id: account.user_id,
                profile_id: account.profile_id,
                profile_nick: account.nick.clone(),
                unique_nick: account.nick.clone(),
                cdkey_hash: String::new(),
            },
            policy: authority::CertificatePolicy {
                length: self.policy.length,
                version: self.policy.version,
                expire_time: CERTIFICATE_WIRE_EXPIRY,
                server_data: self.policy.server_data,
            },
            peer_key,
        };
        Ok(Prepared {
            login,
            account,
            peer,
            token: token.to_owned(),
        })
    }

    #[cfg(test)]
    pub fn prepare(
        &self,
        config: &TitleConfig,
        token: &str,
        account: Account,
        peer: IpAddr,
    ) -> Result<Prepared, auth::Refusal> {
        let peer = self.claim_pending(token, peer, AuthDialect::Standard)?;
        self.prepare_claimed(config, token, account, peer)
    }

    pub fn retain(
        &self,
        binding: &CredentialBinding,
        account: Account,
        peer: IpAddr,
        token: String,
        config: &TitleConfig,
    ) -> Result<(), auth::Refusal> {
        let peer = crate::state::canonical_ip(peer);
        let mut state = self.state.lock().unwrap();
        let now = Instant::now();
        state.maybe_prune_pending(now);
        if state.closed
            || i64::from(binding.game_id()) != config.game_id
            || unix_timestamp_secs().is_none_or(|unix_now| unix_now >= CERTIFICATE_WIRE_EXPIRY)
        {
            return Err(auth::Refusal::Persistence);
        }
        let Some(preauth) = state
            .pending
            .get_mut(&token)
            .filter(|login| login.peer == peer && login.remote_started && login.expires > now)
        else {
            return Err(auth::Refusal::Persistence);
        };
        preauth.expires = preauth.expires.max(now + AUTH_TOKEN_TTL);
        let pending_expires = preauth.expires;
        let id = binding.id();
        state.by_token.entry(token.clone()).or_default().push(id);
        state.retained.insert(
            id,
            Retained {
                binding: binding.clone(),
                account,
                peer,
                token,
                pending_expires,
            },
        );
        Ok(())
    }

    pub fn verify(
        &self,
        config: &TitleConfig,
        body: &[u8],
        content_type: Option<&str>,
        peer: SocketAddr,
        tokens: &TokenAuthority<Player, Random>,
    ) -> Result<CredentialPrincipal, RefusalCode> {
        let rejected = RefusalCode::Rejected;
        if body.len() > config.max_request_bytes {
            return Err(rejected);
        }
        let (request, xml) =
            gamespy_proto::competition::parse_request_with_envelope(content_type, body)
                .map_err(|_| rejected)?;
        if request.game_id != Some(config.game_id) {
            return Err(rejected);
        }
        let cert = gamespy_proto::authservice::parse_certificate(xml).map_err(|_| rejected)?;
        let checked = self.verifier.verify(&cert).map_err(|_| rejected)?;

        let now = Instant::now();
        let unix_now = unix_timestamp_secs().ok_or(rejected)?;
        let id = checked.id();
        let (token, retained_peer, (binding, account)) =
            self.resolve_live_retained(&id, now, tokens, |retained| {
                (retained.binding.clone(), retained.account.clone())
            })?;
        if retained_peer != crate::state::canonical_ip(peer.ip())
            || cert.profile_id != account.profile_id
            || cert.user_id != account.user_id
            || cert.profile_nick != account.nick
            || cert.unique_nick != account.nick
            || cert.expire_time != CERTIFICATE_WIRE_EXPIRY
            || request.certificate_xml.is_none()
        {
            return Err(rejected);
        }
        let proof = request.proof.as_ref().ok_or(rejected)?;
        let (game_id, partner_code, namespace_id) = config.remote_auth_ids().ok_or(rejected)?;
        let context = authority::VerificationContext {
            game_id,
            partner_code,
            namespace_id,
            now: unix_now,
        };
        let verified = self
            .verifier
            .authenticate_verified(checked, proof, &binding, context)
            .map_err(|_| rejected)?;
        // Slide the detached GP session's idle deadline and auth_token inactivity
        // window atomically in TokenAuthority only after full certificate +
        // peer-proof verification.
        if !tokens.refresh_preauth_ticket(&token, retained_peer) {
            return Err(rejected);
        }
        {
            let mut state = self.state.lock().unwrap();
            if state.closed {
                return Err(RefusalCode::InvalidState);
            }
            let Some(retained) = state.retained.get_mut(&id) else {
                return Err(rejected);
            };
            let extended = now + AUTH_TOKEN_TTL;
            retained.pending_expires = retained.pending_expires.max(extended);
            if let Some(preauth) = state.pending.get_mut(&token) {
                preauth.expires = preauth.expires.max(extended);
            }
        }

        let mut key = b"gamespy-peer-key-v1\0".to_vec();
        for hex in [&cert.peer_key_modulus, &cert.peer_key_exponent] {
            let bytes = decode_hex(hex).ok_or(rejected)?;
            let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
            let minimal = &bytes[start..];
            let len = u32::try_from(minimal.len()).map_err(|_| rejected)?;
            key.extend_from_slice(&len.to_be_bytes());
            key.extend_from_slice(minimal);
        }
        Ok(CredentialPrincipal {
            account: Some(account),
            game_id: config.game_id,
            partner_code: config.partner_code,
            namespace_id: config.namespace_id,
            expires_unix_seconds: u64::from(cert.expire_time),
            credential_id: verified.id().0.to_vec(),
            issuer_fingerprint: verified.issuer_fingerprint().to_vec(),
            peer_key_fingerprint: ring::digest::digest(&ring::digest::SHA256, &key)
                .as_ref()
                .to_vec(),
            registration_id: self.registration.to_vec(),
        })
    }
}

fn unix_timestamp_secs() -> Option<u32> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_secs()
        .try_into()
        .ok()
}

pub(crate) fn decode_hex(text: &str) -> Option<Vec<u8>> {
    let (pairs, remainder) = text.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    let nibble = |byte: u8| (byte as char).to_digit(16).map(|value| value as u8);
    pairs
        .iter()
        .map(|&[hi, lo]| Some((nibble(hi)? << 4) | nibble(lo)?))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{Assurance, Capability, Registration};
    use gamespy_runtime::session::{
        DeliveredTicket, DetachedPolicy, SessionEndReason, TokenAuthority, TokenRecord,
    };

    const PEER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

    fn policy() -> RemoteAuthPolicy {
        RemoteAuthPolicy {
            game_ids: vec![1],
            length: 0,
            version: 0,
            _legacy_lifetime_seconds: None,
            server_data_hex: "00".repeat(SERVER_DATA_BYTES),
        }
    }

    fn account(profile_id: u32) -> Account {
        Account {
            subject: "synthetic".into(),
            user_id: 1,
            profile_id,
            nick: "Synthetic".into(),
            assurance: Assurance::ClaimedUnverified as i32,
        }
    }

    fn record(account: Account) -> TokenRecord<crate::state::Player> {
        TokenRecord {
            partner_challenge: String::new(),
            account: crate::state::Player(account),
            game_id: 1,
            namespace_id: 0,
        }
    }

    struct Fixture {
        authority: authority::Authority,
        credentials: Credentials,
        config: TitleConfig,
        tokens: TokenAuthority<crate::state::Player, crate::state::Random>,
    }

    impl Fixture {
        fn new(detached_ttl_seconds: u64) -> Self {
            let authority = authority::Authority::from_pem(crate::test_authority_pem()).unwrap();
            let parsed = policy().parse().unwrap();
            let credentials = Credentials::new(authority.verifier().clone(), parsed).unwrap();
            let config = TitleConfig::try_from(Registration {
                title_id: "alpha".into(),
                game_name: "alpha".into(),
                game_id: 1,
                product_id: 1,
                secret_key: "secret".into(),
                query_port: 7777,
                max_tokens: 1,
                max_request_bytes: 4096,
                token_ttl_seconds: 30,
                capabilities: vec![Capability::Login as i32, Capability::Profile as i32],
                detached_session_ttl_seconds: detached_ttl_seconds,
                ..Registration::default()
            })
            .unwrap();
            let tokens = TokenAuthority::new(crate::state::Random, AUTH_TOKEN_TTL);
            Self {
                authority,
                credentials,
                config,
                tokens,
            }
        }

        fn issue_retained(&self, token: &str, acct: &Account) -> ([u8; 32], CredentialBinding) {
            let prepared = self
                .credentials
                .prepare(&self.config, token, acct.clone(), PEER)
                .unwrap();
            let issued = self.authority.issue(prepared.login).unwrap();
            let binding = issued.binding().clone();
            let id = binding.id().0;
            self.credentials
                .retain(&binding, acct.clone(), PEER, prepared.token, &self.config)
                .unwrap();
            (id, binding)
        }

        fn deliver_gp(
            &self,
            token: &str,
            rec: TokenRecord<crate::state::Player>,
        ) -> (
            DeliveredTicket<'_, crate::state::Player, crate::state::Random>,
            usize,
        ) {
            let (ticket, report) = self
                .tokens
                .issue_login_ticket_for_preauth(rec, PEER, token)
                .unwrap()
                .deliver();
            self.credentials.touch_token(token);
            (ticket, report.superseded_count)
        }
    }

    #[test]
    fn explicit_policy_rejects_ambiguous_or_unbounded_inputs() {
        assert!(policy().validate().is_ok());
        let mutations: [fn(&mut RemoteAuthPolicy); 5] = [
            |p| p.game_ids.clear(),
            |p| p.game_ids.push(1),
            |p| p.game_ids.push(0),
            |p| {
                assert!(p.server_data_hex.pop().is_some());
            },
            |p| p.server_data_hex = "zz".repeat(SERVER_DATA_BYTES),
        ];
        for mutate in mutations {
            let mut candidate = policy();
            mutate(&mut candidate);
            assert!(candidate.validate().is_err());
        }
    }

    #[test]
    fn unbounded_pending_issuance_revoke_and_teardown_cannot_retain_late_credentials() {
        let fx = Fixture::new(0);
        let other =
            Credentials::new(fx.authority.verifier().clone(), policy().parse().unwrap()).unwrap();
        assert_ne!(fx.credentials.registration, other.registration);
        fx.credentials
            .remember("first", PEER, AuthDialect::Standard)
            .unwrap();
        // Legacy max_tokens is ignored: remembering additional tokens succeeds unboundedly.
        fx.credentials
            .remember("second", PEER, AuthDialect::Standard)
            .unwrap();
        assert!(!fx.credentials.owns("first", "127.0.0.2".parse().unwrap()));
        fx.credentials
            .state
            .lock()
            .unwrap()
            .pending
            .get_mut("first")
            .unwrap()
            .expires = Instant::now();
        assert!(!fx.credentials.owns("first", PEER));
        let acct = account(2);
        let p = fx
            .credentials
            .prepare(&fx.config, "second", acct.clone(), PEER)
            .unwrap();
        assert!(!fx.credentials.owns("second", PEER));
        assert!(
            fx.credentials
                .prepare(&fx.config, "second", acct.clone(), PEER)
                .is_err()
        );
        let issued = fx.authority.issue(p.login).unwrap();
        assert!(
            fx.credentials
                .retain(
                    issued.binding(),
                    acct.clone(),
                    PEER,
                    "unknown".into(),
                    &fx.config
                )
                .is_err()
        );
        let id = issued.binding().id().0;
        fx.credentials
            .retain(
                issued.binding(),
                acct.clone(),
                PEER,
                p.token.clone(),
                &fx.config,
            )
            .unwrap();
        assert!(!fx.credentials.active(id, &fx.tokens));
        let ticket = fx
            .tokens
            .issue_login_ticket_for_preauth(record(acct.clone()), PEER, "second")
            .unwrap();
        fx.credentials
            .state
            .lock()
            .unwrap()
            .pending
            .get_mut("second")
            .unwrap()
            .expires = Instant::now();
        assert!(fx.credentials.active(id, &fx.tokens));
        drop(ticket);
        assert!(!fx.credentials.active(id, &fx.tokens));
        fx.credentials.close();
        assert!(
            fx.credentials
                .retain(issued.binding(), acct, PEER, p.token, &fx.config)
                .is_err()
        );
        assert!(
            fx.credentials
                .remember("third", PEER, AuthDialect::Standard)
                .is_err()
        );
        assert!(fx.credentials.state.lock().unwrap().retained.is_empty());
    }

    #[test]
    fn detached_gp_ticket_keeps_credential_active_until_ttl_expiry_and_retains_for_reconnect() {
        let fx = Fixture::new(60);
        let acct = account(2);
        let rec = record(acct.clone());
        fx.credentials
            .remember("tok", PEER, AuthDialect::Standard)
            .unwrap();
        let (id, _) = fx.issue_retained("tok", &acct);
        let (ticket, _) = fx
            .tokens
            .issue_login_ticket_for_preauth(rec.clone(), PEER, "tok")
            .unwrap()
            .deliver();
        assert!(ticket.finish_with_policy(
            SessionEndReason::Logout,
            DetachedPolicy::with_max_lifetime(
                std::time::Duration::from_millis(40),
                std::time::Duration::from_millis(40),
            ),
        ));

        // Immediately after GP disconnect, the detached credential remains active.
        assert!(fx.credentials.active(id, &fx.tokens));
        // Once the detached TTL elapses, Credentials::active fails closed while retaining
        // the credential within the 24-hour sliding window for same-token GP reconnect.
        std::thread::sleep(std::time::Duration::from_millis(65));
        assert!(!fx.credentials.active(id, &fx.tokens));
        assert_eq!(fx.credentials.state.lock().unwrap().retained.len(), 1);

        // Reconnecting GP with the same token re-activates the remembered credential.
        let (reconnect, _) = fx
            .tokens
            .issue_login_ticket_for_preauth(rec, PEER, "tok")
            .unwrap()
            .deliver();
        assert!(fx.credentials.active(id, &fx.tokens));
        drop(reconnect);
        assert!(!fx.credentials.active(id, &fx.tokens));

        // Once pending_expires elapses, passive prune removes the retained credential.
        fx.credentials
            .state
            .lock()
            .unwrap()
            .retained
            .get_mut(&CredentialId(id))
            .unwrap()
            .pending_expires = Instant::now();
        assert!(!fx.credentials.active(id, &fx.tokens));
        assert!(fx.credentials.state.lock().unwrap().retained.is_empty());
    }

    #[test]
    fn same_token_gp_reconnect_reactivates_after_logout_and_revoke_token_purges() {
        let fx = Fixture::new(0);
        let acct = account(2);
        let rec = record(acct.clone());
        fx.credentials
            .remember("tok", PEER, AuthDialect::Standard)
            .unwrap();
        let (id, _) = fx.issue_retained("tok", &acct);

        let (t1, _) = fx.deliver_gp("tok", rec.clone());
        assert!(fx.credentials.active(id, &fx.tokens));

        // A failed reconnect draft dropped before delivery keeps t1 active.
        let failed = fx
            .tokens
            .issue_login_ticket_for_preauth(rec.clone(), PEER, "tok")
            .unwrap();
        drop(failed);
        assert!(fx.credentials.active(id, &fx.tokens));

        // Delivered reconnect supersedes t1 atomically in TokenAuthority: zero revocation gap.
        let (t2, superseded) = fx.deliver_gp("tok", rec.clone());
        assert_eq!(superseded, 1);
        drop(t1);
        assert!(fx.credentials.active(id, &fx.tokens));

        // Dropping t2 makes credential inactive while GP is offline, but retains it
        // within the 24-hour sliding window so a later same-token GP login reactivates it.
        drop(t2);
        assert!(!fx.credentials.active(id, &fx.tokens));
        assert_eq!(fx.credentials.state.lock().unwrap().retained.len(), 1);

        let (t3, _) = fx.deliver_gp("tok", rec);
        assert!(fx.credentials.active(id, &fx.tokens));
        drop(t3);

        // Explicit token revocation (e.g. superseded by a different auth_token) purges immediately.
        fx.credentials.revoke_token("tok");
        assert!(!fx.credentials.active(id, &fx.tokens));
        assert!(fx.credentials.state.lock().unwrap().pending.is_empty());
        assert!(fx.credentials.state.lock().unwrap().retained.is_empty());
    }

    #[test]
    fn concurrent_same_token_gp_deliveries_keep_winning_session_active() {
        let fx = Fixture::new(0);
        let acct = account(2);
        let rec = record(acct.clone());
        fx.credentials
            .remember("tok", PEER, AuthDialect::Standard)
            .unwrap();
        let (id, _) = fx.issue_retained("tok", &acct);

        // Two concurrent GP logins on the same auth_token and peer.
        let t_a = fx
            .tokens
            .issue_login_ticket_for_preauth(rec.clone(), PEER, "tok")
            .unwrap();
        let t_b = fx
            .tokens
            .issue_login_ticket_for_preauth(rec, PEER, "tok")
            .unwrap();

        // t_b delivers first, then t_a delivers and supersedes t_b.
        let (t_b, _) = t_b.deliver();
        let (t_a, report) = t_a.deliver();
        assert_eq!(report.superseded_count, 1);
        drop(t_b);

        // TokenAuthority is the sole authority: winning t_a stays live and refreshable.
        assert!(fx.credentials.active(id, &fx.tokens));
        assert!(fx.tokens.refresh_preauth_ticket("tok", PEER));

        drop(t_a);
        assert!(!fx.credentials.active(id, &fx.tokens));
        assert!(!fx.tokens.refresh_preauth_ticket("tok", PEER));
    }

    #[test]
    fn order_b_gp_before_remote_auth_activates_immediately_and_unused_preauth_expires() {
        let fx = Fixture::new(0);
        let acct = account(2);

        // Order B: GP delivers before LoginRemoteAuth is called.
        fx.credentials
            .remember("tok_b", PEER, AuthDialect::Standard)
            .unwrap();
        let (t1, _) = fx.deliver_gp("tok_b", record(acct.clone()));
        let (id, _) = fx.issue_retained("tok_b", &acct);
        assert!(fx.credentials.active(id, &fx.tokens));

        // Unused preauth (where LoginRemoteAuth is never called) expires after AUTH_TOKEN_TTL
        // even while its GP ticket stays live, and Order B's retained credential stays live too.
        fx.credentials
            .remember("unused", PEER, AuthDialect::Standard)
            .unwrap();
        let (t2, _) = fx.deliver_gp("unused", record(account(3)));
        {
            let mut state = fx.credentials.state.lock().unwrap();
            let now = Instant::now();
            state.pending.get_mut("tok_b").unwrap().expires = now;
            state.pending.get_mut("unused").unwrap().expires = now;
            state.last_prune = now.checked_sub(PRUNE_INTERVAL).unwrap_or(now);
        }
        assert!(!fx.credentials.owns("unused", PEER));
        assert!(fx.credentials.active(id, &fx.tokens));
        assert!(fx.credentials.state.lock().unwrap().pending.is_empty());
        drop((t1, t2));
        assert!(!fx.credentials.active(id, &fx.tokens));
    }

    #[test]
    fn passive_prune_sweeps_expired_retained_without_competition_and_keeps_live_gp() {
        let fx = Fixture::new(0);
        let expired_acct = account(10);
        let live_acct = account(11);

        fx.credentials
            .remember("tok_expired", PEER, AuthDialect::Standard)
            .unwrap();
        let (_expired_id, _) = fx.issue_retained("tok_expired", &expired_acct);

        fx.credentials
            .remember("tok_live", PEER, AuthDialect::Standard)
            .unwrap();
        let (live_id, _) = fx.issue_retained("tok_live", &live_acct);
        let (live_ticket, _) = fx.deliver_gp("tok_live", record(live_acct));

        // Simulate 24h expiry of pending_expires while maybe_prune_pending was just
        // refreshed (`last_prune = now`), verifying `last_retained_prune` is not starved.
        {
            let mut state = fx.credentials.state.lock().unwrap();
            let now = Instant::now();
            for entry in state.retained.values_mut() {
                entry.pending_expires = now;
            }
            state.last_prune = now;
            state.last_retained_prune = now.checked_sub(PRUNE_INTERVAL).unwrap_or(now);
        }

        fx.credentials.prune(&fx.tokens);
        {
            let state = fx.credentials.state.lock().unwrap();
            assert_eq!(state.retained.len(), 1);
            assert!(state.retained.contains_key(&CredentialId(live_id)));
            assert!(!state.by_token.contains_key("tok_expired"));
            assert!(state.by_token.contains_key("tok_live"));
        }

        drop(live_ticket);
        {
            let mut state = fx.credentials.state.lock().unwrap();
            let now = Instant::now();
            state.last_retained_prune = now.checked_sub(PRUNE_INTERVAL).unwrap_or(now);
        }
        fx.credentials.prune(&fx.tokens);
        assert!(fx.credentials.state.lock().unwrap().retained.is_empty());
        assert!(fx.credentials.state.lock().unwrap().by_token.is_empty());
    }
}
