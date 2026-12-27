//! Optional stock-client ordered fixture-sequence staging.
//!
//! Disabled unless `[stock_client_fixture_sequence]` (or repeated
//! `[[stock_client_fixture_sequence]]` tables) is configured. For listed
//! titles, successive authenticated `LoginRemoteAuth` claims for an account
//! are answered with the configured opaque response bodies in order — one
//! fixture per claim — before normal operator-signed issuance resumes. Each
//! fixture short-circuits normal issuance and revokes the pending token
//! exactly like `[stock_client_bootstrap]`.
//!
//! Once the last fixture has been served, the next `LoginRemoteAuth` receives
//! normal operator-signed issuance. Stage transitions follow the same
//! self-healing contract as `[stock_client_bootstrap]`:
//! - A normal issuance not followed by GP login confirmation is treated as a
//!   restarted/unpatched client; the next `LoginRemoteAuth` restarts the
//!   sequence from the first fixture.
//! - GP login confirmation after a normal issuance marks the account settled
//!   (analogous to `bootstrap::Stage::Patched`): subsequent logins try normal
//!   signed issuance first. If such a login is not followed by GP login
//!   confirmation, the sequence restarts on the following attempt.
//! - Sequence progress also restarts after `AUTH_TOKEN_TTL` of inactivity.
//!
//! Current scope notes:
//! - Accepts either a single `[stock_client_fixture_sequence]` table or an
//!   array of `[[stock_client_fixture_sequence]]` tables, each mapping one or
//!   more `title_ids` to its own ordered `response_files` list (1..=64 files,
//!   each 1..=64 KiB; overlapping `title_ids` across entries are rejected).
//! - A title may be listed in at most one of `[stock_client_bootstrap]` and
//!   `[stock_client_fixture_sequence]` (both own the
//!   `before_remote_auth_issued` lifecycle slot).
//! - State is per-account, in-memory, and bounded; bodies are never logged.

use crate::auth_hooks::{
    AuthHook, AuthHookFactory, HookRegistration, MAX_TITLE_IDS, RawResponseOverride,
    RemoteAuthContext, validate_title_ids,
};
use gamespy_runtime::session::AUTH_TOKEN_TTL;
use rootcause::prelude::*;
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet},
    io::Read as _,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Instant,
};

const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_SEQUENCE_LEN: usize = 64;
const MAX_TRACKED_ACCOUNTS: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RuleConfig {
    pub title_ids: Vec<String>,
    pub response_files: Vec<PathBuf>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub(crate) enum Config {
    Single(RuleConfig),
    Multiple(Vec<RuleConfig>),
}

impl Config {
    pub(crate) fn rules(&self) -> &[RuleConfig] {
        match self {
            Self::Single(rule) => std::slice::from_ref(rule),
            Self::Multiple(rules) => rules.as_slice(),
        }
    }

    pub(crate) fn rules_mut(&mut self) -> &mut [RuleConfig] {
        match self {
            Self::Single(rule) => std::slice::from_mut(rule),
            Self::Multiple(rules) => rules.as_mut_slice(),
        }
    }

    pub(crate) fn resolve_paths(&mut self, base: &Path) {
        for rule in self.rules_mut() {
            for response_file in &mut rule.response_files {
                if response_file.is_relative() {
                    *response_file = base.join(&*response_file);
                }
            }
        }
    }

    pub(crate) fn validate(&self) -> rootcause::Result<()> {
        const INVALID: &str = "invalid stock_client_fixture_sequence config";
        let rules = self.rules();
        if rules.is_empty() {
            bail!("{INVALID}");
        }
        let mut seen = HashSet::new();
        for rule in rules {
            validate_title_ids(&rule.title_ids, INVALID)?;
            if rule.response_files.is_empty() || rule.response_files.len() > MAX_SEQUENCE_LEN {
                bail!("{INVALID}");
            }
            if rule
                .response_files
                .iter()
                .any(|path| path.as_os_str().is_empty())
            {
                bail!("{INVALID}");
            }
            for title_id in &rule.title_ids {
                if !seen.insert(title_id.as_str()) || seen.len() > MAX_TITLE_IDS {
                    bail!("{INVALID}");
                }
            }
        }
        Ok(())
    }
}

fn load_response_file(path: &Path) -> rootcause::Result<Arc<[u8]>> {
    let read_err = |source: std::io::Error| {
        report!("cannot read stock_client_fixture_sequence response file")
            .attach(format!("kind={:?}", source.kind()))
    };
    let file = std::fs::File::open(path).map_err(read_err)?;
    let mut bytes = Vec::new();
    file.take((MAX_RESPONSE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(read_err)?;
    if bytes.is_empty() || bytes.len() > MAX_RESPONSE_BYTES {
        bail!("invalid stock_client_fixture_sequence response size");
    }
    Ok(Arc::from(bytes))
}

#[derive(Clone)]
pub(crate) struct Policy {
    sequences: HashMap<String, Arc<[Arc<[u8]>]>>,
}

impl Policy {
    pub(crate) fn load(config: &Config) -> rootcause::Result<Self> {
        config.validate()?;
        let mut sequences = HashMap::new();
        for rule in config.rules() {
            let mut responses = Vec::with_capacity(rule.response_files.len());
            for response_file in &rule.response_files {
                responses.push(load_response_file(response_file)?);
            }
            let responses: Arc<[Arc<[u8]>]> = Arc::from(responses);
            for title_id in &rule.title_ids {
                sequences.insert(title_id.clone(), responses.clone());
            }
        }
        Ok(Self { sequences })
    }

    #[cfg(test)]
    pub(crate) fn allows_title(&self, title_id: &str) -> bool {
        self.sequences.contains_key(title_id)
    }

    pub(crate) fn state_for_title(&self, title_id: &str) -> Option<State> {
        self.sequences.get(title_id).map(|responses| State {
            responses: responses.clone(),
            inner: Mutex::new(StateInner::default()),
        })
    }

    #[cfg(test)]
    pub(crate) fn for_test(title_ids: &[&str], responses: &[&[u8]]) -> Self {
        Self::for_test_rules(&[(title_ids, responses)])
    }

    #[cfg(test)]
    pub(crate) fn for_test_rules(rules: &[(&[&str], &[&[u8]])]) -> Self {
        let mut sequences = HashMap::new();
        for &(title_ids, responses) in rules {
            let bodies: Arc<[Arc<[u8]>]> = Arc::from(
                responses
                    .iter()
                    .map(|response| Arc::<[u8]>::from(*response))
                    .collect::<Vec<_>>(),
            );
            for &title_id in title_ids {
                sequences.insert(title_id.to_owned(), bodies.clone());
            }
        }
        Self { sequences }
    }
}

/// Per-account stage stored in `StateInner::accounts`.
///
/// Absence from the map represents the initial state ("serve the first fixture
/// on the next `LoginRemoteAuth`").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// Serve `responses[next]` on the next claim; `next == responses.len()`
    /// means the last fixture was served and normal issuance comes next.
    Serving { next: usize },
    /// A normal signed response was issued and no GP login has confirmed it.
    NormalSent,
    /// GP login confirmed the client accepted a normal signed certificate.
    Patched,
}

struct Entry {
    stage: Stage,
    touched: Instant,
}

#[derive(Default)]
struct StateInner {
    accounts: HashMap<u32, Entry>,
}

impl StateInner {
    fn ensure_capacity(&mut self, profile_id: u32, now: Instant) {
        if self.accounts.contains_key(&profile_id) || self.accounts.len() < MAX_TRACKED_ACCOUNTS {
            return;
        }
        self.accounts.retain(|_, entry| match entry.stage {
            Stage::Patched => true,
            Stage::Serving { .. } | Stage::NormalSent => {
                now.saturating_duration_since(entry.touched) < AUTH_TOKEN_TTL
            }
        });
        if self.accounts.len() >= MAX_TRACKED_ACCOUNTS {
            // Prefer evicting transient pre-GP entries over confirmed Patched accounts.
            let victim = self
                .accounts
                .iter()
                .filter(|(_, entry)| entry.stage != Stage::Patched)
                .min_by_key(|(_, entry)| entry.touched)
                .or_else(|| self.accounts.iter().min_by_key(|(_, entry)| entry.touched))
                .map(|(id, _)| *id);
            if let Some(id) = victim {
                self.accounts.remove(&id);
            }
        }
    }
}

pub(crate) struct State {
    responses: Arc<[Arc<[u8]>]>,
    inner: Mutex<StateInner>,
}

impl State {
    /// Decide whether an authenticated `LoginRemoteAuth` should short-circuit
    /// with the next fixture in the configured sequence before generating or
    /// retaining a normal credential.
    ///
    /// Returns `Some(body)` while fixtures remain for this account, or `None`
    /// once the sequence is exhausted (after which the caller must invoke
    /// [`Self::record_normal_issued`] once signing and retention succeed).
    pub(crate) fn take_fixture_response(&self, profile_id: u32) -> Option<Arc<[u8]>> {
        self.take_fixture_response_at(profile_id, Instant::now())
    }

    fn response(&self, index: usize) -> Arc<[u8]> {
        self.responses[index].clone()
    }

    fn take_fixture_response_at(&self, profile_id: u32, now: Instant) -> Option<Arc<[u8]>> {
        let len = self.responses.len();
        let mut inner = self.inner.lock().unwrap();
        if let Some(entry) = inner.accounts.get_mut(&profile_id) {
            let expired = now.saturating_duration_since(entry.touched) >= AUTH_TOKEN_TTL;
            entry.touched = now;
            match entry.stage {
                Stage::Patched => None,
                // A normal response was sent but no GP login was delivered;
                // recover a restarted/unpatched client by replaying the sequence.
                Stage::NormalSent => {
                    entry.stage = Stage::Serving { next: 1 };
                    Some(self.response(0))
                }
                // Idle past the inactivity window: treat as a fresh login flow
                // and restart the sequence from the first fixture.
                Stage::Serving { .. } if expired => {
                    entry.stage = Stage::Serving { next: 1 };
                    Some(self.response(0))
                }
                Stage::Serving { next } if next < len => {
                    entry.stage = Stage::Serving { next: next + 1 };
                    Some(self.response(next))
                }
                Stage::Serving { .. } => None,
            }
        } else {
            inner.ensure_capacity(profile_id, now);
            inner.accounts.insert(
                profile_id,
                Entry {
                    stage: Stage::Serving { next: 1 },
                    touched: now,
                },
            );
            Some(self.response(0))
        }
    }

    /// Record that a normal operator-signed `LoginRemoteAuth` response was
    /// issued and retained for `profile_id`.
    pub(crate) fn record_normal_issued(&self, profile_id: u32) {
        let mut inner = self.inner.lock().unwrap();
        let now = Instant::now();
        inner.ensure_capacity(profile_id, now);
        inner.accounts.insert(
            profile_id,
            Entry {
                stage: Stage::NormalSent,
                touched: now,
            },
        );
    }

    /// A GP login ticket was delivered for this account, confirming that the
    /// client accepted a normal operator-signed certificate.
    pub(crate) fn gp_login(&self, profile_id: u32) {
        self.gp_login_at(profile_id, Instant::now());
    }

    fn gp_login_at(&self, profile_id: u32, now: Instant) {
        let mut inner = self.inner.lock().unwrap();
        let std::collections::hash_map::Entry::Occupied(mut occupied) =
            inner.accounts.entry(profile_id)
        else {
            return;
        };
        let entry = occupied.get_mut();
        let expired = now.saturating_duration_since(entry.touched) >= AUTH_TOKEN_TTL;
        match (entry.stage, expired) {
            (Stage::Patched, _) => entry.touched = now,
            (Stage::NormalSent, false) => {
                entry.stage = Stage::Patched;
                entry.touched = now;
            }
            (Stage::NormalSent | Stage::Serving { .. }, true) => {
                occupied.remove();
            }
            (Stage::Serving { .. }, false) => {}
        }
    }
}

impl AuthHookFactory for Policy {
    fn build_for_title(&self, reg: &HookRegistration<'_>) -> Option<Box<dyn AuthHook>> {
        let title_id = reg.config.title_id.as_str();
        let state = self.state_for_title(title_id)?;
        if !reg.has_remote_auth {
            tracing::warn!(
                service = "frontend",
                title = %title_id,
                event = "stock_client_fixture_sequence_ignored_without_remote_auth",
            );
            return None;
        }
        Some(Box::new(state))
    }
}

impl AuthHook for State {
    fn before_remote_auth_issued(
        &self,
        ctx: &RemoteAuthContext<'_>,
    ) -> Option<RawResponseOverride> {
        self.take_fixture_response(ctx.profile_id)
            .map(|body| RawResponseOverride {
                event: "stock_client_fixture_sequence_served",
                body,
            })
    }

    fn after_remote_auth_issued(&self, ctx: &RemoteAuthContext<'_>) {
        self.record_normal_issued(ctx.profile_id);
    }

    fn on_gp_login_confirmed(&self, profile_id: u32) {
        self.gp_login(profile_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{Capability, Registration};
    use crate::auth_hooks::{RemoteAuthContext, TitleAuthHooks};
    use crate::state::TitleConfig;
    use std::time::Duration;

    const FIXTURES: [&[u8]; 3] = [b"<run-1/>", b"<run-2/>\xE0\x80\x80", b"<run-3/>"];

    fn state(responses: &[&[u8]]) -> State {
        let bodies: Arc<[Arc<[u8]>]> = Arc::from(
            responses
                .iter()
                .map(|response| Arc::<[u8]>::from(*response))
                .collect::<Vec<_>>(),
        );
        State {
            responses: bodies,
            inner: Mutex::new(StateInner::default()),
        }
    }

    fn login_step(state: &State, profile_id: u32) -> Option<Arc<[u8]>> {
        let reply = state.take_fixture_response(profile_id);
        if reply.is_none() {
            state.record_normal_issued(profile_id);
        }
        reply
    }

    fn title_config(title_id: &str, game_id: i64) -> TitleConfig {
        TitleConfig::try_from(Registration {
            title_id: title_id.into(),
            game_name: title_id.into(),
            game_id,
            product_id: 1,
            partner_code: 0,
            namespace_id: 0,
            secret_key: "secret".into(),
            query_port: 7777,
            max_request_bytes: 4096,
            capabilities: vec![Capability::Login as i32, Capability::Profile as i32],
            ..Registration::default()
        })
        .unwrap()
    }

    #[test]
    fn sequence_serves_fixtures_in_order_then_normal_then_patched_relogins() {
        let state = state(&FIXTURES);
        // Initial launch: fixture 1 -> fixture 2 -> fixture 3 -> normal -> GP confirms Patched.
        assert_eq!(login_step(&state, 7).as_deref(), Some(FIXTURES[0]));
        assert_eq!(login_step(&state, 7).as_deref(), Some(FIXTURES[1]));
        assert_eq!(login_step(&state, 7).as_deref(), Some(FIXTURES[2]));
        assert_eq!(login_step(&state, 7), None);
        state.gp_login(7);

        // In-process relogins keep getting normal issuance with zero fixture kicks.
        for _ in 0..3 {
            assert_eq!(login_step(&state, 7), None);
            state.gp_login(7);
        }

        // Relaunched unpatched client: first attempt tries normal (client rejects -> no GP),
        // retry self-heals by replaying the sequence, then normal promotes again.
        assert_eq!(login_step(&state, 7), None);
        assert_eq!(login_step(&state, 7).as_deref(), Some(FIXTURES[0]));
        assert_eq!(login_step(&state, 7).as_deref(), Some(FIXTURES[1]));
        assert_eq!(login_step(&state, 7).as_deref(), Some(FIXTURES[2]));
        assert_eq!(login_step(&state, 7), None);
        state.gp_login(7);
        assert_eq!(login_step(&state, 7), None);
    }

    #[test]
    fn normal_without_gp_login_restarts_sequence() {
        let state = state(&FIXTURES);
        assert_eq!(login_step(&state, 7).as_deref(), Some(FIXTURES[0]));
        assert_eq!(login_step(&state, 7).as_deref(), Some(FIXTURES[1]));
        assert_eq!(login_step(&state, 7).as_deref(), Some(FIXTURES[2]));
        assert_eq!(login_step(&state, 7), None);
        // No gp_login happened: next attempt replays the full sequence, then normal.
        assert_eq!(login_step(&state, 7).as_deref(), Some(FIXTURES[0]));
        assert_eq!(login_step(&state, 7).as_deref(), Some(FIXTURES[1]));
        assert_eq!(login_step(&state, 7).as_deref(), Some(FIXTURES[2]));
        assert_eq!(login_step(&state, 7), None);
        assert_eq!(login_step(&state, 7).as_deref(), Some(FIXTURES[0]));
    }

    #[test]
    fn single_fixture_sequence_matches_bootstrap_alternation() {
        let state = state(&[FIXTURES[0]]);
        assert_eq!(login_step(&state, 7).as_deref(), Some(FIXTURES[0]));
        assert_eq!(login_step(&state, 7), None);
        assert_eq!(login_step(&state, 7).as_deref(), Some(FIXTURES[0]));
        assert_eq!(login_step(&state, 7), None);
        state.gp_login(7);
        assert_eq!(login_step(&state, 7), None);
        state.gp_login(7);
        assert_eq!(login_step(&state, 7), None);
    }

    #[test]
    fn failed_normal_issuance_keeps_awaiting_normal_for_retry() {
        let state = state(&FIXTURES);
        assert_eq!(state.take_fixture_response(7).as_deref(), Some(FIXTURES[0]));
        assert_eq!(state.take_fixture_response(7).as_deref(), Some(FIXTURES[1]));
        assert_eq!(state.take_fixture_response(7).as_deref(), Some(FIXTURES[2]));
        // Normal issuance starts (`None`) but fails before `record_normal_issued`.
        assert_eq!(state.take_fixture_response(7), None);
        // Retry still gets normal issuance instead of replaying the fixtures.
        assert_eq!(state.take_fixture_response(7), None);
        state.record_normal_issued(7);
        // Now without GP login, a subsequent attempt recovers with the first fixture.
        assert_eq!(state.take_fixture_response(7).as_deref(), Some(FIXTURES[0]));
    }

    #[test]
    fn gp_login_only_promotes_after_normal_issuance() {
        let state = state(&FIXTURES);
        // GP login before any RemoteAuth does not settle the account.
        state.gp_login(7);
        assert!(state.inner.lock().unwrap().accounts.is_empty());
        assert_eq!(login_step(&state, 7).as_deref(), Some(FIXTURES[0]));
        // GP login mid-sequence preserves fixture progress.
        state.gp_login(7);
        assert_eq!(
            state.inner.lock().unwrap().accounts.get(&7).unwrap().stage,
            Stage::Serving { next: 1 }
        );
        assert_eq!(login_step(&state, 7).as_deref(), Some(FIXTURES[1]));
        assert_eq!(login_step(&state, 7).as_deref(), Some(FIXTURES[2]));
        // GP login while awaiting normal issuance does not mark Patched.
        state.gp_login(7);
        assert_eq!(
            state.inner.lock().unwrap().accounts.get(&7).unwrap().stage,
            Stage::Serving { next: 3 }
        );
        assert_eq!(login_step(&state, 7), None);
        state.gp_login(7);
        assert_eq!(
            state.inner.lock().unwrap().accounts.get(&7).unwrap().stage,
            Stage::Patched
        );
    }

    #[test]
    fn sequence_progress_restarts_after_ttl_expiry() {
        let state = state(&FIXTURES);
        let start = Instant::now();
        assert_eq!(
            state.take_fixture_response_at(9, start).as_deref(),
            Some(FIXTURES[0])
        );
        assert_eq!(
            state.take_fixture_response_at(9, start).as_deref(),
            Some(FIXTURES[1])
        );
        let later = start + AUTH_TOKEN_TTL + Duration::from_secs(1);
        assert_eq!(
            state.take_fixture_response_at(9, later).as_deref(),
            Some(FIXTURES[0])
        );
        assert_eq!(
            state.take_fixture_response_at(9, later).as_deref(),
            Some(FIXTURES[1])
        );
        assert_eq!(
            state.take_fixture_response_at(9, later).as_deref(),
            Some(FIXTURES[2])
        );
        // Idle while awaiting normal issuance also restarts the sequence.
        let much_later = later + AUTH_TOKEN_TTL + Duration::from_secs(1);
        assert_eq!(
            state.take_fixture_response_at(9, much_later).as_deref(),
            Some(FIXTURES[0])
        );
    }

    #[test]
    fn patched_survives_ttl_and_prefers_evicting_non_patched() {
        let state = state(&FIXTURES);
        let start = Instant::now();
        assert_eq!(
            state.take_fixture_response_at(1, start).as_deref(),
            Some(FIXTURES[0])
        );
        assert_eq!(
            state.take_fixture_response_at(1, start).as_deref(),
            Some(FIXTURES[1])
        );
        assert_eq!(
            state.take_fixture_response_at(1, start).as_deref(),
            Some(FIXTURES[2])
        );
        assert_eq!(state.take_fixture_response_at(1, start), None);
        state.record_normal_issued(1);
        state.gp_login_at(1, start);

        let later = start + AUTH_TOKEN_TTL + Duration::from_secs(60);
        // Patched account > 24h still tries normal issuance first.
        assert_eq!(state.take_fixture_response_at(1, later), None);
        state.gp_login_at(1, later);

        // Fill table to capacity with non-patched entries newer than patched entry 1.
        let newer = later + Duration::from_secs(10);
        {
            let mut inner = state.inner.lock().unwrap();
            for id in 2..=(MAX_TRACKED_ACCOUNTS as u32) {
                inner.accounts.insert(
                    id,
                    Entry {
                        stage: Stage::Serving { next: 0 },
                        touched: newer,
                    },
                );
            }
            assert_eq!(inner.accounts.len(), MAX_TRACKED_ACCOUNTS);
        }
        // Inserting one more account must keep patched entry 1 and evict a non-patched entry instead.
        assert_eq!(
            state
                .take_fixture_response_at((MAX_TRACKED_ACCOUNTS + 1) as u32, newer)
                .as_deref(),
            Some(FIXTURES[0])
        );
        let inner = state.inner.lock().unwrap();
        assert_eq!(inner.accounts.len(), MAX_TRACKED_ACCOUNTS);
        assert_eq!(inner.accounts.get(&1).unwrap().stage, Stage::Patched);
    }

    #[test]
    fn accounts_are_independent() {
        let state = state(&FIXTURES);
        assert_eq!(login_step(&state, 1).as_deref(), Some(FIXTURES[0]));
        assert_eq!(login_step(&state, 2).as_deref(), Some(FIXTURES[0]));
        assert_eq!(login_step(&state, 1).as_deref(), Some(FIXTURES[1]));
        assert_eq!(login_step(&state, 2).as_deref(), Some(FIXTURES[1]));
        assert_eq!(login_step(&state, 1).as_deref(), Some(FIXTURES[2]));
        assert_eq!(login_step(&state, 2).as_deref(), Some(FIXTURES[2]));
        assert_eq!(login_step(&state, 1), None);
        assert_eq!(login_step(&state, 2), None);
    }

    #[test]
    fn sixteen_fixture_sequence_serves_all_runs_in_order_then_normal() {
        // GOME v4 static write plan: 16 distinct fixture logins + 1 normal login.
        let bodies: Vec<Vec<u8>> = (0..16)
            .map(|run| format!("<run-{run:02}/>").into_bytes())
            .collect();
        let refs: Vec<&[u8]> = bodies.iter().map(Vec::as_slice).collect();
        let state = state(&refs);
        for (run, expected) in bodies.iter().enumerate() {
            let reply = state.take_fixture_response(7).unwrap();
            assert_eq!(&*reply, expected.as_slice(), "run {}", run + 1);
        }
        // 17th attempt is normal issuance; after retention the sequence restarts
        // without GP confirmation.
        assert_eq!(state.take_fixture_response(7), None);
        assert_eq!(state.take_fixture_response(7), None);
        state.record_normal_issued(7);
        assert_eq!(
            &*state.take_fixture_response(7).unwrap(),
            bodies[0].as_slice()
        );
    }

    #[test]
    fn hook_lifecycle_reports_sequence_event_and_fixture_body() {
        let factories: Vec<Box<dyn AuthHookFactory>> =
            vec![Box::new(Policy::for_test(&["gome"], &FIXTURES))];
        let title = title_config("gome", 5692);
        let hooks = TitleAuthHooks::from_factories(
            &factories,
            &HookRegistration {
                config: &title,
                has_remote_auth: true,
            },
        );
        assert_eq!(hooks.len(), 1);
        let ctx = |profile_id| RemoteAuthContext {
            title: &title,
            dialect: gamespy_proto::authservice::AuthDialect::Standard,
            profile_id,
        };
        let first = hooks.before_remote_auth_issued(&ctx(5)).unwrap();
        assert_eq!(first.event, "stock_client_fixture_sequence_served");
        assert_eq!(&*first.body, FIXTURES[0]);
        let second = hooks.before_remote_auth_issued(&ctx(5)).unwrap();
        assert_eq!(&*second.body, FIXTURES[1]);
        let third = hooks.before_remote_auth_issued(&ctx(5)).unwrap();
        assert_eq!(&*third.body, FIXTURES[2]);
        assert!(hooks.before_remote_auth_issued(&ctx(5)).is_none());
        hooks.after_remote_auth_issued(&ctx(5));
        hooks.on_gp_login_confirmed(5);
        assert!(hooks.before_remote_auth_issued(&ctx(5)).is_none());
    }

    #[test]
    fn factory_attaches_hook_only_for_listed_titles_with_remote_auth() {
        let policy = Policy::for_test(&["gome"], &FIXTURES);
        let listed = title_config("gome", 5692);
        let unlisted = title_config("other", 4543);
        assert!(
            policy
                .build_for_title(&HookRegistration {
                    config: &listed,
                    has_remote_auth: true,
                })
                .is_some()
        );
        assert!(
            policy
                .build_for_title(&HookRegistration {
                    config: &listed,
                    has_remote_auth: false,
                })
                .is_none()
        );
        assert!(
            policy
                .build_for_title(&HookRegistration {
                    config: &unlisted,
                    has_remote_auth: true,
                })
                .is_none()
        );
    }

    #[test]
    fn config_validation_rejects_empty_duplicate_invalid_and_invalid_files() {
        let valid = Config::Single(RuleConfig {
            title_ids: vec!["gome-ps3-npub30840".into()],
            response_files: vec!["run01.xml".into(), "run02.xml".into()],
        });
        valid.validate().unwrap();
        let multi_valid = Config::Multiple(vec![
            RuleConfig {
                title_ids: vec!["alpha".into(), "alpha-eu".into()],
                response_files: vec!["a1.xml".into()],
            },
            RuleConfig {
                title_ids: vec!["beta".into()],
                response_files: vec!["b1.xml".into(), "b2.xml".into()],
            },
        ]);
        multi_valid.validate().unwrap();

        for invalid in [
            Config::Single(RuleConfig {
                title_ids: Vec::new(),
                response_files: vec!["run01.xml".into()],
            }),
            Config::Single(RuleConfig {
                title_ids: vec!["a".into(), "a".into()],
                response_files: vec!["run01.xml".into()],
            }),
            Config::Single(RuleConfig {
                title_ids: vec!["bad title".into()],
                response_files: vec!["run01.xml".into()],
            }),
            Config::Single(RuleConfig {
                title_ids: vec!["ok".into()],
                response_files: Vec::new(),
            }),
            Config::Single(RuleConfig {
                title_ids: vec!["ok".into()],
                response_files: vec![PathBuf::new()],
            }),
            Config::Single(RuleConfig {
                title_ids: vec!["ok".into()],
                response_files: (0..=MAX_SEQUENCE_LEN)
                    .map(|i| PathBuf::from(format!("run-{i}.xml")))
                    .collect(),
            }),
            Config::Multiple(Vec::new()),
            Config::Multiple(vec![
                RuleConfig {
                    title_ids: vec!["alpha".into()],
                    response_files: vec!["a.xml".into()],
                },
                RuleConfig {
                    title_ids: vec!["alpha".into(), "beta".into()],
                    response_files: vec!["b.xml".into()],
                },
            ]),
            Config::Multiple(vec![
                RuleConfig {
                    title_ids: (0..200).map(|i| format!("a-{i}")).collect(),
                    response_files: vec!["a.xml".into()],
                },
                RuleConfig {
                    title_ids: (0..57).map(|i| format!("b-{i}")).collect(),
                    response_files: vec!["b.xml".into()],
                },
            ]),
        ] {
            assert!(invalid.validate().is_err());
        }
    }

    #[test]
    fn policy_load_rejects_empty_oversized_and_missing_files_and_supports_multiple_rules() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("run.xml");
        let cfg = Config::Single(RuleConfig {
            title_ids: vec!["alpha".into()],
            response_files: vec![path.clone()],
        });

        std::fs::write(&path, b"").unwrap();
        assert!(Policy::load(&cfg).is_err());

        std::fs::write(&path, vec![b'a'; MAX_RESPONSE_BYTES + 1]).unwrap();
        assert!(Policy::load(&cfg).is_err());

        std::fs::write(&path, vec![b'a'; MAX_RESPONSE_BYTES]).unwrap();
        assert!(Policy::load(&cfg).is_ok());

        assert!(
            Policy::load(&Config::Single(RuleConfig {
                title_ids: vec!["alpha".into()],
                response_files: vec![dir.path().join("missing.xml")],
            }))
            .is_err()
        );

        let a1 = dir.path().join("a1.xml");
        let a2 = dir.path().join("a2.xml");
        let b1 = dir.path().join("b1.xml");
        std::fs::write(&a1, b"<a-1/>").unwrap();
        std::fs::write(&a2, b"<a-2/>").unwrap();
        std::fs::write(&b1, b"<b-1/>\xE0\x80\x80").unwrap();
        let multi = Config::Multiple(vec![
            RuleConfig {
                title_ids: vec!["alpha".into(), "alpha-eu".into()],
                response_files: vec![a1, a2],
            },
            RuleConfig {
                title_ids: vec!["beta".into()],
                response_files: vec![b1],
            },
        ]);
        let policy = Policy::load(&multi).unwrap();
        assert!(policy.allows_title("alpha"));
        assert!(policy.allows_title("alpha-eu"));
        assert!(policy.allows_title("beta"));
        assert!(!policy.allows_title("gamma"));
        let alpha = policy.state_for_title("alpha").unwrap();
        assert_eq!(
            alpha.take_fixture_response(1).as_deref(),
            Some(b"<a-1/>".as_slice())
        );
        assert_eq!(
            alpha.take_fixture_response(1).as_deref(),
            Some(b"<a-2/>".as_slice())
        );
        assert_eq!(alpha.take_fixture_response(1), None);
        let alpha_eu = policy.state_for_title("alpha-eu").unwrap();
        assert_eq!(
            alpha_eu.take_fixture_response(1).as_deref(),
            Some(b"<a-1/>".as_slice())
        );
        let beta = policy.state_for_title("beta").unwrap();
        assert_eq!(
            beta.take_fixture_response(1).as_deref(),
            Some(b"<b-1/>\xE0\x80\x80".as_slice())
        );
        assert_eq!(beta.take_fixture_response(1), None);
    }
}
