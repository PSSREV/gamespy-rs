//! Optional stock-client bootstrap response staging.
//!
//! Disabled unless configured. When enabled for a title, the first
//! `LoginRemoteAuth` response for an unseen account is replaced with an
//! operator-supplied opaque response body (the stock-client bootstrap fixture;
//! legacy clients may require non-UTF-8 overlong encodings); after the client
//! retries from `LoginPs3Cert`, the next `LoginRemoteAuth` receives normal
//! operator-signed issuance.
//!
//! Once a GP login confirms the client accepted a normal signed certificate,
//! the account is marked `Patched` and GP disconnects/logouts do not reset it:
//! every subsequent `LoginRemoteAuth` tries normal signed issuance first
//! (`Patched -> NormalSent`). If the client restarted unpatched and rejects the
//! certificate (so no GP login follows), the next `LoginRemoteAuth` sees
//! `NormalSent` and self-heals by serving the bootstrap fixture again. Unpatched
//! retries strictly alternate `normal -> bootstrap -> normal`, guaranteeing
//! convergence without timers or disconnect hooks.
//!
//! Current scope notes:
//! - Accepts either a single `[stock_client_bootstrap]` table or an array of
//!   `[[stock_client_bootstrap]]` tables, each mapping one or more `title_ids`
//!   to its own `response_file` (overlapping `title_ids` across entries are
//!   rejected).
//! - Only GP-connected titles (such as F.E.A.R. 2) promote `NormalSent` to
//!   `Patched` via GP login confirmation; non-GP titles sharing this hook
//!   alternate `fixture -> normal` without promoting.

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
const MAX_TRACKED_ACCOUNTS: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RuleConfig {
    pub title_ids: Vec<String>,
    pub response_file: PathBuf,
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
            if rule.response_file.is_relative() {
                rule.response_file = base.join(&rule.response_file);
            }
        }
    }

    pub(crate) fn validate(&self) -> rootcause::Result<()> {
        const INVALID: &str = "invalid stock_client_bootstrap config";
        let rules = self.rules();
        if rules.is_empty() {
            bail!("{INVALID}");
        }
        let mut seen = HashSet::new();
        for rule in rules {
            validate_title_ids(&rule.title_ids, INVALID)?;
            if rule.response_file.as_os_str().is_empty() {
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
        report!("cannot read stock_client_bootstrap response file")
            .attach(format!("kind={:?}", source.kind()))
    };
    let file = std::fs::File::open(path).map_err(read_err)?;
    let mut bytes = Vec::new();
    file.take((MAX_RESPONSE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(read_err)?;
    if bytes.is_empty() || bytes.len() > MAX_RESPONSE_BYTES {
        bail!("invalid stock_client_bootstrap response size");
    }
    Ok(Arc::from(bytes))
}

#[derive(Clone)]
pub(crate) struct Policy {
    responses: HashMap<String, Arc<[u8]>>,
}

impl Policy {
    pub(crate) fn load(config: &Config) -> rootcause::Result<Self> {
        config.validate()?;
        let mut responses = HashMap::new();
        for rule in config.rules() {
            let response = load_response_file(&rule.response_file)?;
            for title_id in &rule.title_ids {
                responses.insert(title_id.clone(), response.clone());
            }
        }
        Ok(Self { responses })
    }

    #[cfg(test)]
    pub(crate) fn allows_title(&self, title_id: &str) -> bool {
        self.responses.contains_key(title_id)
    }

    pub(crate) fn state_for_title(&self, title_id: &str) -> Option<State> {
        self.responses.get(title_id).map(|response| State {
            response: response.clone(),
            inner: Mutex::new(StateInner::default()),
        })
    }

    #[cfg(test)]
    pub(crate) fn for_test(title_ids: &[&str], response: &[u8]) -> Self {
        Self::for_test_rules(&[(title_ids, response)])
    }

    #[cfg(test)]
    pub(crate) fn for_test_rules(rules: &[(&[&str], &[u8])]) -> Self {
        let mut responses = HashMap::new();
        for &(title_ids, response) in rules {
            let body: Arc<[u8]> = Arc::from(response);
            for &title_id in title_ids {
                responses.insert(title_id.to_owned(), body.clone());
            }
        }
        Self { responses }
    }
}

/// Per-account stage stored in `StateInner::accounts`.
///
/// Absence from the map represents the initial state ("serve bootstrap fixture
/// on the next `LoginRemoteAuth`").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    NormalArmed,
    NormalSent,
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
            Stage::NormalArmed | Stage::NormalSent => {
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
    response: Arc<[u8]>,
    inner: Mutex<StateInner>,
}

impl State {
    /// Decide whether an authenticated `LoginRemoteAuth` should short-circuit
    /// with the configured bootstrap body before generating/retaining a normal
    /// credential.
    ///
    /// Returns `Some(response)` when the bootstrap fixture must be served
    /// (arming `NormalArmed` for the following login), or `None` when normal
    /// signed issuance should proceed (after which the caller must invoke
    /// [`Self::record_normal_issued`] once signing and retention succeed).
    pub(crate) fn take_bootstrap_response(&self, profile_id: u32) -> Option<Arc<[u8]>> {
        self.take_bootstrap_response_at(profile_id, Instant::now())
    }

    fn take_bootstrap_response_at(&self, profile_id: u32, now: Instant) -> Option<Arc<[u8]>> {
        let mut inner = self.inner.lock().unwrap();
        if let Some(entry) = inner.accounts.get_mut(&profile_id) {
            let expired = now.saturating_duration_since(entry.touched) >= AUTH_TOKEN_TTL;
            entry.touched = now;
            match entry.stage {
                Stage::NormalArmed if expired => Some(self.response.clone()),
                Stage::NormalArmed | Stage::Patched => None,
                Stage::NormalSent => {
                    // A normal response was sent but no GP login was delivered;
                    // recover a restarted/unpatched client with the fixture again.
                    entry.stage = Stage::NormalArmed;
                    Some(self.response.clone())
                }
            }
        } else {
            inner.ensure_capacity(profile_id, now);
            inner.accounts.insert(
                profile_id,
                Entry {
                    stage: Stage::NormalArmed,
                    touched: now,
                },
            );
            Some(self.response.clone())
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
            (Stage::NormalSent | Stage::NormalArmed, true) => {
                occupied.remove();
            }
            (Stage::NormalArmed, false) => {}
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
                event = "stock_client_bootstrap_ignored_without_remote_auth",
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
        self.take_bootstrap_response(ctx.profile_id)
            .map(|body| RawResponseOverride {
                event: "stock_client_bootstrap_served",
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
    use std::time::Duration;

    const FIXTURE: &[u8] = b"<bootstrap/>";

    fn state() -> State {
        State {
            response: Arc::from(FIXTURE),
            inner: Mutex::new(StateInner::default()),
        }
    }

    fn login_step(state: &State, profile_id: u32) -> Option<Arc<[u8]>> {
        let reply = state.take_bootstrap_response(profile_id);
        if reply.is_none() {
            state.record_normal_issued(profile_id);
        }
        reply
    }

    #[test]
    fn fixture_then_normal_then_patched_relogins_and_self_heal() {
        let state = state();
        // Initial launch: bootstrap -> normal -> GP login confirms Patched.
        assert_eq!(login_step(&state, 7).as_deref(), Some(FIXTURE));
        assert_eq!(login_step(&state, 7), None);
        state.gp_login(7);

        // In-process relogins (e.g. post-match or after main-menu idle / network blip):
        // normal issuance followed by GP login keeps succeeding with zero bootstrap kicks.
        for _ in 0..3 {
            assert_eq!(login_step(&state, 7), None);
            state.gp_login(7);
        }

        // Relaunched unpatched client: first attempt tries normal (client rejects -> no GP),
        // retry self-heals with bootstrap fixture, next attempt gets normal and promotes again.
        assert_eq!(login_step(&state, 7), None);
        assert_eq!(login_step(&state, 7).as_deref(), Some(FIXTURE));
        assert_eq!(login_step(&state, 7), None);
        state.gp_login(7);
        assert_eq!(login_step(&state, 7), None);
    }

    #[test]
    fn normal_without_gp_login_alternates_bootstrap_and_normal() {
        let state = state();
        assert_eq!(login_step(&state, 7).as_deref(), Some(FIXTURE));
        assert_eq!(login_step(&state, 7), None);
        // No gp_login happened: strictly alternates fixture and normal until GP succeeds.
        assert_eq!(login_step(&state, 7).as_deref(), Some(FIXTURE));
        assert_eq!(login_step(&state, 7), None);
        assert_eq!(login_step(&state, 7).as_deref(), Some(FIXTURE));
        assert_eq!(login_step(&state, 7), None);
    }

    #[test]
    fn failed_normal_issuance_keeps_stage_for_retry() {
        let state = state();
        assert_eq!(state.take_bootstrap_response(7).as_deref(), Some(FIXTURE));
        // Normal issuance starts (`None`) but fails before `record_normal_issued`.
        assert_eq!(state.take_bootstrap_response(7), None);
        // Retry still gets normal issuance instead of re-sending the bootstrap fixture.
        assert_eq!(state.take_bootstrap_response(7), None);
        state.record_normal_issued(7);
        // Now without GP login, a subsequent attempt recovers with the fixture.
        assert_eq!(state.take_bootstrap_response(7).as_deref(), Some(FIXTURE));

        // Same resilience when already Patched: failed issuance before `record_normal_issued`
        // keeps Patched so the retry still tries normal issuance.
        assert_eq!(login_step(&state, 7), None);
        state.gp_login(7);
        assert_eq!(state.take_bootstrap_response(7), None);
        assert_eq!(state.take_bootstrap_response(7), None);
        state.record_normal_issued(7);
        assert_eq!(state.take_bootstrap_response(7).as_deref(), Some(FIXTURE));
    }

    #[test]
    fn gp_login_before_normal_issued_does_not_mark_patched() {
        let state = state();
        // Fresh account: GP login before RemoteAuth does not mark patched.
        state.gp_login(7);
        assert_eq!(login_step(&state, 7).as_deref(), Some(FIXTURE));
        // GP login while still NormalArmed (no normal cert issued yet) does not mark patched.
        state.gp_login(7);
        assert_eq!(
            state.inner.lock().unwrap().accounts.get(&7).unwrap().stage,
            Stage::NormalArmed
        );
        assert_eq!(login_step(&state, 7), None);
        state.gp_login(7);
        assert_eq!(
            state.inner.lock().unwrap().accounts.get(&7).unwrap().stage,
            Stage::Patched
        );
    }

    #[test]
    fn patched_survives_ttl_and_prefers_evicting_non_patched() {
        let state = state();
        let start = Instant::now();
        assert_eq!(
            state.take_bootstrap_response_at(1, start).as_deref(),
            Some(FIXTURE)
        );
        assert_eq!(state.take_bootstrap_response_at(1, start), None);
        state.record_normal_issued(1);
        state.gp_login_at(1, start);

        let later = start + AUTH_TOKEN_TTL + Duration::from_secs(60);
        // Patched account > 24h still tries normal issuance first.
        assert_eq!(state.take_bootstrap_response_at(1, later), None);
        state.gp_login_at(1, later);

        // Fill table to capacity with non-patched entries newer than patched entry 1.
        let newer = later + Duration::from_secs(10);
        {
            let mut inner = state.inner.lock().unwrap();
            for id in 2..=(MAX_TRACKED_ACCOUNTS as u32) {
                inner.accounts.insert(
                    id,
                    Entry {
                        stage: Stage::NormalArmed,
                        touched: newer,
                    },
                );
            }
            assert_eq!(inner.accounts.len(), MAX_TRACKED_ACCOUNTS);
        }
        // Inserting one more account must keep patched entry 1 and evict a non-patched entry instead.
        assert_eq!(
            state
                .take_bootstrap_response_at((MAX_TRACKED_ACCOUNTS + 1) as u32, newer)
                .as_deref(),
            Some(FIXTURE)
        );
        let inner = state.inner.lock().unwrap();
        assert_eq!(inner.accounts.len(), MAX_TRACKED_ACCOUNTS);
        assert_eq!(inner.accounts.get(&1).unwrap().stage, Stage::Patched);
    }

    #[test]
    fn normal_armed_expires_after_ttl_and_re_serves_fixture() {
        let state = state();
        let start = Instant::now();
        assert_eq!(
            state.take_bootstrap_response_at(9, start).as_deref(),
            Some(FIXTURE)
        );
        let later = start + AUTH_TOKEN_TTL + Duration::from_secs(1);
        assert_eq!(
            state.take_bootstrap_response_at(9, later).as_deref(),
            Some(FIXTURE)
        );
        assert_eq!(state.take_bootstrap_response_at(9, later), None);
    }

    #[test]
    fn accounts_are_independent() {
        let state = state();
        assert_eq!(login_step(&state, 1).as_deref(), Some(FIXTURE));
        assert_eq!(login_step(&state, 2).as_deref(), Some(FIXTURE));
        assert_eq!(login_step(&state, 1), None);
        assert_eq!(login_step(&state, 2), None);
    }

    #[test]
    fn config_validation_rejects_empty_duplicate_and_invalid_titles() {
        let valid = Config::Single(RuleConfig {
            title_ids: vec!["fear2-ps3-blus30251".into()],
            response_file: PathBuf::from("fixture.xml"),
        });
        valid.validate().unwrap();
        let multi_valid = Config::Multiple(vec![
            RuleConfig {
                title_ids: vec!["fear2-ps3-blus30251".into(), "fear2-ps3-bles00464".into()],
                response_file: PathBuf::from("fear2.xml"),
            },
            RuleConfig {
                title_ids: vec!["gome-ps3-npub30840".into()],
                response_file: PathBuf::from("gome.xml"),
            },
        ]);
        multi_valid.validate().unwrap();

        for invalid in [
            Config::Single(RuleConfig {
                title_ids: Vec::new(),
                response_file: "fixture.xml".into(),
            }),
            Config::Single(RuleConfig {
                title_ids: vec!["a".into(), "a".into()],
                response_file: "fixture.xml".into(),
            }),
            Config::Single(RuleConfig {
                title_ids: vec!["bad title".into()],
                response_file: "fixture.xml".into(),
            }),
            Config::Single(RuleConfig {
                title_ids: vec!["ok".into()],
                response_file: PathBuf::new(),
            }),
            Config::Multiple(Vec::new()),
            Config::Multiple(vec![
                RuleConfig {
                    title_ids: vec!["alpha".into()],
                    response_file: "a.xml".into(),
                },
                RuleConfig {
                    title_ids: vec!["alpha".into(), "beta".into()],
                    response_file: "b.xml".into(),
                },
            ]),
            Config::Multiple(vec![
                RuleConfig {
                    title_ids: (0..200).map(|i| format!("a-{i}")).collect(),
                    response_file: "a.xml".into(),
                },
                RuleConfig {
                    title_ids: (0..57).map(|i| format!("b-{i}")).collect(),
                    response_file: "b.xml".into(),
                },
            ]),
        ] {
            assert!(invalid.validate().is_err());
        }
    }

    #[test]
    fn policy_load_rejects_empty_and_oversized_files_and_supports_multiple_rules() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fixture.xml");
        let cfg = Config::Single(RuleConfig {
            title_ids: vec!["alpha".into()],
            response_file: path.clone(),
        });

        std::fs::write(&path, b"").unwrap();
        assert!(Policy::load(&cfg).is_err());

        std::fs::write(&path, vec![b'a'; MAX_RESPONSE_BYTES + 1]).unwrap();
        assert!(Policy::load(&cfg).is_err());

        std::fs::write(&path, vec![b'a'; MAX_RESPONSE_BYTES]).unwrap();
        assert!(Policy::load(&cfg).is_ok());

        let path_a = dir.path().join("a.xml");
        let path_b = dir.path().join("b.xml");
        std::fs::write(&path_a, b"<fixture-a/>").unwrap();
        std::fs::write(&path_b, b"<fixture-b/>\xE0\x80\x80").unwrap();
        let multi = Config::Multiple(vec![
            RuleConfig {
                title_ids: vec!["alpha".into(), "alpha-eu".into()],
                response_file: path_a,
            },
            RuleConfig {
                title_ids: vec!["beta".into()],
                response_file: path_b,
            },
        ]);
        let policy = Policy::load(&multi).unwrap();
        assert!(policy.allows_title("alpha"));
        assert!(policy.allows_title("alpha-eu"));
        assert!(policy.allows_title("beta"));
        assert!(!policy.allows_title("gamma"));
        assert_eq!(
            policy
                .state_for_title("alpha")
                .unwrap()
                .take_bootstrap_response(1)
                .as_deref(),
            Some(b"<fixture-a/>".as_slice())
        );
        assert_eq!(
            policy
                .state_for_title("alpha-eu")
                .unwrap()
                .take_bootstrap_response(1)
                .as_deref(),
            Some(b"<fixture-a/>".as_slice())
        );
        assert_eq!(
            policy
                .state_for_title("beta")
                .unwrap()
                .take_bootstrap_response(1)
                .as_deref(),
            Some(b"<fixture-b/>\xE0\x80\x80".as_slice())
        );
    }
}
