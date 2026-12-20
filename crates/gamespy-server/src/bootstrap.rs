//! Optional stock-client bootstrap response staging.
//!
//! Disabled unless configured. When enabled for a title, the first
//! `LoginRemoteAuth` response after an account/session reset is replaced with an
//! operator-supplied opaque response body (the stock-client bootstrap fixture;
//! legacy clients may require non-UTF-8 overlong encodings); after the client
//! retries from `LoginPs3Cert`, the next `LoginRemoteAuth` receives normal
//! operator-signed issuance. A small per-account state machine prevents a
//! restarted/unpatched client from remaining stuck on normal responses after an
//! interrupted bootstrap attempt.
//!
//! Current scope notes:
//! - One `[stock_client_bootstrap]` table shares a single `response_file` across
//!   its `title_ids` allowlist. If multiple titles ever require distinct
//!   bootstrap payloads on the same daemon, extend the config to a per-title
//!   mapping or array of tables.
//! - GP session end resets staging immediately (including if a title also
//!   enables `detached_session_ttl_seconds > 0`). Only GP-connected titles
//!   (such as F.E.A.R. 2) are currently intended to opt in.

use gamespy_runtime::session::AUTH_TOKEN_TTL;
use rootcause::prelude::*;
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet},
    io::Read as _,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Instant,
};

const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_TRACKED_ACCOUNTS: usize = 4096;
const MAX_TITLE_IDS: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    pub title_ids: Vec<String>,
    pub response_file: PathBuf,
}

impl Config {
    pub(crate) fn validate(&self) -> rootcause::Result<()> {
        const INVALID: &str = "invalid stock_client_bootstrap config";
        if self.title_ids.is_empty() || self.title_ids.len() > MAX_TITLE_IDS {
            bail!("{INVALID}");
        }
        let mut seen = HashSet::with_capacity(self.title_ids.len());
        for title_id in &self.title_ids {
            if !(1..=64).contains(&title_id.len())
                || !title_id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
                || !seen.insert(title_id.as_str())
            {
                bail!("{INVALID}");
            }
        }
        if self.response_file.as_os_str().is_empty() {
            bail!("{INVALID}");
        }
        Ok(())
    }
}

#[derive(Clone)]
pub(crate) struct Policy {
    title_ids: HashSet<String>,
    response: Arc<[u8]>,
}

impl Policy {
    pub(crate) fn load(config: &Config) -> rootcause::Result<Self> {
        let file = std::fs::File::open(&config.response_file).map_err(|source| {
            report!("cannot read stock_client_bootstrap response file")
                .attach(format!("kind={:?}", source.kind()))
        })?;
        let mut bytes = Vec::new();
        file.take((MAX_RESPONSE_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|source| {
                report!("cannot read stock_client_bootstrap response file")
                    .attach(format!("kind={:?}", source.kind()))
            })?;
        if bytes.is_empty() || bytes.len() > MAX_RESPONSE_BYTES {
            bail!("invalid stock_client_bootstrap response size");
        }
        Ok(Self {
            title_ids: config.title_ids.iter().cloned().collect(),
            response: Arc::from(bytes),
        })
    }

    pub(crate) fn allows_title(&self, title_id: &str) -> bool {
        self.title_ids.contains(title_id)
    }

    pub(crate) fn state(&self) -> State {
        State {
            response: self.response.clone(),
            inner: Mutex::new(StateInner::default()),
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test(title_ids: &[&str], response: &[u8]) -> Self {
        Self {
            title_ids: title_ids.iter().map(|id| (*id).to_owned()).collect(),
            response: Arc::from(response),
        }
    }
}

/// Per-account stage stored in `StateInner::accounts`.
///
/// Absence from the map represents the initial/reset state ("serve bootstrap
/// fixture on the next `LoginRemoteAuth`"), so logged-out accounts never occupy
/// map capacity or falsely promote on a subsequent GP login.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    NormalArmed,
    NormalSent,
    PatchedActive { gp_session: u64 },
}

struct Entry {
    stage: Stage,
    touched: Instant,
}

#[derive(Default)]
struct StateInner {
    next_gp_session: u64,
    accounts: HashMap<u32, Entry>,
}

impl StateInner {
    fn next_session_id(&mut self) -> u64 {
        self.next_gp_session = self.next_gp_session.wrapping_add(1);
        if self.next_gp_session == 0 {
            self.next_gp_session = 1;
        }
        self.next_gp_session
    }

    fn ensure_capacity(&mut self, profile_id: u32, now: Instant) {
        if self.accounts.contains_key(&profile_id) || self.accounts.len() < MAX_TRACKED_ACCOUNTS {
            return;
        }
        self.accounts.retain(|_, entry| {
            matches!(entry.stage, Stage::PatchedActive { .. })
                || now.saturating_duration_since(entry.touched) < AUTH_TOKEN_TTL
        });
        if self.accounts.len() >= MAX_TRACKED_ACCOUNTS {
            // Prefer evicting transient pre-GP entries over actively connected GP sessions.
            let victim = self
                .accounts
                .iter()
                .filter(|(_, entry)| !matches!(entry.stage, Stage::PatchedActive { .. }))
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
            match entry.stage {
                Stage::NormalArmed => {
                    let expired = now.saturating_duration_since(entry.touched) >= AUTH_TOKEN_TTL;
                    entry.touched = now;
                    if expired {
                        Some(self.response.clone())
                    } else {
                        None
                    }
                }
                Stage::NormalSent => {
                    // A normal response was sent but no GP login was delivered;
                    // recover a restarted/unpatched client with the fixture again.
                    entry.stage = Stage::NormalArmed;
                    entry.touched = now;
                    Some(self.response.clone())
                }
                Stage::PatchedActive { .. } => {
                    // Live GP sessions never expire into FixtureNext on TTL.
                    entry.touched = now;
                    None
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
        if let Some(entry) = inner.accounts.get_mut(&profile_id) {
            match entry.stage {
                Stage::NormalArmed => {
                    entry.stage = Stage::NormalSent;
                    entry.touched = now;
                }
                Stage::NormalSent | Stage::PatchedActive { .. } => {
                    entry.touched = now;
                }
            }
        } else {
            // Re-establish `NormalSent` if evicted (or cleared by a concurrent
            // GP logout) while RSA issuance was in flight.
            inner.ensure_capacity(profile_id, now);
            inner.accounts.insert(
                profile_id,
                Entry {
                    stage: Stage::NormalSent,
                    touched: now,
                },
            );
        }
    }

    /// A GP login ticket was delivered for this account.
    ///
    /// Returns a session correlation token when the account transitions to (or
    /// refreshes) `PatchedActive`; the matching `ActiveTitleTicket` passes this
    /// token back to [`Self::gp_session_end`] so an older closing GP connection
    /// can never clobber a newer superseding GP session.
    pub(crate) fn gp_login(&self, profile_id: u32) -> Option<u64> {
        self.gp_login_at(profile_id, Instant::now())
    }

    fn gp_login_at(&self, profile_id: u32, now: Instant) -> Option<u64> {
        let mut inner = self.inner.lock().unwrap();
        let stage = inner.accounts.get(&profile_id).map(|e| (e.stage, e.touched))?;
        match stage {
            (Stage::PatchedActive { .. }, _) => {
                let gp_session = inner.next_session_id();
                if let Some(entry) = inner.accounts.get_mut(&profile_id) {
                    entry.stage = Stage::PatchedActive { gp_session };
                    entry.touched = now;
                }
                Some(gp_session)
            }
            (Stage::NormalSent, touched) => {
                if now.saturating_duration_since(touched) >= AUTH_TOKEN_TTL {
                    inner.accounts.remove(&profile_id);
                    None
                } else {
                    let gp_session = inner.next_session_id();
                    if let Some(entry) = inner.accounts.get_mut(&profile_id) {
                        entry.stage = Stage::PatchedActive { gp_session };
                        entry.touched = now;
                    }
                    Some(gp_session)
                }
            }
            (Stage::NormalArmed, touched) => {
                if now.saturating_duration_since(touched) >= AUTH_TOKEN_TTL {
                    inner.accounts.remove(&profile_id);
                }
                None
            }
        }
    }

    /// A GP presence session ended (logout, disconnect, timeout, revoke).
    ///
    /// Only resets the account when `gp_session` still matches the currently
    /// active GP session for `profile_id`.
    pub(crate) fn gp_session_end(&self, profile_id: u32, gp_session: u64) {
        let mut inner = self.inner.lock().unwrap();
        if matches!(
            inner.accounts.get(&profile_id),
            Some(Entry {
                stage: Stage::PatchedActive {
                    gp_session: active,
                },
                ..
            }) if *active == gp_session
        ) {
            inner.accounts.remove(&profile_id);
        }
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
    fn fixture_then_normal_then_patched() {
        let state = state();
        assert_eq!(login_step(&state, 7).as_deref(), Some(FIXTURE));
        assert_eq!(login_step(&state, 7), None);
        assert!(state.gp_login(7).is_some());
        assert_eq!(login_step(&state, 7), None);
        assert_eq!(login_step(&state, 7), None);
    }

    #[test]
    fn normal_without_gp_login_serves_fixture_again() {
        let state = state();
        assert_eq!(login_step(&state, 7).as_deref(), Some(FIXTURE));
        assert_eq!(login_step(&state, 7), None);
        // No gp_login happened: recover a restarted/unpatched client.
        assert_eq!(login_step(&state, 7).as_deref(), Some(FIXTURE));
        assert_eq!(login_step(&state, 7), None);
    }

    #[test]
    fn failed_normal_issuance_keeps_normal_armed_for_retry() {
        let state = state();
        assert_eq!(state.take_bootstrap_response(7).as_deref(), Some(FIXTURE));
        // Normal issuance starts (`None`) but fails before `record_normal_issued`.
        assert_eq!(state.take_bootstrap_response(7), None);
        // Retry still gets normal issuance instead of re-sending the bootstrap fixture.
        assert_eq!(state.take_bootstrap_response(7), None);
        state.record_normal_issued(7);
        // Now without GP login, a subsequent attempt recovers with the fixture.
        assert_eq!(state.take_bootstrap_response(7).as_deref(), Some(FIXTURE));
    }

    #[test]
    fn gp_session_end_resets_to_absent_and_blocks_false_promotion() {
        let state = state();
        // Fresh account: GP login before RemoteAuth does not mark patched.
        assert_eq!(state.gp_login(7), None);
        assert_eq!(login_step(&state, 7).as_deref(), Some(FIXTURE));
        // GP login while still NormalArmed (no normal cert issued yet) does not mark patched.
        assert_eq!(state.gp_login(7), None);
        assert_eq!(login_step(&state, 7), None);
        let session = state.gp_login(7).expect("NormalSent promotes on GP login");
        assert_eq!(login_step(&state, 7), None);
        state.gp_session_end(7, session);
        assert!(state.inner.lock().unwrap().accounts.is_empty());
        // After logout, a GP login before RemoteAuth behaves identically to a fresh account.
        assert_eq!(state.gp_login(7), None);
        assert_eq!(login_step(&state, 7).as_deref(), Some(FIXTURE));
        assert_eq!(login_step(&state, 7), None);
    }

    #[test]
    fn stale_gp_session_end_cannot_clobber_newer_gp_session() {
        let state = state();
        assert_eq!(login_step(&state, 7).as_deref(), Some(FIXTURE));
        assert_eq!(login_step(&state, 7), None);
        let session1 = state.gp_login(7).unwrap();
        let session2 = state.gp_login(7).unwrap();
        assert_ne!(session1, session2);

        // Session 1 finishes after Session 2 already delivered: must NOT reset.
        state.gp_session_end(7, session1);
        assert_eq!(login_step(&state, 7), None);

        // Session 2 finishes: resets cleanly.
        state.gp_session_end(7, session2);
        assert_eq!(login_step(&state, 7).as_deref(), Some(FIXTURE));
    }

    #[test]
    fn patched_active_survives_ttl_and_prefers_evicting_non_active() {
        let state = state();
        let start = Instant::now();
        assert_eq!(
            state.take_bootstrap_response_at(1, start).as_deref(),
            Some(FIXTURE)
        );
        assert_eq!(state.take_bootstrap_response_at(1, start), None);
        state.record_normal_issued(1);
        let session1 = state.gp_login_at(1, start).unwrap();

        let later = start + AUTH_TOKEN_TTL + Duration::from_secs(60);
        // Active GP session > 24h must NOT expire back to FixtureNext on RemoteAuth or GP relogin.
        assert_eq!(state.take_bootstrap_response_at(1, later), None);
        let session2 = state.gp_login_at(1, later).unwrap();
        assert_ne!(session1, session2);

        // Fill table to capacity with non-active entries newer than active entry 1.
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
        // Inserting one more account must keep active entry 1 and evict a non-active entry instead.
        assert_eq!(
            state
                .take_bootstrap_response_at((MAX_TRACKED_ACCOUNTS + 1) as u32, newer)
                .as_deref(),
            Some(FIXTURE)
        );
        let inner = state.inner.lock().unwrap();
        assert_eq!(inner.accounts.len(), MAX_TRACKED_ACCOUNTS);
        assert!(matches!(
            inner.accounts.get(&1),
            Some(Entry {
                stage: Stage::PatchedActive { gp_session },
                ..
            }) if *gp_session == session2
        ));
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
        let valid = Config {
            title_ids: vec!["fear2-ps3-blus30251".into()],
            response_file: PathBuf::from("fixture.xml"),
        };
        valid.validate().unwrap();
        for invalid in [
            Config {
                title_ids: Vec::new(),
                response_file: "fixture.xml".into(),
            },
            Config {
                title_ids: vec!["a".into(), "a".into()],
                response_file: "fixture.xml".into(),
            },
            Config {
                title_ids: vec!["bad title".into()],
                response_file: "fixture.xml".into(),
            },
            Config {
                title_ids: vec!["ok".into()],
                response_file: PathBuf::new(),
            },
        ] {
            assert!(invalid.validate().is_err());
        }
    }

    #[test]
    fn policy_load_rejects_empty_and_oversized_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fixture.xml");
        let cfg = Config {
            title_ids: vec!["alpha".into()],
            response_file: path.clone(),
        };

        std::fs::write(&path, b"").unwrap();
        assert!(Policy::load(&cfg).is_err());

        std::fs::write(&path, vec![b'a'; MAX_RESPONSE_BYTES + 1]).unwrap();
        assert!(Policy::load(&cfg).is_err());

        std::fs::write(&path, vec![b'a'; MAX_RESPONSE_BYTES]).unwrap();
        assert!(Policy::load(&cfg).is_ok());
    }
}
