//! Optional title-gated `WithGameId` AuthService dialect hook.
//!
//! Disabled unless `[stock_client_with_game_id]` is configured. For listed
//! `title_ids`, admits `LoginPs3CertWithGameId` / `LoginRemoteAuthWithGameId`
//! requests and enforces `remote.game_id == title.game_id` during
//! `claim_remote_auth` via the unified [`crate::auth_hooks`] lifecycle traits.
//! When omitted or for unlisted titles, no hook is attached and `WithGameId`
//! requests are refused/dropped as unsupported while standard titles remain
//! byte-for-byte unchanged.

use crate::{
    auth_hooks::{AuthHook, AuthHookFactory, HookRegistration, validate_title_ids},
    state::TitleConfig,
};
use gamespy_proto::authservice::{AuthDialect, RemoteAuthRequest};
use gamespy_runtime::auth;
use serde::Deserialize;
use std::collections::HashSet;

const INVALID: &str = "invalid stock_client_with_game_id config";

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    pub title_ids: Vec<String>,
}

impl Config {
    pub(crate) fn validate(&self) -> rootcause::Result<()> {
        validate_title_ids(&self.title_ids, INVALID)
    }
}

#[derive(Clone)]
pub(crate) struct Policy {
    title_ids: HashSet<String>,
}

impl Policy {
    pub(crate) fn load(config: &Config) -> rootcause::Result<Self> {
        config.validate()?;
        Ok(Self {
            title_ids: config.title_ids.iter().cloned().collect(),
        })
    }

    pub(crate) fn allows_title(&self, title_id: &str) -> bool {
        self.title_ids.contains(title_id)
    }

    #[cfg(test)]
    pub(crate) fn for_test(title_ids: &[&str]) -> Self {
        Self {
            title_ids: title_ids.iter().map(|id| (*id).to_owned()).collect(),
        }
    }
}

struct WithGameIdHook;

impl AuthHook for WithGameIdHook {
    fn admits_dialect(&self, dialect: AuthDialect) -> bool {
        dialect == AuthDialect::WithGameId
    }

    fn validate_remote_auth_claim(
        &self,
        remote: &RemoteAuthRequest,
        title: &TitleConfig,
    ) -> Result<(), auth::Refusal> {
        if remote.dialect == AuthDialect::WithGameId && remote.game_id != Some(title.game_id) {
            Err(auth::Refusal::Policy)
        } else {
            Ok(())
        }
    }
}

impl AuthHookFactory for Policy {
    fn build_for_title(&self, reg: &HookRegistration<'_>) -> Option<Box<dyn AuthHook>> {
        self.allows_title(&reg.config.title_id)
            .then(|| Box::new(WithGameIdHook) as Box<dyn AuthHook>)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{Capability, Registration};
    use crate::auth_hooks::TitleAuthHooks;

    fn sample_title(game_id: i64) -> TitleConfig {
        TitleConfig::try_from(Registration {
            title_id: "gome-ps3-npub30840".into(),
            game_name: "atlasps3".into(),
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
    fn config_validation_rejects_empty_duplicate_and_invalid_titles() {
        let valid = Config {
            title_ids: vec!["gome-ps3-npub30840".into()],
        };
        valid.validate().unwrap();
        let policy = Policy::load(&valid).unwrap();
        assert!(policy.allows_title("gome-ps3-npub30840"));
        assert!(!policy.allows_title("fear2-ps3-blus30251"));

        for invalid in [
            Config {
                title_ids: Vec::new(),
            },
            Config {
                title_ids: vec!["a".into(), "a".into()],
            },
            Config {
                title_ids: vec!["bad title".into()],
            },
            Config {
                title_ids: vec!["x".repeat(65)],
            },
            Config {
                title_ids: (0..=crate::auth_hooks::MAX_TITLE_IDS)
                    .map(|i| format!("t-{i}"))
                    .collect(),
            },
        ] {
            assert!(invalid.validate().is_err());
        }
    }

    #[test]
    fn with_game_id_hook_admits_dialect_and_validates_game_id_claim() {
        let factories: Vec<Box<dyn AuthHookFactory>> =
            vec![Box::new(Policy::for_test(&["gome-ps3-npub30840"]))];
        let title = sample_title(5692);
        let hooks = TitleAuthHooks::from_factories(
            &factories,
            &HookRegistration {
                config: &title,
                has_remote_auth: false,
            },
        );
        assert!(hooks.admits_dialect(AuthDialect::Standard));
        assert!(hooks.admits_dialect(AuthDialect::WithGameId));
        let matching = RemoteAuthRequest {
            dialect: AuthDialect::WithGameId,
            game_id: Some(5692),
            ..RemoteAuthRequest::default()
        };
        assert_eq!(hooks.validate_remote_auth_claim(&matching, &title), Ok(()));

        for bad_game_id in [None, Some(4543)] {
            let mismatch = RemoteAuthRequest {
                dialect: AuthDialect::WithGameId,
                game_id: bad_game_id,
                ..RemoteAuthRequest::default()
            };
            assert_eq!(
                hooks.validate_remote_auth_claim(&mismatch, &title),
                Err(auth::Refusal::Policy)
            );
        }

        let standard = RemoteAuthRequest {
            dialect: AuthDialect::Standard,
            game_id: None,
            ..RemoteAuthRequest::default()
        };
        assert_eq!(hooks.validate_remote_auth_claim(&standard, &title), Ok(()));
    }
}
