//! Optional title-gated GP login identifier overrides for stock clients.
//!
//! Disabled unless `[stock_client_gp_login]` / `[[stock_client_gp_login]]` is
//! configured. Some stock console titles send different `partnerid` and/or
//! `namespaceid` values in GP `\login\` than the `partnercode` / `namespaceid`
//! they send to AuthService (for example, PS3 titles using AuthService `0`/`0`
//! and GP `33`/`40`). When configured for listed `title_ids`, GP login checks
//! those explicit identifiers instead of the AuthService values while leaving
//! AuthService validation and unlisted titles unchanged.

use crate::auth_hooks::{
    AuthHook, AuthHookFactory, HookRegistration, MAX_TITLE_IDS, validate_title_ids,
};
use rootcause::prelude::*;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};

const INVALID: &str = "invalid stock_client_gp_login config";

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RuleConfig {
    pub title_ids: Vec<String>,
    #[serde(default)]
    pub partner_id: Option<i64>,
    #[serde(default)]
    pub namespace_id: Option<i64>,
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

    pub(crate) fn validate(&self) -> rootcause::Result<()> {
        let rules = self.rules();
        if rules.is_empty() {
            bail!("{INVALID}");
        }
        let mut seen = HashSet::new();
        for rule in rules {
            validate_title_ids(&rule.title_ids, INVALID)?;
            if rule.partner_id.is_none() && rule.namespace_id.is_none() {
                bail!("{INVALID}");
            }
            for id in [rule.partner_id, rule.namespace_id].into_iter().flatten() {
                if !(0..=i64::from(i32::MAX)).contains(&id) {
                    bail!("{INVALID}");
                }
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Override {
    partner_id: Option<i64>,
    namespace_id: Option<i64>,
}

#[derive(Clone)]
pub(crate) struct Policy {
    overrides: HashMap<String, Override>,
}

impl Policy {
    pub(crate) fn load(config: &Config) -> rootcause::Result<Self> {
        config.validate()?;
        let mut overrides = HashMap::new();
        for rule in config.rules() {
            let entry = Override {
                partner_id: rule.partner_id,
                namespace_id: rule.namespace_id,
            };
            for title_id in &rule.title_ids {
                overrides.insert(title_id.clone(), entry);
            }
        }
        Ok(Self { overrides })
    }

    #[cfg(test)]
    pub(crate) fn for_test(
        title_ids: &[&str],
        partner_id: Option<i64>,
        namespace_id: Option<i64>,
    ) -> Self {
        let entry = Override {
            partner_id,
            namespace_id,
        };
        Self {
            overrides: title_ids
                .iter()
                .map(|id| ((*id).to_owned(), entry))
                .collect(),
        }
    }
}

struct GpLoginHook(Override);

impl AuthHook for GpLoginHook {
    fn gp_partner_id_override(&self) -> Option<i64> {
        self.0.partner_id
    }

    fn gp_namespace_id_override(&self) -> Option<i64> {
        self.0.namespace_id
    }
}

impl AuthHookFactory for Policy {
    fn build_for_title(&self, reg: &HookRegistration<'_>) -> Option<Box<dyn AuthHook>> {
        self.overrides
            .get(&reg.config.title_id)
            .copied()
            .map(|entry| Box::new(GpLoginHook(entry)) as Box<dyn AuthHook>)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{Capability, Registration};
    use crate::auth_hooks::TitleAuthHooks;
    use crate::state::TitleConfig;

    fn sample_title(title_id: &str) -> TitleConfig {
        TitleConfig::try_from(Registration {
            title_id: title_id.into(),
            game_name: "foxtrotps3".into(),
            game_id: 2991,
            product_id: 12434,
            partner_code: 0,
            namespace_id: 0,
            secret_key: "secret".into(),
            query_port: 27997,
            max_request_bytes: 262_144,
            capabilities: vec![Capability::Login as i32, Capability::Profile as i32],
            ..Registration::default()
        })
        .unwrap()
    }

    #[test]
    fn validates_rules_and_rejects_empty_overlap_and_out_of_range() {
        let valid = Config::Single(RuleConfig {
            title_ids: vec!["bltd-ps3-npub30224".into()],
            partner_id: Some(33),
            namespace_id: Some(40),
        });
        assert!(Policy::load(&valid).is_ok());

        for bad in [
            Config::Multiple(Vec::new()),
            Config::Single(RuleConfig {
                title_ids: vec!["bltd-ps3-npub30224".into()],
                partner_id: None,
                namespace_id: None,
            }),
            Config::Single(RuleConfig {
                title_ids: vec!["bltd-ps3-npub30224".into()],
                partner_id: Some(-1),
                namespace_id: Some(40),
            }),
            Config::Single(RuleConfig {
                title_ids: vec!["bltd-ps3-npub30224".into()],
                partner_id: Some(33),
                namespace_id: Some(i64::from(i32::MAX) + 1),
            }),
            Config::Multiple(vec![
                RuleConfig {
                    title_ids: vec!["a".into()],
                    partner_id: Some(33),
                    namespace_id: None,
                },
                RuleConfig {
                    title_ids: vec!["a".into()],
                    partner_id: None,
                    namespace_id: Some(40),
                },
            ]),
            Config::Single(RuleConfig {
                title_ids: vec!["bad title".into()],
                partner_id: Some(33),
                namespace_id: None,
            }),
            Config::Multiple(vec![
                RuleConfig {
                    title_ids: (0..200).map(|i| format!("a-{i}")).collect(),
                    partner_id: Some(33),
                    namespace_id: None,
                },
                RuleConfig {
                    title_ids: (0..57).map(|i| format!("b-{i}")).collect(),
                    partner_id: Some(33),
                    namespace_id: None,
                },
            ]),
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn hook_applies_overrides_only_to_configured_titles() {
        let factories: Vec<Box<dyn AuthHookFactory>> = vec![Box::new(Policy::for_test(
            &["bltd-ps3-npub30224"],
            Some(33),
            Some(40),
        ))];
        let matched = sample_title("bltd-ps3-npub30224");
        let hooks = TitleAuthHooks::from_factories(
            &factories,
            &HookRegistration {
                config: &matched,
                has_remote_auth: true,
            },
        );
        assert_eq!(hooks.gp_partner_id_override(), Some(33));
        assert_eq!(hooks.gp_namespace_id_override(), Some(40));

        let other = sample_title("other-title");
        let other_hooks = TitleAuthHooks::from_factories(
            &factories,
            &HookRegistration {
                config: &other,
                has_remote_auth: true,
            },
        );
        assert_eq!(other_hooks.gp_partner_id_override(), None);
        assert_eq!(other_hooks.gp_namespace_id_override(), None);
    }
}
