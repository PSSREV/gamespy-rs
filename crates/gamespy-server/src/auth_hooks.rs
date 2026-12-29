//! Unified AuthService / GP lifecycle middleware hooks for `gamespy-server`.
//!
//! Core daemon and registry code invokes these trait objects at fixed
//! lifecycle points without embedding title-specific state or policy logic.
//! When no extended config attaches a hook to a title, [`TitleAuthHooks`] is
//! empty and every lifecycle point runs as a zero-allocation No-Op (standard
//! `LoginPs3Cert` / `LoginRemoteAuth` behavior unchanged).

use crate::state::TitleConfig;
use gamespy_proto::authservice::{AuthDialect, RemoteAuthRequest};
use gamespy_runtime::auth;
use rootcause::prelude::*;
use serde::Deserialize;
use std::{collections::HashSet, io::Read as _, path::Path, sync::Arc};

/// Matches `credentials::MAX_REMOTE_AUTH_GAMES`.
pub(crate) const MAX_TITLE_IDS: usize = 256;

/// Shared single-table or array-of-tables TOML rule list for opt-in hook configs.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub(crate) enum OneOrMany<T> {
    Single(T),
    Multiple(Vec<T>),
}

impl<T> OneOrMany<T> {
    pub(crate) fn rules(&self) -> &[T] {
        match self {
            Self::Single(rule) => std::slice::from_ref(rule),
            Self::Multiple(rules) => rules.as_slice(),
        }
    }

    pub(crate) fn rules_mut(&mut self) -> &mut [T] {
        match self {
            Self::Single(rule) => std::slice::from_mut(rule),
            Self::Multiple(rules) => rules.as_mut_slice(),
        }
    }
}

/// Validate a non-empty list of hook rules with disjoint `title_ids` (up to [`MAX_TITLE_IDS`]).
pub(crate) fn validate_rule_set<T>(
    rules: &[T],
    invalid_message: &'static str,
    mut validate_rule: impl FnMut(&T) -> rootcause::Result<&[String]>,
) -> rootcause::Result<()> {
    if rules.is_empty() {
        bail!("{invalid_message}");
    }
    let mut seen = HashSet::new();
    for rule in rules {
        let title_ids = validate_rule(rule)?;
        validate_title_ids(title_ids, invalid_message)?;
        for title_id in title_ids {
            if !seen.insert(title_id.as_str()) || seen.len() > MAX_TITLE_IDS {
                bail!("{invalid_message}");
            }
        }
    }
    Ok(())
}

/// Read an opaque, non-empty response fixture bounded to `max_bytes`.
pub(crate) fn load_bounded_response_file(
    path: &Path,
    max_bytes: usize,
    read_message: &'static str,
    size_message: &'static str,
) -> rootcause::Result<Arc<[u8]>> {
    let read_err = |source: std::io::Error| {
        report!("{read_message}").attach(format!("kind={:?}", source.kind()))
    };
    let file = std::fs::File::open(path).map_err(read_err)?;
    let mut bytes = Vec::new();
    file.take((max_bytes + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(read_err)?;
    if bytes.is_empty() || bytes.len() > max_bytes {
        bail!("{size_message}");
    }
    Ok(Arc::from(bytes))
}

/// Returns whether `title_id` matches `TitleConfig`'s registration grammar.
pub(crate) fn is_valid_title_id(title_id: &str) -> bool {
    (1..=64).contains(&title_id.len())
        && title_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// Shared `title_ids` allowlist validator for opt-in daemon hook tables.
pub(crate) fn validate_title_ids(
    title_ids: &[String],
    invalid_message: &'static str,
) -> rootcause::Result<()> {
    if title_ids.is_empty() || title_ids.len() > MAX_TITLE_IDS {
        bail!("{invalid_message}");
    }
    let mut seen = HashSet::with_capacity(title_ids.len());
    for title_id in title_ids {
        if !is_valid_title_id(title_id) || !seen.insert(title_id.as_str()) {
            bail!("{invalid_message}");
        }
    }
    Ok(())
}

/// Raw HTTP body override returned by [`AuthHook::before_remote_auth_issued`].
///
/// The body is opaque bytes (not required to be UTF-8) and is never logged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RawResponseOverride {
    pub event: &'static str,
    pub body: Arc<[u8]>,
}

/// Registration context passed to each configured [`AuthHookFactory`].
pub(crate) struct HookRegistration<'a> {
    pub config: &'a TitleConfig,
    pub has_remote_auth: bool,
}

/// Borrowed per-request context passed to RemoteAuth issuance lifecycle hooks.
pub(crate) struct RemoteAuthContext<'a> {
    /// Part of the extension-point contract for future `AuthHook` implementors.
    #[allow(dead_code)]
    pub title: &'a TitleConfig,
    /// Part of the extension-point contract for future `AuthHook` implementors.
    #[allow(dead_code)]
    pub dialect: AuthDialect,
    pub profile_id: u32,
}

/// Validate and resolve relative paths for all built-in AuthService hook
/// configuration sections loaded by `daemon::Config`.
pub(crate) fn prepare_configs(
    base: &Path,
    has_remote_auth: bool,
    bootstrap: Option<&mut crate::bootstrap::Config>,
    fixture_sequence: Option<&mut crate::fixture_sequence::Config>,
    with_game_id: Option<&crate::with_game_id::Config>,
    gp_login: Option<&crate::gp_login::Config>,
) -> rootcause::Result<()> {
    if let Some(bootstrap) = bootstrap.as_deref() {
        bootstrap.validate()?;
    }
    if let Some(fixture_sequence) = fixture_sequence.as_deref() {
        fixture_sequence.validate()?;
    }
    if let (Some(bootstrap), Some(fixture_sequence)) =
        (bootstrap.as_deref(), fixture_sequence.as_deref())
    {
        let bootstrap_titles: HashSet<&str> = bootstrap
            .rules()
            .iter()
            .flat_map(|rule| rule.title_ids.iter().map(String::as_str))
            .collect();
        if fixture_sequence
            .rules()
            .iter()
            .flat_map(|rule| rule.title_ids.iter())
            .any(|title_id| bootstrap_titles.contains(title_id.as_str()))
        {
            bail!("stock_client_fixture_sequence title_ids overlap stock_client_bootstrap");
        }
    }
    if let Some(bootstrap) = bootstrap {
        bootstrap.resolve_paths(base);
        if !has_remote_auth {
            bail!("stock_client_bootstrap requires remote_auth");
        }
    }
    if let Some(fixture_sequence) = fixture_sequence {
        fixture_sequence.resolve_paths(base);
        if !has_remote_auth {
            bail!("stock_client_fixture_sequence requires remote_auth");
        }
    }
    if let Some(with_game_id) = with_game_id {
        with_game_id.validate()?;
    }
    if let Some(gp_login) = gp_login {
        gp_login.validate()?;
    }
    Ok(())
}

/// Instantiate all enabled built-in [`AuthHookFactory`] providers.
pub(crate) fn load_factories(
    bootstrap: Option<&crate::bootstrap::Config>,
    fixture_sequence: Option<&crate::fixture_sequence::Config>,
    with_game_id: Option<&crate::with_game_id::Config>,
    gp_login: Option<&crate::gp_login::Config>,
) -> rootcause::Result<Vec<Box<dyn AuthHookFactory>>> {
    let mut factories: Vec<Box<dyn AuthHookFactory>> = Vec::new();
    if let Some(bootstrap) = bootstrap {
        factories.push(Box::new(
            crate::bootstrap::Policy::load(bootstrap)
                .context("load stock_client_bootstrap policy")?,
        ));
    }
    if let Some(fixture_sequence) = fixture_sequence {
        factories.push(Box::new(
            crate::fixture_sequence::Policy::load(fixture_sequence)
                .context("load stock_client_fixture_sequence policy")?,
        ));
    }
    if let Some(with_game_id) = with_game_id {
        factories.push(Box::new(
            crate::with_game_id::Policy::load(with_game_id)
                .context("load stock_client_with_game_id policy")?,
        ));
    }
    if let Some(gp_login) = gp_login {
        factories.push(Box::new(
            crate::gp_login::Policy::load(gp_login).context("load stock_client_gp_login policy")?,
        ));
    }
    Ok(factories)
}

/// Per-title lifecycle hook for AuthService and GP confirmation events.
///
/// Every method defaults to a No-Op so a concrete module only overrides the
/// lifecycle points it owns. Implementations live on `Arc<Title>`, must be
/// `Send + Sync`, use interior mutability (`Mutex`/atomics) for per-title
/// state, and never mutate signed certificate transcripts or credential IDs.
pub(crate) trait AuthHook: Send + Sync {
    /// Admit a non-standard AuthService wire dialect for this title.
    /// [`AuthDialect::Standard`] is always admitted without consulting hooks.
    fn admits_dialect(&self, _dialect: AuthDialect) -> bool {
        false
    }

    /// Run title-specific claim validation during `claim_remote_auth`, after
    /// token/challenge validation and **before** `claim_pending` consumes the
    /// one-use token.
    fn validate_remote_auth_claim(
        &self,
        _remote: &RemoteAuthRequest,
        _title: &TitleConfig,
    ) -> Result<(), auth::Refusal> {
        Ok(())
    }

    /// Run after a valid RemoteAuth claim and before normal RSA key
    /// generation, signing, or retention. Returning `Some` short-circuits
    /// normal issuance, revokes the pending token, and serves `body` verbatim.
    fn before_remote_auth_issued(
        &self,
        _ctx: &RemoteAuthContext<'_>,
    ) -> Option<RawResponseOverride> {
        None
    }

    /// Run after a normal signed RemoteAuth credential is retained.
    fn after_remote_auth_issued(&self, _ctx: &RemoteAuthContext<'_>) {}

    /// Run when a GP login ticket is delivered for `profile_id`.
    fn on_gp_login_confirmed(&self, _profile_id: u32) {}

    /// Optional GP `\login\` `partnerid` override when distinct from AuthService `partnercode`.
    fn gp_partner_id_override(&self) -> Option<i64> {
        None
    }

    /// Optional GP `\login\` `namespaceid` override when distinct from AuthService `namespaceid`.
    fn gp_namespace_id_override(&self) -> Option<i64> {
        None
    }
}

/// Daemon-level provider loaded from extended configuration that instantiates
/// per-title [`AuthHook`] trait objects during `Registry::register`.
pub(crate) trait AuthHookFactory: Send + Sync {
    fn build_for_title(&self, reg: &HookRegistration<'_>) -> Option<Box<dyn AuthHook>>;
}

/// Per-`Title` ordered collection of active [`AuthHook`] trait objects.
///
/// Empty by default (No-Op) so standard titles pay zero allocations and zero
/// virtual dispatch overhead.
#[derive(Default)]
pub(crate) struct TitleAuthHooks {
    hooks: Vec<Box<dyn AuthHook>>,
}

impl TitleAuthHooks {
    pub(crate) fn from_factories(
        factories: &[Box<dyn AuthHookFactory>],
        reg: &HookRegistration<'_>,
    ) -> Self {
        let hooks = factories
            .iter()
            .filter_map(|factory| factory.build_for_title(reg))
            .collect();
        Self { hooks }
    }

    /// Standard dialect is always admitted; non-standard dialects require at
    /// least one attached hook to admit them.
    pub(crate) fn admits_dialect(&self, dialect: AuthDialect) -> bool {
        dialect == AuthDialect::Standard
            || self.hooks.iter().any(|hook| hook.admits_dialect(dialect))
    }

    /// Run every attached claim validator in registration order.
    pub(crate) fn validate_remote_auth_claim(
        &self,
        remote: &RemoteAuthRequest,
        title: &TitleConfig,
    ) -> Result<(), auth::Refusal> {
        for hook in &self.hooks {
            hook.validate_remote_auth_claim(remote, title)?;
        }
        Ok(())
    }

    /// Return the first raw response override produced by attached hooks.
    pub(crate) fn before_remote_auth_issued(
        &self,
        ctx: &RemoteAuthContext<'_>,
    ) -> Option<RawResponseOverride> {
        self.hooks
            .iter()
            .find_map(|hook| hook.before_remote_auth_issued(ctx))
    }

    pub(crate) fn after_remote_auth_issued(&self, ctx: &RemoteAuthContext<'_>) {
        for hook in &self.hooks {
            hook.after_remote_auth_issued(ctx);
        }
    }

    pub(crate) fn on_gp_login_confirmed(&self, profile_id: u32) {
        for hook in &self.hooks {
            hook.on_gp_login_confirmed(profile_id);
        }
    }

    pub(crate) fn gp_partner_id_override(&self) -> Option<i64> {
        self.hooks
            .iter()
            .find_map(|hook| hook.gp_partner_id_override())
    }

    pub(crate) fn gp_namespace_id_override(&self) -> Option<i64> {
        self.hooks
            .iter()
            .find_map(|hook| hook.gp_namespace_id_override())
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.hooks.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.hooks.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{Capability, Registration};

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

    struct AdmitOnly(AuthDialect);
    impl AuthHook for AdmitOnly {
        fn admits_dialect(&self, dialect: AuthDialect) -> bool {
            dialect == self.0
        }
    }

    struct StaticFactory(AuthDialect);
    impl AuthHookFactory for StaticFactory {
        fn build_for_title(&self, reg: &HookRegistration<'_>) -> Option<Box<dyn AuthHook>> {
            (reg.config.title_id == "opted-in")
                .then(|| Box::new(AdmitOnly(self.0)) as Box<dyn AuthHook>)
        }
    }

    #[test]
    fn default_hooks_are_noop_and_admit_only_standard_dialect() {
        let title = title_config("std", 1);
        let ctx = RemoteAuthContext {
            title: &title,
            dialect: AuthDialect::Standard,
            profile_id: 7,
        };
        let hooks = TitleAuthHooks::default();
        assert!(hooks.is_empty());
        assert!(hooks.admits_dialect(AuthDialect::Standard));
        assert!(!hooks.admits_dialect(AuthDialect::WithGameId));
        assert!(hooks.before_remote_auth_issued(&ctx).is_none());
        hooks.after_remote_auth_issued(&ctx);
        hooks.on_gp_login_confirmed(7);
    }

    #[test]
    fn factories_attach_hooks_only_for_matching_titles() {
        let factories: Vec<Box<dyn AuthHookFactory>> =
            vec![Box::new(StaticFactory(AuthDialect::WithGameId))];
        let opted_in = title_config("opted-in", 1);
        let attached = TitleAuthHooks::from_factories(
            &factories,
            &HookRegistration {
                config: &opted_in,
                has_remote_auth: true,
            },
        );
        assert_eq!(attached.len(), 1);
        assert!(attached.admits_dialect(AuthDialect::Standard));
        assert!(attached.admits_dialect(AuthDialect::WithGameId));

        let other = title_config("other", 2);
        let unattached = TitleAuthHooks::from_factories(
            &factories,
            &HookRegistration {
                config: &other,
                has_remote_auth: true,
            },
        );
        assert!(unattached.is_empty());
        assert!(!unattached.admits_dialect(AuthDialect::WithGameId));
    }
}
