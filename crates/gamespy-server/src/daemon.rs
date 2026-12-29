use crate::{
    api::ALPN,
    auth_hooks, bootstrap, fixture_sequence, frontend_service, gp_login,
    rate_limit::IpRateLimiter,
    state::{Player, Registry, Title, canonical_socket_addr, exactly_one, strip_host_port},
    with_game_id,
};
use gamespy_proto::{authservice, ports};
use gamespy_runtime::{auth, browser, discovery, gp, listener::StopSignal};
use rootcause::prelude::*;
use serde::Deserialize;
use std::{
    cell::RefCell,
    future::Future,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tracing::Instrument;

pub use crate::credentials::RemoteAuthPolicy;

const IO_TIMEOUT: Duration = Duration::from_secs(10);
const SHUTDOWN_GRACE_PERIOD: Duration = Duration::from_secs(2);
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(50);
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 1024 * 1024;
const MAX_HTTP_READ_BYTES: usize = MAX_HTTP_BODY_BYTES + MAX_HTTP_HEADER_BYTES;
const AUTH_SERVICE_PATH: &str = "/AuthService/AuthService.asmx";
const MOTD_PATH: &str = "/motd/motd.asp";
const DEFAULT_NATNEG_MAX_NEGOTIATIONS: usize = 4096;

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NatNegConfig {
    /// Explicit NAT negotiation UDP bind addresses (e.g. three distinct IPs on
    /// port 27901 for symmetric NAT prediction / NATify, plus an optional
    /// alternate-port ERT socket). Defaults to `[<bind>:27901]`.
    #[serde(default)]
    pub binds: Vec<SocketAddr>,
    /// Maximum concurrent pending negotiations held in memory. Defaults to 4096.
    #[serde(default)]
    pub max_negotiations: Option<usize>,
    /// Partner wait timeout in milliseconds before sending
    /// `FINISHED_ERROR_DEADBEAT_PARTNER`. Defaults to 30000 ms; `0` disables it.
    #[serde(default)]
    pub partner_wait_ms: Option<u64>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpConfig {
    pub bind: SocketAddr,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub bind: IpAddr,
    pub http: HttpConfig,
    pub frontend_service: frontend_service::Config,
    pub authority_pem: PathBuf,
    #[serde(default)]
    pub natneg: NatNegConfig,
    #[serde(default)]
    pub remote_auth: Option<RemoteAuthPolicy>,
    /// Optional title-gated first-login bootstrap response for stock clients.
    #[serde(default)]
    pub stock_client_bootstrap: Option<bootstrap::Config>,
    /// Optional title-gated ordered bootstrap fixture sequence for stock clients.
    #[serde(default)]
    pub stock_client_fixture_sequence: Option<fixture_sequence::Config>,
    /// Optional title-gated `WithGameId` AuthService dialect admission.
    #[serde(default)]
    pub stock_client_with_game_id: Option<with_game_id::Config>,
    /// Optional title-gated GP login identifier overrides (`partnerid`/`namespaceid`).
    #[serde(default)]
    pub stock_client_gp_login: Option<gp_login::Config>,
    #[serde(default)]
    pub ready_file: Option<PathBuf>,
}

impl Config {
    pub fn load(path: impl AsRef<Path>) -> rootcause::Result<Self> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path).context("read daemon config")?;
        let mut config: Self =
            toml::from_str(&text).map_err(|_| report!("invalid daemon config"))?;
        let base = path.parent().unwrap_or(Path::new("."));
        for candidate in [
            &mut config.frontend_service.tls.certificate_chain_pem,
            &mut config.frontend_service.tls.private_key_pem,
            &mut config.authority_pem,
        ]
        .into_iter()
        .chain(&mut config.ready_file)
        {
            if candidate.is_relative() {
                *candidate = base.join(&*candidate);
            }
        }
        if let Some(policy) = &config.remote_auth {
            policy.validate()?;
        }
        auth_hooks::prepare_configs(
            base,
            config.remote_auth.is_some(),
            config.stock_client_bootstrap.as_mut(),
            config.stock_client_fixture_sequence.as_mut(),
            config.stock_client_with_game_id.as_ref(),
            config.stock_client_gp_login.as_ref(),
        )?;
        if config.natneg.max_negotiations == Some(0) {
            bail!("invalid natneg max_negotiations");
        }
        Ok(config)
    }
}

struct NatNegObserver;

impl gamespy_runtime::observe::Observer for NatNegObserver {
    fn event(&self, service: &str, message: &str) {
        if message.starts_with("anomaly:") {
            tracing::warn!(service, "{message}");
        } else {
            tracing::info!(service, "{message}");
        }
    }

    fn peer_event(&self, service: &str, peer: SocketAddr, message: &str) {
        if message.starts_with("anomaly:")
            || message.starts_with("drop trace:")
            || message.starts_with("natify ert skipped")
            || message.contains("could not be sent")
            || message.contains(" failed")
        {
            tracing::warn!(service, %peer, "{message}");
        } else if message.starts_with("report trace:")
            || message.starts_with("connect address")
            || message.starts_with("no partner")
        {
            tracing::info!(service, %peer, "{message}");
        } else {
            tracing::debug!(service, %peer, "{message}");
        }
    }
}

pub fn run(config: Config) -> rootcause::Result<()> {
    tokio::runtime::Runtime::new()
        .context("create tokio runtime")?
        .block_on(run_async(config))
}

#[track_caller]
fn bind_socket<S>(
    service: &'static str,
    context: &'static str,
    address: SocketAddr,
    bind: impl FnOnce(SocketAddr) -> std::io::Result<S>,
    local_addr: impl FnOnce(&S) -> std::io::Result<SocketAddr>,
) -> rootcause::Result<(S, SocketAddr)> {
    let socket = bind(address)
        .context(context)
        .attach_with(|| format!("service={service}"))
        .attach_with(|| format!("address={address}"))?;
    let local = local_addr(&socket)
        .context("read local address")
        .attach_with(|| format!("service={service}"))?;
    Ok((socket, local))
}

#[track_caller]
fn bind_tcp(
    service: &'static str,
    address: SocketAddr,
) -> rootcause::Result<(std::net::TcpListener, SocketAddr)> {
    bind_socket(
        service,
        "bind TCP listener",
        address,
        std::net::TcpListener::bind,
        std::net::TcpListener::local_addr,
    )
}

#[track_caller]
fn bind_udp(
    service: &'static str,
    address: SocketAddr,
) -> rootcause::Result<(std::net::UdpSocket, SocketAddr)> {
    bind_socket(
        service,
        "bind UDP socket",
        address,
        std::net::UdpSocket::bind,
        std::net::UdpSocket::local_addr,
    )
}

#[track_caller]
fn runtime_report(service: &'static str, stage: &'static str, message: String) -> Report {
    report!(message)
        .context(stage)
        .attach(format!("service={service}"))
        .into_dynamic()
}

#[track_caller]
fn title_report(title: &Title, message: &'static str) -> Report {
    report!(message)
        .attach(format!("title={}", title.config.title_id))
        .into_dynamic()
}

#[track_caller]
fn title_refusal_report(title: &Title, message: &'static str, refusal: auth::Refusal) -> Report {
    report!(message)
        .attach(format!("title={}", title.config.title_id))
        .attach(format!("refusal={refusal:?}"))
        .into_dynamic()
}

fn title_routes<T>(
    registry: &Arc<Registry>,
    map: impl Fn(Arc<Title>) -> T + Send + Sync + 'static,
) -> impl Fn() -> Vec<T> + Send + Sync + 'static {
    let shared = registry.clone();
    move || shared.snapshot().into_iter().map(&map).collect()
}

fn spawn_core<E>(
    tasks: &mut tokio::task::JoinSet<rootcause::Result<()>>,
    signal: &StopSignal,
    work: impl Future<Output = Result<(), E>> + Send + 'static,
    map_err: impl FnOnce(E) -> Report + Send + 'static,
) {
    let stop = signal.clone();
    tasks.spawn(async move {
        until_stopped(&stop, work)
            .await
            .unwrap_or(Ok(()))
            .map_err(map_err)
    });
}

async fn run_async(config: Config) -> rootcause::Result<()> {
    let remote_auth_policy = config
        .remote_auth
        .as_ref()
        .map(RemoteAuthPolicy::parse)
        .transpose()
        .context("parse remote_auth policy")?;
    let auth_hook_factories = auth_hooks::load_factories(
        config.stock_client_bootstrap.as_ref(),
        config.stock_client_fixture_sequence.as_ref(),
        config.stock_client_with_game_id.as_ref(),
        config.stock_client_gp_login.as_ref(),
    )?;
    let frontend_tls = config
        .frontend_service
        .server_config()
        .context("load frontend TLS configuration")?;
    let authority_bytes =
        zeroize::Zeroizing::new(std::fs::read(&config.authority_pem).map_err(|source| {
            report!("cannot read authority PEM").attach(format!("kind={:?}", source.kind()))
        })?);
    let authority = Arc::new(
        auth::Runtime::from_private_key_pem(&authority_bytes)
            .map_err(|_| report!("invalid authority PEM"))?,
    );

    let (frontend_socket, frontend_addr) = bind_udp("frontend QUIC", config.frontend_service.bind)?;
    let ip = config.bind;
    let (http_socket, http_addr) = bind_tcp("http", config.http.bind)?;
    let (gp_socket, gp_addr) = bind_tcp("gp", SocketAddr::new(ip, ports::GP))?;
    let (browser_socket, browser_addr) = bind_tcp("browser", SocketAddr::new(ip, ports::BROWSER))?;
    let (available, avail_addr) =
        bind_udp("availability", SocketAddr::new(ip, ports::AVAILABILITY))?;
    let nat_bind_addrs = if config.natneg.binds.is_empty() {
        vec![SocketAddr::new(ip, ports::NATNEG)]
    } else {
        config.natneg.binds.clone()
    };
    let (nat_sockets, nat_addrs): (Vec<_>, Vec<_>) = nat_bind_addrs
        .into_iter()
        .map(|addr| bind_udp("natneg", addr))
        .collect::<rootcause::Result<Vec<_>>>()?
        .into_iter()
        .unzip();

    let alpn = std::str::from_utf8(ALPN).expect("static ASCII ALPN");
    let mut ready = serde_json::json!({
        "pid": std::process::id(),
        "frontend_service": {
            "address": frontend_addr,
            "transport": "udp/quic",
            "alpn": alpn,
            "authentication": "noop-unimplemented",
        },
        "http": http_addr,
        "gp": gp_addr,
        "browser": browser_addr,
        "availability": avail_addr,
        "natneg": nat_addrs[0],
    });
    if nat_addrs.len() > 1 {
        ready["natneg_binds"] = serde_json::json!(nat_addrs);
    }
    let registry = Arc::new(
        Registry::new(
            remote_auth_policy.map(|policy| (authority.authority().verifier().clone(), policy)),
        )
        .with_auth_hook_factories(auth_hook_factories),
    );
    let relay = browser::Relay::from_qr2_socket(&available).context("create browser relay")?;
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(frontend_tls),
        frontend_socket,
        Arc::new(quinn::TokioRuntime),
    )
    .context("create frontend QUIC endpoint")?;
    let stop = StopSignal::default();
    let ip_limiter = Arc::new(IpRateLimiter::new());
    let ip_check = ip_limiter.as_check();

    let gp = gp::SessionSocket::scoped_dynamic(
        title_routes(&registry, |title| gp::Route {
            config: gp::Config {
                game_name: title.config.game_name.clone(),
                game_id: title.config.game_id,
            },
            scope: Some(title.scope()),
            backend: title,
        }),
        gp_socket,
    )
    .map_err(|message| runtime_report("gp", "initialize gp listener", message))?
    .with_ip_limiter(ip_check.clone());

    let browser = browser::SessionSocket::scoped_dynamic(
        title_routes(&registry, |title| browser::Route {
            config: browser::Config {
                game_name: title.config.game_name.clone(),
                secret_key: Some(title.config.secret_key.clone()),
            },
            scope: Some(title.scope()),
            registry: title as discovery::SharedRegistry,
        }),
        browser_socket,
        relay.clone(),
    )
    .map_err(|message| runtime_report("browser", "initialize browser listener", message))?
    .with_ip_limiter(ip_check.clone());

    let mut availability = gamespy_runtime::availability::Server::scoped_dynamic(
        title_routes(&registry, |title| {
            gamespy_runtime::availability::ScopedRoute::unverified(
                title.config.game_name.clone(),
                title.clone() as discovery::SharedRegistry,
                title.scope(),
            )
        }),
        available,
    )
    .map_err(|message| runtime_report("availability", "initialize availability server", message))?
    .with_relay(relay.clone())
    .with_ip_limiter(ip_check.clone());

    let natneg_policy = gamespy_runtime::natneg::Policy {
        versions: gamespy_runtime::natneg::BOTH_VERSIONS,
        readiness: gamespy_runtime::natneg::Readiness::AllRegistrations,
        control_endpoint: gamespy_runtime::natneg::ControlEndpoint::NegotiationMapping,
        rebinding: gamespy_runtime::natneg::Rebinding::Follow,
        partner_wait: match config.natneg.partner_wait_ms {
            Some(0) => None,
            Some(ms) => Some(Duration::from_millis(ms)),
            None => Some(gamespy_runtime::natneg::DEFAULT_PARTNER_WAIT),
        },
        max_negotiations: Some(
            config
                .natneg
                .max_negotiations
                .unwrap_or(DEFAULT_NATNEG_MAX_NEGOTIATIONS),
        ),
        ..gamespy_runtime::natneg::Policy::default()
    };

    let mut natneg = gamespy_runtime::natneg::Server::scoped_dynamic_with_policy(
        nat_sockets,
        NatNegObserver,
        natneg_policy,
        title_routes(&registry, |title| gamespy_runtime::natneg::ScopedRoute {
            title: title.config.game_name.clone(),
            scope: title.scope(),
        }),
    )
    .map_err(|message| runtime_report("natneg", "initialize natneg server", message))?
    .with_ip_limiter(ip_check);

    let http = gamespy_runtime::tcp::ManagedListener::from_listener(http_socket)
        .context("register HTTP listener")?;

    let ready_path = config.ready_file;
    if let Some(path) = &ready_path {
        let payload = serde_json::to_vec(&ready).context("serialize readiness payload")?;
        write_file_atomic(path, &payload)
            .context("write ready_file")
            .attach_with(|| format!("path={}", path.display()))?;
    }

    let shared = registry.clone();
    let signal = stop.clone();
    let network = tokio::spawn(async move {
        let mut core_tasks: tokio::task::JoinSet<rootcause::Result<()>> =
            tokio::task::JoinSet::new();
        let mut tasks: tokio::task::JoinSet<rootcause::Result<()>> = tokio::task::JoinSet::new();
        spawn_core(
            &mut core_tasks,
            &signal,
            async move { relay.run().await },
            |err| {
                report!(err)
                    .context("browser relay stopped")
                    .attach("service=relay")
                    .into_dynamic()
            },
        );
        spawn_core(
            &mut core_tasks,
            &signal,
            async move { availability.run().await },
            |message| runtime_report("availability", "availability server stopped", message),
        );
        spawn_core(
            &mut core_tasks,
            &signal,
            async move { natneg.run().await },
            |message| runtime_report("natneg", "natneg server stopped", message),
        );
        let mut fatal_service_error: Option<Report> = None;
        while !signal.is_stopped() {
            tokio::select! {
                () = signal.cancelled() => break,
                Some(outcome) = core_tasks.join_next(), if !core_tasks.is_empty() => {
                    if signal.is_stopped() {
                        break;
                    }
                    let report = match outcome {
                        Ok(Ok(())) => report!("core background service exited unexpectedly").into_dynamic(),
                        Ok(Err(report)) => report,
                        Err(join_error) => report!(join_error)
                            .context("core background service task panicked")
                            .into_dynamic(),
                    };
                    tracing::error!(
                        service = "daemon",
                        event = "core_service_failed",
                        error = %crate::report::flatten(&report),
                    );
                    fatal_service_error = Some(report);
                    signal.stop();
                    break;
                }
                Some(outcome) = tasks.join_next(), if !tasks.is_empty() => report_task(outcome),
                accepted = accept_or_retry("gp", gp.accept()) => if let Some(mut session) = accepted {
                    spawn_rate_limited_session(
                        &mut tasks,
                        "gp",
                        session.peer_addr(),
                        &ip_limiter,
                        &signal,
                        |stop| async move {
                            let run_result = run_scoped_session("gp", &stop, session.run()).await;
                            close_session("gp", session.close().await, run_result)
                        },
                    );
                },
                accepted = accept_or_retry("browser", browser.accept()) => if let Some(mut session) = accepted {
                    spawn_rate_limited_session(
                        &mut tasks,
                        "browser",
                        session.peer_addr(),
                        &ip_limiter,
                        &signal,
                        |stop| async move {
                            let run_result = run_scoped_session("browser", &stop, session.run()).await;
                            close_session("browser", session.close().await, run_result)
                        },
                    );
                },
                accepted = accept_or_retry("http", http.accept()) => if let Some(mut connection) = accepted {
                    let stop = signal.clone();
                    let registry = shared.clone();
                    let authority = authority.clone();
                    let ip_limiter = ip_limiter.clone();
                    let span = tracing::info_span!("connection", service = "http", outcome = tracing::field::Empty);
                    tasks.spawn(async move {
                        let handle_result = match until_stopped(
                            &stop,
                            handle_http(&mut connection, &authority, &registry, &ip_limiter),
                        )
                        .await
                        {
                            Some(Ok(())) => {
                                tracing::Span::current().record("outcome", "handled");
                                Ok(())
                            }
                            Some(Err(error)) => {
                                tracing::Span::current().record("outcome", "error");
                                Err(error.attach("service=http"))
                            }
                            None => {
                                tracing::Span::current().record("outcome", "stopped");
                                Ok(())
                            }
                        };
                        close_session("http", connection.close().await, handle_result)
                    }.instrument(span));
                },
            }
        }
        drop((gp, browser, http));
        // One grace period covers all services and accepted sessions.
        if tokio::time::timeout(SHUTDOWN_GRACE_PERIOD, async {
            while let Some(outcome) = core_tasks.join_next().await {
                report_task(outcome);
            }
            while let Some(outcome) = tasks.join_next().await {
                report_task(outcome);
            }
        })
        .await
        .is_err()
        {
            core_tasks.shutdown().await;
            tasks.shutdown().await;
        }
        match fatal_service_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    });

    tracing::info!(
        service = "daemon",
        event = "ready",
        transport = "udp/quic",
        alpn,
        authentication = "noop-unimplemented",
        "gamespy-server ready; RemoteAuth follows explicit issuer policy",
    );
    let serve = frontend_service::serve(endpoint.clone(), registry);
    tokio::pin!(serve);
    tokio::pin!(network);
    let (serve_result, network_result, graceful_shutdown) = tokio::select! {
        () = shutdown_signal() => {
            tracing::info!(
                service = "daemon",
                event = "shutdown_signal",
                "shutdown signal received; closing listeners",
            );
            endpoint.close(0u32.into(), b"daemon stopped");
            stop.stop();
            let serve_result = serve.await;
            let network_result =
                crate::report::flatten_join(network.await, "network task join error");
            (serve_result, network_result, true)
        }
        serve_result = &mut serve => {
            stop.stop();
            let network_result =
                crate::report::flatten_join(network.await, "network task join error");
            (serve_result, network_result, false)
        }
        network_outcome = &mut network => {
            let network_result =
                crate::report::flatten_join(network_outcome, "network task join error");
            endpoint.close(0u32.into(), b"network stopped");
            stop.stop();
            let serve_result = serve.await;
            (serve_result, network_result, false)
        }
    };
    if let Some(path) = &ready_path {
        let _ = std::fs::remove_file(path);
    }
    if graceful_shutdown {
        return network_result;
    }
    crate::report::combine_reports(network_result, serve_result)
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut stream) => {
                stream.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}

fn write_file_atomic(path: &Path, payload: &[u8]) -> std::io::Result<()> {
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("ready");
    let temp = path.with_file_name(format!(".{file_name}.tmp.{}", std::process::id()));
    std::fs::write(&temp, payload)?;
    if let Err(error) = std::fs::rename(&temp, path) {
        let _ = std::fs::remove_file(&temp);
        return Err(error);
    }
    Ok(())
}

fn spawn_rate_limited_session<F>(
    tasks: &mut tokio::task::JoinSet<rootcause::Result<()>>,
    service: &'static str,
    peer_addr: std::io::Result<SocketAddr>,
    ip_limiter: &IpRateLimiter,
    signal: &StopSignal,
    run: impl FnOnce(StopSignal) -> F,
) where
    F: Future<Output = rootcause::Result<()>> + Send + 'static,
{
    if peer_addr
        .ok()
        .is_some_and(|peer| !ip_limiter.allow(peer.ip()))
    {
        tracing::warn!(service, event = "connection_rate_limited");
        return;
    }
    let span = tracing::info_span!("session", service, outcome = tracing::field::Empty);
    tasks.spawn(run(signal.clone()).instrument(span));
}

fn close_session(
    service: &'static str,
    close: std::io::Result<()>,
    run_result: rootcause::Result<()>,
) -> rootcause::Result<()> {
    let close_result = close
        .context("close session")
        .attach(format!("service={service}"))
        .map_err(Report::into_dynamic);
    crate::report::combine_reports(run_result, close_result)
}

async fn run_scoped_session(
    service: &'static str,
    stop: &StopSignal,
    work: impl Future<Output = Result<(), gamespy_runtime::lifecycle::Revoked>>,
) -> rootcause::Result<()> {
    match until_stopped(stop, work).await {
        Some(Ok(())) => {
            tracing::Span::current().record("outcome", "session_ended");
            Ok(())
        }
        Some(Err(_)) => {
            tracing::Span::current().record("outcome", "session_revoked");
            Err(report!("session scope revoked")
                .attach(format!("service={service}"))
                .into_dynamic())
        }
        None => {
            tracing::Span::current().record("outcome", "stopped");
            Ok(())
        }
    }
}

fn target_path_eq(target: &str, expected: &str) -> bool {
    target
        .split('?')
        .next()
        .is_some_and(|path| path.eq_ignore_ascii_case(expected))
}

#[derive(Clone, Copy)]
struct AuthHttpMeta<'a> {
    host: Option<&'a str>,
    keep_alive: bool,
    bytes: usize,
    peer: SocketAddr,
}

async fn handle_auth_http(
    stream: &mut gamespy_runtime::tcp::Connection,
    authority: &Arc<auth::Runtime>,
    registry: &Arc<Registry>,
    request: &gamespy_proto::http::RawRequest<'_>,
    bytes: usize,
    peer: SocketAddr,
) -> rootcause::Result<()> {
    let span = tracing::info_span!("login", service = "auth", outcome = tracing::field::Empty);
    async move {
        if bytes > gamespy_proto::http::MAX_REQUEST_BYTES
            || request.body.len() > gamespy_proto::http::MAX_BODY_BYTES
        {
            tracing::Span::current().record("outcome", "parse_failed");
            return respond_http_error(
                stream,
                413,
                "Payload Too Large",
                "malformed auth request",
                "write malformed auth HTTP response",
                report!("malformed auth HTTP request").into_dynamic(),
            )
            .await;
        }
        let Ok(body) = std::str::from_utf8(request.body) else {
            tracing::Span::current().record("outcome", "parse_failed");
            return respond_http_error(
                stream,
                400,
                "Bad Request",
                "malformed auth request",
                "write malformed auth HTTP response",
                report!("malformed auth HTTP request").into_dynamic(),
            )
            .await;
        };
        let parsed = authservice::parse_request_strict(body);
        let title = parsed
            .as_ref()
            .ok()
            .and_then(|auth_req| auth_title(registry, auth_req, peer.ip()));
        // Gate unadmitted non-standard dialects before entering `title.scope()`
        // so non-extension titles never even acquire a lifecycle lease for them.
        if let Ok(ref auth_req) = parsed
            && !dialect_admitted(registry, title.as_deref(), auth_req)
        {
            return write_auth_outcome(stream, reject_unadmitted_dialect(auth_req.dialect())).await;
        }
        let meta = AuthHttpMeta {
            host: request.host,
            keep_alive: request.keep_alive,
            bytes,
            peer,
        };
        let scope = title
            .as_ref()
            .map(|t| (t.scope(), t.config.title_id.clone()));
        let work = async {
            let outcome = handle_auth_with_title(authority, registry, title, parsed, meta).await;
            write_auth_outcome(stream, outcome).await
        };
        if let Some((scope, title_id)) = scope {
            scope.run(work).await.map_err(|_| {
                tracing::Span::current().record("outcome", "title_closed");
                report!("title scope revoked during auth request")
                    .attach(format!("title={title_id}"))
                    .into_dynamic()
            })?
        } else {
            work.await
        }
    }
    .instrument(span)
    .await
}

pub(crate) enum AuthReply {
    Handled(auth::Handled),
    /// Raw HTTP body override used by stock-client bootstrap staging; it may not
    /// be valid UTF-8 (legacy clients accept overlong encodings).
    RawXml(Vec<u8>),
}

struct AuthOutcome {
    reply: AuthReply,
    auth_error: Option<Report>,
}

impl AuthOutcome {
    fn refused(
        authority: &auth::Runtime,
        parsed: Result<&authservice::AuthRequest, authservice::AuthError>,
        keep_alive: bool,
        auth_error: Option<Report>,
    ) -> Self {
        Self {
            reply: AuthReply::Handled(refuse_auth(authority, parsed, keep_alive)),
            auth_error,
        }
    }

    fn dropped(summary: &'static str, auth_error: Report) -> Self {
        Self {
            reply: AuthReply::Handled(auth::Handled {
                outcome: auth::Outcome::Drop,
                summary: summary.into(),
            }),
            auth_error: Some(auth_error),
        }
    }
}

fn auth_xml_http_response(body: &[u8]) -> Vec<u8> {
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/xml; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut reply = Vec::with_capacity(head.len() + body.len());
    reply.extend_from_slice(head.as_bytes());
    reply.extend_from_slice(body);
    reply
}

async fn send_auth_reply(
    stream: &mut gamespy_runtime::tcp::Connection,
    reply: &[u8],
    context: &'static str,
) -> rootcause::Result<()> {
    match write_http_response(stream, reply).await {
        Ok(()) => {
            tracing::Span::current().record("outcome", "reply_sent");
            Ok(())
        }
        Err(error) => {
            tracing::Span::current().record("outcome", "write_failed");
            Err(error.context(context).into_dynamic())
        }
    }
}

async fn write_auth_outcome(
    stream: &mut gamespy_runtime::tcp::Connection,
    outcome: AuthOutcome,
) -> rootcause::Result<()> {
    let AuthOutcome { reply, auth_error } = outcome;
    let write_result = match reply {
        AuthReply::RawXml(body) => {
            let reply = auth_xml_http_response(&body);
            send_auth_reply(stream, &reply, "write auth bootstrap response").await
        }
        AuthReply::Handled(handled) => match handled.outcome {
            auth::Outcome::Reply { body, .. } => {
                let body = zeroize::Zeroizing::new(body);
                let reply =
                    zeroize::Zeroizing::new(gamespy_proto::http::soap_response(&body, false));
                send_auth_reply(stream, &reply, "write auth SOAP response").await
            }
            auth::Outcome::Drop => {
                tracing::Span::current().record("outcome", "no_reply");
                Err(report!("auth SOAP request dropped").into_dynamic())
            }
        },
    };
    crate::report::combine_reports(auth_error.map_or(Ok(()), Err), write_result)
}

#[cfg(test)]
pub(crate) async fn handle_auth(
    authority: &Arc<auth::Runtime>,
    registry: &Arc<Registry>,
    request: gamespy_proto::http::Request,
    bytes: usize,
    peer: SocketAddr,
) -> AuthReply {
    let parsed = authservice::parse_request_strict(&request.body);
    let title = parsed
        .as_ref()
        .ok()
        .and_then(|auth_req| auth_title(registry, auth_req, peer.ip()));
    if let Ok(ref auth_req) = parsed
        && !dialect_admitted(registry, title.as_deref(), auth_req)
    {
        return reject_unadmitted_dialect(auth_req.dialect()).reply;
    }
    let meta = AuthHttpMeta {
        host: request.host.as_deref(),
        keep_alive: request.keep_alive,
        bytes,
        peer,
    };
    handle_auth_with_title(authority, registry, title, parsed, meta)
        .await
        .reply
}

fn refuse_auth(
    authority: &auth::Runtime,
    parsed: Result<&authservice::AuthRequest, authservice::AuthError>,
    keep_alive: bool,
) -> auth::Handled {
    authority.handle_parsed_request(
        parsed,
        keep_alive,
        |_| Err(auth::Refusal::Policy),
        |_| Err(auth::Refusal::Policy),
        |_| Err(auth::Refusal::Policy),
    )
}

fn dialect_admitted(
    registry: &Registry,
    title: Option<&Title>,
    auth_req: &authservice::AuthRequest,
) -> bool {
    let dialect = auth_req.dialect();
    if dialect == authservice::AuthDialect::Standard {
        return true;
    }
    if let Some(title) = title {
        return title.auth_hooks.admits_dialect(dialect);
    }
    // RemoteAuth requests in dialects carrying `<gameid>` may fail token
    // lookup (e.g. replayed or expired token). Consult the game's opted-in
    // hooks for dialect admission only (never ownership) so opted-in titles
    // still receive a typed refusal rather than a silent connection drop.
    match auth_req {
        authservice::AuthRequest::RemoteAuth(remote) => remote
            .game_id
            .and_then(|game_id| registry.by_game(game_id))
            .is_some_and(|candidate| candidate.auth_hooks.admits_dialect(dialect)),
        authservice::AuthRequest::CertLogin(_) => false,
    }
}

fn reject_unadmitted_dialect(dialect: authservice::AuthDialect) -> AuthOutcome {
    tracing::info!(
        service = "auth",
        event = "auth_dialect_not_admitted",
        ?dialect,
    );
    AuthOutcome::dropped(
        "AuthService: dialect not admitted",
        report!("auth dialect not admitted for title").into_dynamic(),
    )
}

async fn handle_auth_with_title(
    authority: &Arc<auth::Runtime>,
    registry: &Arc<Registry>,
    title: Option<Arc<Title>>,
    parsed: Result<authservice::AuthRequest, authservice::AuthError>,
    meta: AuthHttpMeta<'_>,
) -> AuthOutcome {
    match parsed {
        Ok(ref auth_req @ authservice::AuthRequest::CertLogin(ref cert_login)) => {
            let result = match title.as_deref() {
                Some(title) => login(registry, title, cert_login, meta).await,
                None => Err((
                    auth::Refusal::Policy,
                    Some(report!("unknown auth title for cert login").into_dynamic()),
                )),
            };
            let (cert_result, auth_error) = match result {
                Ok(answer) => (Ok(answer), None),
                Err((refusal, report)) => (Err(refusal), report),
            };
            let handled = authority.handle_parsed_request(
                Ok(auth_req),
                meta.keep_alive,
                |_| cert_result,
                |_| Err(auth::Refusal::Policy),
                |_| Err(auth::Refusal::Policy),
            );
            AuthOutcome {
                reply: AuthReply::Handled(handled),
                auth_error,
            }
        }
        Ok(auth_req @ authservice::AuthRequest::RemoteAuth(_)) => {
            // Avoid spawning a blocking thread when no title owns the token.
            let Some(title) = title else {
                return AuthOutcome::refused(
                    authority,
                    Ok(&auth_req),
                    meta.keep_alive,
                    Some(report!("unknown auth title for remote auth").into_dynamic()),
                );
            };
            // Keep a scope lease inside the blocking RSA worker so registration teardown
            // waits until credential preparation/retention finishes.
            let Ok(lease) = title.scope().admit() else {
                return AuthOutcome::refused(
                    authority,
                    Ok(&auth_req),
                    meta.keep_alive,
                    Some(title_report(
                        &title,
                        "title scope closed before remote auth",
                    )),
                );
            };
            let authority = authority.clone();
            let registry = registry.clone();
            let host = meta.host.map(str::to_owned);
            let (keep_alive, bytes, peer) = (meta.keep_alive, meta.bytes, meta.peer);
            match tokio::task::spawn_blocking(move || {
                let _lease = lease;
                let meta = AuthHttpMeta {
                    host: host.as_deref(),
                    keep_alive,
                    bytes,
                    peer,
                };
                handle_remote_auth_blocking(&authority, &registry, &title, &auth_req, meta)
            })
            .await
            {
                Ok(outcome) => outcome,
                Err(join_error) => AuthOutcome::dropped(
                    "AuthService: remote auth worker failed",
                    report!(join_error)
                        .context("remote auth worker join error")
                        .into_dynamic(),
                ),
            }
        }
        Err(error) => AuthOutcome::refused(authority, Err(error), meta.keep_alive, None),
    }
}

struct ClaimedRemoteAuth<'a> {
    credentials: &'a crate::credentials::Credentials,
    token: &'a str,
    account: crate::api::Account,
    peer: IpAddr,
}

fn claim_remote_auth<'a>(
    registry: &Registry,
    title: &'a Title,
    remote: &'a authservice::RemoteAuthRequest,
    meta: AuthHttpMeta<'_>,
) -> Result<ClaimedRemoteAuth<'a>, Report> {
    let expected_game_id = remote
        .dialect
        .remote_auth_requires_game_id()
        .then_some(title.config.game_id);
    if meta.bytes > title.config.max_request_bytes
        || !title.active()
        || !registry.host_agrees(title, meta.host)
        || remote.partner_code != Some(title.config.partner_code)
        || remote.namespace_id != Some(title.config.namespace_id)
        || remote.game_id != expected_game_id
    {
        return Err(title_report(title, "remote auth policy rejected"));
    }
    let Some(token) = remote.auth_token.as_deref() else {
        return Err(title_report(title, "remote auth missing token"));
    };
    let Some(challenge) = remote.challenge.as_deref() else {
        return Err(title_report(title, "remote auth missing challenge"));
    };
    let Ok(record) = title.tokens.resolve(token, title.config.game_id) else {
        return Err(title_report(title, "remote auth token rejected"));
    };
    if challenge.len() != record.partner_challenge.len()
        || !bool::from(subtle::ConstantTimeEq::ct_eq(
            challenge.as_bytes(),
            record.partner_challenge.as_bytes(),
        ))
    {
        return Err(title_report(title, "remote auth challenge mismatch"));
    }
    title
        .auth_hooks
        .validate_remote_auth_claim(remote, &title.config)
        .map_err(|refusal| {
            title_refusal_report(title, "remote auth claim hook rejected", refusal)
        })?;
    let Some(credentials) = title.credentials.as_ref() else {
        return Err(title_report(title, "remote auth disabled for title"));
    };
    let claimed_peer = credentials
        .claim_pending(token, meta.peer.ip(), remote.dialect)
        .map_err(|refusal| {
            title_refusal_report(title, "prepare remote auth credential failed", refusal)
        })?;
    Ok(ClaimedRemoteAuth {
        credentials,
        token,
        account: record.account.0,
        peer: claimed_peer,
    })
}

fn handle_remote_auth_blocking(
    authority: &auth::Runtime,
    registry: &Registry,
    title: &Title,
    auth_req: &authservice::AuthRequest,
    meta: AuthHttpMeta<'_>,
) -> AuthOutcome {
    let authservice::AuthRequest::RemoteAuth(remote) = auth_req else {
        return AuthOutcome::refused(
            authority,
            Ok(auth_req),
            meta.keep_alive,
            Some(title_report(title, "unexpected non-remote auth request")),
        );
    };
    let claimed = match claim_remote_auth(registry, title, remote, meta) {
        Ok(claimed) => claimed,
        Err(report) => {
            return AuthOutcome::refused(authority, Ok(auth_req), meta.keep_alive, Some(report));
        }
    };
    // Optional per-title pre-issuance hook: short-circuit after full
    // token/challenge/IP validation and before RSA peer-key generation,
    // signing, or credential retention. Purge the pending RemoteAuth claim so
    // it cannot be replayed while leaving the `TokenAuthority` `auth_token`
    // intact in case a terminal fixture proceeds directly to GP login.
    let dialect = remote.dialect;
    let pre_ctx = auth_hooks::RemoteAuthContext {
        title: &title.config,
        dialect,
        profile_id: claimed.account.profile_id,
    };
    if let Some(override_resp) = title.auth_hooks.before_remote_auth_issued(&pre_ctx) {
        claimed.credentials.revoke_token(claimed.token);
        tracing::info!(
            service = "auth",
            title = %title.config.title_id,
            event = override_resp.event,
            bytes = override_resp.body.len(),
        );
        return AuthOutcome {
            reply: AuthReply::RawXml(override_resp.body.to_vec()),
            auth_error: None,
        };
    }

    let claimed = RefCell::new(Some(claimed));
    let prepared = RefCell::new(None);
    let failure: RefCell<Option<Report>> = RefCell::new(None);
    let fail = |msg: &'static str, refusal: auth::Refusal| {
        *failure.borrow_mut() = Some(title_report(title, msg));
        refusal
    };
    let record_refusal = |msg: &'static str, refusal: auth::Refusal| {
        *failure.borrow_mut() = Some(title_refusal_report(title, msg, refusal));
        refusal
    };
    let handled = authority.handle_parsed_request(
        Ok(auth_req),
        meta.keep_alive,
        |_| Err(auth::Refusal::Policy),
        |_| {
            let Some(claimed) = claimed.borrow_mut().take() else {
                return Err(fail(
                    "missing claimed remote auth",
                    auth::Refusal::Persistence,
                ));
            };
            let prepared_login = claimed
                .credentials
                .prepare_claimed(&title.config, claimed.token, claimed.account, claimed.peer)
                .map_err(|refusal| {
                    record_refusal("prepare remote auth credential failed", refusal)
                })?;
            *prepared.borrow_mut() = Some((
                prepared_login.account,
                prepared_login.peer,
                prepared_login.token,
            ));
            Ok(prepared_login.login)
        },
        |binding| {
            if !title.active() {
                return Err(fail(
                    "title inactive during credential retain",
                    auth::Refusal::Policy,
                ));
            }
            let Some((account, peer, token)) = prepared.borrow_mut().take() else {
                return Err(fail(
                    "missing prepared credential during retain",
                    auth::Refusal::Persistence,
                ));
            };
            let profile_id = account.profile_id;
            let Some(credentials) = title.credentials.as_ref() else {
                return Err(fail(
                    "remote auth disabled during retain",
                    auth::Refusal::Policy,
                ));
            };
            credentials
                .retain(binding, account, peer, token, &title.config)
                .map_err(|refusal| {
                    record_refusal("retain remote auth credential failed", refusal)
                })?;
            credentials.prune(&title.tokens);
            title
                .auth_hooks
                .after_remote_auth_issued(&auth_hooks::RemoteAuthContext {
                    title: &title.config,
                    dialect,
                    profile_id,
                });
            Ok(())
        },
    );
    AuthOutcome {
        reply: AuthReply::Handled(handled),
        auth_error: failure.into_inner(),
    }
}

async fn until_stopped<T>(stop: &StopSignal, work: impl Future<Output = T>) -> Option<T> {
    tokio::select! {
        biased;
        () = stop.cancelled() => None,
        result = work => Some(result),
    }
}

async fn accept_or_retry<T>(
    service: &'static str,
    accept: impl Future<Output = std::io::Result<T>>,
) -> Option<T> {
    match accept.await {
        Ok(connection) => Some(connection),
        Err(error) => {
            if !matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::Interrupted
            ) {
                let report = report!(error)
                    .context("accept socket connection")
                    .attach(format!("service={service}"));
                tracing::warn!(
                    service,
                    event = "accept_failed",
                    error = %crate::report::flatten(&report),
                );
                tokio::time::sleep(ACCEPT_RETRY_DELAY).await;
            }
            None
        }
    }
}

fn report_task(outcome: Result<rootcause::Result<()>, tokio::task::JoinError>) {
    if let Err(report) = crate::report::flatten_join(outcome, "network task join error") {
        tracing::warn!(
            service = "network",
            event = "task_stopped",
            error = %crate::report::flatten(&report),
        );
    }
}

async fn write_http_response(
    stream: &mut gamespy_runtime::tcp::Connection,
    bytes: &[u8],
) -> rootcause::Result<()> {
    tokio::time::timeout(IO_TIMEOUT, stream.write_all(bytes))
        .await
        .context("http response write timed out")?
        .context("write http response bytes")?;
    Ok(())
}

async fn respond_http_raw_error(
    stream: &mut gamespy_runtime::tcp::Connection,
    reply: &[u8],
    write_context: &'static str,
    primary: Report,
) -> rootcause::Result<()> {
    let write_result = write_http_response(stream, reply)
        .await
        .context(write_context)
        .map_err(Report::into_dynamic);
    crate::report::combine_reports(Err(primary), write_result)
}

async fn respond_http_error(
    stream: &mut gamespy_runtime::tcp::Connection,
    status: u16,
    reason: &str,
    body: &str,
    write_context: &'static str,
    primary: Report,
) -> rootcause::Result<()> {
    let reply = gamespy_proto::http::response(status, reason, "text/plain", body, false);
    respond_http_raw_error(stream, &reply, write_context, primary).await
}

fn http_too_many_requests_response() -> Vec<u8> {
    const BODY: &str = "rate limit exceeded";
    format!(
        "HTTP/1.1 429 Too Many Requests\r\nContent-Type: text/plain\r\nRetry-After: 1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{BODY}",
        BODY.len()
    )
    .into_bytes()
}

async fn read_http_headers(
    stream: &mut gamespy_runtime::tcp::Connection,
    buffer: &mut Vec<u8>,
    deadline: tokio::time::Instant,
) -> Option<usize> {
    let mut chunk = [0u8; 4096];
    let mut scanned = 0;
    loop {
        if let Some(rel_end) = gamespy_proto::http::header_end(&buffer[scanned..]) {
            return Some(scanned + rel_end);
        }
        if buffer.len() >= MAX_HTTP_HEADER_BYTES {
            return None;
        }
        scanned = buffer.len().saturating_sub(3);
        let capacity = (MAX_HTTP_HEADER_BYTES - buffer.len()).min(chunk.len());
        let read =
            match tokio::time::timeout_at(deadline, stream.read(&mut chunk[..capacity])).await {
                Ok(Ok(0)) | Err(_) => return None,
                Ok(Ok(n)) => n,
                Ok(Err(error)) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Ok(Err(_)) => return None,
            };
        buffer.extend_from_slice(&chunk[..read]);
    }
}

pub(crate) async fn handle_http(
    stream: &mut gamespy_runtime::tcp::Connection,
    authority: &Arc<auth::Runtime>,
    registry: &Arc<Registry>,
    ip_limiter: &IpRateLimiter,
) -> rootcause::Result<()> {
    let peer = stream.peer_addr().context("read http peer address")?;
    stream
        .set_read_timeout(Some(IO_TIMEOUT))
        .context("set http socket read timeout")?;
    let deadline = tokio::time::Instant::now() + IO_TIMEOUT;
    let mut buffer = Vec::new();
    // Read headers first so per-IP rate limiting runs before buffering up to 1 MiB of body.
    let Some(header_end) = read_http_headers(stream, &mut buffer, deadline).await else {
        let _ = ip_limiter.allow(canonical_socket_addr(peer).ip());
        bail!("incomplete or oversized http request headers");
    };
    let peer = canonical_socket_addr(forwarded_client(&buffer[..header_end]).unwrap_or(peer));
    if !ip_limiter.allow(peer.ip()) {
        tracing::warn!(service = "http", event = "request_rate_limited");
        return respond_http_raw_error(
            stream,
            &http_too_many_requests_response(),
            "write 429 rate limit response",
            report!("http request rate limited").into_dynamic(),
        )
        .await;
    }
    let raw = tokio::time::timeout_at(
        deadline,
        gamespy_runtime::http::read_raw_async_with_body_limit(
            stream,
            &mut buffer,
            MAX_HTTP_READ_BYTES,
            MAX_HTTP_BODY_BYTES,
        ),
    )
    .await
    .context("http request read timed out")?
    .ok_or_else(|| report!("incomplete or oversized http request"))?;
    let Ok(parsed) = gamespy_proto::http::parse_raw_request_with_limit(
        &raw,
        MAX_HTTP_READ_BYTES,
        MAX_HTTP_BODY_BYTES,
    ) else {
        return respond_http_error(
            stream,
            400,
            "Bad Request",
            "malformed request",
            "write 400 malformed request response",
            report!("malformed http request").into_dynamic(),
        )
        .await;
    };
    if target_path_eq(parsed.target, AUTH_SERVICE_PATH) {
        if parsed.method != "POST" || parsed.target != AUTH_SERVICE_PATH {
            let (status, reason) = if parsed.target == AUTH_SERVICE_PATH {
                (405, "Method Not Allowed")
            } else {
                (404, "Not Found")
            };
            return respond_http_error(
                stream,
                status,
                reason,
                "unexpected auth route",
                "write unexpected auth route response",
                report!("unexpected auth HTTP route").into_dynamic(),
            )
            .await;
        }
        return handle_auth_http(stream, authority, registry, &parsed, raw.len(), peer).await;
    }
    let route = match route_http(registry, &parsed) {
        Ok(route) => route,
        Err(route_error) => {
            return respond_http_error(
                stream,
                404,
                "Not Found",
                "unknown title",
                "write 404 unknown title response",
                route_error,
            )
            .await;
        }
    };
    let title = route.title;
    if raw.len() > title.config.max_request_bytes {
        return respond_http_error(
            stream,
            413,
            "Payload Too Large",
            "request exceeds title limit",
            "write 413 oversized http request response",
            report!("http request exceeds title limit")
                .attach(format!("title={}", title.config.title_id))
                .attach(format!("bytes={}", raw.len()))
                .attach(format!("limit_bytes={}", title.config.max_request_bytes))
                .into_dynamic(),
        )
        .await;
    }
    let scope = title.scope();
    let title_id = title.config.title_id.clone();
    scope
        .run(async {
            let (bytes, forward_error) = match title.http(raw, peer).await {
                Ok(Some(bytes)) => (bytes, None),
                Ok(None) if route.motd_default_ok => (
                    gamespy_proto::http::response(200, "OK", "text/plain", "", false),
                    None,
                ),
                Ok(None) => (
                    gamespy_proto::http::response(
                        404,
                        "Not Found",
                        "text/plain",
                        "unsupported",
                        false,
                    ),
                    None,
                ),
                Err(report) => (
                    gamespy_proto::http::response(
                        503,
                        "Service Unavailable",
                        "text/plain",
                        "frontend unavailable",
                        false,
                    ),
                    Some(
                        report
                            .context("forward http request to frontend")
                            .into_dynamic(),
                    ),
                ),
            };
            let write_result = write_http_response(stream, &bytes)
                .await
                .context("write http response")
                .attach_with(|| format!("title={title_id}"))
                .map_err(Report::into_dynamic);
            crate::report::combine_reports(forward_error.map_or(Ok(()), Err), write_result)
        })
        .await
        .map_err(|_| {
            report!("title scope revoked during http request")
                .attach(format!("title={title_id}"))
                .into_dynamic()
        })?
}

fn forwarded_client(raw: &[u8]) -> Option<SocketAddr> {
    let end = gamespy_proto::http::header_end(raw)?;
    let headers = std::str::from_utf8(&raw[..end]).ok()?;
    for (name, value) in headers
        .lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
    {
        let first = value
            .split_once(',')
            .map_or(value, |(first, _)| first)
            .trim();
        let address = if name.eq_ignore_ascii_case("Forwarded") {
            first
                .split(';')
                .filter_map(|part| part.split_once('='))
                .find_map(|(key, val)| key.trim().eq_ignore_ascii_case("for").then(|| val.trim()))
        } else if [
            "X-Forwarded-For",
            "X-Real-IP",
            "X-Client-IP",
            "True-Client-IP",
            "CF-Connecting-IP",
        ]
        .into_iter()
        .any(|header| name.eq_ignore_ascii_case(header))
        {
            Some(first)
        } else {
            None
        };
        let Some(address) = address else {
            continue;
        };
        let address = address
            .strip_prefix('"')
            .and_then(|inner| inner.strip_suffix('"'))
            .unwrap_or(address);
        if let Ok(socket) = address.parse::<SocketAddr>() {
            return Some(socket);
        }
        let ip_text = address
            .strip_prefix('[')
            .and_then(|inner| inner.strip_suffix(']'))
            .unwrap_or(address);
        if let Ok(ip) = ip_text.parse::<IpAddr>() {
            return Some(SocketAddr::new(ip, 0));
        }
    }
    None
}

fn auth_title(
    registry: &Registry,
    auth_req: &authservice::AuthRequest,
    peer: IpAddr,
) -> Option<Arc<Title>> {
    match auth_req {
        authservice::AuthRequest::CertLogin(login) => registry.by_game(login.game_id?),
        authservice::AuthRequest::RemoteAuth(remote) => {
            let token = remote.auth_token.as_deref()?;
            // Snapshot first so `titles` is never locked while acquiring `credentials.state`.
            let titles = registry.snapshot().into_iter().filter(|title| {
                title
                    .credentials
                    .as_ref()
                    .is_some_and(|credentials| credentials.owns(token, peer))
            });
            exactly_one(titles)
        }
    }
}

async fn login(
    registry: &Registry,
    title: &Title,
    cert_login: &authservice::CertLoginRequest,
    meta: AuthHttpMeta<'_>,
) -> Result<authservice::CertLoginResponse, (auth::Refusal, Option<Report>)> {
    if meta.bytes > title.config.max_request_bytes
        || [
            (cert_login.partner_code, title.config.partner_code),
            (cert_login.namespace_id, title.config.namespace_id),
        ]
        .into_iter()
        .any(|(given, expected)| given.is_some_and(|value| value != expected))
        || !registry.host_agrees(title, meta.host)
    {
        return Err((
            auth::Refusal::Policy,
            Some(title_report(title, "cert login policy rejected")),
        ));
    }
    let ticket = cert_login
        .account_ticket_base64
        .as_deref()
        .filter(|ticket| !ticket.is_empty())
        .ok_or_else(|| {
            (
                auth::Refusal::Authentication,
                Some(title_report(title, "cert login missing account ticket")),
            )
        })?
        .to_owned();
    let account = title
        .login(ticket)
        .await
        .map_err(|report| {
            (
                auth::Refusal::Authentication,
                Some(
                    report
                        .context("forward cert login to frontend")
                        .into_dynamic(),
                ),
            )
        })?
        .ok_or((auth::Refusal::Authentication, None))?;
    if !title.active() {
        return Err((
            auth::Refusal::Policy,
            Some(title_report(
                title,
                "title became inactive during cert login",
            )),
        ));
    }
    let token = title
        .tokens
        .issue(
            Player(account),
            title.config.game_id,
            title.config.namespace_id,
        )
        .map_err(|_| {
            (
                auth::Refusal::Persistence,
                Some(title_report(title, "issue preauth token failed")),
            )
        })?;
    if let Some(credentials) = &title.credentials {
        credentials.prune(&title.tokens);
        if let Err(refusal) =
            credentials.remember(&token.auth_token, meta.peer.ip(), cert_login.dialect)
        {
            title.tokens.revoke(&token.auth_token);
            return Err((
                refusal,
                Some(title_refusal_report(
                    title,
                    "remember pending remote auth token failed",
                    refusal,
                )),
            ));
        }
    }
    Ok(authservice::CertLoginResponse {
        auth_token: token.auth_token,
        partner_challenge: token.partner_challenge,
    })
}

struct HttpRoute {
    title: Arc<Title>,
    motd_default_ok: bool,
}

fn deserialize_motd_game_name<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    if !crate::state::is_valid_game_name(&value) {
        return Err(serde::de::Error::custom("invalid motd gamename"));
    }
    Ok(Some(value))
}

fn deserialize_motd_product_id<'de, D>(deserializer: D) -> Result<Option<i64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(serde::de::Error::custom("invalid motd productid"));
    }
    value
        .parse::<i64>()
        .ok()
        .filter(|&id| id > 0)
        .map(Some)
        .ok_or_else(|| serde::de::Error::custom("invalid motd productid"))
}

#[derive(Default, Deserialize)]
struct MotdSelector {
    #[serde(
        default,
        rename = "gamename",
        deserialize_with = "deserialize_motd_game_name"
    )]
    game_name: Option<String>,
    #[serde(
        default,
        rename = "productid",
        deserialize_with = "deserialize_motd_product_id"
    )]
    product_id: Option<i64>,
}

#[derive(Debug)]
struct MotdQueryError(&'static str);

impl std::fmt::Display for MotdQueryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for MotdQueryError {}

impl serde::de::Error for MotdQueryError {
    fn custom<T: std::fmt::Display>(msg: T) -> Self {
        match msg.to_string().as_str() {
            "invalid motd gamename" => Self("invalid motd gamename"),
            "invalid motd productid" => Self("invalid motd productid"),
            _ => Self("invalid motd query"),
        }
    }

    fn duplicate_field(field: &'static str) -> Self {
        match field {
            "gamename" => Self("duplicate motd gamename"),
            "productid" => Self("duplicate motd productid"),
            _ => Self("invalid motd query"),
        }
    }
}

fn parse_motd_query(target: &str) -> rootcause::Result<MotdSelector> {
    let Some((_, query)) = target.split_once('?') else {
        return Ok(MotdSelector::default());
    };
    let pairs: Vec<(String, String)> =
        serde_urlencoded::from_str(query).map_err(|_| report!("invalid motd query"))?;
    let normalized = pairs.into_iter().map(|(k, v)| (k.to_ascii_lowercase(), v));
    MotdSelector::deserialize(serde::de::value::MapDeserializer::<_, MotdQueryError>::new(
        normalized,
    ))
    .map_err(|err| report!("{}", err.0))
}

fn route_motd(
    registry: &Registry,
    request: &gamespy_proto::http::RawRequest<'_>,
) -> rootcause::Result<HttpRoute> {
    let selector = parse_motd_query(request.target)?;
    let claimed = request
        .host
        .map(strip_host_port)
        .and_then(|host| registry.by_http_host(host));
    let title = if let Some(title) = claimed {
        if selector
            .game_name
            .as_deref()
            .is_some_and(|name| !title.config.game_name.eq_ignore_ascii_case(name))
        {
            return Err(title_report(&title, "motd gamename conflicts with host"));
        }
        if selector
            .product_id
            .is_some_and(|pid| title.config.product_id != pid)
        {
            return Err(title_report(&title, "motd productid conflicts with host"));
        }
        title
    } else if let Some(name) = selector.game_name.as_deref() {
        let title = registry
            .by_game_name(name)
            .ok_or_else(|| report!("unknown motd title"))?;
        if selector
            .product_id
            .is_some_and(|pid| title.config.product_id != pid)
        {
            return Err(title_report(
                &title,
                "motd productid conflicts with gamename",
            ));
        }
        title
    } else if let Some(pid) = selector.product_id {
        registry
            .by_product_id(pid)
            .ok_or_else(|| report!("unknown or ambiguous motd productid"))?
    } else {
        bail!("missing motd title selector");
    };
    Ok(HttpRoute {
        title,
        motd_default_ok: true,
    })
}

fn route_http(
    registry: &Registry,
    request: &gamespy_proto::http::RawRequest<'_>,
) -> rootcause::Result<HttpRoute> {
    if request.method == "GET"
        && request.body.is_empty()
        && target_path_eq(request.target, MOTD_PATH)
    {
        return route_motd(registry, request);
    }
    let xml_body = match request
        .content_type
        .and_then(|ct| ct.split(';').next())
        .map(str::trim)
    {
        Some(media) if media.eq_ignore_ascii_case("application/dime") => {
            let records = gamespy_proto::competition::parse_dime_with_limit(
                request.body,
                MAX_HTTP_BODY_BYTES,
            )
            .map_err(|_| report!("malformed http dime body"))?;
            let first = records
                .first()
                .ok_or_else(|| report!("empty http dime body"))?;
            Some(
                std::str::from_utf8(first.data)
                    .map_err(|_| report!("non-utf8 http dime envelope"))?,
            )
        }
        _ => std::str::from_utf8(request.body).ok(),
    };
    let ids = xml_body
        .map(|body| {
            let mut ids = gamespy_proto::http::find_all_elements(body, "gameid");
            ids.extend(gamespy_proto::http::find_all_elements(body, "GameId"));
            ids
        })
        .unwrap_or_default();
    let game = match ids.as_slice() {
        [id] => Some(
            id.trim()
                .parse::<i64>()
                .map_err(|_| report!("invalid http gameid"))?,
        ),
        [] => gamespy_proto::sake_file::query(request.target).map(|(_, game, _)| i64::from(game)),
        _ => bail!("ambiguous http gameid"),
    };
    if let Some(game) = game {
        let title = registry
            .by_game(game)
            .ok_or_else(|| report!("unknown http gameid").attach(format!("game_id={game}")))?;
        if !registry.host_agrees(&title, request.host) {
            return Err(report!("http host conflicts with title")
                .attach(format!("title={}", title.config.title_id))
                .attach(format!("game_id={game}"))
                .into_dynamic());
        }
        return Ok(HttpRoute {
            title,
            motd_default_ok: false,
        });
    }
    let host = strip_host_port(
        request
            .host
            .ok_or_else(|| report!("missing http host header"))?,
    );
    let title = registry
        .by_http_host(host)
        .ok_or_else(|| report!("unknown http host").into_dynamic())?;
    Ok(HttpRoute {
        title,
        motd_default_ok: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct HttpHarness {
        listener: gamespy_runtime::tcp::ManagedListener,
        addr: SocketAddr,
        authority: Arc<auth::Runtime>,
        registry: Arc<Registry>,
    }

    impl HttpHarness {
        fn new() -> Self {
            let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = std_listener.local_addr().unwrap();
            Self {
                listener: gamespy_runtime::tcp::ManagedListener::from_listener(std_listener)
                    .unwrap(),
                addr,
                authority: Arc::new(
                    auth::Runtime::from_private_key_pem(crate::test_authority_pem()).unwrap(),
                ),
                registry: Arc::new(Registry::default()),
            }
        }

        async fn send(
            &self,
            limiter: &IpRateLimiter,
            raw: &[u8],
        ) -> (rootcause::Result<()>, Vec<u8>) {
            let addr = self.addr;
            let payload = raw.to_vec();
            let client = tokio::spawn(async move {
                let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
                stream.write_all(&payload).await.unwrap();
                stream.shutdown().await.unwrap();
                let mut reply = Vec::new();
                stream.read_to_end(&mut reply).await.unwrap();
                reply
            });
            let mut conn = self.listener.accept().await.unwrap();
            let result = handle_http(&mut conn, &self.authority, &self.registry, limiter).await;
            conn.close().await.unwrap();
            (result, client.await.unwrap())
        }
    }

    #[test]
    fn config_load_parses_http_bind_and_rejects_removed_behind_proxy() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.toml");
        let cfg = |top: &str, http: &str| {
            format!(
                "authority_pem = \"authority.pem\"\nbind = \"127.0.0.1\"\n{top}\n{http}\n\
                 [frontend_service]\nbind = \"127.0.0.1:31000\"\n\
                 [frontend_service.tls]\ncertificate_chain_pem = \"cert.pem\"\nprivate_key_pem = \"key.pem\"\n"
            )
        };
        for bind in ["127.0.0.1:8080", "[::1]:8080"] {
            std::fs::write(&path, cfg("", &format!("[http]\nbind = \"{bind}\""))).unwrap();
            assert_eq!(
                Config::load(&path).unwrap().http.bind,
                bind.parse().unwrap()
            );
        }
        // Missing [http] section or removed behind_proxy fields must be rejected.
        for invalid in [
            cfg("", ""),
            cfg("behind_proxy = true", "[http]\nbind = \"127.0.0.1:8080\""),
            cfg("", "[http]\nbind = \"127.0.0.1:8080\"\nbehind_proxy = true"),
        ] {
            std::fs::write(&path, invalid).unwrap();
            assert!(Config::load(&path).is_err());
        }
    }

    #[test]
    fn config_load_parses_stock_client_bootstrap_and_requires_remote_auth() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.toml");
        let base = "authority_pem = \"authority.pem\"\nbind = \"127.0.0.1\"\n\
                    [http]\nbind = \"127.0.0.1:8080\"\n\
                    [frontend_service]\nbind = \"127.0.0.1:31000\"\n\
                    [frontend_service.tls]\ncertificate_chain_pem = \"cert.pem\"\n\
                    private_key_pem = \"key.pem\"\n";
        let remote = format!(
            "[remote_auth]\ngame_ids = [1]\nlength = 0\nversion = 1\nserver_data_hex = \"{}\"\n",
            "00".repeat(128)
        );
        let bootstrap =
            "[stock_client_bootstrap]\ntitle_ids = [\"alpha\"]\nresponse_file = \"fixture.xml\"\n";
        std::fs::write(&path, format!("{base}{remote}{bootstrap}")).unwrap();
        let loaded = Config::load(&path).unwrap();
        let config = loaded.stock_client_bootstrap.unwrap();
        assert_eq!(config.rules().len(), 1);
        assert_eq!(config.rules()[0].title_ids, vec!["alpha".to_owned()]);
        assert_eq!(
            config.rules()[0].response_file,
            dir.path().join("fixture.xml")
        );
        std::fs::write(dir.path().join("fixture.xml"), b"<fixture/>\xE0\x80\x80").unwrap();
        let policy = bootstrap::Policy::load(&config).unwrap();
        assert!(policy.allows_title("alpha"));
        assert!(!policy.allows_title("beta"));

        // Multiple [[stock_client_bootstrap]] entries resolve per-group paths
        // and load distinct fixtures under one Policy.
        let multi_bootstrap = "\
            [[stock_client_bootstrap]]\n\
            title_ids = [\"alpha\", \"alpha-eu\"]\n\
            response_file = \"a.xml\"\n\
            [[stock_client_bootstrap]]\n\
            title_ids = [\"beta\"]\n\
            response_file = \"b.xml\"\n";
        std::fs::write(&path, format!("{base}{remote}{multi_bootstrap}")).unwrap();
        let loaded_multi = Config::load(&path).unwrap();
        let multi_cfg = loaded_multi.stock_client_bootstrap.unwrap();
        assert_eq!(multi_cfg.rules().len(), 2);
        assert_eq!(multi_cfg.rules()[0].response_file, dir.path().join("a.xml"));
        assert_eq!(multi_cfg.rules()[1].response_file, dir.path().join("b.xml"));
        std::fs::write(dir.path().join("a.xml"), b"<a/>").unwrap();
        std::fs::write(dir.path().join("b.xml"), b"<b/>\xE0\x80\x80").unwrap();
        let multi_policy = bootstrap::Policy::load(&multi_cfg).unwrap();
        assert_eq!(
            multi_policy
                .state_for_title("alpha-eu")
                .unwrap()
                .take_bootstrap_response(1)
                .as_deref(),
            Some(b"<a/>".as_slice())
        );
        assert_eq!(
            multi_policy
                .state_for_title("beta")
                .unwrap()
                .take_bootstrap_response(1)
                .as_deref(),
            Some(b"<b/>\xE0\x80\x80".as_slice())
        );
        let factories = auth_hooks::load_factories(Some(&multi_cfg), None, None, None).unwrap();
        assert_eq!(factories.len(), 1);

        // Bootstrap without remote_auth, with duplicate/overlapping title IDs,
        // empty array, unknown fields, or an empty response_file path is invalid.
        std::fs::write(&path, format!("{base}{bootstrap}")).unwrap();
        assert!(Config::load(&path).is_err());
        for bad_bootstrap in [
            "[stock_client_bootstrap]\ntitle_ids = [\"alpha\", \"alpha\"]\nresponse_file = \"fixture.xml\"\n",
            "[stock_client_bootstrap]\ntitle_ids = [\"alpha\"]\nresponse_file = \"\"\n",
            "stock_client_bootstrap = []\n",
            "[[stock_client_bootstrap]]\ntitle_ids = [\"alpha\"]\nresponse_file = \"a.xml\"\n\
             [[stock_client_bootstrap]]\ntitle_ids = [\"alpha\", \"beta\"]\nresponse_file = \"b.xml\"\n",
            "[[stock_client_bootstrap]]\ntitle_ids = [\"alpha\"]\nresponse_file = \"a.xml\"\nextra = true\n",
        ] {
            std::fs::write(&path, format!("{base}{remote}{bad_bootstrap}")).unwrap();
            assert!(Config::load(&path).is_err(), "{bad_bootstrap}");
        }

        // [stock_client_with_game_id] is independent of [remote_auth] and validates title_ids.
        let with_game_id = "[stock_client_with_game_id]\ntitle_ids = [\"gome-ps3-npub30840\"]\n";
        std::fs::write(&path, format!("{base}{with_game_id}")).unwrap();
        let loaded = Config::load(&path).unwrap();
        let wg = loaded.stock_client_with_game_id.unwrap();
        assert_eq!(wg.title_ids, vec!["gome-ps3-npub30840".to_owned()]);
        let wg_policy = with_game_id::Policy::load(&wg).unwrap();
        assert!(wg_policy.allows_title("gome-ps3-npub30840"));
        assert!(!wg_policy.allows_title("alpha"));

        for bad in [
            "[stock_client_with_game_id]\ntitle_ids = []\n",
            "[stock_client_with_game_id]\ntitle_ids = [\"a\", \"a\"]\n",
            "[stock_client_with_game_id]\ntitle_ids = [\"bad title\"]\n",
            "[stock_client_with_game_id]\ntitle_ids = [\"ok\"]\nextra = true\n",
        ] {
            std::fs::write(&path, format!("{base}{bad}")).unwrap();
            assert!(Config::load(&path).is_err(), "{bad}");
        }
    }

    #[test]
    fn config_load_parses_stock_client_fixture_sequence_and_validates_composition() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.toml");
        let base = "authority_pem = \"authority.pem\"\nbind = \"127.0.0.1\"\n\
                    [http]\nbind = \"127.0.0.1:8080\"\n\
                    [frontend_service]\nbind = \"127.0.0.1:31000\"\n\
                    [frontend_service.tls]\ncertificate_chain_pem = \"cert.pem\"\n\
                    private_key_pem = \"key.pem\"\n";
        let remote = format!(
            "[remote_auth]\ngame_ids = [5692]\nlength = 0\nversion = 1\nserver_data_hex = \"{}\"\n",
            "00".repeat(128)
        );

        // Single [stock_client_fixture_sequence] table: ordered files resolved relative to config.
        let sequence = "[stock_client_fixture_sequence]\ntitle_ids = [\"gome-ps3-npub30840\"]\n\
                        response_files = [\"run01.xml\", \"run02.xml\"]\n";
        std::fs::write(&path, format!("{base}{remote}{sequence}")).unwrap();
        let loaded = Config::load(&path).unwrap();
        let config = loaded.stock_client_fixture_sequence.unwrap();
        assert_eq!(config.rules().len(), 1);
        assert_eq!(
            config.rules()[0].title_ids,
            vec!["gome-ps3-npub30840".to_owned()]
        );
        assert_eq!(
            config.rules()[0].response_files,
            vec![dir.path().join("run01.xml"), dir.path().join("run02.xml")]
        );
        std::fs::write(dir.path().join("run01.xml"), b"<run-1/>\xE0\x80\x80").unwrap();
        std::fs::write(dir.path().join("run02.xml"), b"<run-2/>").unwrap();
        let policy = fixture_sequence::Policy::load(&config).unwrap();
        assert!(policy.allows_title("gome-ps3-npub30840"));
        assert!(!policy.allows_title("alpha"));
        let state = policy.state_for_title("gome-ps3-npub30840").unwrap();
        assert_eq!(
            state.take_fixture_response(1).as_deref(),
            Some(b"<run-1/>\xE0\x80\x80".as_slice())
        );
        assert_eq!(
            state.take_fixture_response(1).as_deref(),
            Some(b"<run-2/>".as_slice())
        );
        assert_eq!(state.take_fixture_response(1), None);

        // Multiple [[stock_client_fixture_sequence]] entries load distinct ordered
        // sequences and compose with [[stock_client_bootstrap]] and with_game_id.
        let composed = "\
            [[stock_client_fixture_sequence]]\n\
            title_ids = [\"gome-ps3-npub30840\"]\n\
            response_files = [\"g1.xml\", \"g2.xml\"]\n\
            [[stock_client_fixture_sequence]]\n\
            title_ids = [\"beta\"]\n\
            response_files = [\"b1.xml\"]\n\
            [[stock_client_bootstrap]]\n\
            title_ids = [\"alpha\"]\n\
            response_file = \"a.xml\"\n\
            [stock_client_with_game_id]\n\
            title_ids = [\"gome-ps3-npub30840\"]\n";
        std::fs::write(&path, format!("{base}{remote}{composed}")).unwrap();
        let loaded = Config::load(&path).unwrap();
        let sequence_cfg = loaded.stock_client_fixture_sequence.unwrap();
        assert_eq!(sequence_cfg.rules().len(), 2);
        assert_eq!(sequence_cfg.rules()[0].response_files.len(), 2);
        assert_eq!(
            sequence_cfg.rules()[0].response_files[0],
            dir.path().join("g1.xml")
        );
        assert_eq!(
            sequence_cfg.rules()[1].response_files[0],
            dir.path().join("b1.xml")
        );
        std::fs::write(dir.path().join("g1.xml"), b"<g1/>").unwrap();
        std::fs::write(dir.path().join("g2.xml"), b"<g2/>").unwrap();
        std::fs::write(dir.path().join("b1.xml"), b"<b1/>").unwrap();
        std::fs::write(dir.path().join("a.xml"), b"<a/>").unwrap();
        let factories = auth_hooks::load_factories(
            loaded.stock_client_bootstrap.as_ref(),
            Some(&sequence_cfg),
            loaded.stock_client_with_game_id.as_ref(),
            loaded.stock_client_gp_login.as_ref(),
        )
        .unwrap();
        assert_eq!(factories.len(), 3);

        // Sequence requires remote_auth.
        std::fs::write(&path, format!("{base}{sequence}")).unwrap();
        assert!(Config::load(&path).is_err());

        // title_ids may not overlap [stock_client_bootstrap] (same lifecycle slot).
        let overlap = "[stock_client_bootstrap]\ntitle_ids = [\"alpha\"]\nresponse_file = \"a.xml\"\n\
                       [[stock_client_fixture_sequence]]\n\
                       title_ids = [\"beta\"]\nresponse_files = [\"b1.xml\"]\n\
                       [[stock_client_fixture_sequence]]\n\
                       title_ids = [\"alpha\", \"gamma\"]\nresponse_files = [\"g1.xml\"]\n";
        std::fs::write(&path, format!("{base}{remote}{overlap}")).unwrap();
        assert!(Config::load(&path).is_err());

        for bad in [
            "[stock_client_fixture_sequence]\ntitle_ids = [\"alpha\"]\nresponse_files = []\n",
            "[stock_client_fixture_sequence]\ntitle_ids = [\"alpha\", \"alpha\"]\nresponse_files = [\"a.xml\"]\n",
            "[stock_client_fixture_sequence]\ntitle_ids = [\"bad title\"]\nresponse_files = [\"a.xml\"]\n",
            "[stock_client_fixture_sequence]\ntitle_ids = [\"alpha\"]\nresponse_files = [\"\"]\n",
            "stock_client_fixture_sequence = []\n",
            "[[stock_client_fixture_sequence]]\ntitle_ids = [\"alpha\"]\nresponse_files = [\"a.xml\"]\n\
             [[stock_client_fixture_sequence]]\ntitle_ids = [\"alpha\"]\nresponse_files = [\"b.xml\"]\n",
            "[stock_client_fixture_sequence]\ntitle_ids = [\"alpha\"]\nresponse_files = [\"a.xml\"]\nextra = true\n",
        ] {
            std::fs::write(&path, format!("{base}{remote}{bad}")).unwrap();
            assert!(Config::load(&path).is_err(), "{bad}");
        }
    }

    #[test]
    fn auth_xml_http_response_preserves_non_utf8_raw_bytes() {
        let body = b"<fixture/>\xE0\x80\x80";
        let response = auth_xml_http_response(body);
        let expected_head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/xml; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        assert!(response.starts_with(expected_head.as_bytes()));
        assert_eq!(&response[expected_head.len()..], body);
    }

    #[test]
    fn forwarded_client_parses_valid_headers_and_rejects_unbalanced_delimiters() {
        for (raw, expected) in [
            (
                b"GET / HTTP/1.1\r\nForwarded: for=203.0.113.5\r\n\r\n".as_slice(),
                "203.0.113.5:0",
            ),
            (
                b"GET / HTTP/1.1\r\nForwarded: for=\"[2001:db8::1]:443\"\r\n\r\n".as_slice(),
                "[2001:db8::1]:443",
            ),
            (
                b"GET / HTTP/1.1\r\nForwarded: for=\"[2001:db8::1]\"\r\n\r\n".as_slice(),
                "[2001:db8::1]:0",
            ),
            (
                b"GET / HTTP/1.1\r\nX-Forwarded-For: 198.51.100.7, 10.0.0.1\r\n\r\n".as_slice(),
                "198.51.100.7:0",
            ),
        ] {
            assert_eq!(forwarded_client(raw), Some(expected.parse().unwrap()));
        }
        for invalid in [
            b"GET / HTTP/1.1\r\nForwarded: for=\"\"203.0.113.5\"\"\r\n\r\n".as_slice(),
            b"GET / HTTP/1.1\r\nForwarded: for=\"[2001:db8::1\"\r\n\r\n".as_slice(),
            b"GET / HTTP/1.1\r\nX-Forwarded-For: [::1\r\n\r\n".as_slice(),
        ] {
            assert_eq!(forwarded_client(invalid), None);
        }
    }

    #[test]
    fn run_returns_redacted_flattened_rootcause_report_on_invalid_tls() {
        let dir = tempfile::tempdir().unwrap();
        let (cert_path, key_path, authority_path) = (
            dir.path().join("cert.pem"),
            dir.path().join("key.pem"),
            dir.path().join("authority.pem"),
        );
        std::fs::write(&cert_path, b"not a cert\n").unwrap();
        std::fs::write(&key_path, b"invalid private key\n").unwrap();
        std::fs::write(&authority_path, b"secret authority bytes\n").unwrap();
        let config = Config {
            bind: "127.0.0.1".parse().unwrap(),
            http: HttpConfig {
                bind: "127.0.0.1:0".parse().unwrap(),
            },
            frontend_service: frontend_service::Config {
                bind: "127.0.0.1:0".parse().unwrap(),
                tls: frontend_service::TlsConfig {
                    certificate_chain_pem: cert_path,
                    private_key_pem: key_path,
                },
            },
            authority_pem: authority_path,
            natneg: NatNegConfig::default(),
            remote_auth: None,
            stock_client_bootstrap: None,
            stock_client_fixture_sequence: None,
            stock_client_with_game_id: None,
            stock_client_gp_login: None,
            ready_file: None,
        };
        let report = run(config).expect_err("invalid TLS config must fail daemon::run");
        let flat = crate::report::flatten(&report).to_string();
        assert!(!flat.contains('\n'), "report was not flattened: {flat}");
        assert!(flat.contains("load frontend TLS configuration"), "{flat}");
        assert!(!flat.contains("invalid private key"), "{flat}");
        assert!(!flat.contains("secret authority bytes"), "{flat}");
    }

    #[tokio::test]
    async fn handle_http_sends_404_before_returning_redacted_report() {
        let fx = HttpHarness::new();
        let limiter = IpRateLimiter::new();
        let (result, reply) = fx
            .send(
                &limiter,
                b"POST /SakeStorageServer/StorageServer.asmx HTTP/1.1\r\nHost: secret-host.invalid\r\nContent-Length: 17\r\n\r\nSECRET_BODY_VALUE",
            )
            .await;
        let report = result.expect_err("unknown title must return a report after sending 404");
        assert!(reply.starts_with(b"HTTP/1.1 404 Not Found"));
        assert!(reply.ends_with(b"unknown title"));
        let flat = crate::report::flatten(&report).to_string();
        assert!(!flat.contains('\n'), "{flat}");
        assert!(flat.contains("unknown http host"), "{flat}");
        assert!(!flat.contains("secret-host.invalid") && !flat.contains("SECRET_BODY_VALUE"));
    }

    #[tokio::test]
    async fn handle_http_rejects_unexpected_auth_routes_without_forwarding() {
        let fx = HttpHarness::new();
        for (raw, expected_status) in [
            (
                b"GET /AuthService/AuthService.asmx HTTP/1.1\r\nHost: alpha.invalid\r\n\r\n"
                    .as_slice(),
                b"HTTP/1.1 405 Method Not Allowed".as_slice(),
            ),
            (
                b"POST /AuthService/AuthService.asmx?wsdl HTTP/1.1\r\nHost: alpha.invalid\r\nContent-Length: 0\r\n\r\n"
                    .as_slice(),
                b"HTTP/1.1 404 Not Found".as_slice(),
            ),
        ] {
            let (result, reply) = fx.send(&IpRateLimiter::new(), raw).await;
            let report = result.expect_err("unexpected auth route must fail");
            assert!(reply.starts_with(expected_status));
            assert!(
                crate::report::flatten(&report)
                    .to_string()
                    .contains("unexpected auth HTTP route")
            );
        }
    }

    #[tokio::test]
    async fn handle_http_returns_report_on_incomplete_request() {
        let fx = HttpHarness::new();
        let (result, _) = fx.send(&IpRateLimiter::new(), b"GET / HTTP/1.1\r\n").await;
        let flat = crate::report::flatten(&result.unwrap_err()).to_string();
        assert!(!flat.contains('\n'));
        assert!(flat.contains("incomplete or oversized http request"));
    }

    #[tokio::test]
    async fn run_scoped_session_reports_revocation_and_succeeds_on_stop() {
        let stop = StopSignal::default();
        let err = run_scoped_session("gp", &stop, async {
            Err(gamespy_runtime::lifecycle::Revoked)
        })
        .await
        .expect_err("revoked session must report error");
        let flat = crate::report::flatten(&err).to_string();
        assert!(
            flat.contains("session scope revoked") && flat.contains("service=gp"),
            "{flat}"
        );

        stop.stop();
        run_scoped_session("gp", &stop, std::future::pending())
            .await
            .expect("graceful stop should return Ok(())");
    }

    #[tokio::test]
    async fn accept_or_retry_continues_on_transient_and_fatal_accept_errors() {
        assert!(
            accept_or_retry::<()>("http", async {
                Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "reset",
                ))
            })
            .await
            .is_none()
        );
        assert!(
            accept_or_retry::<()>("http", async {
                Err(std::io::Error::other("too many open files"))
            })
            .await
            .is_none()
        );
    }

    #[tokio::test]
    async fn handle_http_enforces_200_rps_429_keyed_on_forwarded_client_ip_before_body() {
        use crate::rate_limit::GLOBAL_IP_RPS_LIMIT;

        let fx = HttpHarness::new();
        let limiter = IpRateLimiter::new();
        let mapped_ip: IpAddr = "::ffff:203.0.113.55".parse().unwrap();
        for _ in 0..GLOBAL_IP_RPS_LIMIT {
            assert!(limiter.allow(mapped_ip));
        }

        // Rate-limited client gets 429 even when declaring a huge unsent body (headers-first check).
        let addr = fx.addr;
        let stalled_client = tokio::spawn(async move {
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            stream
                .write_all(
                    b"POST /content HTTP/1.1\r\nHost: alpha.invalid\r\nX-Forwarded-For: 203.0.113.55\r\nContent-Length: 500000\r\n\r\n",
                )
                .await
                .unwrap();
            let mut reply = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut reply))
                .await
                .expect("429 must fire without waiting for the 500 KB body")
                .unwrap();
            reply
        });
        let mut conn = fx.listener.accept().await.unwrap();
        let report = handle_http(&mut conn, &fx.authority, &fx.registry, &limiter)
            .await
            .expect_err("rate-limited HTTP request must return a report");
        conn.close().await.unwrap();
        let text = String::from_utf8(stalled_client.await.unwrap()).unwrap();
        assert!(
            text.starts_with("HTTP/1.1 429 Too Many Requests\r\n"),
            "{text:?}"
        );
        assert!(text.contains("Retry-After: 1\r\n") && text.contains("Connection: close\r\n"));
        assert!(
            crate::report::flatten(&report)
                .to_string()
                .contains("http request rate limited")
        );

        // A distinct forwarded IP behind the same reverse proxy is unaffected (gets 404, not 429).
        let (_, other_reply) = fx
            .send(
                &limiter,
                b"GET /content HTTP/1.1\r\nHost: alpha.invalid\r\nX-Forwarded-For: 203.0.113.56\r\n\r\n",
            )
            .await;
        assert!(other_reply.starts_with(b"HTTP/1.1 404 Not Found\r\n"));
    }

    #[test]
    fn config_load_parses_stock_client_gp_login() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.toml");
        let base = "authority_pem = \"authority.pem\"\nbind = \"127.0.0.1\"\n\
                    [http]\nbind = \"127.0.0.1:8080\"\n\
                    [frontend_service]\nbind = \"127.0.0.1:31000\"\n\
                    [frontend_service.tls]\ncertificate_chain_pem = \"cert.pem\"\n\
                    private_key_pem = \"key.pem\"\n";

        std::fs::write(&path, base).unwrap();
        let default_cfg = Config::load(&path).unwrap();
        assert!(default_cfg.stock_client_gp_login.is_none());

        let with_gp = format!(
            "{base}\
             [stock_client_gp_login]\n\
             title_ids = [\"bltd-ps3-npub30224\"]\n\
             partner_id = 33\n\
             namespace_id = 40\n"
        );
        std::fs::write(&path, &with_gp).unwrap();
        let loaded = Config::load(&path).unwrap();
        let gp_cfg = loaded.stock_client_gp_login.as_ref().unwrap();
        assert_eq!(gp_cfg.rules().len(), 1);
        assert_eq!(gp_cfg.rules()[0].partner_id, Some(33));
        assert_eq!(gp_cfg.rules()[0].namespace_id, Some(40));
        let factories = auth_hooks::load_factories(None, None, None, Some(gp_cfg)).unwrap();
        assert_eq!(factories.len(), 1);

        let multi_gp = format!(
            "{base}\
             [[stock_client_gp_login]]\n\
             title_ids = [\"bltd-ps3-npub30224\"]\n\
             partner_id = 33\n\
             namespace_id = 40\n\
             [[stock_client_gp_login]]\n\
             title_ids = [\"other-title\"]\n\
             partner_id = 7\n"
        );
        std::fs::write(&path, &multi_gp).unwrap();
        let multi = Config::load(&path).unwrap();
        let multi_cfg = multi.stock_client_gp_login.as_ref().unwrap();
        assert_eq!(multi_cfg.rules().len(), 2);
        assert_eq!(multi_cfg.rules()[1].partner_id, Some(7));
        assert_eq!(multi_cfg.rules()[1].namespace_id, None);

        let invalid =
            format!("{base}[stock_client_gp_login]\ntitle_ids = [\"bltd-ps3-npub30224\"]\n");
        std::fs::write(&path, &invalid).unwrap();
        assert!(Config::load(&path).is_err());
    }

    #[test]
    fn parse_motd_query_preserves_redacted_error_categories() {
        for (target, expected) in [
            ("/motd/motd.asp?gamename=", "invalid motd gamename"),
            (
                "/motd/motd.asp?gamename=alpha&GAMENAME=beta",
                "duplicate motd gamename",
            ),
            ("/motd/motd.asp?productid=0", "invalid motd productid"),
            (
                "/motd/motd.asp?productid=1&PRODUCTID=2",
                "duplicate motd productid",
            ),
        ] {
            let Err(err) = parse_motd_query(target) else {
                panic!("expected error for {target}");
            };
            let flat = crate::report::flatten(&err).to_string();
            assert!(
                flat.contains(expected),
                "{target}: expected {expected:?}, got {flat:?}"
            );
            assert!(!flat.contains("alpha") && !flat.contains("beta"), "{flat}");
        }
    }
}
