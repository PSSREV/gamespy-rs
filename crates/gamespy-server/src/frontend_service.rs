//! Daemon-owned QUIC listener and connection-owned registration state machine.

use crate::{
    api::{
        ALPN, AuthenticateRequest, AuthenticateResponse, DeregisterRequest, DeregisterResponse,
        Message, Method, Outcome, RefusalCode, RegisterRequest, RegisterResponse,
    },
    rpc::{self, Failure, Peer},
    state::{Registry, Title},
};
use rootcause::prelude::*;
use serde::Deserialize;
use std::{
    io::BufReader,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};
use tracing::Instrument;

const DEFAULT_DEADLINE: Duration = Duration::from_secs(10);

fn stopped_failure(error: &quinn::StoppedError) -> Failure {
    match error {
        quinn::StoppedError::ConnectionLost(conn) => {
            rpc::connection_failure(conn, Failure::Transport)
        }
        quinn::StoppedError::ZeroRttRejected => Failure::Protocol,
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    pub certificate_chain_pem: PathBuf,
    pub private_key_pem: PathBuf,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub bind: SocketAddr,
    pub tls: TlsConfig,
}

impl Config {
    pub fn server_config(&self) -> rootcause::Result<quinn::ServerConfig> {
        let cert_file = std::fs::File::open(&self.tls.certificate_chain_pem)
            .map_err(|_| report!("cannot read frontend certificate chain"))?;
        let certs = rustls_pemfile::certs(&mut BufReader::new(cert_file))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| report!("invalid frontend certificate PEM"))?;
        if certs.is_empty() {
            bail!("empty frontend certificate chain");
        }
        // Rustls checks the leaf/key pair. Also reject malformed intermediate
        // DER at startup; actual peer trust and identity validation remain TLS.
        for certificate in &certs {
            webpki::EndEntityCert::try_from(certificate)
                .map(|_| ())
                .or_else(|_| webpki::anchor_from_trusted_cert(certificate).map(|_| ()))
                .map_err(|_| report!("invalid frontend certificate DER"))?;
        }
        let key_file = std::fs::File::open(&self.tls.private_key_pem)
            .map_err(|_| report!("cannot read frontend private key"))?;
        let key = rustls_pemfile::private_key(&mut BufReader::new(key_file))
            .map_err(|_| report!("invalid frontend private key PEM"))?
            .ok_or_else(|| report!("missing frontend private key"))?;
        let mut crypto = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| report!("configure frontend TLS 1.3"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|_| report!("invalid or mismatched frontend certificate/key"))?;
        crypto.alpn_protocols = vec![ALPN.to_vec()];
        crypto.max_early_data_size = 0;
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(crypto)
            .map_err(|_| report!("configure frontend QUIC TLS"))?;
        let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        config.transport_config(Arc::new(rpc::transport()));
        Ok(config)
    }
}

/// Authentication is intentionally unimplemented. The step is still mandatory.
pub struct NoOpVerifier;
impl NoOpVerifier {
    pub fn verify(&self, _access_key: &str) -> bool {
        true
    }
}
// TODO: Implement persistent, named access keys managed by an admin API supporting
// CRUD. Persist only hashes and metadata locally. Return newly generated raw keys
// only at creation; never persist or log them. Replace the NoOp verifier with
// verification against the persistent store.

#[derive(Default)]
struct State {
    authenticated: bool,
    title: Option<Arc<Title>>,
    terminal: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Disposition {
    Continue,
    Close,
}

pub(crate) async fn serve(
    endpoint: quinn::Endpoint,
    registry: Arc<Registry>,
) -> rootcause::Result<()> {
    // QUIC has no per-call or registration deadline.
    serve_with_timeouts(endpoint, registry, DEFAULT_DEADLINE, DEFAULT_DEADLINE).await
}

async fn serve_with_timeouts(
    endpoint: quinn::Endpoint,
    registry: Arc<Registry>,
    request_timeout: Duration,
    registration_timeout: Duration,
) -> rootcause::Result<()> {
    tracing::warn!(
        service = "frontend",
        event = "noop_auth_enabled",
        "frontend access-key verification is UNIMPLEMENTED (NoOp accepts any value, including empty)",
    );
    let mut connections: tokio::task::JoinSet<rootcause::Result<()>> = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break };
                let registry = registry.clone();
                connections.spawn(accept_connection(
                    incoming,
                    registry,
                    request_timeout,
                    registration_timeout,
                ));
            },
            Some(outcome) = connections.join_next(), if !connections.is_empty() => {
                report_connection_task(outcome);
            }
        }
    }
    endpoint.close(0u32.into(), b"daemon stopped");
    while let Some(outcome) = connections.join_next().await {
        report_connection_task(outcome);
    }
    bail!("frontend listener ended")
}

async fn accept_connection(
    incoming: quinn::Incoming,
    registry: Arc<Registry>,
    request_timeout: Duration,
    registration_timeout: Duration,
) -> rootcause::Result<()> {
    let connection = incoming
        .await
        .context("accept frontend QUIC handshake")
        .attach("service=frontend")
        .attach("category=handshake")?;
    let deadline = tokio::time::Instant::now() + registration_timeout;
    connection_loop(connection, registry, request_timeout, deadline).await;
    Ok(())
}

fn report_connection_task(outcome: Result<rootcause::Result<()>, tokio::task::JoinError>) {
    let report = match outcome {
        Ok(Ok(())) => return,
        Ok(Err(report)) => report,
        Err(join_error) => report!(join_error)
            .context("frontend connection worker join error")
            .attach("service=frontend")
            .attach("category=worker")
            .into_dynamic(),
    };
    tracing::warn!(
        service = "frontend",
        event = "connection_failed",
        error = %crate::report::flatten(&report),
    );
}

#[tracing::instrument(name = "frontend_connection", skip_all, fields(connection = connection.stable_id(), outcome = tracing::field::Empty))]
async fn connection_loop(
    connection: quinn::Connection,
    registry: Arc<Registry>,
    request_timeout: Duration,
    deadline: tokio::time::Instant,
) {
    let peer = Peer::new(connection, request_timeout);
    tracing::info!(event = "connected");
    let state = Arc::new(Mutex::new(State::default()));
    let mut workers: tokio::task::JoinSet<(Method, Result<Disposition, Report<Failure>>)> =
        tokio::task::JoinSet::new();
    let (close_failure, failure_report) = loop {
        let (registered, terminal) = {
            let state = state.lock().unwrap();
            (state.title.is_some(), state.terminal)
        };
        tokio::select! {
            closed = peer.connection.closed() => {
                break (Some(rpc::connection_failure(&closed, Failure::Transport)), None);
            },
            _ = tokio::time::sleep_until(deadline), if !registered => {
                if state.lock().unwrap().title.is_none() {
                    let report = report!(Failure::Timeout)
                        .attach("reason=registration_deadline_exceeded");
                    break (Some(Failure::Timeout), Some((Method::Unspecified, report)));
                }
            },
            result = workers.join_next(), if !workers.is_empty() => match result {
                Some(Ok((_, Ok(Disposition::Close)))) => break (None, None),
                Some(Ok((_, Ok(Disposition::Continue)))) => {}
                Some(Ok((method, Err(report)))) => {
                    // A concurrent request may be cancelled by deregistration.
                    // Let the deregistration worker deliver its acknowledgement.
                    if method == Method::Deregister || !state.lock().unwrap().terminal {
                        let failure = *report.current_context();
                        break (Some(failure), Some((method, report)));
                    }
                }
                Some(Err(join_error)) => {
                    let report = report!(join_error)
                        .context(Failure::Protocol)
                        .attach("reason=rpc_worker_join_error");
                    break (Some(Failure::Protocol), Some((Method::Unspecified, report)));
                }
                None => break (Some(Failure::Protocol), None),
            },
            stream = peer.connection.accept_bi(), if !terminal => {
                let (send, recv) = match stream {
                    Ok(streams) => streams,
                    Err(err) => break (Some(rpc::connection_failure(&err, Failure::Transport)), None),
                };
                let span = tracing::info_span!("rpc_in", stream = %recv.id(), outcome = tracing::field::Empty);
                workers.spawn(
                    handle_incoming_rpc(send, recv, state.clone(), registry.clone(), peer.clone())
                        .instrument(span),
                );
            }
        }
    };
    match close_failure {
        Some(failure) => peer.close(failure),
        None => peer.close_clean(b"deregister"),
    }
    let title = {
        let state = state.lock().unwrap();
        let frontend = state
            .title
            .as_ref()
            .map_or("unregistered", |title| title.config.title_id.as_str());
        let category = if state.terminal || close_failure.is_none() {
            "deregister"
        } else {
            close_failure.unwrap().category()
        };
        if let Some((operation, report)) = failure_report {
            let failure_category = close_failure.map_or("deregister", Failure::category);
            tracing::warn!(
                service = "frontend",
                event = "failure",
                category = failure_category,
                frontend,
                ?operation,
                error = %crate::report::flatten(&report),
            );
        }
        tracing::info!(
            service = "frontend",
            event = "closed",
            category,
            frontend,
            operation = "connection",
        );
        tracing::Span::current().record("outcome", category);
        state.title.clone()
    };
    if let Some(title) = &title {
        registry.remove(title);
    }
    workers.shutdown().await;
    if let Some(title) = title {
        title.wait_closed().await;
        tracing::info!(event = "title_cleanup_complete");
    }
}

async fn handle_incoming_rpc(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    state: Arc<Mutex<State>>,
    registry: Arc<Registry>,
    peer: Peer,
) -> (Method, Result<Disposition, Report<Failure>>) {
    let mut operation = Method::Unspecified;
    let result = tokio::time::timeout(peer.timeout, async {
        let (method, body) = rpc::read_request_report(&mut recv).await?;
        operation = method;
        tracing::info!(event = "request", ?method);
        let (response, disposition) = if method == Method::VerifyCredential {
            let title = {
                let guard = state.lock().unwrap();
                if guard.terminal {
                    return Err(report!("rpc received after terminal deregistration")
                        .context(Failure::Protocol)
                        .attach(format!("method={method:?}")));
                }
                guard.title.clone()
            };
            let bytes = tokio::task::spawn_blocking(move || {
                Title::query(title.as_deref(), method, &body)
            })
            .await
            .map_err(|err| {
                report!(err)
                    .context(Failure::Transport)
                    .attach("stage=verify_credential_worker")
            })??;
            (bytes, Disposition::Continue)
        } else {
            dispatch(method, &body, &state, &registry, &peer)?
        };
        rpc::reply_report(&mut send, method, &response).await?;
        if disposition == Disposition::Close {
            send.stopped().await.map_err(|err| {
                let failure = stopped_failure(&err);
                report!(err)
                    .context(failure)
                    .attach("stage=await_deregister_ack")
                    .attach(format!("method={method:?}"))
                    .attach(format!("stream={}", send.id()))
            })?;
        }
        Ok(disposition)
    })
    .await
    .unwrap_or_else(|_| {
        Err(report!(Failure::Timeout)
            .attach("direction=incoming")
            .attach(format!("operation={operation:?}"))
            .attach(format!("timeout_ms={}", peer.timeout.as_millis())))
    });
    tracing::Span::current().record(
        "outcome",
        result
            .as_ref()
            .map_or_else(|error| error.current_context().category(), |_| "reply_sent"),
    );
    (operation, result)
}

fn dispatch(
    method: Method,
    body: &[u8],
    state: &Mutex<State>,
    registry: &Registry,
    peer: &Peer,
) -> Result<(Vec<u8>, Disposition), Report<Failure>> {
    let mut state = state.lock().unwrap();
    if state.terminal {
        return Err(report!("rpc received after terminal deregistration")
            .context(Failure::Protocol)
            .attach(format!("method={method:?}")));
    }
    let bytes = match method {
        Method::Authenticate => {
            let request: AuthenticateRequest = rpc::decode_report(body)?;
            let outcome = if state.authenticated {
                Outcome::refused(RefusalCode::InvalidState)
            } else if NoOpVerifier.verify(&request.access_key) {
                state.authenticated = true;
                Outcome::accepted()
            } else {
                Outcome::refused(RefusalCode::Rejected)
            };
            AuthenticateResponse {
                outcome: Some(outcome),
            }
            .encode_to_vec()
        }
        Method::Register => {
            let request: RegisterRequest = rpc::decode_report(body)?;
            let outcome = if !state.authenticated || state.title.is_some() {
                Outcome::refused(RefusalCode::InvalidState)
            } else if let Some(registration) = request.registration {
                match registry.register(registration, peer.clone()) {
                    Ok(title) => {
                        state.title = Some(title);
                        Outcome::accepted()
                    }
                    Err(code) => Outcome::refused(code),
                }
            } else {
                Outcome::refused(RefusalCode::InvalidRegistration)
            };
            RegisterResponse {
                outcome: Some(outcome),
            }
            .encode_to_vec()
        }
        Method::Deregister => {
            let _: DeregisterRequest = rpc::decode_report(body)?;
            let outcome = if let Some(title) = &state.title {
                registry.remove(title);
                state.terminal = true;
                Outcome::accepted()
            } else {
                Outcome::refused(RefusalCode::InvalidState)
            };
            let disposition = if state.terminal {
                Disposition::Close
            } else {
                Disposition::Continue
            };
            return Ok((
                DeregisterResponse {
                    outcome: Some(outcome),
                }
                .encode_to_vec(),
                disposition,
            ));
        }
        Method::Ticket
        | Method::ActiveAccounts
        | Method::ProfilePeer
        | Method::ActiveHosts
        | Method::VerifyCredential
        | Method::CredentialActive => {
            let title = state.title.clone();
            drop(state);
            Title::query(title.as_deref(), method, body)?
        }
        _ => {
            return Err(report!("unexpected frontend request method")
                .context(Failure::Protocol)
                .attach(format!("method={method:?}")));
        }
    };
    Ok((bytes, Disposition::Continue))
}

#[cfg(test)]
mod tests;
