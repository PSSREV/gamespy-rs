//! Full-duplex QUIC calls. No replay, recovery or application heartbeat.

use crate::api::{
    CLOSE_ERROR_CODE, MAX_MESSAGE_BYTES, METHOD_PREFIX_BYTES, Message, Method, Request, Response,
    encode_method_prefix, parse_method_prefix,
};
pub use crate::error::{CallError, Failure, RefusalReason, WireError};
use rootcause::prelude::*;
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(5);
// `quinn-proto 0.11` eagerly inserts `0..max_concurrent_bidi_streams` into its
// `send`/`recv` hash maps in `StreamsState::new`, so `u32::MAX` would stall and
// exhaust memory on every connection. 4,096 allows massive RPC concurrency per
// frontend while keeping per-connection table overhead modest (~256 KiB).
const QUIC_MAX_CONCURRENT_BIDI_STREAMS: u32 = 4_096;

#[doc(hidden)]
pub fn connection_failure(error: &quinn::ConnectionError, default: Failure) -> Failure {
    match error {
        quinn::ConnectionError::ApplicationClosed(close) => {
            Failure::from_close_reason(close.error_code.into_inner(), close.reason.as_ref())
                .unwrap_or(default)
        }
        _ => default,
    }
}

fn write_failure(error: &quinn::WriteError) -> Failure {
    match error {
        quinn::WriteError::ConnectionLost(conn) => connection_failure(conn, Failure::Transport),
        _ => Failure::Transport,
    }
}

fn read_failure(error: &quinn::ReadError) -> Failure {
    match error {
        quinn::ReadError::ConnectionLost(conn) => connection_failure(conn, Failure::Transport),
        _ => Failure::Protocol,
    }
}

#[track_caller]
fn stream_report<E: std::error::Error + Send + Sync + 'static>(
    err: E,
    failure: Failure,
    stage: &'static str,
    method: Method,
    stream: quinn::StreamId,
) -> Report<Failure> {
    report!(err)
        .context(failure)
        .attach(format!("stage={stage}"))
        .attach(format!("method={method:?}"))
        .attach(format!("stream={stream}"))
}

#[derive(Clone)]
pub struct Peer {
    pub connection: quinn::Connection,
    pub timeout: Duration,
    closing: Arc<AtomicBool>,
}

impl Peer {
    pub fn new(connection: quinn::Connection, timeout: Duration) -> Self {
        Self {
            connection,
            timeout,
            closing: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn close(&self, reason: Failure) {
        self.begin_teardown();
        // Do not overwrite an already-recorded close reason (for example, a remote
        // ApplicationClosed frame) with LocallyClosed before in-flight streams observe it.
        if self.connection.close_reason().is_none() {
            self.connection
                .close(CLOSE_ERROR_CODE.into(), reason.category().as_bytes());
        }
    }

    #[doc(hidden)]
    pub fn close_clean(&self, reason: &'static [u8]) {
        self.begin_teardown();
        if self.connection.close_reason().is_none() {
            self.connection.close(0u32.into(), reason);
        }
    }

    #[doc(hidden)]
    pub fn begin_teardown(&self) {
        self.closing.store(true, Ordering::Release);
    }

    pub async fn call<Q: Request>(&self, request: Q) -> Result<Q::Response, Failure> {
        self.call_report(request)
            .await
            .map_err(|report| *report.current_context())
    }

    /// Sends a typed RPC request and validates the response into either a typed payload
    /// or a [`CallError`]. Protocol violations in the response close the connection; valid
    /// business refusals leave it active.
    pub async fn invoke<Q: Request>(
        &self,
        request: Q,
    ) -> Result<<Q::Response as Response>::Output, CallError> {
        let response = self.call(request).await.map_err(CallError::Failure)?;
        match response.parse() {
            Ok(Ok(output)) => Ok(output),
            Ok(Err(reason)) => Err(CallError::Refused(reason)),
            Err(_) => {
                self.close(Failure::Protocol);
                Err(CallError::Failure(Failure::Protocol))
            }
        }
    }

    #[doc(hidden)]
    #[tracing::instrument(name = "rpc_out", skip_all, fields(method = ?Q::METHOD, outcome = tracing::field::Empty))]
    pub async fn call_report<Q: Request>(
        &self,
        request: Q,
    ) -> Result<Q::Response, Report<Failure>> {
        let result = self.call_report_inner(request).await;
        tracing::Span::current().record(
            "outcome",
            result.as_ref().map_or_else(
                |error| error.current_context().category(),
                |_| "reply_received",
            ),
        );
        result
    }

    async fn call_report_inner<Q: Request>(
        &self,
        request: Q,
    ) -> Result<Q::Response, Report<Failure>> {
        if self.closing.load(Ordering::Acquire) {
            return Err(report!(Failure::Transport)
                .attach("reason=peer_closing")
                .attach(format!("method={:?}", Q::METHOD)));
        }
        let bytes = request.encoded_len();
        if bytes > MAX_MESSAGE_BYTES {
            return Err(report!(Failure::MessageTooLarge)
                .attach("direction=request")
                .attach(format!("method={:?}", Q::METHOD))
                .attach(format!("encoded_bytes={bytes}"))
                .attach(format!("limit_bytes={MAX_MESSAGE_BYTES}")));
        }
        // A cancelled call has an uncertain outcome. It must not be replayed.
        struct InFlight<'a>(Option<&'a Peer>);
        impl InFlight<'_> {
            fn defuse(&mut self) {
                self.0 = None;
            }
        }
        impl Drop for InFlight<'_> {
            fn drop(&mut self) {
                if let Some(peer) = self.0
                    && !peer.closing.load(Ordering::Acquire)
                {
                    peer.close(Failure::Transport);
                }
            }
        }
        let mut in_flight = InFlight(Some(self));
        let result = tokio::time::timeout(self.timeout, async {
            let (mut send, mut recv) = self.connection.open_bi().await.map_err(|err| {
                let failure = connection_failure(&err, Failure::Transport);
                report!(err)
                    .context(failure)
                    .attach("stage=open_bi")
                    .attach(format!("method={:?}", Q::METHOD))
            })?;
            tracing::info!(
                event = "stream",
                connection = self.connection.stable_id(),
                stream = %send.id()
            );
            let stream_id = send.id();
            send.write_all(&encode_method_prefix(Q::METHOD))
                .await
                .map_err(|err| {
                    let failure = write_failure(&err);
                    stream_report(err, failure, "write_method", Q::METHOD, stream_id)
                })?;
            send.write_all(&request.encode_to_vec())
                .await
                .map_err(|err| {
                    let failure = write_failure(&err);
                    stream_report(err, failure, "write_body", Q::METHOD, stream_id)
                })?;
            send.finish()
                .map_err(|err| stream_report(err, Failure::Transport, "finish_send", Q::METHOD, stream_id))?;
            let body = read_body_report(&mut recv, Q::METHOD, "response").await?;
            decode_report(&body)
        })
        .await
        .unwrap_or_else(|_| {
            Err(report!(Failure::Timeout)
                .attach("direction=request")
                .attach(format!("method={:?}", Q::METHOD))
                .attach(format!("timeout_ms={}", self.timeout.as_millis())))
        });
        in_flight.defuse();
        result.inspect_err(|report| self.close(*report.current_context()))
    }
}

pub async fn read_request(recv: &mut quinn::RecvStream) -> Result<(Method, Vec<u8>), Failure> {
    read_request_report(recv)
        .await
        .map_err(|report| *report.current_context())
}

#[doc(hidden)]
pub async fn read_request_report(
    recv: &mut quinn::RecvStream,
) -> Result<(Method, Vec<u8>), Report<Failure>> {
    let mut prefix = [0; METHOD_PREFIX_BYTES];
    recv.read_exact(&mut prefix).await.map_err(|err| {
        let failure = match &err {
            quinn::ReadExactError::FinishedEarly(_) => Failure::Protocol,
            quinn::ReadExactError::ReadError(read_err) => read_failure(read_err),
        };
        report!(err)
            .context(failure)
            .attach("stage=read_method")
            .attach(format!("stream={}", recv.id()))
    })?;
    let method = parse_method_prefix(prefix)
        .context(Failure::Protocol)
        .attach("stage=parse_method")
        .attach(format!("stream={}", recv.id()))?;
    let body = read_body_report(recv, method, "request").await?;
    Ok((method, body))
}

async fn read_body_report(
    recv: &mut quinn::RecvStream,
    method: Method,
    direction: &'static str,
) -> Result<Vec<u8>, Report<Failure>> {
    recv.read_to_end(MAX_MESSAGE_BYTES)
        .await
        .map_err(|err| match err {
            quinn::ReadToEndError::TooLong => {
                // Quinn stops at the limit; the complete encoded size is unknown.
                report!(err)
                    .context(Failure::MessageTooLarge)
                    .attach(format!("direction={direction}"))
                    .attach(format!("method={method:?}"))
                    .attach(format!("stream={}", recv.id()))
                    .attach(format!("limit_bytes={MAX_MESSAGE_BYTES}"))
            }
            quinn::ReadToEndError::Read(read_err) => {
                let failure = read_failure(&read_err);
                report!(read_err)
                    .context(failure)
                    .attach("stage=read_body")
                    .attach(format!("direction={direction}"))
                    .attach(format!("method={method:?}"))
                    .attach(format!("stream={}", recv.id()))
            }
        })
}

pub fn decode<Q: Message + Default>(body: &[u8]) -> Result<Q, Failure> {
    decode_report(body).map_err(|report| *report.current_context())
}

#[doc(hidden)]
pub fn decode_report<Q: Message + Default>(body: &[u8]) -> Result<Q, Report<Failure>> {
    Q::decode(body)
        .map_err(WireError::Decode)
        .context(Failure::Protocol)
}

pub async fn reply(
    send: &mut quinn::SendStream,
    method: Method,
    body: &[u8],
) -> Result<(), Failure> {
    reply_report(send, method, body)
        .await
        .map_err(|report| *report.current_context())
}

#[doc(hidden)]
pub async fn reply_report(
    send: &mut quinn::SendStream,
    method: Method,
    body: &[u8],
) -> Result<(), Report<Failure>> {
    let stream_id = send.id();
    if body.len() > MAX_MESSAGE_BYTES {
        return Err(report!(Failure::MessageTooLarge)
            .attach("direction=response")
            .attach(format!("method={method:?}"))
            .attach(format!("stream={stream_id}"))
            .attach(format!("encoded_bytes={}", body.len()))
            .attach(format!("limit_bytes={MAX_MESSAGE_BYTES}")));
    }
    send.write_all(body).await.map_err(|err| {
        let failure = write_failure(&err);
        stream_report(err, failure, "write_reply", method, stream_id)
    })?;
    send.finish()
        .map_err(|err| stream_report(err, Failure::Transport, "finish_reply", method, stream_id))
}

pub fn transport() -> quinn::TransportConfig {
    let stream_window = u32::try_from(MAX_MESSAGE_BYTES + METHOD_PREFIX_BYTES)
        .expect("stream receive window fits in u32");
    let receive_window =
        u32::try_from(2 * MAX_MESSAGE_BYTES).expect("connection receive window fits in u32");
    let send_window =
        u64::try_from(2 * MAX_MESSAGE_BYTES).expect("connection send window fits in u64");
    let mut config = quinn::TransportConfig::default();
    config.max_concurrent_bidi_streams(quinn::VarInt::from_u32(QUIC_MAX_CONCURRENT_BIDI_STREAMS));
    config.max_concurrent_uni_streams(0u32.into());
    config.datagram_receive_buffer_size(None);
    config.stream_receive_window(stream_window.into());
    config.receive_window(receive_window.into());
    config.send_window(send_window);
    config.keep_alive_interval(Some(KEEP_ALIVE_INTERVAL));
    config
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failure_display_matches_category_and_implements_error() {
        for failure in [
            Failure::Timeout,
            Failure::Protocol,
            Failure::MessageTooLarge,
            Failure::Transport,
            Failure::Capacity,
        ] {
            assert_eq!(failure.to_string(), failure.category());
            let error: &dyn std::error::Error = &failure;
            assert!(error.source().is_none());
        }
    }

    #[test]
    fn connection_failure_parses_wire_application_close_reasons() {
        let close = |code: u32, reason: &[u8]| {
            quinn::ConnectionError::ApplicationClosed(quinn::ApplicationClose {
                error_code: code.into(),
                reason: reason.to_vec().into(),
            })
        };
        assert_eq!(
            connection_failure(
                &close(CLOSE_ERROR_CODE, b"message_too_large"),
                Failure::Transport
            ),
            Failure::MessageTooLarge
        );
        assert_eq!(
            connection_failure(&close(CLOSE_ERROR_CODE, b"protocol"), Failure::Transport),
            Failure::Protocol
        );
        assert_eq!(
            connection_failure(&close(CLOSE_ERROR_CODE, b"timeout"), Failure::Transport),
            Failure::Timeout
        );
        // Remote close frames must never be misinterpreted as non-fatal local capacity.
        assert_eq!(
            connection_failure(&close(CLOSE_ERROR_CODE, b"capacity"), Failure::Transport),
            Failure::Transport
        );
        assert_eq!(
            connection_failure(&close(0, b"daemon stopped"), Failure::Transport),
            Failure::Transport
        );
    }
}
