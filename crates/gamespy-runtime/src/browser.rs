//! Browser listener.
//!
//! See [`SessionSocket`] for the SDK endpoint and port. [`Config`],
//! [`read_request`] and the reply builders share that service; none configures
//! DNS. Reply builders operate on supplied requests and registry snapshots.
//!
//! Relaying a joining client's message to a host needs the QR2 socket, not a
//! socket of this listener's own; see [`Relay`] for why, and pass one to
//! [`SessionSocket`].

use std::net::{IpAddr, SocketAddr, TcpListener, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use gamespy_proto::browser::{self, ListRequest};
use gamespy_proto::browser_crypt::{self, KEY_LEN};
use gamespy_proto::browser_response::{self, ListedFields};
use gamespy_proto::qr2;

/// The socket a relay leaves from.
///
/// A joining client asks the master to tell a host to start negotiating, and
/// the master is only a courier for that message. The host's NAT mapping was
/// created by its own heartbeats to the QR2 socket, so a relay arriving from
/// any other source port is accepted only by a NAT that does not restrict by
/// port — and a NAT that does is the case this path exists to serve. Build
/// this from the QR2 socket and relays leave from the address hosts are
/// already sending to.
///
/// Opens nothing itself: [`Relay::from_qr2_socket`] clones a socket the
/// application already owns, which is also how QR2 sends its own replies.
/// The application drives [`Relay::run`] for retries. The last clone owns cleanup
/// of the socket and queued retries. Cloning this type never schedules work.
#[derive(Clone)]
pub struct Relay {
    shared: Arc<RelayState>,
    scope: Option<crate::lifecycle::ScopeHandle>,
}

struct RelayState {
    socket: UdpSocket,
    origin: Arc<str>,
    outstanding: Arc<std::sync::Mutex<std::collections::HashMap<ScopedRelayKey, Arc<()>>>>,
    pending: std::sync::Mutex<Vec<RelayRetry>>,
    running: tokio::sync::Mutex<()>,
}

// Resources are destroyed before their registration lease. Jobs never retain
// RelayState, so queued work cannot keep its own service alive in a cycle.
struct RelayRetry {
    outstanding: OutstandingRelay,
    registry: SharedRegistry,
    peer: SocketAddr,
    source: SocketAddr,
    packet: Vec<u8>,
    attempt: u32,
    next: Instant,
    lease: Option<crate::lifecycle::OperationLease>,
}

impl std::fmt::Debug for Relay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Relay")
            .field("origin", &self.shared.origin)
            .finish_non_exhaustive()
    }
}

/// An exact outstanding-entry identity: an old retry cannot remove a replacement.
struct OutstandingRelay {
    table: Arc<std::sync::Mutex<std::collections::HashMap<ScopedRelayKey, Arc<()>>>>,
    key: ScopedRelayKey,
    identity: Arc<()>,
}
impl Drop for OutstandingRelay {
    fn drop(&mut self) {
        let mut table = crate::net::lock_unpoisoned(&self.table);
        if table
            .get(&self.key)
            .is_some_and(|entry| Arc::ptr_eq(entry, &self.identity))
        {
            table.remove(&self.key);
        }
    }
}

/// What names one relayed client message: the host it was sent to, the
/// instance key it was addressed with, and its own id.
type RelayKey = (SocketAddr, qr2::InstanceKey, qr2::MessageId);
type ScopedRelayKey = (Option<crate::lifecycle::ScopeId>, RelayKey);

/// How many copies of one relayed client message are sent before this service
/// stops.
///
/// More than one because the message is the only thing that starts a
/// negotiation, it is a single unacknowledged datagram, and a host that never
/// receives it leaves the joining peer sending INITs into silence. Bounded,
/// and safe at any count, because the host answers **every** copy whose
/// instance key matches and `qr_got_recent_message` keeps it from acting on
/// one id twice — so a resend costs a duplicate ack and nothing else.
const RELAY_ATTEMPTS: u32 = 4;

/// How long between those copies.
///
/// Four attempts at this interval span about 1.5 s, well inside the roughly
/// five seconds the joining peer spends retrying its own INITs
/// (`INIT_RETRY_TIME` 500 ms × `INIT_RETRY_COUNT` 10), so the last copy can
/// still start a negotiation the peer is waiting on.
const RELAY_RETRY: Duration = Duration::from_millis(500);

impl Relay {
    /// Clone the socket destined for [`crate::availability::Server::new`].
    /// Clone it first: that call takes ownership of the socket.
    ///
    /// Note: enabling non-blocking mode for Tokio mutates the shared OS socket
    /// description, so the original `socket` also becomes non-blocking.
    pub fn from_qr2_socket(socket: &UdpSocket) -> std::io::Result<Self> {
        Self::new(socket.try_clone()?, "the QR2 socket")
    }

    /// A socket of the browser's own, for a deployment that runs no QR2
    /// listener. Relays sent from it do not reach a host whose NAT restricts
    /// by port, which is why the listener says so once at startup.
    fn unrelated() -> std::io::Result<Self> {
        Self::new(UdpSocket::bind("0.0.0.0:0")?, "not the QR2 socket")
    }

    fn new(socket: UdpSocket, what: &str) -> std::io::Result<Self> {
        let origin = match socket.local_addr() {
            Ok(address) => format!("{address} ({what})"),
            Err(error) => format!("an unreadable address ({what}; {error})"),
        };
        socket.set_nonblocking(true)?;
        Ok(Self {
            scope: None,
            shared: Arc::new(RelayState {
                socket,
                origin: origin.into(),
                outstanding: Arc::default(),
                pending: std::sync::Mutex::new(Vec::new()),
                running: tokio::sync::Mutex::new(()),
            }),
        })
    }

    /// Drive retries on the caller's executor. The first copy is sent by the
    /// browser session; subsequent copies require this loop to be polled.
    /// Only one clone may run the loop at a time (`AlreadyExists` otherwise).
    ///
    /// # Cancellation safety
    /// Not cancellation-safe for cleanup: cancelling leaves queued work and
    /// registration leases owned by the relay until retried or its last clone drops.
    pub async fn run(&self) -> std::io::Result<()> {
        let _running = self
            .shared
            .running
            .try_lock()
            .map_err(|_| std::io::ErrorKind::AlreadyExists)?;
        let mut ticks = tokio::time::interval(Duration::from_millis(100));
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticks.tick().await;
            let jobs = std::mem::take(&mut *crate::net::lock_unpoisoned(&self.shared.pending));
            for mut job in jobs {
                if job
                    .lease
                    .as_ref()
                    .is_some_and(|lease| !lease.handle().is_active())
                {
                    continue;
                }
                if !self
                    .lock()
                    .get(&job.outstanding.key)
                    .is_some_and(|entry| Arc::ptr_eq(entry, &job.outstanding.identity))
                {
                    continue;
                }
                if Instant::now() >= job.next {
                    let relay = Self {
                        shared: self.shared.clone(),
                        scope: job.lease.as_ref().map(|lease| lease.handle().clone()),
                    };
                    send_relay_copy(
                        &job.registry,
                        &relay,
                        job.peer,
                        job.source,
                        &job.packet,
                        job.attempt,
                    );
                    job.attempt += 1;
                    job.next = Instant::now() + RELAY_RETRY;
                }
                if job.attempt <= RELAY_ATTEMPTS {
                    self.enqueue(job);
                }
            }
        }
    }

    fn enqueue(&self, job: RelayRetry) {
        crate::net::lock_unpoisoned(&self.shared.pending).push(job);
    }

    /// Where relays leave from, as a host sees it.
    pub fn origin(&self) -> &str {
        &self.shared.origin
    }

    /// Stop resending a relayed client message, because the host has
    /// acknowledged it. `true` if a copy was still outstanding.
    ///
    /// A host answers every client message it accepts with
    /// [`gamespy_proto::qr2::packet_type::CLIENT_MESSAGE_ACK`], which
    /// [`gamespy_proto::qr2::parse_host_packet`] reads as
    /// [`gamespy_proto::qr2::HostPacket::ClientMessageAck`]. Those acks arrive
    /// on the QR2 socket, which this listener does not read, so an application
    /// that wants the resends to stop early passes them here from wherever it
    /// calls [`crate::qr2::handle`]:
    ///
    /// ```ignore
    /// if let Ok(HostPacket::ClientMessageAck { instance_key, message_id }) =
    ///     qr2::parse_host_packet(datagram)
    /// {
    ///     relay.acknowledge(peer, instance_key, message_id);
    /// }
    /// ```
    ///
    /// Calling it is an optimisation, not a requirement: resending a message
    /// id the host has already acted on costs a duplicate acknowledgement and
    /// nothing more, which is why `RELAY_ATTEMPTS` is safe on its own.
    pub fn acknowledge(
        &self,
        host: SocketAddr,
        instance_key: qr2::InstanceKey,
        message_id: qr2::MessageId,
    ) -> bool {
        let mut outstanding = self.lock();
        let before = outstanding.len();
        // ACK packets carry no registration generation. A matching wire ACK
        // acknowledges every matching copy, but cleanup guards remain scoped.
        outstanding.retain(|(_, wire_key), _| *wire_key != (host, instance_key, message_id));
        outstanding.len() != before
    }

    fn lock(
        &self,
    ) -> std::sync::MutexGuard<'_, std::collections::HashMap<ScopedRelayKey, Arc<()>>> {
        crate::net::lock_unpoisoned(&self.shared.outstanding)
    }

    /// Hand one packet to the kernel. Success is not delivery: UDP reports
    /// nothing, and a host's NAT may drop what this accepted.
    fn send_to(&self, packet: &[u8], host: SocketAddr) -> std::io::Result<usize> {
        let _lease = self
            .scope
            .as_ref()
            .map(|scope| scope.admit())
            .transpose()
            .map_err(|_| std::io::ErrorKind::ConnectionAborted)?;
        self.shared.socket.send_to(packet, host)
    }
}

/// Browser protocol configuration; DNS and binding remain application-owned.
#[derive(Clone)]
pub struct Config {
    /// Query game accepted in the request's `for_game` field, not `from_game`.
    /// Clients normally query `{game}.ms{shard}.gamespy.com`,
    /// with the shard from [`gamespy_proto::title::master_server_index`].
    /// This field does not register or resolve that name.
    pub game_name: String,
    pub secret_key: Option<String>,
}
use crate::discovery::SharedRegistry;
use crate::net::{IpLimiter, ipv4_octets};
use crate::observe;

/// How long to wait for the request after the client connects.
const READ_TIMEOUT: Duration = Duration::from_secs(10);
/// How long to hold the connection open after replying, waiting for the
/// client to close it.
const LINGER_TIMEOUT: Duration = Duration::from_secs(30);

/// How much of a composed list payload goes into one trace line. A full
/// reply for a handful of sessions fits; a large registry is truncated rather
/// than flooding a capture.
const MAX_TRACED_PAYLOAD: usize = 2048;
/// Bytes of header block 2. The client folds each one into the key, so more
/// is better up to the point of pointlessness.
const BLOCK2_LEN: usize = 16;

/// One browser title and optional registration lifetime.
pub struct Route {
    pub config: Config,
    pub registry: SharedRegistry,
    pub scope: Option<crate::lifecycle::ScopeHandle>,
}

/// Caller-owned browser execution. Drop releases the connection and leases.
/// Use `close` when explicit write-side shutdown is desired.
pub struct Session {
    connection: crate::tcp::Connection,
    routes: Vec<Route>,
    relay: Relay,
    lease: Option<crate::lifecycle::OperationLease>,
    ip_limiter: Option<IpLimiter>,
}
impl Session {
    pub fn new(connection: crate::tcp::Connection, routes: Vec<Route>, relay: Relay) -> Self {
        Self {
            connection,
            routes,
            relay,
            lease: None,
            ip_limiter: None,
        }
    }
    /// Attach an optional per-IP rate limiter checked on follow-up frames.
    pub fn with_ip_limiter(mut self, limiter: Arc<dyn Fn(IpAddr) -> bool + Send + Sync>) -> Self {
        self.ip_limiter = Some(limiter);
        self
    }
    /// Remote peer address of the underlying TCP connection.
    pub fn peer_addr(&self) -> std::io::Result<SocketAddr> {
        self.connection.peer_addr()
    }
    /// Drive the protocol without transferring socket ownership.
    /// `Err(Revoked)` indicates registration cancellation.
    ///
    /// # Cancellation safety
    /// Not cancellation-safe: partial frames, backend effects and local protocol
    /// state cannot be resumed or rolled back. After cancellation, close this
    /// session and perform any application-specific recovery; do not rerun it.
    pub async fn run(&mut self) -> Result<(), crate::lifecycle::Revoked> {
        if self.routes.is_empty() {
            return Ok(());
        }
        serve_scoped_connection(
            &self.routes,
            &self.relay,
            &mut self.connection,
            &mut self.lease,
            self.ip_limiter.as_ref(),
        )
        .await
    }
    /// Finish write-side shutdown and release the connection before its
    /// registration lease. Not cancellation-safe: await completion explicitly.
    pub async fn close(self) -> std::io::Result<()> {
        let Self {
            connection, lease, ..
        } = self;
        let _lease = lease;
        connection.close().await
    }
}

/// A browser endpoint (TCP 28910, `{game}.ms{shard}.gamespy.com`).
/// Construction requires the caller's Tokio I/O context but starts no work.
/// `accept` returns an owned session; the application awaits or schedules `run`.
/// Drop closes only the listener; accepted sessions retain their own lifetime.
pub struct SessionSocket {
    listener: crate::tcp::ManagedListener,
    routes: Box<dyn Fn() -> Vec<Route> + Send + Sync>,
    relay: Relay,
    ip_limiter: Option<IpLimiter>,
}
impl SessionSocket {
    pub fn new(
        config: Config,
        registry: SharedRegistry,
        listener: TcpListener,
        relay: Option<Relay>,
    ) -> Result<Self, String> {
        Self::multi(vec![(config, registry)], listener, relay)
    }
    pub fn multi(
        routes: Vec<(Config, SharedRegistry)>,
        listener: TcpListener,
        relay: Option<Relay>,
    ) -> Result<Self, String> {
        if routes.is_empty() {
            return Err("browser needs at least one title".into());
        }
        crate::distinct_titles(
            "browser",
            routes.iter().map(|(config, _)| config.game_name.as_str()),
        )?;
        let relay = match relay {
            Some(relay) => relay,
            None => Relay::unrelated().map_err(|e| e.to_string())?,
        };
        routes[0].1.event(
            "browser",
            &format!(
                "listening on {} (TCP; {} title routes); relays leave from {}",
                listener.local_addr().map_err(|e| e.to_string())?,
                routes.len(),
                relay.origin()
            ),
        );
        Self::dynamic(move || routes.clone(), listener, relay)
    }
    pub fn dynamic(
        routes: impl Fn() -> Vec<(Config, SharedRegistry)> + Send + Sync + 'static,
        listener: TcpListener,
        relay: Relay,
    ) -> Result<Self, String> {
        Self::scoped_dynamic(
            move || {
                routes()
                    .into_iter()
                    .map(|(config, registry)| Route {
                        config,
                        registry,
                        scope: None,
                    })
                    .collect()
            },
            listener,
            relay,
        )
    }
    pub fn scoped_dynamic(
        routes: impl Fn() -> Vec<Route> + Send + Sync + 'static,
        listener: TcpListener,
        relay: Relay,
    ) -> Result<Self, String> {
        Ok(Self {
            listener: crate::tcp::ManagedListener::from_listener(listener)
                .map_err(|e| e.to_string())?,
            routes: Box::new(routes),
            relay,
            ip_limiter: None,
        })
    }
    /// Attach an optional per-IP rate limiter inherited by accepted sessions.
    pub fn with_ip_limiter(mut self, limiter: Arc<dyn Fn(IpAddr) -> bool + Send + Sync>) -> Self {
        self.ip_limiter = Some(limiter);
        self
    }
    /// The shared relay service. Drive its `run` separately from accepted
    /// sessions. Its resources are released when the last relay owner drops.
    pub fn relay(&self) -> &Relay {
        &self.relay
    }

    /// Accept and pin the current routes without executing or throttling sessions.
    pub async fn accept(&self) -> std::io::Result<Session> {
        let connection = self.listener.accept().await?;
        let mut session = Session::new(connection, (self.routes)(), self.relay.clone());
        if let Some(limiter) = &self.ip_limiter {
            session = session.with_ip_limiter(limiter.clone());
        }
        Ok(session)
    }
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }
}

async fn serve_scoped_connection(
    routes: &[Route],
    relay: &Relay,
    stream: &mut crate::tcp::Connection,
    lease: &mut Option<crate::lifecycle::OperationLease>,
    ip_limiter: Option<&IpLimiter>,
) -> Result<(), crate::lifecycle::Revoked> {
    let Some(first_active) = routes
        .iter()
        .find(|route| route.scope.as_ref().is_none_or(|scope| scope.is_active()))
    else {
        return Ok(());
    };
    let registry = &first_active.registry;
    let peer = stream
        .peer_addr()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(READ_TIMEOUT));

    let Ok(Some(request_bytes)) = tokio::time::timeout(READ_TIMEOUT, read_request(stream)).await
    else {
        registry.peer_event("browser", peer, "no complete request; closing");
        return Ok(());
    };

    registry.peer_event("browser", peer, &frame_trace(&request_bytes));
    let request = match ListRequest::parse(&request_bytes) {
        Ok(request) => request,
        Err(error) => {
            registry.bytes(
                "browser",
                peer,
                &format!("unparsed request ({error:?})"),
                &request_bytes,
                browser::MAX_REQUEST_BYTES,
            );
            return Ok(());
        }
    };

    // The query game selects the route, and with it the secret and registry.
    // Both refusals below are recorded against route 0's observer, the same
    // one the frame trace above used: until a route is selected there is no
    // title-specific observer to use, and a dropped request with no trace is
    // indistinguishable from a client that never connected.
    let mut candidates = routes.iter().filter(|route| {
        request
            .for_game
            .eq_ignore_ascii_case(&route.config.game_name)
            && route.scope.as_ref().is_none_or(|scope| scope.is_active())
    });
    let Some(selected_route) = candidates.next() else {
        registry.peer_event(
            "browser",
            peer,
            &format!(
                "drop trace: request searches title {:?}, which this listener does not serve \
                 (serving {})",
                request.for_game,
                routes
                    .iter()
                    .map(|route| route.config.game_name.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
        );
        return Ok(());
    };
    if candidates.next().is_some() {
        // Rejected at startup by `distinct_titles`, so reaching this means a
        // route list changed underneath that check rather than a client doing
        // anything unusual.
        registry.peer_event(
            "browser",
            peer,
            &format!(
                "drop trace: request searches title {:?}, which matches more than one \
                 configured route; refusing rather than guessing which registry to answer from",
                request.for_game,
            ),
        );
        return Ok(());
    }
    let scope = selected_route.scope.as_ref();
    if let Some(scope) = scope {
        *lease = Some(scope.admit()?);
    }
    // The session owns its generation lease until it is dropped or closed.
    let selected_session = async move {
        let registry = &selected_route.registry;
        let config = &selected_route.config;
        let mut relay = relay.clone();
        if let Some(scope) = scope {
            relay.scope = Some(scope.clone());
        }

        registry.peer_event(
            "browser",
            peer,
            &format!(
                "request metadata: type={} protocol={} encoding={} game_version={} from={:?} \
             options={:#010x} (no_server_list={} push_updates={} send_groups={} \
             no_list_cache={} send_fields_for_all={}) source_ip={} max_servers={} \
             trailing={} fields={:?}",
                request.request_type,
                request.protocol_version,
                request.encoding_version,
                request.game_version,
                request.from_game,
                request.options,
                request.wants_no_list(),
                request.has_option(browser::options::PUSH_UPDATES),
                request.has_option(browser::options::SEND_GROUPS),
                request.has_option(browser::options::NO_LIST_CACHE),
                request.has_option(browser::options::SEND_FIELDS_FOR_ALL),
                match request.source_ip {
                    Some([a, b, c, d]) => format!("{a}.{b}.{c}.{d}"),
                    None => "absent".into(),
                },
                match request.max_servers {
                    Some(max) => max.to_string(),
                    None => "absent".into(),
                },
                observe::hex(request.trailing),
                request.fields,
            ),
        );

        // The title was checked by the route filter above, which is what `config`
        // came from; re-testing it here could never fail. Only the request type
        // is left to refuse.
        if request.request_type != browser::REQUEST_TYPE_LIST {
            registry.peer_event(
                "browser",
                peer,
                &format!("request type {} is not implemented", request.request_type),
            );
            return;
        }

        let Some(secret) = config.secret_key.as_deref() else {
            // Configuration guarantees this, but say it rather than send a reply
            // encrypted with a key the client cannot derive.
            registry.peer_event("browser", peer, "no title secret configured; cannot answer");
            return;
        };

        registry.peer_event(
            "browser",
            peer,
            &format!(
                "list request: filter {:?} fields {}",
                request.filter,
                request.requested_fields().count()
            ),
        );

        let Some((reply, mut cipher, declared, listed)) =
            build_list_reply(&request, secret, peer.ip(), registry)
        else {
            registry.peer_event("browser", peer, "could not build a reply");
            return;
        };
        if stream.write_all(&reply).await.is_err() {
            registry.peer_event("browser", peer, "peer closed before the reply was sent");
            return;
        }
        let _ = stream.flush().await;
        registry.peer_event(
            "browser",
            peer,
            &if request.wants_no_list() {
                format!(
                    "header sent ({} bytes, no server list requested)",
                    reply.len()
                )
            } else if listed == 0 {
                format!("empty list sent ({} bytes, 0 servers)", reply.len())
            } else {
                format!("list sent ({} bytes, {listed} servers)", reply.len())
            },
        );

        // The client may now ask about a specific server, and that answer
        // continues this connection's keystream. Waiting for its close
        // matters in its own right too: the SDK ends a list on the
        // terminator and hangs up itself, and a FIN from this side first
        // can be read as an unexpected disconnect.
        serve_follow_ups(
            stream,
            peer,
            &mut cipher,
            registry,
            &declared,
            &relay,
            ip_limiter,
        )
        .await;
    };
    if let Some(scope) = scope {
        scope.run(selected_session).await
    } else {
        selected_session.await;
        Ok(())
    }
}

/// Serve follow-up requests on a connection that has already been given a
/// list, until the client closes it or it goes idle.
///
/// A real console asked for server info the moment it accepted a list
/// (`00 09 01 0a 00 00 dc 19 64` — type 1, `192.0.2.220:6500`) and then waited
/// for an answer that never came, which is what left its search spinning.
///
/// `cipher` is the state the list reply left behind, not a fresh one: the
/// client decrypts this connection as one stream.
async fn serve_follow_ups(
    stream: &mut crate::tcp::Connection,
    peer: SocketAddr,
    cipher: &mut browser_crypt::Cipher,
    registry: &SharedRegistry,
    declared: &[String],
    relay: &Relay,
    ip_limiter: Option<&IpLimiter>,
) {
    let _ = stream.set_read_timeout(Some(LINGER_TIMEOUT));
    let context = FollowUpContext {
        registry,
        declared,
        relay,
    };
    let mut pending: Vec<u8> = Vec::new();
    let mut scratch = [0u8; 512];
    let mut frame_deadline: Option<tokio::time::Instant> = None;

    loop {
        let read_result = if let Some(deadline) = frame_deadline {
            match tokio::time::timeout_at(deadline, stream.read(&mut scratch)).await {
                Ok(res) => res,
                Err(_) => Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "follow-up frame deadline exceeded",
                )),
            }
        } else {
            stream.read(&mut scratch).await
        };
        match read_result {
            Ok(0) => {
                if !pending.is_empty() {
                    registry.bytes(
                        "browser",
                        peer,
                        "incomplete follow-up at EOF",
                        &pending,
                        512,
                    );
                }
                registry.peer_event("browser", peer, "client closed the connection");
                return;
            }
            Ok(read) => {
                if pending.is_empty() && read > 0 {
                    frame_deadline = Some(tokio::time::Instant::now() + READ_TIMEOUT);
                }
                pending.extend_from_slice(&scratch[..read]);
                // One message may arrive split, and several may arrive
                // together.
                loop {
                    let (message, consumed) = match browser::parse_follow_up(&pending) {
                        Ok(Some(parsed)) => parsed,
                        Ok(None) => break,
                        Err(error) => {
                            registry.bytes(
                                "browser",
                                peer,
                                "invalid follow-up frame",
                                &pending,
                                512,
                            );
                            registry.peer_event(
                                "browser",
                                peer,
                                &format!("invalid follow-up frame ({error}); closing connection"),
                            );
                            return;
                        }
                    };
                    if ip_limiter.is_some_and(|allow| !allow(peer.ip())) {
                        registry.peer_event(
                            "browser",
                            peer,
                            "follow-up rate limited; closing connection",
                        );
                        return;
                    }
                    registry.bytes(
                        "browser",
                        peer,
                        "follow-up frame",
                        &pending[..consumed],
                        512,
                    );
                    registry.peer_event("browser", peer, &frame_trace(&pending[..consumed]));
                    pending.drain(..consumed);
                    frame_deadline = if pending.is_empty() {
                        None
                    } else {
                        Some(tokio::time::Instant::now() + READ_TIMEOUT)
                    };
                    match message {
                        browser::FollowUp::ServerInfo { address, port } => {
                            registry.peer_event(
                                "browser",
                                peer,
                                &format!(
                                    "server-info request for {}.{}.{}.{}:{port}",
                                    address[0], address[1], address[2], address[3]
                                ),
                            );
                            if !answer_server_info(stream, peer, cipher, &context, address, port)
                                .await
                            {
                                return;
                            }
                        }
                        browser::FollowUp::SendMessage {
                            address,
                            port,
                            message,
                        } => {
                            registry.peer_event(
                                "browser",
                                peer,
                                &format!(
                                    "relay request for {}.{}.{}.{}:{port}, {} bytes",
                                    address[0],
                                    address[1],
                                    address[2],
                                    address[3],
                                    message.len()
                                ),
                            );
                            // Recorded in full: this request has never been
                            // captured from a console, so its bytes are the
                            // evidence for whether the type number is right.
                            registry.bytes("browser", peer, "relay payload", &message, 256);
                            relay_to_host(peer, &context, address, port, &message);
                        }
                        browser::FollowUp::Other {
                            request_type,
                            payload,
                        } => {
                            // Logged with its bytes rather than guessed at.
                            registry.peer_event(
                                "browser",
                                peer,
                                &format!("follow-up request type {request_type} is not served"),
                            );
                            if !payload.is_empty() {
                                registry.bytes(
                                    "browser",
                                    peer,
                                    "unserved follow-up payload",
                                    &payload,
                                    512,
                                );
                            }
                        }
                    }
                }
            }
            Err(error) => {
                if !pending.is_empty() {
                    registry.bytes(
                        "browser",
                        peer,
                        "incomplete follow-up at read error",
                        &pending,
                        512,
                    );
                }
                registry.peer_event(
                    "browser",
                    peer,
                    &format!(
                        "follow-up read ended: {error}; buffered {} bytes",
                        pending.len()
                    ),
                );
                return;
            }
        }
    }
}

/// What answering a follow-up on this connection needs.
struct FollowUpContext<'a> {
    registry: &'a SharedRegistry,
    /// The keys the list reply declared, in order. A server-info reply must
    /// carry one value per declared key, because the client parses it against
    /// the same key array.
    declared: &'a [String],
    /// Where a relayed client message leaves from; see [`Relay`].
    relay: &'a Relay,
}

/// Pass a joining client's message to the host it names.
///
/// The host acts only on a packet carrying its own instance key, delivered to
/// the address its heartbeats come from, so both are taken from the registry
/// rather than from the request. A request naming a host we do not know is
/// recorded and dropped: relaying to an address a client chose would make
/// this service a reflector.
fn relay_to_host(
    peer: SocketAddr,
    context: &FollowUpContext<'_>,
    address: [u8; 4],
    port: u16,
    message: &[u8],
) {
    let registry = context.registry;
    let now = Instant::now();
    // The request names a port as well as an address, and it is used: two
    // consoles behind one NAT share a public address, so matching on the
    // address alone can only ever pick one of them, and nothing would tell us
    // it was the right one. `locate` applies the same port rule a server-info
    // follow-up uses, so a client naming either the host's advertised port or
    // the query port resolves to exactly one session.
    //
    // Address-only remains the fallback rather than the rule. No console
    // capture of this request exists yet, so a peer may well name a port this
    // service cannot match; refusing it outright would be a regression on
    // behaviour that works today. Which of the two matched is recorded.
    let (matched_on, target) = match registry.locate(address, Some(port), now) {
        Some(found) => ("address_and_port", Some(found)),
        None => ("address_only_fallback", registry.locate(address, None, now)),
    };
    let target =
        target.map(|(id, data)| (id.instance_key, data.source, data.natneg, data.local_port));

    let Some((instance_key, source, natneg, local_port)) = target else {
        registry.peer_event(
            "browser",
            peer,
            "relay refused: no registered session at that address",
        );
        return;
    };

    // The id the host dedupes and acknowledges on. It is a header field the
    // host strips before the game sees the message, not part of the payload,
    // so every copy of this message must carry this same value and a
    // different message must carry a different one. Random rather than a
    // counter so two listeners sharing one QR2 socket cannot collide inside
    // the host's recent-message window.
    let mut message_id = qr2::MessageId::default();
    if registry.fill_random(&mut message_id).is_err() {
        registry.peer_event(
            "browser",
            peer,
            "relay refused: no random source for a client message id",
        );
        return;
    }

    // The whole negotiation starts here: this message is what tells a host to
    // begin. Recorded with the host's own negotiation fields, which nothing
    // else in this service reads.
    registry.peer_event(
        "browser",
        peer,
        &format!(
            "relay trace: instance={} message_id={} target={source} requested_port={port} \
             matched_on={matched_on} natneg_key={natneg} localport={} payload={}; \
             up to {RELAY_ATTEMPTS} copies every {} ms until the host's client_message_ack",
            crate::observe::hex(&instance_key),
            crate::observe::hex(&message_id),
            match local_port {
                Some(port) => port.to_string(),
                None => "absent".into(),
            },
            crate::observe::hex(message),
            RELAY_RETRY.as_millis(),
        ),
    );

    let packet = qr2::client_message(instance_key, message_id, message);
    let relay = context.relay;
    let Ok(lease) = relay.scope.as_ref().map(|scope| scope.admit()).transpose() else {
        return;
    };
    let key = (
        relay.scope.as_ref().map(|scope| scope.id()),
        (source, instance_key, message_id),
    );
    let identity = Arc::new(());
    relay.lock().insert(key, identity.clone());
    let outstanding = OutstandingRelay {
        table: relay.shared.outstanding.clone(),
        key,
        identity,
    };
    send_relay_copy(registry, relay, peer, source, &packet, 1);
    if RELAY_ATTEMPTS > 1 && relay.scope.as_ref().is_none_or(|scope| scope.is_active()) {
        relay.enqueue(RelayRetry {
            outstanding,
            registry: registry.clone(),
            peer,
            source,
            packet,
            attempt: 2,
            next: Instant::now() + RELAY_RETRY,
            lease,
        });
    }
}

/// Hand one copy of a relayed client message to the kernel and record it.
///
/// Sent on the relay socket rather than a fresh one, so the host sees it
/// coming from the address it heartbeats to. Recorded as sent, not delivered:
/// UDP reports nothing, and a NAT may still drop what the kernel accepted —
/// which is the whole reason there is more than one copy.
fn send_relay_copy(
    registry: &SharedRegistry,
    relay: &Relay,
    peer: SocketAddr,
    source: SocketAddr,
    packet: &[u8],
    attempt: u32,
) {
    match relay.send_to(packet, source) {
        Ok(_) => registry.peer_event(
            "browser",
            peer,
            &format!(
                "relay sent: {} bytes to the host at {source}, from {} \
                 (copy {attempt} of {RELAY_ATTEMPTS})",
                packet.len(),
                relay.origin(),
            ),
        ),
        Err(error) => registry.peer_event(
            "browser",
            peer,
            &format!("relay copy {attempt} to {source} failed: {error}"),
        ),
    }
}

/// Answer one server-info request. Returns false when the connection is gone.
async fn answer_server_info(
    stream: &mut crate::tcp::Connection,
    peer: SocketAddr,
    cipher: &mut browser_crypt::Cipher,
    context: &FollowUpContext<'_>,
    address: [u8; 4],
    port: u16,
) -> bool {
    let FollowUpContext {
        registry, declared, ..
    } = context;
    // Find the session the client is asking about. The client names either the port the entry carried or, if the entry had
    // none, the query port from the reply header (0x00aec870); both identify
    // this session, and `locate` is where that rule lives.
    let session = registry
        .locate(address, Some(port), Instant::now())
        .map(|(_, data)| data);

    let Some(data) = session else {
        // Saying nothing is what left a console searching, so this is
        // recorded explicitly rather than ignored.
        registry.peer_event(
            "browser",
            peer,
            "no registered session matches that address; nothing to answer with",
        );
        return true;
    };
    let host_port = session_port(data.advertised_port, &data.baseline);
    let nat = entry_nat(data.natneg, data.local_port, &data.baseline);

    // The client asked for this server's *non-advertised* data: the
    // `VerifyServer` state calls `QueryNonAdvertisedData` and waits for its
    // delegate, which only fires once the entry has set the SDK's full-keys
    // bit. Only an `ENTRY_HAS_FULL_RULES` block does that, so the reply
    // carries every baseline and registered custom field the host reported,
    // not just the declared fields. See
    // `gamespy_proto::browser_response::ENTRY_HAS_FULL_RULES`.
    let Some(message) = browser_response::server_info_message_from_fields(
        address,
        host_port,
        nat,
        declared,
        &data,
        |emit| data.for_each_field(emit),
    ) else {
        registry.peer_event(
            "browser",
            peer,
            "could not build a server-info reply; the host's key set does not fit the client's frame cap or carries a NUL",
        );
        return true;
    };

    // Continue the stream's keystream.
    let mut sealed = message;
    cipher.apply(&mut sealed);
    if stream.write_all(&sealed).await.is_err() {
        registry.peer_event(
            "browser",
            peer,
            "peer closed before the server info was sent",
        );
        return false;
    }
    let _ = stream.flush().await;
    registry.peer_event(
        "browser",
        peer,
        &format!(
            "server info sent ({} bytes, {} values, {} full-rule pairs, port {})",
            sealed.len(),
            declared.len(),
            data.key_count(),
            host_port.map_or_else(|| "unknown".to_string(), |port| port.to_string())
        ),
    );
    true
}

/// Read one request, honouring its own two-byte length prefix.
/// Uses an existing browser connection; see [`SessionSocket`] for its
/// endpoint. This function does not connect or resolve a hostname.
pub async fn read_request(stream: &mut crate::tcp::Connection) -> Option<Vec<u8>> {
    // Read only this frame. A TCP read may otherwise include the next frame,
    // and truncating that buffer silently discards a coalesced follow-up.
    let mut prefix = [0u8; 2];
    stream.read_exact(&mut prefix).await.ok()?;
    let declared = u16::from_be_bytes(prefix) as usize;
    if !(3..=browser::MAX_REQUEST_BYTES).contains(&declared) {
        return None;
    }
    let mut buffered = vec![0u8; declared];
    buffered[..2].copy_from_slice(&prefix);
    stream.read_exact(&mut buffered[2..]).await.ok()?;
    Some(buffered)
}

/// Derive GameSpy ServerBrowser entry NAT flags and private endpoint metadata
/// from a host's typed QR2 baseline data (`sb_internal.h` / `sb_serverbrowsing.c`).
fn entry_nat(
    natneg: bool,
    local_port: Option<u16>,
    baseline: &qr2::BaselineKeys,
) -> browser_response::EntryNat {
    let connect_negotiate = natneg || baseline.natneg == Some(true);
    let private_ip = baseline
        .localip0
        .filter(|ip| {
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && !ip.is_broadcast()
                && !ip.is_link_local()
        })
        .map(|ip| ip.octets());
    let private_port = if private_ip.is_some() {
        local_port
            .or(baseline.localport)
            .filter(|&port| port != 0)
    } else {
        None
    };
    browser_response::EntryNat {
        connect_negotiate,
        private_ip,
        private_port,
    }
}

/// Resolve the game port a browser entry or server-info reply should carry.
///
/// Prefers [`crate::registry::SessionData::advertised_port`] (which QR2
/// derives in `["publicport", "hostport", "localport"]` order), falling back
/// to the same typed baseline keys when a custom backend leaves
/// `advertised_port` at zero.
pub(crate) fn session_port(advertised_port: u16, baseline: &qr2::BaselineKeys) -> Option<u16> {
    std::num::NonZeroU16::new(advertised_port)
        .map(u16::from)
        .or_else(|| {
            [baseline.publicport, baseline.hostport, baseline.localport]
                .into_iter()
                .flatten()
                .find(|&port| port != 0)
        })
}

/// One registered session, flattened out of the registry lock: the address
/// to list it at, its advertised game port, its NAT negotiation flags/private
/// endpoint, and its typed baseline plus registered custom fields.
type ListedSession = (
    [u8; 4],
    Option<u16>,
    browser_response::EntryNat,
    crate::registry::SessionData,
);

/// Build a list reply from the sessions currently registered.
/// No transport is opened; see [`SessionSocket`] for the browser endpoint.
///
/// Which keys are declared: the fields this request asked for, kept in the
/// request's own order, but only those that **every** listed session
/// actually reported in its heartbeat. A declared key obliges every entry to
/// carry a value, so declaring one that some host never sent would mean
/// inventing that host's data. A session missing a field is still listed;
/// the field is simply not offered for anyone.
///
/// With no sessions registered this produces the same empty list the console
/// accepted in attempt 5.
pub fn build_list_reply(
    request: &ListRequest<'_>,
    secret: &str,
    peer: IpAddr,
    registry: &SharedRegistry,
) -> Option<(Vec<u8>, browser_crypt::Cipher, Vec<String>, usize)> {
    // The client's own source address wins over the connection's when it
    // asked for that: a client behind a proxy is telling us which address its
    // reply header should name back at it.
    let peer_ip = request.source_ip.or_else(|| ipv4_octets(peer))?;
    // NO_SERVER_LIST means this connection was opened to issue a follow-up —
    // a server-info request, or the send-message that starts a negotiation —
    // and the client is not waiting for a list. Its parser reads the header
    // and then push messages, so a list sent anyway is handed to a state
    // machine that is not expecting one.
    let sessions: Vec<ListedSession> = if request.wants_no_list() {
        registry.event(
            "browser",
            &format!(
                "selection trace: peer={peer} skipped, the request sets NO_SERVER_LIST \
                 (options {:#010x}) and wants only the header",
                request.options
            ),
        );
        // The SDK's fixed-header state consumes the address and port, then
        // switches directly to push messages for NO_SERVER_LIST. Even empty
        // key/value tables or a list terminator would corrupt that framing.
        let mut payload = Vec::with_capacity(6);
        payload.extend_from_slice(&peer_ip);
        payload.extend_from_slice(&registry.query_port().to_be_bytes());
        let (sealed, cipher) = seal_streaming(request, secret, &payload, registry)?;
        return Some((sealed, cipher, Vec::new(), 0));
    } else {
        let candidates = registry.listable(Instant::now());
        let candidate_count = candidates.len();
        let selected = registry.select(request.filter, candidates);
        registry.event(
            "browser",
            &format!(
                "selection trace: peer={peer} candidates={candidate_count} selected={} \
                 limit={}",
                selected.len(),
                match request.max_servers {
                    Some(max) => max.to_string(),
                    None => "none".into(),
                },
            ),
        );
        let mut sessions: Vec<ListedSession> = selected
            .into_iter()
            .filter_map(|(id, data)| {
                ipv4_octets(id.peer_ip).map(|address| {
                    let port = session_port(data.advertised_port, &data.baseline);
                    let nat = entry_nat(data.natneg, data.local_port, &data.baseline);
                    (address, port, nat, data)
                })
            })
            .collect();
        // LIMIT_RESULT_COUNT is the client saying how many entries it has
        // room for. Truncating is the whole point of the field; sending more
        // is what it asked us not to do.
        if let Some(max) = request.max_servers {
            let max = max as usize;
            if sessions.len() > max {
                registry.event(
                    "browser",
                    &format!(
                        "limit trace: peer={peer} {} selected, the request's \
                         LIMIT_RESULT_COUNT allows {max}; dropping the rest",
                        sessions.len()
                    ),
                );
                sessions.truncate(max);
            }
        }
        sessions
    };
    // With nothing to list, send the byte-for-byte reply a console already
    // accepted in attempt 5: no keys, no value table, no servers. Declaring
    // keys with no entries would be a shape no console has ever seen, and
    // `all()` over an empty set would happily declare every requested field.
    let declared: Vec<&str> = if sessions.is_empty() {
        Vec::new()
    } else {
        let mut seen = std::collections::HashSet::new();
        request
            .requested_fields()
            .filter(|field| {
                seen.insert(*field)
                    && sessions
                        .iter()
                        .all(|(_, _, _, data)| data.contains_key(field))
            })
            .take(u8::MAX as usize)
            .collect()
    };

    registry.event(
        "browser",
        &format!(
            "reply schema trace: peer={peer} requested={} declared={} omitted={}",
            request.requested_fields().count(),
            declared.len(),
            request
                .requested_fields()
                .count()
                .saturating_sub(declared.len())
        ),
    );

    // Each entry carries the host's own game port, so the client addresses
    // the session instead of falling back to the header's query port, along
    // with the SDK NAT/private-address flags derived from the host's heartbeat.
    let servers: Vec<ListedFields<'_, crate::registry::SessionData>> = sessions
        .iter()
        .map(|(address, port, nat, data)| ListedFields {
            address: *address,
            port: *port,
            nat: *nat,
            fields: data,
        })
        .collect();

    // Per-entry trace: the flags byte and address the client will actually
    // parse, plus the host's advertised negotiation fields.
    for (address, port, nat, data) in &sessions {
        let mut flags = browser_response::ENTRY_HAS_KEYS | nat.flags();
        if port.is_some() {
            flags |= browser_response::ENTRY_HAS_PORT;
        }
        let advertised_natneg = match data.baseline.natneg {
            Some(true) => "1",
            Some(false) => "0",
            None => "absent",
        };
        let advertised_localip0 = data
            .baseline
            .localip0
            .map_or_else(|| "absent".to_string(), |ip| ip.to_string());
        let advertised_localport = data
            .baseline
            .localport
            .map_or_else(|| "absent".to_string(), |port| port.to_string());
        registry.event(
            "browser",
            &format!(
                "entry trace: address={}.{}.{}.{} port={} flags={flags:#04x} \
                 (has_keys={}, has_port={}, has_full_rules=false, connect_negotiate={}, \
                 private_ip={}) values={} advertised_natneg={advertised_natneg} \
                 advertised_localip0={advertised_localip0} \
                 advertised_localport={advertised_localport}",
                address[0],
                address[1],
                address[2],
                address[3],
                match port {
                    Some(port) => port.to_string(),
                    None => format!("absent, client falls back to {}", registry.query_port()),
                },
                flags & browser_response::ENTRY_HAS_KEYS != 0,
                flags & browser_response::ENTRY_HAS_PORT != 0,
                flags & browser_response::ENTRY_CONNECT_NEGOTIATE != 0,
                flags & browser_response::ENTRY_HAS_PRIVATE_IP != 0,
                declared.len(),
            ),
        );
    }

    let payload = browser_response::list_payload_from_fields(
        peer_ip,
        registry.query_port(),
        &declared,
        &servers,
    )?;
    // The composed payload before encryption. This is the one thing a client
    // that silently ignores a reply cannot be diagnosed without: it is what
    // a known-good capture gets compared against, byte for byte.
    registry.event(
        "browser",
        &format!(
            "payload trace: {} bytes for {} server(s), {} declared key(s), terminator={}",
            payload.len(),
            servers.len(),
            declared.len(),
            crate::observe::hex(&browser_response::LIST_TERMINATOR),
        ),
    );
    // Through the `bytes` hook, not `event`: this is a raw payload, and that
    // is the hook an application can redact independently.
    //
    // The port is a placeholder. This function is given the peer's `IpAddr`,
    // not its `SocketAddr`, so a capture shows `<ip>:0` here. Carrying the
    // full address would widen a public signature, which is not worth doing
    // for a log line; the connection's own traces carry the real port.
    registry.bytes(
        "browser",
        SocketAddr::new(peer, 0),
        "composed list payload (plaintext; peer port not available at this layer)",
        &payload,
        MAX_TRACED_PAYLOAD,
    );
    let (sealed, cipher) = seal_streaming(request, secret, &payload, registry)?;
    let declared = declared.into_iter().map(str::to_string).collect();
    Some((sealed, cipher, declared, sessions.len()))
}

/// Seal a reply and keep the cipher for the rest of the connection.
fn seal_streaming(
    request: &ListRequest<'_>,
    secret: &str,
    payload: &[u8],
    registry: &SharedRegistry,
) -> Option<(Vec<u8>, browser_crypt::Cipher)> {
    // Block 1 is the backend game flags, which the client keeps and acts on
    // when it queries game hosts, so it is a deliberate value and not a
    // random one; block 2 is pure key salt and is. Filling block 1 randomly
    // set QR2_USE_QUERY_CHALLENGE on roughly half of all replies.
    let block1 = browser_response::NO_BACKEND_GAME_FLAGS;
    let mut block2 = [0u8; BLOCK2_LEN];
    registry.fill_random(&mut block2).ok()?;
    let mut challenge = [0u8; KEY_LEN];
    challenge.copy_from_slice(&request.challenge);
    browser_response::encode_streaming(challenge, secret.as_bytes(), block1, &block2, payload)
}

// Inspect only fixed framing, even when a new variant cannot parse as a list.
fn frame_trace(frame: &[u8]) -> String {
    let declared = frame.get(..2).map(|b| u16::from_be_bytes([b[0], b[1]]));
    let kind = frame.get(2).copied();
    format!(
        "frame trace: bytes={} declared={declared:?} type={kind:?} payload=redacted",
        frame.len()
    )
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod trace_tests {
    use super::*;
    #[test]
    fn unknown_frame_header_is_visible_without_payload() {
        let mut frame = vec![0, 15, 99];
        frame.extend_from_slice(b"SECRET_TOKEN");
        let trace = frame_trace(&frame);
        assert!(trace.contains("declared=Some(15) type=Some(99)"));
        assert!(!trace.contains("SECRET"));
        assert!(frame_trace(&[]).contains("declared=None type=None"));
    }
}
