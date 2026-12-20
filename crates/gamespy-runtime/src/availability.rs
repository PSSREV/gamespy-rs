//! Availability listener.
//!
//! Endpoint names and ports are documented on [`Server::new`]. The
//! [`answer`] helper processes packets without opening sockets or resolving
//! names; it uses the same availability protocol.

use crate::listener::StopSignal;
use std::net::{IpAddr, UdpSocket};
use std::time::{Duration, Instant};

use gamespy_proto::availability;

use crate::discovery::{DiscoveryRoute, DiscoveryTitle, LiveSource, SharedRegistry};
use crate::net::IpLimiter;
use crate::qr2 as qr2_handler;
use std::sync::Arc;

/// One title served on this endpoint, and whether its registrations are
/// verified.
///
/// `verified` carries the credential, so a route either has one and admits
/// after a challenge response or has none and admits on the heartbeat's own
/// claim. There is no third state in which a route promises verification and
/// silently has no secret to verify with:
/// [`DiscoveryTitle`] is validated before a listener opens.
#[derive(Clone)]
struct Route {
    title: String,
    registry: SharedRegistry,
    verified: Option<Arc<DiscoveryTitle>>,
    scope: Option<crate::lifecycle::ScopeHandle>,
}

/// Datagram buffer.
///
/// The probe itself is six bytes plus a game name, but this socket also
/// receives the QR2 protocol, whose heartbeat carries a key/value block of
/// unbounded length. A buffer smaller than the datagram is **not** a
/// truncating read: on Windows `recvfrom` fails with `WSAEMSGSIZE` and the
/// datagram is lost entirely. With the old 512-byte buffer and a receive
/// error treated as "skip this packet", a long heartbeat would have been
/// dropped with nothing in the log — and the attempt-5 RUN concluded "no
/// heartbeat was sent" from exactly that silence, which it could not support.
/// So this is sized for the largest UDP payload and the **log line** is what
/// gets capped instead.
const MAX_DATAGRAM: usize = 65_535;

/// How much of one datagram goes into a log line. Capping the log is safe;
/// capping the read is not.
const MAX_LOGGED_BYTES: usize = 512;

const SWEEP_INTERVAL: Duration = Duration::from_millis(100);

/// Availability/QR2 service owning its socket and route provider.
/// Constructors validate configuration without creating a runtime or starting I/O.
/// Call `run` on the application's executor. Cancelling it discards pending
/// challenge state. Dropping the server releases its socket;
/// backend storage remains application-owned.
pub struct Server {
    socket: UdpSocket,
    routes: Box<dyn Fn() -> Vec<Route> + Send + Sync>,
    strict: bool,
    relay: Option<crate::browser::Relay>,
    ip_limiter: Option<IpLimiter>,
    stop: StopSignal,
}

impl Server {
    /// Wire a [`crate::browser::Relay`] so incoming QR2 `CLIENT_MESSAGE_ACK`
    /// packets stop redundant retries of relayed NAT negotiation triggers.
    pub fn with_relay(mut self, relay: crate::browser::Relay) -> Self {
        self.relay = Some(relay);
        self
    }

    /// Attach an optional per-IP rate limiter checked right after `recv_from`.
    pub fn with_ip_limiter(mut self, limiter: Arc<dyn Fn(IpAddr) -> bool + Send + Sync>) -> Self {
        self.ip_limiter = Some(limiter);
        self
    }

    pub fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.socket.local_addr()
    }
    /// Explicitly request the active `run` loop to return.
    pub fn stop_signal(&self) -> StopSignal {
        self.stop.clone()
    }
    /// Run until stopped. Not cancellation-safe: cancelling discards pending
    /// challenges and protocol state. Drop the server afterward; do not resume a
    /// cancelled run expecting its previous state to be intact.
    pub async fn run(&mut self) -> Result<(), String> {
        self.socket
            .set_nonblocking(true)
            .map_err(|e| e.to_string())?;
        self.socket
            .set_read_timeout(None)
            .map_err(|e| e.to_string())?;
        let socket =
            tokio::net::UdpSocket::from_std(self.socket.try_clone().map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
        tokio::select! {
            biased;
            () = self.stop.cancelled() => {},
            () = serve(
                &socket,
                &self.routes,
                self.strict,
                self.relay.as_ref(),
                self.ip_limiter.as_ref(),
            ) => {},
        }
        Ok(())
    }

    /// Run on an already bound transport (also used by isolated integration tests).
    ///
    /// Clients normally reach availability at `{game}.available.gamespy.com` and
    /// QR2 registration at `{game}.master.gamespy.com`, both on UDP 27900. Point
    /// both names at the supplied socket's reachable address. `game_name` selects
    /// protocol behavior; it does not configure DNS. See the [crate DNS guide](crate).
    ///
    /// Takes exclusive ownership and accepts blocking or nonblocking sockets.
    /// `run` waits for traffic and periodically sweeps expired registrations on
    /// the caller's runtime. The stop signal wakes it without a socket timeout.
    /// Callbacks must return promptly. To own timing and admission policy instead,
    /// receive datagrams in the application and call [`answer`] or [`crate::qr2::handle`],
    /// scheduling [`crate::discovery::Backend::sweep`] there as well.
    /// **Registers on the heartbeat's own claim**, and does not check the
    /// gamename: this listener has one route, so routing returns it
    /// unconditionally and a heartbeat naming any title at all is registered for
    /// the configured one. [`Server::verified`] checks both.
    pub fn new(
        game_name: String,
        registry: SharedRegistry,
        socket: UdpSocket,
    ) -> Result<Self, String> {
        Self::from_routes(
            vec![Route {
                title: game_name,
                registry,
                verified: None,
                scope: None,
            }],
            socket,
            false,
        )
    }

    /// Shared availability/QR2 endpoint. Heartbeats select a registry by gamename;
    /// subsequent packets require an unambiguous live source socket/instance binding.
    ///
    /// Registers on the heartbeat's own claim, like [`Server::new`];
    /// gamename routing selects *which* registry a claim goes to and is not an
    /// admission check. [`Server::multi_verified`] admits only after a
    /// challenge response.
    pub fn multi(routes: Vec<(String, SharedRegistry)>, socket: UdpSocket) -> Result<Self, String> {
        crate::distinct_titles("qr2", routes.iter().map(|(name, _)| name.as_str()))?;
        Self::from_routes(
            routes
                .into_iter()
                .map(|(title, registry)| Route {
                    title,
                    registry,
                    verified: None,
                    scope: None,
                })
                .collect(),
            socket,
            true,
        )
    }

    /// Serve one title, listing a host only after it answers a challenge.
    ///
    /// The verified counterpart of [`Server::new`]. A heartbeat is retained
    /// and **not** listed until the host answers a challenge carrying a fresh
    /// nonce with the title's secret key; see [`crate::qr2::handle_with_challenges`]
    /// for the admission rules, the lifecycle and — importantly — what a success
    /// does and does not prove.
    ///
    /// Two behaviours differ from [`Server::new`], both deliberately:
    ///
    /// - a heartbeat's `gamename` is checked against the configured title, where
    ///   the unverified single-title listener never looked at it;
    /// - a new host is absent from [`crate::discovery::Backend::listable`] and
    ///   from the application's heartbeat hook until verification succeeds.
    ///
    /// The credential is validated by [`DiscoveryTitle`] before this returns, so
    /// a listener that promises verification cannot start without one.
    pub fn verified(route: DiscoveryRoute, socket: UdpSocket) -> Result<Self, String> {
        Self::multi_verified(vec![route], socket)
    }

    /// Serve several verified titles on one availability/QR2 endpoint.
    ///
    /// Heartbeats select a route by gamename and each route verifies with its own
    /// secret. A challenge response is resolved through the pending binding its
    /// heartbeat opened, so a **first** registration works even though it has no
    /// listable session yet; a response can only ever admit the generation opened
    /// for the same source socket, instance key and title.
    pub fn multi_verified(routes: Vec<DiscoveryRoute>, socket: UdpSocket) -> Result<Self, String> {
        crate::distinct_titles("qr2", routes.iter().map(|route| route.title.game_name()))?;
        Self::from_routes(
            routes
                .into_iter()
                .map(|route| Route {
                    title: route.title.game_name().to_owned(),
                    registry: route.backend,
                    verified: Some(route.title),
                    scope: None,
                })
                .collect(),
            socket,
            true,
        )
    }

    fn from_routes(routes: Vec<Route>, socket: UdpSocket, strict: bool) -> Result<Self, String> {
        let registry = &routes
            .first()
            .ok_or("availability needs at least one title")?
            .registry;
        registry.event(
            "availability",
            &format!(
                "listening on {} (UDP; availability probes answered, other traffic recorded)",
                socket.local_addr().map_err(|error| error.to_string())?
            ),
        );
        // So a capture says what this build actually enforces rather than what a
        // reader assumes from seeing a challenge on the wire. The policy is per
        // route, so a mixed list is reported as mixed rather than as whichever
        // route happens to be first.
        let verified = routes
            .iter()
            .filter(|route| route.verified.is_some())
            .count();
        registry.event(
            "qr2",
            &format!(
                "capability trace: answers every heartbeat with a challenge (type {:#04x}) \
             carrying the host's public address, which is what keeps it announcing. \
             {} of {} route(s) verify the response before listing a session{}. \
             Routes {} title(s) by the heartbeat's gamename{}.{}",
                gamespy_proto::qr2::packet_type::CHALLENGE,
                verified,
                routes.len(),
                if verified == routes.len() {
                    String::new()
                } else {
                    format!(
                        "; on the other {}, the response is recorded and NOT checked, so a \
                     session is listed on the strength of its own heartbeat and traffic \
                     admission is the deployment's",
                        routes.len() - verified
                    )
                },
                routes.len(),
                if strict {
                    ""
                } else {
                    ", except a single unverified route, which is selected without checking it"
                },
                // Only where it applies. Printed unconditionally, this described
                // the guarantees of verified admission on a deployment that
                // verifies nothing — the exact confusion this trace exists to
                // prevent, and a reader of such a log has every reason to believe
                // the sentence is about the server they are running.
                if verified == 0 {
                    String::new()
                } else {
                    format!(
                        " On the {verified} verified route(s): the challenge carries a fresh \
                     nonce the client's response covers, so a response cannot be replayed \
                     from an earlier exchange, and a match proves the sender holds that \
                     title's secret — which ships in every copy of the game, so it is not \
                     host authentication and authenticates no advertised field."
                    )
                },
            ),
        );
        Ok(Self {
            socket,
            routes: Box::new(move || routes.clone()),
            strict,
            relay: None,
            ip_limiter: None,
            stop: StopSignal::default(),
        })
    }

    /// Live unverified routes, preserving the embedded admission policy.
    pub fn dynamic(
        routes: impl Fn() -> Vec<(String, SharedRegistry)> + Send + Sync + 'static,
        socket: UdpSocket,
    ) -> Result<Self, String> {
        Self::from_provider(
            move || {
                routes()
                    .into_iter()
                    .map(|(title, registry)| Route {
                        title,
                        registry,
                        verified: None,
                        scope: None,
                    })
                    .collect()
            },
            socket,
        )
    }
}

/// A registration generation served by availability and QR2.
/// The backend must close its own state atomically with registration revocation;
/// this route owns only the listener's pending challenges, not backend storage.
#[derive(Clone)]
pub struct ScopedRoute {
    route: Route,
}

impl ScopedRoute {
    pub fn unverified(
        title: String,
        registry: SharedRegistry,
        scope: crate::lifecycle::ScopeHandle,
    ) -> Self {
        Self {
            route: Route {
                title,
                registry,
                verified: None,
                scope: Some(scope),
            },
        }
    }

    pub fn verified(route: DiscoveryRoute, scope: crate::lifecycle::ScopeHandle) -> Self {
        Self {
            route: Route {
                title: route.title.game_name().to_owned(),
                registry: route.backend,
                verified: Some(route.title),
                scope: Some(scope),
            },
        }
    }
}

impl Server {
    /// Live registration generations. Revocation wakes the worker even without
    /// traffic. Its generation lease is released only after pending challenges are
    /// purged, so scope shutdown observes cleanup completion. Replacing a title
    /// never inherits its previous generation's challenge table.
    pub fn scoped_dynamic(
        routes: impl Fn() -> Vec<ScopedRoute> + Send + Sync + 'static,
        socket: UdpSocket,
    ) -> Result<Self, String> {
        Self::from_provider(
            move || routes().into_iter().map(|route| route.route).collect(),
            socket,
        )
    }

    fn from_provider(
        routes: impl Fn() -> Vec<Route> + Send + Sync + 'static,
        socket: UdpSocket,
    ) -> Result<Self, String> {
        Ok(Self {
            socket,
            routes: Box::new(routes),
            strict: true,
            relay: None,
            ip_limiter: None,
            stop: StopSignal::default(),
        })
    }
}

async fn serve(
    socket: &tokio::net::UdpSocket,
    provider: &(impl Fn() -> Vec<Route> + Sync),
    strict: bool,
    relay: Option<&crate::browser::Relay>,
    ip_limiter: Option<&IpLimiter>,
) {
    let mut buffer = vec![0u8; MAX_DATAGRAM];
    let mut sweeps = tokio::time::interval(SWEEP_INTERVAL);
    sweeps.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // One table for every verified route on this socket. Entries carry the
    // title they were opened for, and both routing and admission check it, so
    // sharing the table across titles cannot let one admit another's host.
    // It stays empty when no route is verified.
    //
    // Owned here, by the one task that touches it: no `Arc`, no lock.
    // Declared first: on worker cancellation challenges drop before leases.
    let mut generations = std::collections::HashMap::new();
    let mut challenges = qr2_handler::Challenges::new();
    let _ = reconcile_routes(provider(), &mut generations, &mut challenges);
    loop {
        let received = tokio::select! {
            biased;
            _ = generation_cancelled(&generations), if !generations.is_empty() => {
                let _ = reconcile_routes(provider(), &mut generations, &mut challenges);
                continue;
            }
            _ = sweeps.tick() => {
                let routes = reconcile_routes(provider(), &mut generations, &mut challenges);
                let registry = routes.first().map(|r| &r.registry);
                for route in &routes {
                    if route.scope.as_ref().is_none_or(|scope| scope.is_active()) { sweep(&route.registry); }
                }
                // Pending registrations expire on the same tick. This drops
                // only unverified claims; an admitted session's deadline is
                // the registry's and was swept above.
                for ((peer, instance_key), title) in challenges.sweep_with_titles(Instant::now()) {
                    let target_registry = routes
                        .iter()
                        .find(|route| route.title.eq_ignore_ascii_case(&title))
                        .map(|route| &route.registry)
                        .or(registry);
                    if let Some(registry) = target_registry {
                        registry.peer_event(
                            "qr2",
                            peer,
                            &format!(
                                "pending registration for instance {} expired unanswered; \
                                 nothing was listed",
                                crate::observe::hex(&instance_key)
                            ),
                        );
                    }
                }
                continue;
            },
            received = socket.recv_from(&mut buffer) => received,
        };
        let (length, peer) = match received {
            Ok(received) => received,
            Err(error) => {
                let routes = reconcile_routes(provider(), &mut generations, &mut challenges);
                if let Some(registry) = routes.first().map(|r| &r.registry) {
                    registry.event(
                        "availability",
                        &format!("datagram receive failed, packet lost: {error}"),
                    );
                }
                if error.kind() != std::io::ErrorKind::ConnectionReset {
                    tokio::time::sleep(SWEEP_INTERVAL).await;
                }
                continue;
            }
        };
        if ip_limiter.is_some_and(|allow| !allow(peer.ip())) {
            continue;
        }
        let routes = reconcile_routes(provider(), &mut generations, &mut challenges);
        let Some(registry) = routes.first().map(|r| &r.registry) else {
            continue;
        };
        let datagram = &buffer[..length];
        let available = routes.iter().find_map(|route| {
            if route.scope.as_ref().is_some_and(|scope| !scope.is_active()) {
                return None;
            }
            answer(datagram, &route.title)
                .map(|reply| (reply, route.scope.as_ref(), &route.registry))
        });
        match available {
            Some((reply, scope, route_registry)) => {
                let sent = match scope {
                    Some(scope) => match scope.run(socket.send_to(&reply, peer)).await {
                        Ok(sent) => sent,
                        Err(_) => continue,
                    },
                    None => socket.send_to(&reply, peer).await,
                };
                route_registry.peer_event(
                    "availability",
                    peer,
                    &match sent {
                        Ok(_) => "probe answered available".to_owned(),
                        Err(error) => format!("probe answer failed: {error}"),
                    },
                );
            }
            // Either another title's probe or the other protocol on this
            // port. QR2 is served; anything else is recorded and unanswered.
            None => {
                let selected = if strict {
                    // Why a datagram was not attributed, not merely that it
                    // was not: a host naming a title this deployment does not
                    // serve is a configuration or DNS problem, and used to
                    // look exactly like a stray packet.
                    route_qr2(&routes, peer, datagram, Instant::now(), &challenges).inspect_err(
                        |refusal| {
                            registry.peer_event(
                                "qr2",
                                peer,
                                &format!(
                                    "drop trace: not routable to a configured title: {refusal}"
                                ),
                            );
                        },
                    )
                } else {
                    Ok(0)
                };
                // Routable is not admitted. Which route a packet belongs to
                // and whether it may list a session are separate decisions,
                // and the second one lives in the handler.
                let handled = match selected {
                    Ok(index) => {
                        let _operation = match &routes[index].scope {
                            Some(scope) => match scope.admit() {
                                Ok(lease) => Some(lease),
                                Err(_) => continue,
                            },
                            None => None,
                        };
                        qr2_handler::handle_async(
                            socket,
                            peer,
                            datagram,
                            &routes[index].registry,
                            routes[index]
                                .verified
                                .as_deref()
                                .map(|title| (title, &mut challenges)),
                            routes[index].scope.as_ref(),
                        )
                        .await
                    }
                    Err(_) => false,
                };
                if handled {
                    if let Some(relay) = relay
                        && let Ok(gamespy_proto::qr2::HostPacket::ClientMessageAck {
                            instance_key,
                            message_id,
                        }) = gamespy_proto::qr2::parse_host_packet(datagram)
                    {
                        relay.acknowledge(peer, instance_key, message_id);
                    }
                } else {
                    registry.bytes(
                        "availability",
                        peer,
                        "unanswered datagram",
                        datagram,
                        MAX_LOGGED_BYTES,
                    );
                }
            }
        }
    }
}

// One worker lease per title generation. Retaining route snapshots never keeps
// registration permission alive; only these leases delay completion until purge.
type Generations = std::collections::HashMap<String, crate::lifecycle::OperationLease>;

fn reconcile_routes(
    routes: Vec<Route>,
    generations: &mut Generations,
    challenges: &mut qr2_handler::Challenges,
) -> Vec<Route> {
    generations.retain(|title, lease| {
        let keep = lease.handle().is_active()
            && routes.iter().any(|route| {
                route.title.eq_ignore_ascii_case(title)
                    && route
                        .scope
                        .as_ref()
                        .is_some_and(|scope| scope.id() == lease.id())
            });
        if !keep {
            challenges.purge_title(title);
        }
        keep
    });
    routes
        .into_iter()
        .filter(|route| {
            let Some(scope) = &route.scope else {
                return true;
            };
            if !scope.is_active() {
                return false;
            }
            let title = route.title.to_ascii_lowercase();
            if let std::collections::hash_map::Entry::Vacant(entry) = generations.entry(title) {
                let Ok(lease) = scope.admit() else {
                    return false;
                };
                entry.insert(lease);
            }
            true
        })
        .collect()
}

async fn generation_cancelled(generations: &Generations) {
    let mut waits: Vec<_> = generations
        .values()
        .map(|lease| Box::pin(lease.handle().cancelled()))
        .collect();
    std::future::poll_fn(|cx| {
        for wait in &mut waits {
            if std::future::Future::poll(wait.as_mut(), cx).is_ready() {
                return std::task::Poll::Ready(());
            }
        }
        std::task::Poll::Pending
    })
    .await;
}

#[cfg(test)]
mod tests;

/// Decide what to send, if anything. Unparseable probes and probes for other
/// titles get no answer: the SDK's own behaviour on silence is to proceed, and
/// a wrong answer would be worse than none.
pub fn answer(datagram: &[u8], game_name: &str) -> Option<[u8; 7]> {
    let requested = availability::parse_probe(datagram).ok()?;
    if !requested.eq_ignore_ascii_case(game_name) {
        return None;
    }
    Some(availability::response(availability::SERVICE_AVAILABLE))
}

/// Drop sessions whose deadline has passed, logging each with its reason.
fn sweep(registry: &SharedRegistry) {
    let expired = registry.sweep(Instant::now());
    for id in expired {
        registry.event(
            "qr2",
            &format!(
                "session from {} instance {:02x?} expired: no keepalive within the deadline",
                id.peer_ip, id.instance_key
            ),
        );
    }
}

/// Why a QR2 datagram could not be attributed to one configured title.
///
/// Every variant used to be a bare `None`, which the caller could only record
/// as an unanswered datagram — so an operator could not tell a host naming a
/// title this deployment does not serve (a DNS or configuration problem) from
/// one whose instance key collides with a live session (a protocol problem)
/// from a packet that was never QR2 at all.
#[derive(Clone, PartialEq, Eq, Debug)]
enum Qr2Refusal {
    NotQr2(gamespy_proto::qr2::Qr2Error),
    /// A heartbeat whose key block is truncated.
    MalformedKeyBlock(gamespy_proto::qr2::Qr2Error),
    /// A second nonempty `gamename` in one heartbeat.
    RepeatedGamename,
    UnknownTitle(String),
    /// Rejected at startup by [`crate::distinct_titles`], so this means a
    /// route list changed underneath that check.
    AmbiguousTitle(String),
    /// The title claimed is served here, but this source and instance key are
    /// already a live session of a *different* title.
    TitleConflictsWithLiveSession(String),
    /// That title already holds this instance key for a different source
    /// socket, and the registry keys on IP and instance alone.
    InstanceHeldByAnotherSource(String),
    /// No `gamename` to route on, and not a packet that may be bound to an
    /// existing session.
    NoTitleToRouteOn,
    /// No `gamename`, and no single admitted or pending binding to attribute
    /// it to.
    ///
    /// The pending count is why this is not just a live-session count: with
    /// verified admission a host's **first** challenge response arrives before
    /// it has any listable session, and is routed through the pending binding
    /// its heartbeat opened. Without that, every first registration would be
    /// refused here and verification could never complete.
    NoSessionToAttributeTo {
        live: usize,
        pending: usize,
    },
    /// The title claimed is served here, but this source and instance key
    /// already have a *pending* registration for a different title.
    TitleConflictsWithPending(String),
    /// This source and instance key resolve to one title through an admitted
    /// session and a different one through a pending registration.
    ///
    /// Refused rather than resolved by precedence: whichever lookup ran first
    /// would decide which title a packet belonged to, which is exactly the
    /// kind of order dependence that makes a cross-title collision hard to
    /// see.
    AdmittedAndPendingDisagree {
        admitted: String,
        pending: String,
    },
}

impl std::fmt::Display for Qr2Refusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotQr2(error) => write!(formatter, "not a QR2 host packet: {error}"),
            Self::MalformedKeyBlock(error) => {
                write!(formatter, "heartbeat key block refused: {error}")
            }
            Self::RepeatedGamename => {
                formatter.write_str("heartbeat carries a second nonempty gamename")
            }
            Self::UnknownTitle(name) => write!(
                formatter,
                "heartbeat names title {name:?}, which this listener does not serve"
            ),
            Self::AmbiguousTitle(name) => write!(
                formatter,
                "heartbeat names title {name:?}, which matches more than one configured route; \
                 refusing rather than guessing a registry"
            ),
            Self::TitleConflictsWithLiveSession(name) => write!(
                formatter,
                "heartbeat names title {name:?}, but this source and instance key are already \
                 a live session of another title"
            ),
            Self::InstanceHeldByAnotherSource(name) => write!(
                formatter,
                "title {name:?} already holds this instance key for a different source socket; \
                 the registry keys on address and instance, so routing it would overwrite that \
                 session"
            ),
            Self::NoTitleToRouteOn => formatter.write_str(
                "no gamename to route on, and this type cannot be bound to an existing session",
            ),
            Self::NoSessionToAttributeTo { live, pending } => write!(
                formatter,
                "no gamename to route on, and {live} live session(s) and {pending} pending \
                 registration(s) match this source and instance key, so there is no single \
                 title to attribute it to"
            ),
            Self::TitleConflictsWithPending(name) => write!(
                formatter,
                "heartbeat names title {name:?}, but this source and instance key already \
                 have a pending registration for another title"
            ),
            Self::AdmittedAndPendingDisagree { admitted, pending } => write!(
                formatter,
                "this source and instance key are an admitted session of title {admitted:?} \
                 and a pending registration of title {pending:?}; refusing rather than \
                 letting lookup order decide which one a nameless packet belongs to"
            ),
        }
    }
}

/// Resolve only declared titles or existing exact socket bindings. The source IP
/// alone is insufficient: two hosts can share a NAT and an instance key.
///
/// A nameless packet — a challenge response, a keepalive, a client-message
/// acknowledgement, or a nameless exit — is resolved through an admitted
/// session **or** a pending registration. Both are needed: a verified host's
/// first challenge response has no listable session, and a pending-only
/// host's keepalives and exits would otherwise be unroutable too.
///
/// Resolving a packet to a route says nothing about what it may do. A pending
/// binding routes a keepalive so it can be recorded; the handler is what
/// refuses to create a session from one.
fn route_qr2(
    routes: &[Route],
    peer: std::net::SocketAddr,
    datagram: &[u8],
    now: Instant,
    challenges: &crate::qr2::Challenges,
) -> Result<usize, Qr2Refusal> {
    use gamespy_proto::qr2::{HostPacket, parse_host_packet};
    let packet = parse_host_packet(datagram).map_err(Qr2Refusal::NotQr2)?;
    let (key, name, exiting) = match &packet {
        HostPacket::Heartbeat { instance_key, keys } => {
            keys.validate().map_err(Qr2Refusal::MalformedKeyBlock)?;
            let mut names = keys
                .pairs()
                .filter(|(key, _)| key.eq_ignore_ascii_case("gamename"))
                .map(|(_, value)| value);
            let name = names.next();
            // The SDK's routing name can be followed by an empty game-provided
            // metadata field with the same key.
            if names.any(|value| !value.is_empty()) {
                return Err(Qr2Refusal::RepeatedGamename);
            }
            (*instance_key, name, keys.is_exiting())
        }
        HostPacket::Keepalive { instance_key }
        | HostPacket::Reply { instance_key, .. }
        | HostPacket::ClientMessageAck { instance_key, .. } => (*instance_key, None, true),
    };
    let id = crate::registry::SessionId::new(peer, key);
    let statuses: Vec<LiveSource> = routes
        .iter()
        .map(|route| route.registry.live_source(&id, peer, now))
        .collect();
    let admitted: Vec<_> = statuses
        .iter()
        .enumerate()
        .filter(|(_, status)| **status == LiveSource::SameSource)
        .map(|(i, _)| i)
        .collect();
    // The pending binding is keyed on the full source socket, so unlike the
    // admitted lookup above it needs no separate `data.source == peer` test:
    // the port is already part of the key.
    let pending: Vec<_> = match challenges.pending_title(peer, key, now) {
        Some(title) => routes
            .iter()
            .enumerate()
            .filter(|(_, route)| route.title.eq_ignore_ascii_case(title))
            .map(|(i, _)| i)
            .collect(),
        None => Vec::new(),
    };
    if let Some(name) = name {
        let matches: Vec<_> = routes
            .iter()
            .enumerate()
            .filter(|(_, route)| route.title.eq_ignore_ascii_case(name))
            .map(|(i, _)| i)
            .collect();
        let selected = match matches.as_slice() {
            [selected] => *selected,
            [] => return Err(Qr2Refusal::UnknownTitle(name.to_owned())),
            _ => return Err(Qr2Refusal::AmbiguousTitle(name.to_owned())),
        };
        if admitted.iter().any(|i| *i != selected) {
            return Err(Qr2Refusal::TitleConflictsWithLiveSession(name.to_owned()));
        }
        // A host mid-verification for one title must not be re-pointed at
        // another by its next heartbeat, or a response to the outstanding
        // challenge could be checked against the wrong secret.
        if pending.iter().any(|i| *i != selected) {
            return Err(Qr2Refusal::TitleConflictsWithPending(name.to_owned()));
        }
        // The legacy per-title registry keys IP/instance, so do not overwrite a
        // different live source socket using that same identity.
        if statuses[selected] == LiveSource::OtherSource {
            return Err(Qr2Refusal::InstanceHeldByAnotherSource(name.to_owned()));
        }
        Ok(selected)
    } else if exiting {
        match (admitted.as_slice(), pending.as_slice()) {
            // An admitted session and a pending re-verification of the same
            // title: one route, nothing to disambiguate.
            ([one], [other]) if one == other => Ok(*one),
            ([one], [other]) => Err(Qr2Refusal::AdmittedAndPendingDisagree {
                admitted: routes[*one].title.clone(),
                pending: routes[*other].title.clone(),
            }),
            ([one], []) => Ok(*one),
            // The first challenge response of a host that has never been
            // listed arrives here, and this is the arm that routes it.
            ([], [one]) => Ok(*one),
            (admitted, pending) => Err(Qr2Refusal::NoSessionToAttributeTo {
                live: admitted.len(),
                pending: pending.len(),
            }),
        }
    } else {
        Err(Qr2Refusal::NoTitleToRouteOn)
    }
}
