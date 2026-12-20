//! QR2 registration handler.
//!
//! [`handle`] documents the registration endpoint shared with availability.
//! Game-host addresses carried by QR2 are distinct from that backend endpoint;
//! the handler does not resolve or configure DNS.
//!
//! # Two entry points, two admission policies
//!
//! [`handle`] is stateless and lists a session on the strength of its own
//! heartbeat. [`handle_with_challenges`] holds a [`Challenges`] table and
//! lists one only after the host answers a challenge carrying a fresh nonce.
//! Both are kept: the stateless one is the documented escape hatch for an
//! application that owns its own sockets and timing, and it is what every
//! existing caller gets.
//!
//! The difference is explicit in the names and in the logs, and a missing or
//! unusable credential cannot silently downgrade the verifying path:
//! [`crate::discovery::DiscoveryTitle`] validates one before a listener opens.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use gamespy_proto::qr2::{self, HostPacket, InstanceKey};

use crate::discovery::{DiscoveryTitle, LiveSource, SharedRegistry};
use crate::registry::{Availability, KeepaliveOutcome, SessionData, SessionId};

/// The options byte sent in a challenge.
///
/// Bit 7 selects a different branch in both the host's query handler
/// (`0x00ae6820`) and its IP-verify handler (`0x00ae65d0`), and this project
/// has not read what either alternative does. Zero is therefore the only
/// value sent: it keeps the host on the paths that have been read.
pub const CHALLENGE_OPTIONS: u8 = 0;

/// Bytes of randomness behind a challenge nonce.
///
/// Rendered as 32 lowercase hex characters, which leaves room inside
/// [`qr2::MAX_CHALLENGE_NONCE_LEN`] and keeps the nonce to characters a host's
/// `strcpy` and the tail's two `sscanf` calls cannot be confused by.
///
/// **Full-width random, never a counter.** The host's `gs_encrypt` advances
/// its index by the plaintext byte, so two challenges sharing a prefix produce
/// responses sharing that prefix's ciphertext. A counter or a timestamp would
/// leak most of itself into every response; 16 random bytes share nothing.
pub const NONCE_BYTES: usize = 16;

/// How long a pending registration has to answer the challenge it was issued.
///
/// Measured from when the generation opened and **never extended** by a
/// retransmission, so a host cannot hold an entry open indefinitely by
/// re-heartbeating. Sized against the host's own budget: it re-sends a
/// heartbeat every [`qr2::HEARTBEAT_RETRY_MS`] and gives up after
/// [`qr2::MAX_UNANSWERED_HEARTBEATS`] of them, so a host that cannot get a
/// response through inside this window raises its own "No challenge value was
/// received from the master server" shortly after anyway.
pub const CHALLENGE_TTL: Duration = Duration::from_secs(30);

/// What names a pending registration: the **full** source socket and the
/// instance key.
///
/// [`SessionId`] omits the port, which is why it cannot be this key on its
/// own: two hosts behind one NAT differ only there, and binding a challenge
/// to an address alone would let one of them answer for the other.
type PendingKey = (SocketAddr, InstanceKey);

/// One pending registration generation.
struct Pending {
    /// The title selected when the generation opened. A response has to
    /// resolve to the same one.
    title: String,
    /// The exact challenge string issued, which is what a response is checked
    /// against. It is also this generation's identity: a fresh nonce makes it
    /// unique, so a response to an earlier generation cannot match a later
    /// one even if the source, instance and title are identical.
    challenge: String,
    /// When this generation stops being answerable. Fixed at open.
    deadline: Instant,
    /// The most recent heartbeat from this source and instance. A later
    /// heartbeat replaces it and keeps the generation, so a response already
    /// in flight stays valid; what it admits is whatever the host last said.
    snapshot: SessionData,
    scope: Option<crate::lifecycle::ScopeHandle>,
}

impl Pending {
    fn is_live(&self, now: Instant) -> bool {
        self.deadline > now && self.scope.as_ref().is_none_or(|scope| scope.is_active())
    }
}

/// Pending registrations, held by a verifying listener across datagrams.
///
/// Entries are **not** sessions and are not in the registry: nothing here is
/// listable, nothing here reaches [`crate::discovery::Backend::heartbeat`],
/// and an application's heartbeat hook never sees one. That is the point —
/// `listable` needs no notion of validation and the `Backend` trait needs no
/// change at all.
///
/// No interior mutability and no lock. [`crate::availability`] drives this
/// from a single task on a current-thread runtime, so `&mut` is the honest
/// ownership. ([`crate::browser::Relay`] holds a mutex because it is `Clone`
/// and handed to applications; this is not that.)
#[derive(Default)]
pub struct Challenges {
    entries: HashMap<PendingKey, Pending>,
    last_sweep: Option<Instant>,
}

/// Opaque: entries hold challenge strings, which are response material.
impl std::fmt::Debug for Challenges {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Challenges")
            .field("pending", &self.entries.len())
            .finish()
    }
}

impl Challenges {
    pub fn new() -> Self {
        Self::default()
    }

    /// Pending registrations currently held, expired ones included until the
    /// next [`Challenges::sweep`].
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Drop generations past their deadline, returning what was dropped so a
    /// caller can record it.
    ///
    /// A listener calls this on the same tick it sweeps the registry. Expiry
    /// removes a *pending* registration only; an admitted session's own
    /// deadline is the registry's business and is untouched here.
    pub fn sweep(&mut self, now: Instant) -> Vec<PendingKey> {
        self.sweep_with_titles(now)
            .into_iter()
            .map(|(key, _)| key)
            .collect()
    }

    pub(crate) fn sweep_with_titles(&mut self, now: Instant) -> Vec<(PendingKey, String)> {
        self.last_sweep = Some(now);
        self.entries
            .extract_if(|_, pending| pending.deadline <= now)
            .map(|(key, pending)| (key, pending.title))
            .collect()
    }

    fn sweep_if_due(&mut self, now: Instant) -> Vec<(PendingKey, String)> {
        const MIN_SWEEP_INTERVAL: Duration = Duration::from_secs(1);
        if self
            .last_sweep
            .is_some_and(|last| now.saturating_duration_since(last) < MIN_SWEEP_INTERVAL)
        {
            return Vec::new();
        }
        self.sweep_with_titles(now)
    }

    /// Remove one registration's pending claims before admitting a replacement.
    /// The UDP worker calls this while it still owns the old generation lease.
    pub(crate) fn purge_title(&mut self, title: &str) {
        self.entries
            .retain(|_, pending| !pending.title.eq_ignore_ascii_case(title));
    }

    /// The title a live pending registration from this exact source and
    /// instance is bound to.
    ///
    /// This is what lets a challenge response be routed before it has been
    /// admitted. An expired generation answers `None`, so a response arriving
    /// after its deadline is unroutable rather than attributed to a title it
    /// can no longer be checked against.
    pub fn pending_title(
        &self,
        peer: SocketAddr,
        instance_key: InstanceKey,
        now: Instant,
    ) -> Option<&str> {
        self.entries
            .get(&(peer, instance_key))
            .filter(|pending| pending.is_live(now))
            .map(|pending| pending.title.as_str())
    }

    /// Drop a pending registration, as an exit does.
    pub fn cancel(&mut self, peer: SocketAddr, instance_key: InstanceKey) -> bool {
        self.entries.remove(&(peer, instance_key)).is_some()
    }

    /// Drop a pending registration only if it belongs to `title` (ASCII case-insensitive).
    fn cancel_for_title(&mut self, peer: SocketAddr, instance_key: InstanceKey, title: &str) -> bool {
        let matches = self
            .entries
            .get(&(peer, instance_key))
            .is_some_and(|pending| pending.title.eq_ignore_ascii_case(title));
        matches && self.entries.remove(&(peer, instance_key)).is_some()
    }

    /// The live generation for this source and instance.
    fn peek(&self, key: PendingKey, now: Instant) -> Option<&Pending> {
        self.entries.get(&key).filter(|pending| pending.is_live(now))
    }

    /// Take the generation out of the table, which is what admission does.
    fn consume(&mut self, key: PendingKey) -> Option<Pending> {
        self.entries.remove(&key)
    }
}

/// The credential and pending state a verifying dispatch needs.
struct Verify<'a> {
    title: &'a DiscoveryTitle,
    challenges: &'a mut Challenges,
    scope: Option<&'a crate::lifecycle::ScopeHandle>,
}

/// What a verified heartbeat does next.
enum Next {
    /// A live generation exists and its challenge is being sent again.
    Retransmit {
        challenge: String,
        deadline: Instant,
        key_count: usize,
    },
    /// No live generation; open one after generating a fresh nonce.
    Open,
    /// A live generation for another title owns this `(peer, instance_key)`.
    Conflict(String),
}

/// Handle one datagram that is not an availability probe.
///
/// QR2 registration normally targets `{game}.master.gamespy.com` on UDP 27900.
/// [`crate::availability::Server::new`] dispatches it on the same socket
/// as availability probes. This is not the browser TCP endpoint; see the
/// [crate DNS guide](crate).
///
/// **Registers on the heartbeat's own claim.** A challenge is sent, because a
/// host that gets no answer stops announcing, but nothing checks the response:
/// any source that can reach this socket can list a session for the title this
/// registry serves. Admission control is the deployment's, in front of the
/// socket. [`handle_with_challenges`] is the in-protocol alternative.
///
/// Returns `true` if it was QR2 and has been dealt with, so the caller can
/// tell "handled" from "record this as unparsed traffic".
pub fn handle(
    socket: &UdpSocket,
    peer: SocketAddr,
    datagram: &[u8],
    registry: &SharedRegistry,
) -> bool {
    dispatch(socket, peer, datagram, registry, None)
}

/// Handle one datagram, admitting a host only once it answers a challenge.
///
/// The verifying counterpart of [`handle`], for an application that owns its
/// own socket and wants admission control in the protocol rather than in
/// front of it. `challenges` must be the **same** table across datagrams: the
/// response is a later packet than the heartbeat it admits.
///
/// A caller also has to sweep it. [`Challenges::sweep`] belongs next to
/// [`crate::discovery::Backend::sweep`] on whatever timer the application
/// already runs.
///
/// # What a success means
///
/// The sender holds `title`'s secret key and answered the challenge this
/// service issued. That is all. The secret ships inside every copy of the
/// game, so it distinguishes a copy of the title from anything else and
/// nothing finer; it is not a host credential, it identifies no player, and
/// it authenticates none of the advertised heartbeat fields — those are still
/// the host's own claims, merely claims from something holding the secret.
///
/// # Freshness
///
/// The nonce is what makes a response unreplayable, and the client covers it.
/// Its challenge arm computes the address tail's pointers into separate
/// registers and passes the payload base and full length through unadjusted
/// to the response routine at `0x00ae604c`, which encrypts all but the
/// terminating NUL; see [`qr2::challenge_string`] for the instructions. So a
/// response to a fresh nonce cannot be produced from a previous exchange, and
/// an answer to one generation does not satisfy another.
///
/// That is read from the client binary. No console has yet been sent a
/// nonce-carrying challenge, so end-to-end acceptance — the datagram not
/// dropped, the 65-byte limit respected, the host's public-address callback
/// still firing with the tail moved — is predicted by the same read and not
/// observed. Deploy it where that observation can be made before relying on
/// it to admit real hosts.
///
/// # Flow
///
/// ```text
/// heartbeat        → validate the key block and the gamename against `title`
///                  → move an already-admitted session's deadline, without
///                    changing what it advertises
///                  → open or refresh a pending generation (nothing is listed)
///                  → issue the generation's challenge
/// challenge reply  → resolve the exact pending binding
///                  → check the response, the source, the title and the deadline
///                  → consume the generation and admit its latest snapshot
/// exit             → cancel the pending generation; remove any admitted session
/// keepalive        → refresh an admitted session that is still inside its
///                    deadline, and answer it with a master keepalive
///                  → expired, unknown or pending-only: no refresh, no reply
/// ```
pub fn handle_with_challenges(
    socket: &UdpSocket,
    peer: SocketAddr,
    datagram: &[u8],
    title: &DiscoveryTitle,
    registry: &SharedRegistry,
    challenges: &mut Challenges,
) -> bool {
    dispatch(
        socket,
        peer,
        datagram,
        registry,
        Some(Verify {
            title,
            challenges,
            scope: None,
        }),
    )
}

#[cfg(test)]
pub(crate) fn handle_scoped_with_challenges(
    socket: &UdpSocket,
    peer: SocketAddr,
    datagram: &[u8],
    title: &DiscoveryTitle,
    registry: &SharedRegistry,
    challenges: &mut Challenges,
    scope: &crate::lifecycle::ScopeHandle,
) -> bool {
    dispatch(
        socket,
        peer,
        datagram,
        registry,
        Some(Verify {
            title,
            challenges,
            scope: Some(scope),
        }),
    )
}

enum OutgoingReply {
    Challenge {
        packet: Vec<u8>,
        key_count: usize,
        policy: &'static str,
    },
    Keepalive {
        packet: Vec<u8>,
        trace: String,
    },
}

impl OutgoingReply {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Challenge { packet, .. } | Self::Keepalive { packet, .. } => packet,
        }
    }

    fn log_result(&self, peer: SocketAddr, registry: &SharedRegistry, result: std::io::Result<usize>) {
        match (self, result) {
            (
                Self::Challenge {
                    key_count, policy, ..
                },
                Ok(_),
            ) => registry.peer_event(
                "qr2",
                peer,
                &format!(
                    "challenge sent ({policy}, {key_count} keys; public {}:{})",
                    peer.ip(),
                    peer.port()
                ),
            ),
            (Self::Challenge { .. }, Err(error)) => registry.peer_event(
                "qr2",
                peer,
                &format!("challenge could not be sent, host will retry: {error}"),
            ),
            (Self::Keepalive { packet, trace }, Ok(_)) => registry.peer_event(
                "qr2",
                peer,
                &format!(
                    "keepalive: session deadline refreshed and answered ({} bytes; {trace})",
                    packet.len()
                ),
            ),
            (Self::Keepalive { trace, .. }, Err(error)) => registry.peer_event(
                "qr2",
                peer,
                &format!(
                    "keepalive: session deadline refreshed but the answer could not be sent, the \
                     host will re-send: {error} ({trace})"
                ),
            ),
        }
    }
}

pub(crate) async fn handle_async(
    socket: &tokio::net::UdpSocket,
    peer: SocketAddr,
    datagram: &[u8],
    registry: &SharedRegistry,
    verified: Option<(&DiscoveryTitle, &mut Challenges)>,
    scope: Option<&crate::lifecycle::ScopeHandle>,
) -> bool {
    let verify = verified.map(|(title, challenges)| Verify {
        title,
        challenges,
        scope,
    });
    let (handled, reply) = process(peer, datagram, registry, verify);
    if let Some(reply) = reply {
        let sent = match scope {
            Some(scope) => match scope.run(socket.send_to(reply.bytes(), peer)).await {
                Ok(sent) => sent,
                Err(_) => return handled,
            },
            None => socket.send_to(reply.bytes(), peer).await,
        };
        reply.log_result(peer, registry, sent);
    }
    handled
}

fn dispatch(
    socket: &UdpSocket,
    peer: SocketAddr,
    datagram: &[u8],
    registry: &SharedRegistry,
    verify: Option<Verify<'_>>,
) -> bool {
    let (handled, reply) = process(peer, datagram, registry, verify);
    if let Some(reply) = reply {
        let sent = socket.send_to(reply.bytes(), peer);
        reply.log_result(peer, registry, sent);
    }
    handled
}

fn process(
    peer: SocketAddr,
    datagram: &[u8],
    registry: &SharedRegistry,
    mut verify: Option<Verify<'_>>,
) -> (bool, Option<OutgoingReply>) {
    let packet = match qr2::parse_host_packet(datagram) {
        Ok(packet) => packet,
        Err(error) => {
            registry.peer_event(
                "qr2",
                peer,
                &format!(
                    "header trace: bytes={} parse={error:?} payload=redacted",
                    datagram.len()
                ),
            );
            // An unhandled type is a packet the host chose to send us, and
            // the relay that starts a negotiation is the one exchange here
            // with no acknowledgement wired up. If a host answers it with a
            // type this build does not know, that answer is otherwise
            // invisible, so the bytes go on the record.
            if let qr2::Qr2Error::UnknownType(packet_type) = error {
                registry.peer_event(
                    "qr2",
                    peer,
                    &format!(
                        "drop trace: host sent type {packet_type:#04x}, which this build does \
                         not handle; recording it rather than discarding it"
                    ),
                );
                registry.bytes("qr2", peer, "unhandled host packet", datagram, 512);
            }
            return (false, None);
        }
    };

    match packet {
        HostPacket::Heartbeat { instance_key, keys } => {
            let id = SessionId::new(peer, instance_key);

            if let Err(error) = keys.validate() {
                // Dump the block. Refusing a packet without recording it is
                // how attempt 6 lost three heartbeats in a row with nothing
                // to diagnose them from.
                registry.peer_event(
                    "qr2",
                    peer,
                    &format!("heartbeat key block refused: {error}"),
                );
                registry.bytes(
                    "qr2",
                    peer,
                    "refused heartbeat key block",
                    keys.as_bytes(),
                    1400,
                );
                return (true, None);
            }

            if keys.is_exiting() {
                let now = Instant::now();
                let _lease = match verify.as_ref().and_then(|v| v.scope) {
                    Some(scope) => match scope.admit() {
                        Ok(lease) => Some(lease),
                        Err(_) => return (true, None),
                    },
                    None => None,
                };
                if let Some(verify) = verify.as_ref() {
                    let has_gamename = keys
                        .pairs()
                        .any(|(key, _)| key.eq_ignore_ascii_case("gamename"));
                    if has_gamename && let Err(refusal) = selected_title(&keys, verify.title) {
                        registry.peer_event("qr2", peer, &format!("exit refused: {refusal}"));
                        return (true, None);
                    }
                }
                // Do not let a different source port behind the same NAT delist a live host.
                let removed = if registry.live_source(&id, peer, now) == LiveSource::OtherSource {
                    false
                } else {
                    registry.exit(&id)
                };
                // An exit cancels a pending registration for this title only.
                let cancelled = verify.as_mut().is_some_and(|verify| {
                    verify
                        .challenges
                        .cancel_for_title(peer, instance_key, verify.title.game_name())
                });
                registry.peer_event(
                    "qr2",
                    peer,
                    &format!(
                        "host is exiting (statechanged=2); session {}{}",
                        if removed {
                            "removed"
                        } else {
                            "was not registered"
                        },
                        if cancelled {
                            "; pending registration cancelled"
                        } else {
                            ""
                        }
                    ),
                );
                return (true, None);
            }

            // Answering is not optional. The host re-sends every 10 s and
            // after four unanswered heartbeats raises "No challenge value was
            // received from the master server." Any valid packet resets its
            // counter, and a challenge is the one that also tells it its
            // public address.
            let Some(address) = (match peer.ip() {
                IpAddr::V4(address) => Some(address),
                IpAddr::V6(address) => address.to_ipv4_mapped(),
            }) else {
                registry.peer_event(
                    "qr2",
                    peer,
                    "cannot answer a heartbeat from an IPv6 peer: the challenge carries a \
                     32-bit address",
                );
                return (true, None);
            };

            // Validate title selection on borrowed `&str` pairs before allocating
            // `SessionData` or formatting the diagnostic session-state summary.
            if let Some(verify) = verify.as_ref()
                && let Err(refusal) = selected_title(&keys, verify.title)
            {
                registry.peer_event("qr2", peer, &format!("heartbeat refused: {refusal}"));
                return (true, None);
            }

            let Some(verify) = verify.as_mut() else {
                // Unverified: list it now, on its own claim, and send the
                // nonce-free challenge.
                let data = session_data_from(peer, &keys, |key| registry.registered_key(key));
                let key_count = data.key_count();
                log_session_state(registry, peer, &data);
                registry.heartbeat(id, data, Instant::now());
                let challenge =
                    qr2::challenge(instance_key, CHALLENGE_OPTIONS, address, peer.port());
                return (
                    true,
                    Some(OutgoingReply::Challenge {
                        packet: challenge,
                        key_count,
                        policy: "unverified",
                    }),
                );
            };

            let now = Instant::now();
            let key = (peer, instance_key);

            // Check scope activation and title conflict before touching the registry.
            let next = {
                let _lease = match verify.scope {
                    Some(scope) => match scope.admit() {
                        Ok(lease) => Some(lease),
                        Err(_) => return (true, None),
                    },
                    None => None,
                };
                let decision = match verify
                    .challenges
                    .entries
                    .get_mut(&key)
                    .filter(|pending| pending.is_live(now))
                {
                    Some(pending)
                        if !pending.title.eq_ignore_ascii_case(verify.title.game_name()) =>
                    {
                        Next::Conflict(pending.title.clone())
                    }
                    Some(pending)
                        if verify.scope.is_some_and(|scope| {
                            pending
                                .scope
                                .as_ref()
                                .is_none_or(|held| held.id() != scope.id())
                        }) =>
                    {
                        Next::Open
                    }
                    Some(pending) => {
                        pending.snapshot =
                            session_data_from(peer, &keys, |key| registry.registered_key(key));
                        log_session_state(registry, peer, &pending.snapshot);
                        Next::Retransmit {
                            challenge: pending.challenge.clone(),
                            deadline: pending.deadline,
                            key_count: pending.snapshot.key_count(),
                        }
                    }
                    None => Next::Open,
                };
                if !matches!(decision, Next::Conflict(_))
                    && registry.live_source(&id, peer, now) != LiveSource::OtherSource
                {
                    match registry.refresh(id, now) {
                        KeepaliveOutcome::Refreshed => registry.peer_event(
                            "qr2",
                            peer,
                            &format!(
                                "heartbeat: session deadline refreshed (instance {}); what is listed \
                                 is unchanged, since only an answered challenge admits a snapshot",
                                crate::observe::hex(&instance_key)
                            ),
                        ),
                        KeepaliveOutcome::Expired => registry.peer_event(
                            "qr2",
                            peer,
                            &format!(
                                "heartbeat for a session whose deadline had already passed (instance \
                                 {}); nothing refreshed and the sweep removes it, and only an \
                                 answered challenge re-lists this host",
                                crate::observe::hex(&instance_key)
                            ),
                        ),
                        KeepaliveOutcome::UnknownInstance => {}
                    }
                }
                decision
            };

            let (challenge, key_count) = match next {
                Next::Conflict(other) => {
                    registry.peer_event(
                        "qr2",
                        peer,
                        &format!(
                            "heartbeat refused: a live pending registration for this source \
                             socket and instance belongs to title {other:?}"
                        ),
                    );
                    return (true, None);
                }
                Next::Retransmit {
                    challenge,
                    deadline,
                    key_count,
                } => {
                    registry.peer_event(
                        "qr2",
                        peer,
                        &format!(
                            "heartbeat retained ({key_count} keys); retransmitting the \
                             outstanding challenge, {}ms of its deadline left",
                            deadline.saturating_duration_since(now).as_millis()
                        ),
                    );
                    (challenge, key_count)
                }
                Next::Open => {
                    // Discard expired generations periodically rather than
                    // scanning the full table on every new heartbeat, logging
                    // only entries belonging to this title so sibling titles
                    // never leak into another observer.
                    for ((stale_peer, stale_key), stale_title) in verify.challenges.sweep_if_due(now)
                    {
                        if stale_title.eq_ignore_ascii_case(verify.title.game_name()) {
                            registry.peer_event(
                                "qr2",
                                stale_peer,
                                &format!(
                                    "pending registration for instance {} expired unanswered; \
                                     nothing was listed",
                                    crate::observe::hex(&stale_key)
                                ),
                            );
                        }
                    }
                    let mut nonce = [0u8; NONCE_BYTES];
                    if let Err(error) = registry.fill_random(&mut nonce) {
                        // No fallback to the nonce-free challenge. A
                        // predictable challenge is answerable by anyone who
                        // has seen one response for this address, which is
                        // precisely what this path exists to prevent, so the
                        // host retries instead.
                        registry.peer_event(
                            "qr2",
                            peer,
                            &format!(
                                "heartbeat refused: no randomness for a challenge nonce \
                                 ({error}); refusing rather than sending a predictable \
                                 challenge, host will retry"
                            ),
                        );
                        return (true, None);
                    }
                    let challenge = match qr2::challenge_string(
                        &crate::observe::hex(&nonce),
                        CHALLENGE_OPTIONS,
                        address,
                        peer.port(),
                    ) {
                        Ok(challenge) => challenge,
                        Err(error) => {
                            registry.peer_event(
                                "qr2",
                                peer,
                                &format!("heartbeat refused: cannot build a challenge: {error}"),
                            );
                            return (true, None);
                        }
                    };
                    if verify.scope.is_some_and(|scope| !scope.is_active()) {
                        return (true, None);
                    }
                    let snapshot =
                        session_data_from(peer, &keys, |key| registry.registered_key(key));
                    let key_count = snapshot.key_count();
                    log_session_state(registry, peer, &snapshot);
                    {
                        let _lease = match verify.scope {
                            Some(scope) => match scope.admit() {
                                Ok(lease) => Some(lease),
                                Err(_) => return (true, None),
                            },
                            None => None,
                        };
                        verify.challenges.entries.insert(
                            key,
                            Pending {
                                title: verify.title.game_name().to_owned(),
                                challenge: challenge.clone(),
                                deadline: now + CHALLENGE_TTL,
                                snapshot,
                                scope: verify.scope.cloned(),
                            },
                        );
                    }
                    registry.peer_event(
                        "qr2",
                        peer,
                        &format!(
                            "heartbeat retained ({key_count} keys), NOT listed; pending \
                             registration opened for title {:?} with a fresh nonce, {}s to \
                             answer",
                            verify.title.game_name(),
                            CHALLENGE_TTL.as_secs()
                        ),
                    );
                    (challenge, key_count)
                }
            };

            let packet = match qr2::challenge_packet(instance_key, &challenge) {
                Ok(packet) => packet,
                Err(error) => {
                    registry.peer_event(
                        "qr2",
                        peer,
                        &format!("challenge could not be framed: {error}"),
                    );
                    return (true, None);
                }
            };
            (
                true,
                Some(OutgoingReply::Challenge {
                    packet,
                    key_count,
                    policy: "pending",
                }),
            )
        }

        HostPacket::Keepalive { instance_key } => {
            let now = Instant::now();
            let id = SessionId::new(peer, instance_key);
            let trace = format!("instance {}", crate::observe::hex(&instance_key));
            let outcome = if registry.live_source(&id, peer, now) == LiveSource::OtherSource {
                KeepaliveOutcome::UnknownInstance
            } else {
                registry.keepalive(id, now)
            };
            match outcome {
                KeepaliveOutcome::Refreshed => {
                    let packet = qr2::master_packet(qr2::packet_type::KEEPALIVE, instance_key, &[]);
                    (true, Some(OutgoingReply::Keepalive { packet, trace }))
                }
                KeepaliveOutcome::Expired => {
                    registry.peer_event(
                        "qr2",
                        peer,
                        &format!(
                            "keepalive for a session whose deadline had already passed; nothing \
                             refreshed and nothing sent, the sweep removes it ({trace})"
                        ),
                    );
                    (true, None)
                }
                KeepaliveOutcome::UnknownInstance => {
                    let pending = verify.as_ref().is_some_and(|verify| {
                        verify
                            .challenges
                            .pending_title(peer, instance_key, Instant::now())
                            .is_some()
                    });
                    registry.peer_event(
                        "qr2",
                        peer,
                        &if pending {
                            format!(
                                "keepalive for an instance whose registration is still pending; \
                                 nothing created, no challenge deadline extended and nothing \
                                 sent ({trace})"
                            )
                        } else {
                            format!(
                                "keepalive for an instance with no heartbeat on record; nothing \
                                 registered and nothing sent ({trace})"
                            )
                        },
                    );
                    (true, None)
                }
            }
        }

        HostPacket::ClientMessageAck {
            instance_key,
            message_id,
        } => {
            let id = SessionId::new(peer, instance_key);
            let state = registry.availability(&id, Instant::now());
            registry.peer_event(
                "qr2",
                peer,
                &format!(
                    "client_message_ack trace: host acknowledged relayed message id {} \
                     (instance {}); session is {}",
                    crate::observe::hex(&message_id),
                    crate::observe::hex(&instance_key),
                    match state {
                        Availability::Listable => "listable",
                        Availability::Gone => "not registered",
                    }
                ),
            );
            (true, None)
        }

        HostPacket::Reply {
            packet_type,
            instance_key,
            payload,
        } => {
            let id = SessionId::new(peer, instance_key);
            let state = registry.availability(&id, Instant::now());
            registry.peer_event(
                "qr2",
                peer,
                &format!(
                    "host replied to type {packet_type:#04x} with {} payload bytes{}; \
                     session is {}",
                    payload.len(),
                    if packet_type == qr2::packet_type::CHALLENGE && verify.is_none() {
                        ", which this entry point records and does not check"
                    } else {
                        ""
                    },
                    match state {
                        Availability::Listable => "listable",
                        Availability::Gone => "not registered",
                    }
                ),
            );
            if packet_type == qr2::packet_type::CLIENT_MESSAGE {
                registry.peer_event(
                    "qr2",
                    peer,
                    &format!(
                        "anomaly: host echoed a client message (type {packet_type:#04x}) with \
                         {} payload bytes; the referenced SDK answers one with type {:#04x} \
                         and never echoes it, so this is an unread code path",
                        payload.len(),
                        qr2::packet_type::CLIENT_MESSAGE_ACK,
                    ),
                );
            }
            if !payload.is_empty() {
                registry.bytes("qr2", peer, "host reply payload", payload, 512);
            }
            if packet_type == qr2::packet_type::CHALLENGE
                && let Some(verify) = verify.as_mut()
            {
                admit(peer, instance_key, payload, registry, verify);
            }
            (true, None)
        }
    }
}

/// Check a challenge response and, if it holds, list the generation's latest
/// snapshot.
fn admit(
    peer: SocketAddr,
    instance_key: InstanceKey,
    payload: &[u8],
    registry: &SharedRegistry,
    verify: &mut Verify<'_>,
) {
    let now = Instant::now();
    let key = (peer, instance_key);

    // Unsolicited or already expired. Both are a response that admits
    // nothing, and the distinction is worth logging: the first is a source
    // that was never challenged, the second a host that was too slow or whose
    // generation was cancelled by an exit.
    let Some(pending) = verify.challenges.peek(key, now) else {
        let expired = verify.challenges.entries.contains_key(&key);
        registry.peer_event(
            "qr2",
            peer,
            &format!(
                "challenge response admits nothing: {}",
                if expired {
                    "its pending registration passed its deadline"
                } else {
                    "no pending registration for this source socket and instance"
                }
            ),
        );
        return;
    };

    // Check scope generation identity as well as title.
    if verify.scope.is_some_and(|scope| {
        pending
            .scope
            .as_ref()
            .is_none_or(|held| held.id() != scope.id())
    }) {
        return;
    }

    // The title is checked as well as the response. A generation opened for
    // one title must not be admitted against another's secret, which is what
    // would let two titles sharing a source and instance key cross over.
    if !pending.title.eq_ignore_ascii_case(verify.title.game_name()) {
        registry.peer_event(
            "qr2",
            peer,
            &format!(
                "challenge response admits nothing: its pending registration is bound to \
                 title {:?} and this is title {:?}",
                pending.title,
                verify.title.game_name()
            ),
        );
        return;
    }

    if !qr2::challenge_response_matches(verify.title.secret_key(), &pending.challenge, payload) {
        // The generation survives a wrong answer. A garbled or truncated
        // datagram would otherwise destroy a registration the host is about
        // to answer correctly, and guessing the response is not the attack to
        // defend against here — it is 20 characters of ciphertext, while the
        // secret it is keyed with ships in every copy of the game.
        registry.peer_event(
            "qr2",
            peer,
            "challenge response does not match the challenge issued; nothing listed, the \
             pending registration stands until its deadline",
        );
        return;
    }

    let _lease = match verify.scope {
        Some(scope) => match scope.admit() {
            Ok(lease) => Some(lease),
            Err(_) => return,
        },
        None => None,
    };
    let Some(pending) = verify.challenges.consume(key) else {
        return;
    };
    let id = SessionId::new(peer, instance_key);
    let admit_now = Instant::now();
    if registry.live_source(&id, peer, admit_now) == LiveSource::OtherSource {
        registry.peer_event(
            "qr2",
            peer,
            "challenge response refused: another live source socket already owns this instance key",
        );
        return;
    }
    let key_count = pending.snapshot.key_count();
    registry.heartbeat(id, pending.snapshot, admit_now);
    registry.peer_event(
        "qr2",
        peer,
        &format!(
            "challenge response verified for title {:?}; the retained heartbeat ({key_count} \
             keys) is now listed. This proves the sender holds the title secret and answered \
             this challenge; it authenticates no advertised field.",
            pending.title
        ),
    );
}

/// Check a heartbeat's `gamename` against the title this route serves.
///
/// Uses the first name, just like multi-title routing. Trailing empty metadata
/// fields are allowed, and a second nonempty name is refused.
fn selected_title(keys: &qr2::KeyBlock<'_>, title: &DiscoveryTitle) -> Result<(), String> {
    let mut names = keys
        .pairs()
        .filter(|(key, _)| key.eq_ignore_ascii_case("gamename"))
        .map(|(_, value)| value);
    let Some(name) = names.next() else {
        return Err(format!(
            "no gamename to check against the configured title {:?}; a verified listener will \
             not register a host that does not say which title it is",
            title.game_name()
        ));
    };
    if names.any(|value| !value.is_empty()) {
        return Err("heartbeat carries a second nonempty gamename".to_owned());
    }
    if !name.eq_ignore_ascii_case(title.game_name()) {
        return Err(format!(
            "heartbeat names title {name:?}, and this route serves {:?}",
            title.game_name()
        ));
    }
    Ok(())
}

fn log_session_state(registry: &SharedRegistry, peer: SocketAddr, data: &SessionData) {
    let mut state_line = String::from("session state: ");
    let mut first = true;
    data.for_each_field(|key, value| {
        if !first {
            state_line.push(' ');
        }
        first = false;
        let _ = std::fmt::Write::write_fmt(&mut state_line, format_args!("{key}={value}"));
    });
    registry.peer_event("qr2", peer, &state_line);
}

/// Turn a heartbeat's key block into typed baseline fields plus registered
/// custom keys (`qr2_register_key`). Unregistered non-baseline keys are ignored.
fn session_data_from(
    peer: SocketAddr,
    keys: &qr2::KeyBlock<'_>,
    mut resolve_custom_key: impl FnMut(&str) -> Option<Arc<str>>,
) -> SessionData {
    let mut baseline = qr2::BaselineKeys::default();
    let mut custom = HashMap::new();
    for (key, value) in keys.pairs() {
        if baseline.set_if_absent(key, value) {
            continue;
        }
        if !custom.contains_key(key)
            && let Some(registered) = resolve_custom_key(key)
        {
            custom.insert(registered, qr2::FieldValue::parse(value));
        }
    }
    let local_port = baseline.localport.filter(|&port| port != 0);
    // In preference order, because a console sends only some of these: the
    // attempt-6 heartbeats had `hostport` and `localport` and no `publicport`
    // whatsoever.
    let advertised_port = baseline
        .publicport
        .filter(|&port| port != 0)
        .or_else(|| baseline.hostport.filter(|&port| port != 0))
        .or(local_port)
        .unwrap_or(0);
    SessionData {
        preferences: (),
        source: peer,
        advertised_port,
        local_port,
        natneg: baseline.natneg.unwrap_or(false),
        baseline,
        custom,
    }
}

#[cfg(test)]
mod test_util {
    use super::*;

    pub const SECRET: &str = "HA6zkS";
    pub const TITLE: &str = "alpha";

    pub fn title() -> DiscoveryTitle {
        DiscoveryTitle::new(TITLE, SECRET).unwrap()
    }

    pub struct Wire {
        pub master: UdpSocket,
        pub host: UdpSocket,
        pub peer: SocketAddr,
    }

    impl Wire {
        pub fn new() -> Self {
            let master = UdpSocket::bind("127.0.0.1:0").unwrap();
            let host = UdpSocket::bind("127.0.0.1:0").unwrap();
            host.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let peer = host.local_addr().unwrap();
            Self { master, host, peer }
        }

        pub fn unsendable() -> Self {
            let master = UdpSocket::bind("[::1]:0").unwrap();
            let host = UdpSocket::bind("127.0.0.1:0").unwrap();
            host.set_read_timeout(Some(Duration::from_millis(150)))
                .unwrap();
            let peer = host.local_addr().unwrap();
            Self { master, host, peer }
        }

        pub fn next(&self) -> Option<(Vec<u8>, SocketAddr)> {
            let mut buffer = [0u8; 2048];
            let (length, from) = self.host.recv_from(&mut buffer).ok()?;
            Some((buffer[..length].to_vec(), from))
        }

        pub fn challenge_sent(&self) -> Option<String> {
            let (packet, _) = self.next()?;
            assert_eq!(&packet[..2], &qr2::MASTER_MAGIC, "not a master packet");
            assert_eq!(packet[2], qr2::packet_type::CHALLENGE);
            assert_eq!(
                *packet.last().unwrap(),
                0,
                "a host refuses a challenge that is not NUL-terminated"
            );
            Some(String::from_utf8(packet[qr2::MASTER_HEADER_LEN..packet.len() - 1].to_vec()).unwrap())
        }

        pub fn drain_challenge(&self) {
            self.challenge_sent().expect("a heartbeat is answered");
        }

        pub fn assert_silent(&self) {
            self.host
                .set_read_timeout(Some(Duration::from_millis(150)))
                .unwrap();
            let received = self.next();
            self.host
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            assert!(
                received.is_none(),
                "expected silence, got {:02x?}",
                received.unwrap().0
            );
        }
    }

    pub fn heartbeat_with(instance: InstanceKey, name: &str, extra: &[(&str, &str)]) -> Vec<u8> {
        let mut packet = vec![qr2::packet_type::HEARTBEAT];
        packet.extend_from_slice(&instance);
        packet.extend_from_slice(b"gamename\0");
        packet.extend_from_slice(name.as_bytes());
        packet.push(0);
        for (key, value) in extra {
            packet.extend_from_slice(key.as_bytes());
            packet.push(0);
            packet.extend_from_slice(value.as_bytes());
            packet.push(0);
        }
        packet.push(0);
        packet
    }

    pub fn keepalive_packet(instance: InstanceKey) -> Vec<u8> {
        let mut packet = vec![qr2::packet_type::KEEPALIVE];
        packet.extend_from_slice(&instance);
        packet
    }

    pub fn response_packet(instance: InstanceKey, payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![qr2::packet_type::CHALLENGE];
        packet.extend_from_slice(&instance);
        packet.extend_from_slice(payload);
        packet
    }

    pub fn answer_payload(secret: &str, challenge: &str) -> Vec<u8> {
        let mut payload = qr2::challenge_response(secret, challenge)
            .unwrap()
            .into_bytes();
        payload.push(0);
        payload
    }
}

#[cfg(test)]
mod challenge_tests;

#[cfg(test)]
mod keepalive_tests;
