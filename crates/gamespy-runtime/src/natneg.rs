//! NAT negotiation listener.
//!
//! [`Server::new`] documents SDK endpoint names and ports. The
//! server owns those sockets until its `run` future finishes or is dropped.
//!
//! # Protocol versions
//!
//! One listener serves negotiation protocol **version 3 and version 4** from
//! one registry and one negotiation engine. The version byte carries no layout
//! difference between those generations — the pinned SDK's packet structs are
//! the same ones this crate already parsed for version 4 — so there is nothing
//! to fork. What the version does decide is one thing: every reply this
//! service sends is encoded in the version its **recipient** used.
//!
//! Everything else that distinguishes two negotiation servers is server
//! policy, and is configured through [`Policy`] rather than selected from the
//! version: which versions are accepted at all, when a side becomes eligible
//! to be introduced ([`Readiness`]), which of a peer's mappings a CONNECT is
//! delivered to ([`ControlEndpoint`]), what happens when a source moves
//! ([`Rebinding`]), the acknowledgement shapes
//! ([`natneg::InitAckShape`] and [`natneg::ReportAckShape`]), whether a lone
//! peer is told its partner never arrived ([`Policy::partner_wait`]), and how
//! much pending state is held ([`Policy::max_negotiations`]).
//!
//! Each participant's version is retained for the life of its entry. A
//! participant whose version changes is refused rather than overwritten, and
//! two peers that announce one cookie in **different** versions are not
//! introduced unless [`Policy::pair_across_versions`] says so: serving both
//! generations on one socket is not evidence that a mixed pair can play
//! together.
//!
//! [`Policy::default()`] is what this crate has always done, so an existing
//! version 4 embedder's replies do not change shape and no new packet type
//! appears. [`Policy::v3_compatible()`] reproduces the behaviour of the
//! mkvsdcu version 3 listener this implementation replaces.
//!
//! See `docs/natneg-versions.md` in the repository for the full compatibility
//! matrix, the SDK evidence behind each claim, and a consumer migration note.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

use gamespy_proto::natneg::{self, Packet, Version};

use crate::listener::StopSignal;
use crate::net::{IpLimiter, canonical_addr, canonical_ip, ipv4_addr, lock_unpoisoned};
use crate::observe::Observer;

/// Datagram buffer, sized for the largest UDP payload rather than for the
/// packets expected — a short buffer loses a datagram outright on Windows
/// instead of truncating it.
const MAX_DATAGRAM: usize = 65_535;

/// How much of a datagram goes into one log line.
const MAX_LOGGED_BYTES: usize = 256;

/// How long a side of a negotiation is kept without hearing from it again.
///
/// Measured from the last packet this service accepted from that side, so a
/// peer that is still resending, or that has just acknowledged a CONNECT,
/// keeps its entry alive.
///
/// This window is what it is **because every INIT is acknowledged**, and it
/// is the client's own: the SDK starts a `PARTNER_WAIT_TIME` of 60 000 ms
/// when the acknowledgements complete and it advances to `ns_initack`. Before
/// then it is in `ns_initsent`, where `INIT_RETRY_TIME` 500 ms and
/// `INIT_RETRY_COUNT` 10 give it about five seconds in total — so an
/// unacknowledged peer is gone in five seconds and holding its entry for a
/// minute would only offer the next peer a corpse to pair with. Acknowledging
/// the INIT is what makes a minute the right number.
const PENDING_TTL: Duration = Duration::from_secs(60);

/// How often the socket wakes to expire stale cookies when nothing arrives.
const SWEEP_INTERVAL: Duration = Duration::from_secs(5);

/// How long between resends of a CONNECT a peer has not acknowledged.
///
/// A CONNECT needs resending by this service because acknowledging INIT
/// stops the peer resending the INIT that used to prompt one: a single lost
/// CONNECT would otherwise end the negotiation silently.
///
/// The cadence is the SDK's own `INIT_RETRY_TIME`, the interval its retry
/// loops use for init-family packets. Which timer the reference negotiation
/// server used for this has not been read; this is the protocol's own
/// number rather than one chosen here.
const CONNECT_RETRY: Duration = Duration::from_millis(500);

/// How many CONNECTs one side is sent before this service stops resending.
///
/// `INIT_RETRY_COUNT` from the same header, so the attempts span about five
/// seconds. Bounded so a peer that has gone away cannot hold a socket
/// resending into nothing, and well inside the 60 s the acknowledged peer
/// spends waiting, so [`PENDING_TTL`] remains what decides when a
/// negotiation is over.
const CONNECT_ATTEMPTS: u32 = 10;

/// How long a lone side is held before it is told no partner arrived, when
/// [`Policy::partner_wait`] is set.
///
/// Thirty seconds, which is half the SDK's own `PARTNER_WAIT_TIME` of 60 000
/// ms. Staying under it is the whole point: the peer is already counting, and
/// a `FINISHED_ERROR_DEADBEAT_PARTNER` that lands first turns a silent
/// minute-long stall into an immediate, named failure the title can show.
pub const DEFAULT_PARTNER_WAIT: Duration = Duration::from_secs(30);

/// Default grace period for [`Readiness::AllRegistrationsOrGrace`]: gives
/// `NN_PT_NN2`/`NN_PT_NN3` four SDK init-retry cycles (0, 500, 1000, 1500 ms)
/// to arrive while introducing well before the 5.5 s `nr_inittimeout` wall.
pub const DEFAULT_READINESS_GRACE: Duration = Duration::from_millis(2_000);

/// How long a lone v4 `NN_PREINIT` waiter is held under synchronized preinit
/// (matching the v4 SDK's 10 s × 12 retry window with margin).
const PREINIT_WAIT_TTL: Duration = Duration::from_secs(125);

/// Short window after a synchronized `NN_PREINIT` pair is released so a peer
/// whose `READY` reply was dropped gets `READY` immediately on resend before
/// its partner's first `INIT` lands.
const PREINIT_RELEASE_GRACE: Duration = Duration::from_secs(10);

/// Fallback cap on tracked synchronized preinit cookies when
/// [`Policy::max_negotiations`] is unset.
const MAX_PREINIT_COOKIES_DEFAULT: usize = 4_096;

/// Every version this build can be configured to accept.
pub const BOTH_VERSIONS: &[Version] = &Version::SUPPORTED;
/// Accept version 3 alone, refusing version 4 with a reason.
pub const V3_ONLY: &[Version] = &[Version::V3];
/// Accept version 4 alone, refusing version 3 with a reason.
pub const V4_ONLY: &[Version] = &[Version::V4];

/// When a side becomes eligible to be introduced to its partner.
///
/// **This is server policy, not a version difference.** A peer sends one INIT
/// per port type, and waiting is a different trade rather than a newer
/// protocol.
///
/// The choice is load-bearing because of a gate in the client that this crate
/// previously documented backwards. `ProcessConnectPacket` acknowledges a
/// CONNECT and *then* returns:
///
/// ```text
/// if (p->Packet.Connect.finished == FINISHED_NOERROR)
///     SendConnectAck(neg, fromaddr);
/// if (neg->state >= ns_connectping)
///     return; //don't process it any further
/// ```
///
/// With `ns_initsent` 0, `ns_initack` 1 and `ns_connectping` 2, only the first
/// two states act on a CONNECT. **The first CONNECT a peer receives is
/// final**: a later one is acknowledged while `guessedIP` and `guessedPort`
/// keep the values the first gave them. Processing it also moves the peer to
/// `ns_connectping`, where `NegotiateThink` sends pings rather than INITs, so
/// an introduced peer stops announcing any port type it has not announced yet.
///
/// Neither rule below is free, and the trade is not the one the old comment
/// here described. See `docs/natneg-v3-findings.md`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Readiness {
    /// Introduce as soon as the other side is present, from the first INIT.
    ///
    /// What this crate has always done, and the introduction goes out sooner.
    ///
    /// The cost is that the introduction cannot be corrected: a side is
    /// advertised at whichever mapping arrived first, and once its partner has
    /// acted on that CONNECT no later one can replace it. Because the SDK's
    /// `SendInitPackets` sends `NN_PT_GP` and `NN_PT_NN1` with `localport = 0`
    /// and populates the private port only on `NN_PT_NN2`/`NN_PT_NN3`, introducing
    /// on the first INIT also misses the private port for same-NAT pairs (forcing
    /// hairpinning), and any reordering or loss of `NN_PT_GP` behind `NN_PT_NN1`
    /// advertises `negotiateSock` instead of `gameSock` permanently.
    ///
    /// Kept as the default in spite of that so existing library embedders keep
    /// their single-INIT compatibility; production deployments where all three
    /// `{game}.natneg{1,2,3}` names reach the server should prefer
    /// [`Readiness::AllRegistrations`].
    #[default]
    OnFirstInit,
    /// Wait until the side has announced all three negotiation port types,
    /// plus the game port when it set `usegameport`.
    ///
    /// The mkvsdcu v3 listener's rule, and the SDK's own completion condition
    /// for leaving `ns_initsent`. The advertised mapping is then known to be
    /// the real game-port mapping rather than whichever INIT happened to
    /// arrive first, so exactly one CONNECT is needed per side and it is the
    /// one the peer will act on.
    ///
    /// The cost is a hard dependency on reaching this listener: `NN_PT_NN2`
    /// goes to matchup2 and `NN_PT_NN3` to matchup3, so every
    /// `{game}.natneg{1,2,3}` name must resolve here. Where they do not,
    /// readiness is never satisfied and **no CONNECT is ever sent**. Nor does
    /// [`Policy::partner_wait`] cover it: both sides did register, so
    /// `expired_partners` skips the negotiation and the peers simply fail on
    /// their own init budget — `INIT_RETRY_TIME` 500 ms by
    /// `INIT_RETRY_COUNT` 10, about 5.5 s — with `nr_inittimeout`.
    AllRegistrations,
    /// Wait for every required port type like [`Readiness::AllRegistrations`],
    /// but once **both** pairable sides have arrived, introduce them with
    /// whatever mappings have been observed after the given grace period if
    /// secondary probes (such as `NN_PT_NN2` or `NN_PT_NN3`) never reached this
    /// listener.
    ///
    /// Healthy deployments where all three `{game}.natneg{1,2,3}` names reach
    /// the server incur zero extra delay: pairs still introduce immediately
    /// when the last required registration lands. Degraded clients or single-IP
    /// routes fall back before the SDK's 5.5 s `nr_inittimeout` instead of
    /// stalling both sides.
    AllRegistrationsOrGrace(Duration),
}

/// Which of a peer's public mappings this service sends a CONNECT to.
///
/// The address a partner must *punch* is a separate question, answered by the
/// lowest port type a side announced; see `advertised_mapping`. This is only
/// about where the CONNECT itself is delivered.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum ControlEndpoint {
    /// The source of the side's most recent INIT.
    ///
    /// What this crate has always done. Correct whenever a peer pumps every
    /// socket it negotiates from, which the SDK's own loop does.
    #[default]
    LatestInit,
    /// The mapping the side announced under `NN_PT_NN1`, falling back to the
    /// latest INIT if it has not announced one.
    ///
    /// The mkvsdcu v3 listener's rule. `NN_PT_NN1` is the first negotiation
    /// probe, which the SDK sends from `negotiateSock` — the socket its
    /// negotiation state machine owns — whereas `NN_PT_GP` comes from the
    /// title's own game socket. Delivering control traffic to the control
    /// socket is the safer choice where a title does not pump the game socket
    /// through `NNProcessData`.
    NegotiationMapping,
}

/// What this service does when a side announces a port type from an address
/// other than the one it used before.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Rebinding {
    /// Take the new address as the side's current mapping, recording the
    /// change as an anomaly. What this crate has always done.
    ///
    /// A NAT really can rebind mid-negotiation, and following it is the only
    /// way such a peer completes — at the cost that anything able to spoof an
    /// INIT for a live cookie can move where a CONNECT is delivered.
    #[default]
    Follow,
    /// Refuse the INIT, leaving the first address that announced that port
    /// type in place, and do not acknowledge it.
    ///
    /// The mkvsdcu v3 listener's rule: each of indices 0 and 1 belongs to one host,
    /// and each port type belongs to one source
    /// for the whole exchange. A genuine rebinding then fails rather than
    /// being followed, which is the trade this option makes deliberately.
    Pin,
}

/// Deployment policy for a negotiation service: which versions it accepts, and
/// the behaviours that are **not** derived from the version.
///
/// [`Policy::default()`] is what this crate has always done, with both
/// versions accepted and the two bounds below applied. Everything else is
/// opt-in, so an existing embedder's replies do not change shape or gain new
/// packet types by upgrading.
///
/// Nothing here is selected from the version byte. The reply *shapes* in
/// particular are interchangeable between the two generations — see
/// [`natneg::InitAckShape`] and [`natneg::ReportAckShape`] for the SDK
/// evidence — so they are configured for the deployment, not inferred.
#[derive(Clone, Debug)]
pub struct Policy {
    /// Titles to serve with separate cookie spaces, with strict named-INIT
    /// admission. `None` serves one shared cookie space and routes nothing,
    /// which is [`Server::new`]'s behaviour.
    pub titles: Option<Vec<String>>,
    /// Versions this listener accepts. A packet in any other version is
    /// refused before state is created, with the byte in the diagnostic.
    pub versions: &'static [Version],
    /// Whether two peers that announced different versions for one cookie may
    /// be introduced to each other.
    ///
    /// `false`, and left that way without evidence: one listener serving both
    /// generations says nothing about whether a version 3 console and a
    /// version 4 console can play together, which is a question about the
    /// titles rather than about this service. A refusal is recorded so the
    /// case is visible if it happens.
    pub pair_across_versions: bool,
    pub readiness: Readiness,
    pub control_endpoint: ControlEndpoint,
    pub rebinding: Rebinding,
    pub init_ack: natneg::InitAckShape,
    pub report_ack: natneg::ReportAckShape,
    /// How long a lone side is held before it is sent a CONNECT carrying
    /// `FINISHED_ERROR_DEADBEAT_PARTNER`. `None` sends nothing and lets the
    /// peer time out on its own, which is what this crate has always done.
    ///
    /// Said once per negotiation: a failure CONNECT is never acknowledged by
    /// the client, so there is nothing to retry towards, and the cookie is
    /// then closed to late arrivals rather than left half-failed.
    pub partner_wait: Option<Duration>,
    /// Optional caller-selected limit on retained negotiations. `None` imposes
    /// no library capacity limit; callers may enforce admission themselves.
    pub max_negotiations: Option<usize>,
    /// Whether to answer `NN_PREINIT` with `NN_PREINIT_ACK`.
    ///
    /// `true`, and this is the one place where a new packet type appears on
    /// the wire without being opted into. That is deliberate: the rest of this
    /// policy exists so an embedder's traffic does not change shape on
    /// upgrade, but a version 4 peer that is **not** answered here sends no
    /// INIT at all — `SendInitPackets` is reachable only with the negotiator
    /// in its post-preinit state — so withholding the reply is not a
    /// conservative default, it is a broken one. See
    /// [`natneg::packet_type::PREINIT_ACK`] for the evidence.
    ///
    /// Set `false` only to reproduce the earlier behaviour deliberately; a
    /// version 3 deployment is unaffected either way, because a version 3
    /// client never sends the packet.
    pub serve_preinit: bool,
    /// Whether to synchronize v4 `NN_PREINIT` peers before releasing them into
    /// the `INIT` phase.
    ///
    /// When `false` (the default, preserving existing single-peer embedder
    /// behaviour), the first `NN_PREINIT` is answered with
    /// [`natneg::preinit_state::READY`] immediately. When `true` (and
    /// `serve_preinit` is enabled), the first v4 peer receives
    /// [`natneg::preinit_state::WAITING_FOR_CLIENT`] — parking it in the SDK's
    /// 10 s × 12 preinit wait loop without burning its 5.5 s init budget or
    /// drifting symmetric NAT ports — and both peers receive `READY`
    /// simultaneously as soon as the second peer checks in (or immediately if a
    /// partner is already active in `INIT`).
    pub sync_preinit: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            titles: None,
            versions: BOTH_VERSIONS,
            pair_across_versions: false,
            readiness: Readiness::OnFirstInit,
            control_endpoint: ControlEndpoint::LatestInit,
            rebinding: Rebinding::Follow,
            init_ack: natneg::InitAckShape::Echoed,
            report_ack: natneg::ReportAckShape::Echoed,
            partner_wait: None,
            max_negotiations: None,
            serve_preinit: true,
            sync_preinit: false,
        }
    }
}

impl Policy {
    /// The behaviour of the mkvsdcu version 3 listener this policy exists to
    /// replace, so a migrating deployment's wire traffic does not change.
    ///
    /// Version 3 alone, [`Readiness::AllRegistrations`],
    /// [`ControlEndpoint::NegotiationMapping`], [`Rebinding::Pin`], the
    /// 21-byte acknowledgement shapes and a 30-second partner wait. Use [`Policy::accepting`] on top of it to serve
    /// version 4 alongside, which changes nothing else.
    pub fn v3_compatible() -> Self {
        Self {
            versions: V3_ONLY,
            readiness: Readiness::AllRegistrations,
            control_endpoint: ControlEndpoint::NegotiationMapping,
            rebinding: Rebinding::Pin,
            init_ack: natneg::InitAckShape::Fields,
            report_ack: natneg::ReportAckShape::InitBody,
            partner_wait: Some(DEFAULT_PARTNER_WAIT),
            ..Self::default()
        }
    }

    /// Serve these versions and no others.
    pub fn accepting(mut self, versions: &'static [Version]) -> Self {
        self.versions = versions;
        self
    }

    /// Serve these titles in separate cookie spaces, with strict named-INIT
    /// admission.
    pub fn with_titles(mut self, titles: Vec<String>) -> Self {
        self.titles = Some(titles);
        self
    }

    /// Tell a lone side that no partner arrived after `wait`, instead of
    /// leaving it silent.
    pub fn with_partner_wait(mut self, wait: Option<Duration>) -> Self {
        self.partner_wait = wait;
        self
    }

    /// Synchronize v4 `NN_PREINIT` peers with `WAITING_FOR_CLIENT` until both
    /// sides have checked in, then release both with `READY` simultaneously.
    pub fn with_sync_preinit(mut self, sync: bool) -> Self {
        self.sync_preinit = sync;
        self
    }

    fn validate(&self) -> Result<(), String> {
        if self.versions.is_empty() {
            return Err("natneg needs at least one accepted protocol version".into());
        }
        if self.max_negotiations == Some(0) {
            return Err("natneg needs room for at least one negotiation".into());
        }
        if let Some(titles) = &self.titles {
            if titles.is_empty() {
                return Err("NAT needs at least one title".into());
            }
            crate::distinct_titles("natneg", titles.iter().map(String::as_str))?;
        }
        Ok(())
    }

    /// The versions this policy accepts, for a log line.
    fn versions_text(&self) -> String {
        self.versions
            .iter()
            .map(Version::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// One public mapping a side announced, and which of this service's sockets
/// observed it.
///
/// The socket is part of the mapping and not a property of the side, because
/// a peer announces its port types to three different matchup addresses
/// (`SendInitPackets` sends `NN_PT_NN2` to matchup2 and `NN_PT_NN3` to
/// matchup3) and a deployment may bind one socket per address. A reply has to
/// leave from the socket that observed the mapping it is addressed to: to the
/// peer's NAT a packet from another of this service's addresses is
/// unsolicited traffic to a port opened for somebody else, and a
/// port-restricted or symmetric NAT drops it.
///
/// Keeping only `Side::socket` — the socket of the *latest* INIT — was wrong
/// for exactly that reason. `SendInitPackets` sends NN3 last, so the latest
/// INIT is normally the natneg3 one, and a CONNECT addressed to the NN1
/// mapping would leave from the natneg3 socket.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Mapping {
    /// Which of this service's sockets received the INIT that announced it.
    socket: usize,
    /// The public address that INIT came from.
    address: SocketAddr,
}

/// One side of a negotiation.
#[derive(Clone, Debug)]
struct Side {
    address: SocketAddr,
    client_index: u8,
    /// The protocol version every packet from this side has announced.
    ///
    /// Retained per side, not per listener: replies to this peer are encoded
    /// in it, a change of it is treated as a different client rather than a
    /// resend, and pairing across a disagreement is refused unless
    /// [`Policy::pair_across_versions`] says otherwise.
    version: Version,
    seen: Instant,
    /// Which of the peer's sockets the most recent INIT announced. Not part
    /// of the key this service pairs on.
    port_type: u8,
    /// Which of this service's sockets the most recent INIT arrived on. A
    /// CONNECT must leave from the same one: to the peer's NAT a reply from
    /// another port is a different mapping, and would be dropped.
    socket: usize,
    /// Every public mapping this side has announced, by port type.
    ///
    /// A peer sends one INIT per port type, and when its sockets are mapped
    /// separately each arrives from a different public port. Keeping only the
    /// latest made the address a CONNECT carries depend on arrival order; the
    /// whole set is kept so the choice can be made deliberately and so a
    /// capture shows what the alternatives were.
    ///
    /// Each entry carries the socket that observed it; see [`Mapping`] for why
    /// that cannot be taken from `socket` below.
    mappings: BTreeMap<u8, Mapping>,
    /// The peer's `usegameport` flag.
    use_game_port: bool,
    /// The address the peer believes it has, from the INIT body.
    local_address: Option<SocketAddrV4>,
    /// When this index was first seen for this cookie, kept across resends so
    /// a log line can say how long a peer has been waiting for its partner.
    first_seen: Instant,
    /// How many INITs this index has sent for this cookie.
    inits: u32,
    /// Delivery state of the CONNECT this side has been sent, if it has been
    /// paired. Carried across resends like the rest of the history.
    connect: Option<Connect>,
    /// Set once this side reports completion via `NN_REPORT` (`complete_side`).
    /// A completed side stops CONNECT retries, unblocks v4 `NN_PREINIT` on the
    /// same cookie, will not be paired as a live partner to a fresh restart,
    /// and discards stale mappings/pins if it restarts on the same cookie.
    completed: bool,
}

impl Side {
    fn is_live(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.seen) <= PENDING_TTL
    }

    fn is_active(&self, now: Instant) -> bool {
        !self.completed && self.is_live(now)
    }

    fn has_addr(&self, canonical_from: SocketAddr) -> bool {
        canonical_addr(self.address) == canonical_from
            || self
                .mappings
                .values()
                .any(|m| canonical_addr(m.address) == canonical_from)
    }
}

/// Delivery of one CONNECT, which this service must retry until the peer
/// acknowledges it.
#[derive(Clone, Debug)]
struct Connect {
    /// The address this side was told to punch. A CONNECT naming a different
    /// address is a different introduction and restarts delivery.
    partner: SocketAddrV4,
    /// When this introduction used a same-public-IP private LAN address, the
    /// canonical pair key so a failed `NN_REPORT` can steer retries to
    /// public-address hairpinning (CGNAT self-healing).
    private_pair: Option<peer_nat_core::PrivatePairKey>,
    /// How many have been sent, including the one in flight.
    attempts: u32,
    last_sent: Instant,
    /// Set by the peer's CONNECT_ACK, which is the only thing that stops the
    /// resends.
    acknowledged: bool,
}

/// What recording a side revealed, beyond who to introduce it to.
///
/// Returned rather than logged in place so the decision stays testable and
/// the listener owns all the formatting.
#[derive(Debug)]
struct Recorded {
    /// The side as stored, with its resend history carried forward.
    current: Side,
    /// The counterpart to introduce, when the other side is already here.
    partner: Option<Side>,
    /// The side this one displaced at the same client index, if any.
    replaced: Option<Side>,
    /// Every side now held for this cookie: index, public address, port type.
    inventory: Vec<(u8, SocketAddr, u8)>,
    /// A side present for this cookie that was **not** offered as a partner
    /// because it announced a different version. Recorded rather than
    /// silently skipped: from the peers' side this looks exactly like a
    /// partner that never arrived.
    version_mismatch: Option<(u8, Version)>,
}

/// Why an INIT was not recorded, and therefore not acknowledged.
///
/// Every refusal here drops the datagram without a reply, which is the same
/// thing a title-routing refusal does and for the same reason: an INIT this
/// service will not serve must not be told its retry loop is over.
#[derive(Clone, PartialEq, Eq, Debug)]
enum InitRefusal {
    /// The pinned two-client policy only serves indices 0/1 and port types 0..=3.
    InvalidPinnedFields,
    /// Another host already owns this index under the pinned policy.
    ClientHostPinned {
        client_index: u8,
        held: IpAddr,
        announced: IpAddr,
    },
    /// The registry is full and this cookie is not one it already holds.
    Capacity { held: usize, limit: usize },
    /// A lone side for this cookie has already been told no partner arrived.
    /// Reviving it would introduce a peer that has given up.
    Abandoned,
    /// This side announced a different protocol version from the one it used
    /// before. Not a resend, and not something to overwrite in place.
    VersionChanged { held: Version, announced: Version },
    /// [`Rebinding::Pin`] is in force and this port type was already
    /// announced from another address.
    SourcePinned {
        port_type: u8,
        held: SocketAddr,
        announced: SocketAddr,
    },
    /// [`Rebinding::Pin`] is in force and this side changed its
    /// `usegameport` flag, which changes which mapping a partner is told to
    /// punch.
    GamePortChanged { held: bool, announced: bool },
}

impl std::fmt::Display for InitRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPinnedFields => {
                formatter.write_str("invalid pinned client index or port type")
            }
            Self::ClientHostPinned {
                client_index,
                held,
                announced,
            } => write!(
                formatter,
                "client index {client_index} belongs to {held}, not {announced}"
            ),
            Self::Capacity { held, limit } => write!(
                formatter,
                "this registry holds {held} negotiations, its caller-selected limit of {limit}; a new cookie \
                 is refused rather than evicting one in progress"
            ),
            Self::Abandoned => formatter.write_str(
                "this cookie was already told no partner arrived, so it is closed to further \
                 inits",
            ),
            Self::VersionChanged { held, announced } => write!(
                formatter,
                "this side announced version {held} and now version {announced}; a version \
                 change is a different client, not a resend"
            ),
            Self::SourcePinned {
                port_type,
                held,
                announced,
            } => write!(
                formatter,
                "port type {port_type} is pinned to {held} and this init came from \
                 {announced}; the configured rebinding policy refuses to follow it"
            ),
            Self::GamePortChanged { held, announced } => write!(
                formatter,
                "this side announced usegameport {held} and now {announced}, which changes \
                 which of its sockets a partner would be told to punch"
            ),
        }
    }
}

/// Something in a peer's INIT sequence that this service's pairing rule
/// cannot represent, named so a capture says which one happened.
#[derive(Clone, PartialEq, Eq, Debug)]
enum Anomaly {
    /// Two hosts announced the same client index for one cookie. Both are
    /// kept and pairing proceeds, because [`SideKey`] separates them by
    /// host — but the index is the protocol's own way of naming a side, so
    /// two peers choosing one value is worth recording.
    DuplicateClientIndex {
        client_index: u8,
        hosts: Vec<IpAddr>,
    },
    /// One peer, but a different public port per port type: its NAT maps each
    /// of its sockets separately. Pairing keeps only the latest, so which
    /// mapping a CONNECT carries depends on arrival order.
    MappingVariesByPortType {
        previous: (u8, u16),
        current: (u8, u16),
    },
    /// The peer moved to a new public port under the same port type, which is
    /// a NAT rebinding mid-negotiation.
    Rebound {
        port_type: u8,
        previous: u16,
        current: u16,
    },
    /// Two peers announced one cookie in different protocol versions. They
    /// are not introduced unless the deployment asked for it, because one
    /// listener serving both generations is not evidence that a mixed pair
    /// can play together.
    MixedVersionPair {
        this_side: (u8, Version),
        other_side: (u8, Version),
        paired: bool,
    },
}

impl std::fmt::Display for Anomaly {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DuplicateClientIndex {
                client_index,
                hosts,
            } => write!(
                formatter,
                "client index {client_index} was announced by {} different hosts ({}); \
                 both sides are kept and paired by host, but the peers disagree with the \
                 protocol about which side each one is",
                hosts.len(),
                hosts
                    .iter()
                    .map(|host| host.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Self::MappingVariesByPortType { previous, current } => write!(
                formatter,
                "public port differs per port type (type {} mapped to {}, type {} to {}); \
                 the connect advertises the lowest port type (or predicted port for incremental \
                 symmetric NAT)",
                previous.0, previous.1, current.0, current.1
            ),
            Self::Rebound {
                port_type,
                previous,
                current,
            } => write!(
                formatter,
                "peer rebound mid-negotiation on port type {port_type}: {previous} then {current}"
            ),
            Self::MixedVersionPair {
                this_side,
                other_side,
                paired,
            } => write!(
                formatter,
                "index {} announced protocol version {} and index {} announced version {}; {}",
                this_side.0,
                this_side.1,
                other_side.0,
                other_side.1,
                if *paired {
                    "this deployment pairs across versions, so they are being introduced"
                } else {
                    "they are not introduced, and each waits as if the other had not arrived"
                },
            ),
        }
    }
}

/// Hosts that announced the same client index for one cookie.
///
/// Reads the cookie's whole side inventory rather than one displacement,
/// because two peers sharing an index now keep separate entries instead of
/// overwriting each other.
fn duplicate_client_indices(inventory: &[(u8, SocketAddr, u8)]) -> Vec<Anomaly> {
    let mut by_index: BTreeMap<u8, std::collections::BTreeSet<IpAddr>> = BTreeMap::new();
    for &(client_index, address, _) in inventory {
        by_index
            .entry(client_index)
            .or_default()
            .insert(canonical_ip(address.ip()));
    }
    by_index
        .into_iter()
        .filter(|(_, hosts)| hosts.len() > 1)
        .map(|(client_index, hosts)| Anomaly::DuplicateClientIndex {
            client_index,
            hosts: hosts.into_iter().collect(),
        })
        .collect()
}

/// Compare a side with the resend it replaced. Same host and client index by
/// construction, so only the port and port type can differ.
fn anomalies(previous: &Side, current: &Side) -> Vec<Anomaly> {
    let mut found = Vec::new();
    // Check an earlier mapping for this same port type first, so an interleaved
    // probe on another port type does not hide a genuine rebinding.
    let prior_same_type = previous
        .mappings
        .get(&current.port_type)
        .map(|mapping| mapping.address.port())
        .or_else(|| (previous.port_type == current.port_type).then_some(previous.address.port()));
    if let Some(prev_port) = prior_same_type {
        if prev_port != current.address.port() {
            found.push(Anomaly::Rebound {
                port_type: current.port_type,
                previous: prev_port,
                current: current.address.port(),
            });
        }
    } else if previous.address.port() != current.address.port() {
        found.push(Anomaly::MappingVariesByPortType {
            previous: (previous.port_type, previous.address.port()),
            current: (current.port_type, current.address.port()),
        });
    }
    found
}

/// Which public mapping a CONNECT advertises for a peer whose sockets are
/// mapped separately.
///
/// The **lowest** port type the peer has announced, because the SDK's port
/// types do not ascend to the game port — they descend from it. `NN_PT_GP`,
/// the socket the game itself uses and the one a partner has to punch, is
/// type 0; the three negotiation probes are 1 to 3 (see
/// [`natneg::port_type`]). A peer that gave the SDK its game socket
/// announces it under type 0 and that mapping wins; one that did not
/// announce a game port falls back to its lowest negotiation probe, which is
/// the only socket it has.
///
/// This used to take the highest type, on the assumption that the game port
/// was the last of them. That is backwards, and it meant a peer whose NAT
/// maps its sockets separately — the case this whole service exists for —
/// was advertised at a negotiation mapping its partner could not use.
fn advertised_mapping(side: &Side) -> SocketAddr {
    side.mappings
        .first_key_value()
        .map_or(side.address, |(_, mapping)| mapping.address)
}

/// A peer's own address, if it announced one that can be connected to.
///
/// A placeholder — an unspecified address or a zero port — is reported by
/// `parse` as sent and refused here: it is not somewhere a partner can punch.
fn usable_local(side: &Side) -> Option<SocketAddrV4> {
    side.local_address
        .filter(|address| address.port() != 0 && crate::net::is_usable_ipv4(*address.ip()))
}

/// The address a CONNECT should name for `partner`, as `target` must reach it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ConnectAddress {
    /// The partner's public mapping: distinct networks, the usual case.
    Public(SocketAddr),
    /// The partner's own private address, because both peers reach this
    /// service from one public address and therefore share a NAT. The public
    /// address would ask each of them to punch their own router, which needs
    /// hairpinning; the private address is the one they can actually use.
    Private(SocketAddrV4),
}

/// Predict a peer's next public port when `NN_PT_NN1..=NN_PT_NN3` reached three
/// distinct server endpoints and exhibited a consistent incremental symmetric
/// NAT stride (`|delta| in 1..=4`), delegating to [`peer_nat_core::PredictPort`].
#[cfg(test)]
fn predict_symmetric_port(side: &Side, socket_addrs: &[SocketAddr]) -> Option<(SocketAddr, i32)> {
    predict_symmetric_port_detailed(side, socket_addrs, false)
        .map(|prediction| (prediction.address, prediction.delta))
}

fn predict_symmetric_port_detailed(
    side: &Side,
    socket_addrs: &[SocketAddr],
    known_global_game_port: bool,
) -> Option<peer_nat_core::EndpointPortPrediction> {
    use peer_nat_core::PredictPort;
    let m1 = side.mappings.get(&natneg::port_type::NEGOTIATION_1)?;
    let m2 = side.mappings.get(&natneg::port_type::NEGOTIATION_2)?;
    let m3 = side.mappings.get(&natneg::port_type::NEGOTIATION_3)?;
    let probes = [
        peer_nat_core::ProbeObservation {
            server: *socket_addrs.get(m1.socket)?,
            observed: m1.address,
        },
        peer_nat_core::ProbeObservation {
            server: *socket_addrs.get(m2.socket)?,
            observed: m2.address,
        },
        peer_nat_core::ProbeObservation {
            server: *socket_addrs.get(m3.socket)?,
            observed: m3.address,
        },
    ];
    let game_mapping = side
        .use_game_port
        .then(|| {
            side.mappings
                .get(&natneg::port_type::GAME)
                .map(|m| m.address)
        })
        .flatten();
    let local_port = usable_local(side).map(|local| local.port());
    probes.predict_port(game_mapping, local_port, known_global_game_port)
}

/// Choose between a partner's public mapping and its announced private
/// address, with the reason, which is logged rather than inferred.
#[cfg(test)]
fn connect_address(target: &Side, partner: &Side) -> (ConnectAddress, &'static str) {
    connect_address_with_sockets(target, partner, &[])
}

#[cfg(test)]
fn connect_address_with_sockets(
    target: &Side,
    partner: &Side,
    socket_addrs: &[SocketAddr],
) -> (ConnectAddress, &'static str) {
    let (chosen, reason, _) = connect_address_resolved(target, partner, socket_addrs, false, false);
    (chosen, reason)
}

fn connect_address_resolved(
    target: &Side,
    partner: &Side,
    socket_addrs: &[SocketAddr],
    known_global_game_port: bool,
    private_failed: bool,
) -> (
    ConnectAddress,
    &'static str,
    Option<peer_nat_core::EndpointPortPrediction>,
) {
    use peer_nat_core::{PeerConnectAddress, PeerConnectDecision, PeerConnectReason};

    let predicted = predict_symmetric_port_detailed(partner, socket_addrs, known_global_game_port);
    let decision = PeerConnectDecision::select(
        target.address.ip(),
        usable_local(target),
        advertised_mapping(partner),
        usable_local(partner),
        predicted,
        private_failed,
    );
    let chosen = match decision.address {
        PeerConnectAddress::Public(addr) => ConnectAddress::Public(addr),
        PeerConnectAddress::Private(addr) => ConnectAddress::Private(addr),
    };
    let reason = match (decision.reason, decision.is_predicted()) {
        (PeerConnectReason::DifferentPublicAddresses, false) => {
            "peers reach this service from different public addresses"
        }
        (PeerConnectReason::DifferentPublicAddresses, true) => {
            "peers reach this service from different public addresses; \
             predicted next port from incremental symmetric NAT mappings"
        }
        (PeerConnectReason::SameNatPrivate, _) => {
            "peers share a public address, so they are behind one NAT"
        }
        (PeerConnectReason::SamePublicNoUsableLocal, false) => {
            "peers share a public address but the partner announced no usable \
             local address, so this connect needs NAT hairpinning"
        }
        (PeerConnectReason::SamePublicNoUsableLocal, true) => {
            "peers share a public address without a usable local address; \
             predicted next port from incremental symmetric NAT mappings for hairpinning"
        }
        (PeerConnectReason::SamePublicIdenticalLocalEndpoints, false) => {
            "peers share a public address and announced identical local endpoints \
             (likely CGNAT collision); falling back to public mapping"
        }
        (PeerConnectReason::SamePublicIdenticalLocalEndpoints, true) => {
            "peers share a public address and announced identical local endpoints \
             (likely CGNAT collision); predicted next port from incremental \
             symmetric NAT mappings"
        }
        (PeerConnectReason::SamePublicIncompatiblePrivateRanges, false) => {
            "peers share a public address but announced incompatible private IPv4 \
             ranges (likely CGNAT); falling back to public mapping"
        }
        (PeerConnectReason::SamePublicIncompatiblePrivateRanges, true) => {
            "peers share a public address with incompatible private IPv4 ranges \
             (likely CGNAT); predicted next port from incremental symmetric NAT \
             mappings"
        }
        (PeerConnectReason::SamePublicRecentPrivateFailure, false) => {
            "peers share a public address but a recent private introduction failed \
             (likely CGNAT); falling back to public mapping"
        }
        (PeerConnectReason::SamePublicRecentPrivateFailure, true) => {
            "peers share a public address and a recent private introduction failed \
             (likely CGNAT); predicted next port from incremental symmetric NAT mappings"
        }
    };
    (chosen, reason, decision.prediction)
}

/// What distinguishes one side of a negotiation from the other.
///
/// The client index is the protocol's own answer and comes first. It is not
/// sufficient on its own: the index is supplied by the game, nothing
/// guarantees the two peers chose different values, and keying on it alone
/// means a second peer announcing the same index **displaces** the first, so
/// the pair can never complete. Pairing on cookie and index alone deadlocked
/// exactly that case.
///
/// The address cannot carry the distinction either: a peer sends one INIT per
/// port type, from more than one port, and resends on a timer, and two
/// consoles behind one NAT share a public address — the case this protocol
/// exists for.
///
/// So identity is the pair. Both peers keep their own entry whenever either
/// field differs, and only a genuine resend — same index, same host — updates
/// one in place. Two peers that share an index *and* an address are still
/// indistinguishable here; that is reported as an anomaly rather than
/// silently resolved, because nothing in an INIT can separate them.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct SideKey {
    client_index: u8,
    host: IpAddr,
}

impl SideKey {
    fn of(side: &Side) -> Self {
        Self {
            client_index: side.client_index,
            host: canonical_ip(side.address.ip()),
        }
    }
}

fn required_port_types(side: &Side) -> std::ops::RangeInclusive<u8> {
    let start = if side.use_game_port {
        natneg::port_type::GAME
    } else {
        natneg::port_type::NEGOTIATION_1
    };
    start..=natneg::port_type::NEGOTIATION_3
}

/// Whether a side has announced enough of its sockets to be introduced.
///
/// See [`Readiness`]; the port types are the SDK's `NN_PT_*`, and the
/// game-port requirement is conditional on the peer's own `usegameport`
/// exactly as the SDK's own completion condition is.
fn is_ready(side: &Side, readiness: Readiness) -> bool {
    match readiness {
        Readiness::OnFirstInit => true,
        Readiness::AllRegistrations | Readiness::AllRegistrationsOrGrace(_) => {
            required_port_types(side).all(|port_type| side.mappings.contains_key(&port_type))
        }
    }
}

/// Which registrations a side is still missing, for a log line.
fn missing_registrations(side: &Side) -> Vec<u8> {
    required_port_types(side)
        .filter(|port_type| !side.mappings.contains_key(port_type))
        .collect()
}

/// Where a CONNECT for this side is delivered, and which socket it must leave
/// from; see [`ControlEndpoint`] and [`Mapping`].
///
/// Distinct from `advertised_mapping`, which is the address the *partner* is
/// told to punch. Conflating the two is what made a CONNECT land on a game
/// socket a title may never pump.
///
/// Returns the socket with the address rather than letting the caller reach
/// for `Side::socket`: those two agree under [`ControlEndpoint::LatestInit`]
/// and need not agree under [`ControlEndpoint::NegotiationMapping`], and
/// every caller that took them separately paired them wrongly.
fn control_endpoint(side: &Side, endpoint: ControlEndpoint) -> Mapping {
    let latest = Mapping {
        socket: side.socket,
        address: side.address,
    };
    match endpoint {
        ControlEndpoint::LatestInit => latest,
        ControlEndpoint::NegotiationMapping => side
            .mappings
            .get(&natneg::port_type::NEGOTIATION_1)
            .copied()
            .unwrap_or(latest),
    }
}

/// One negotiation: the sides announcing a single cookie within one title.
struct Negotiation {
    sides: HashMap<SideKey, Side>,
    /// When this cookie was first seen, which is what [`Policy::partner_wait`]
    /// is measured from. Not refreshed by resends: the question it answers is
    /// how long the *negotiation* has been short of a partner.
    created: Instant,
    /// When a second pairable active side first arrived, which is what
    /// [`Readiness::AllRegistrationsOrGrace`] measures its grace period from.
    paired_at: Option<Instant>,
    /// Set once a lone side has been told no partner arrived. Nothing more is
    /// sent for this cookie and a late peer cannot revive it, because the
    /// peer that was told has already reported the failure to its title.
    abandoned: bool,
    /// Set once any side has been armed with a CONNECT, so clearing a side's
    /// active `Connect` on `NN_REPORT` cannot cause a remaining side to be
    /// misclassified as having never had a partner.
    introduced: bool,
    /// Set once [`Pending::grace_ready_pairs`] has claimed this negotiation for
    /// degraded grace introduction so subsequent ticks do not claim it again.
    grace_claimed: bool,
}

impl Negotiation {
    /// The sides still within [`PENDING_TTL`] and not completed as of `now`.
    fn active_sides(&self, now: Instant) -> impl Iterator<Item = &Side> {
        self.sides.values().filter(move |held| held.is_active(now))
    }

    fn has_active_side(&self, now: Instant) -> bool {
        self.active_sides(now).next().is_some()
    }

    /// This side's own entry, if it has one that has not expired.
    fn live_side(&self, key: &SideKey, now: Instant) -> Option<&Side> {
        self.sides.get(key).filter(|held| held.is_live(now))
    }

    fn active_side(&self, key: &SideKey, now: Instant) -> Option<&Side> {
        self.sides.get(key).filter(|held| held.is_active(now))
    }

    fn check_init(&self, side: &Side, pinned: bool) -> Result<(), InitRefusal> {
        let now = side.seen;
        if self.abandoned {
            return Err(InitRefusal::Abandoned);
        }
        let held = self.active_side(&SideKey::of(side), now);
        // Identity first: a version change is a different client
        // whatever the rebinding policy, and saying so is better than
        // reporting it as one of the pinning refusals below.
        if let Some(held) = held
            && held.version != side.version
        {
            return Err(InitRefusal::VersionChanged {
                held: held.version,
                announced: side.version,
            });
        }
        if !pinned {
            return Ok(());
        }
        // Each index belongs to one host for the whole exchange.
        // Scanned across every live active side rather than looked up:
        // another host claiming this index keys to an entry of its
        // own, which is precisely what makes it an impostor rather
        // than a resend.
        if let Some(owner) = self.active_sides(now).find(|owner| {
            owner.client_index == side.client_index
                && canonical_ip(owner.address.ip()) != canonical_ip(side.address.ip())
        }) {
            return Err(InitRefusal::ClientHostPinned {
                client_index: side.client_index,
                held: owner.address.ip(),
                announced: side.address.ip(),
            });
        }
        let Some(held) = held else {
            return Ok(());
        };
        if held.use_game_port != side.use_game_port {
            return Err(InitRefusal::GamePortChanged {
                held: held.use_game_port,
                announced: side.use_game_port,
            });
        }
        if let Some(previous) = held.mappings.get(&side.port_type)
            && canonical_addr(previous.address) != canonical_addr(side.address)
        {
            return Err(InitRefusal::SourcePinned {
                port_type: side.port_type,
                held: previous.address,
                announced: side.address,
            });
        }
        Ok(())
    }
}

/// A v4 peer parked in `NN_PREINIT` waiting for its partner before both enter
/// the `INIT` phase simultaneously.
#[derive(Clone, Debug)]
struct PreinitWaiter {
    socket: usize,
    address: SocketAddr,
    datagram: [u8; natneg::PREINIT_LEN],
    seen: Instant,
    version: Version,
    client_index: u8,
}

struct PreinitEntry {
    waiters: HashMap<SideKey, PreinitWaiter>,
    released_at: Option<Instant>,
}

enum PreinitAction {
    SuppressDuplicate,
    SendWaiting,
    Release(Vec<PreinitWaiter>),
}

/// A pair held under [`Readiness::AllRegistrationsOrGrace`] whose grace window
/// has elapsed without every secondary registration arriving.
#[derive(Clone, Debug)]
struct GraceReadyPair {
    title: String,
    generation_id: Option<crate::lifecycle::ScopeId>,
    cookie: u32,
    one: Side,
    two: Side,
    waited: Duration,
}

/// Negotiations waiting for their second peer, keyed by cookie and then by
/// [`SideKey`].
struct Pending {
    negotiations: HashMap<(String, u32), Negotiation>,
    policy: Policy,
    generations: HashMap<String, crate::lifecycle::OperationLease>,
    /// Synchronized v4 `NN_PREINIT` waiters keyed by cookie (preinit packets
    /// carry no title name).
    preinit_waiters: HashMap<u32, PreinitEntry>,
    /// Same-public-IP private-address pairs whose recent introduction failed
    /// via `NN_REPORT { success: false }` (for example two CGNAT households
    /// sharing an RFC1918 subnet), steering retries to public hairpinning.
    failed_private_pairs: peer_nat_core::FailedPrivateHistory,
    /// `(public_ip, game_port)` mappings observed on a global-sequential
    /// symmetric NAT, so subsequent negotiations reusing a persistent
    /// `gameSock` predict `p3 + delta` instead of stale `p0 + delta`.
    global_sym_game_ports: peer_nat_core::GlobalPortHistory,
}

impl Default for Pending {
    fn default() -> Self {
        Self::new(Policy::default())
    }
}

/// A CONNECT this service owes a peer another copy of, claimed from the
/// registry by the service's retry pass.
#[derive(Clone, Debug)]
struct DueConnect {
    title: String,
    generation_id: Option<crate::lifecycle::ScopeId>,
    cookie: u32,
    client_index: u8,
    socket: usize,
    version: Version,
    target: SocketAddr,
    partner: SocketAddrV4,
    attempt: u32,
    /// The last attempt this service will make, so a capture records that
    /// delivery was given up on rather than merely going quiet.
    final_attempt: bool,
}

impl DueConnect {
    fn delivery(&self) -> Delivery {
        Delivery {
            socket: self.socket,
            target: self.target,
            cookie: self.cookie,
            version: self.version,
            partner: self.partner,
            attempt: self.attempt,
            final_attempt: self.final_attempt,
        }
    }
}

/// A side being told that no partner announced its cookie.
///
/// Sent once. The client answers a CONNECT only when `finished` is
/// `FINISHED_NOERROR`, so there is no acknowledgement to retry towards; see
/// [`natneg::Outcome`].
#[derive(Clone, Debug)]
struct FailedConnect {
    title: String,
    generation_id: Option<crate::lifecycle::ScopeId>,
    cookie: u32,
    client_index: u8,
    socket: usize,
    version: Version,
    target: SocketAddr,
    waited: Duration,
}

/// What a CONNECT_ACK settled.
#[derive(Clone, Debug)]
struct Acked {
    title: String,
    client_index: u8,
    attempts: u32,
    partner: SocketAddrV4,
    /// An acknowledgement for a CONNECT already acknowledged: the peer
    /// duplicated it, which is harmless and worth seeing.
    repeated: bool,
}

impl Pending {
    fn new(policy: Policy) -> Self {
        Self {
            negotiations: HashMap::new(),
            policy,
            generations: HashMap::new(),
            preinit_waiters: HashMap::new(),
            failed_private_pairs: peer_nat_core::FailedPrivateHistory::new(),
            global_sym_game_ports: peer_nat_core::GlobalPortHistory::new(),
        }
    }

    fn record_global_game_port(&mut self, ip: IpAddr, port: u16, now: Instant) {
        self.global_sym_game_ports.record((ip, port), now);
    }

    fn is_known_global_game_port(&self, ip: IpAddr, port: u16, now: Instant) -> bool {
        self.global_sym_game_ports.has_recent((ip, port), now)
    }

    fn record_failed_private_pair(&mut self, key: peer_nat_core::PrivatePairKey, now: Instant) {
        self.failed_private_pairs.record(key, now);
    }

    fn has_recent_failed_private_pair(
        &self,
        key: &peer_nat_core::PrivatePairKey,
        now: Instant,
    ) -> bool {
        self.failed_private_pairs.has_recent(*key, now)
    }

    fn clear_failed_private_pair(&mut self, key: &peer_nat_core::PrivatePairKey) {
        self.failed_private_pairs.clear(*key);
    }

    fn sweep_preinit(&mut self, now: Instant) {
        self.preinit_waiters.retain(|_, entry| {
            entry
                .waiters
                .retain(|_, w| now.saturating_duration_since(w.seen) <= PREINIT_WAIT_TTL);
            if entry
                .released_at
                .is_some_and(|at| now.saturating_duration_since(at) > PREINIT_RELEASE_GRACE)
            {
                entry.released_at = None;
            }
            !entry.waiters.is_empty() || entry.released_at.is_some()
        });
    }

    fn has_active_partner_in_init(
        &self,
        cookie: u32,
        this_key: SideKey,
        version: Version,
        now: Instant,
    ) -> bool {
        self.negotiations.iter().any(|((_, held), negotiation)| {
            *held == cookie
                && !negotiation.abandoned
                && negotiation.sides.iter().any(|(key, side)| {
                    *key != this_key
                        && side.is_active(now)
                        && (side.version == version || self.policy.pair_across_versions)
                })
        })
    }

    fn record_preinit(
        &mut self,
        socket: usize,
        peer: SocketAddr,
        datagram: &[u8],
        preinit: &natneg::Preinit,
        now: Instant,
    ) -> PreinitAction {
        if self.has_live_side(preinit.cookie, preinit.client_index, peer, now) {
            return PreinitAction::SuppressDuplicate;
        }
        let Ok(raw): Result<[u8; natneg::PREINIT_LEN], _> =
            datagram[..natneg::PREINIT_LEN].try_into()
        else {
            return PreinitAction::SuppressDuplicate;
        };
        let this_key = SideKey {
            client_index: preinit.client_index,
            host: canonical_ip(peer.ip()),
        };
        let this_waiter = PreinitWaiter {
            socket,
            address: peer,
            datagram: raw,
            seen: now,
            version: preinit.version,
            client_index: preinit.client_index,
        };
        if self.has_active_partner_in_init(preinit.cookie, this_key, preinit.version, now) {
            if let Some(entry) = self.preinit_waiters.get_mut(&preinit.cookie) {
                entry.waiters.remove(&this_key);
                entry.released_at = Some(now);
            }
            return PreinitAction::Release(vec![this_waiter]);
        }
        let limit = self
            .policy
            .max_negotiations
            .unwrap_or(MAX_PREINIT_COOKIES_DEFAULT);
        if !self.preinit_waiters.contains_key(&preinit.cookie)
            && self.preinit_waiters.len() >= limit
        {
            self.sweep_preinit(now);
            if self.preinit_waiters.len() >= limit {
                // Fail open rather than silently parking or dropping a valid v4 peer.
                return PreinitAction::Release(vec![this_waiter]);
            }
        }
        let pair_across_versions = self.policy.pair_across_versions;
        let entry = self
            .preinit_waiters
            .entry(preinit.cookie)
            .or_insert_with(|| PreinitEntry {
                waiters: HashMap::new(),
                released_at: None,
            });
        entry
            .waiters
            .retain(|_, w| now.saturating_duration_since(w.seen) <= PREINIT_WAIT_TTL);
        if entry
            .released_at
            .is_some_and(|at| now.saturating_duration_since(at) > PREINIT_RELEASE_GRACE)
        {
            entry.released_at = None;
        }
        if entry.released_at.is_some() {
            return PreinitAction::Release(vec![this_waiter]);
        }
        entry.waiters.insert(this_key, this_waiter);
        let has_partner = entry.waiters.iter().any(|(key, waiter)| {
            *key != this_key && (waiter.version == preinit.version || pair_across_versions)
        });
        if has_partner {
            let mut released: Vec<PreinitWaiter> = entry
                .waiters
                .extract_if(|key, waiter| {
                    *key == this_key || waiter.version == preinit.version || pair_across_versions
                })
                .map(|(_, waiter)| waiter)
                .collect();
            released.sort_by_key(|w| (w.seen, w.client_index, w.address));
            entry.released_at = Some(now);
            PreinitAction::Release(released)
        } else {
            PreinitAction::SendWaiting
        }
    }

    /// Release any parked v4 `NN_PREINIT` waiter for `cookie` when a partner
    /// enters the `INIT` phase directly (for instance a mixed-version v3 peer
    /// or a peer whose partner's `PREINIT` arrived on another path).
    fn release_preinit_for_init(
        &mut self,
        cookie: u32,
        side: &Side,
        now: Instant,
    ) -> Vec<PreinitWaiter> {
        if !self.policy.sync_preinit {
            return Vec::new();
        }
        let Some(entry) = self.preinit_waiters.get_mut(&cookie) else {
            return Vec::new();
        };
        entry
            .waiters
            .retain(|_, w| now.saturating_duration_since(w.seen) <= PREINIT_WAIT_TTL);
        let this_key = SideKey::of(side);
        let pair_across_versions = self.policy.pair_across_versions;
        let mut released: Vec<PreinitWaiter> = entry
            .waiters
            .extract_if(|key, waiter| {
                *key != this_key && (waiter.version == side.version || pair_across_versions)
            })
            .map(|(_, waiter)| waiter)
            .collect();
        if !released.is_empty() {
            released.sort_by_key(|w| (w.seen, w.client_index, w.address));
            entry.released_at = Some(now);
        }
        released
    }

    fn is_generation_active(
        &self,
        title: &str,
        generation_id: Option<crate::lifecycle::ScopeId>,
    ) -> bool {
        self.generations
            .get(&title.to_ascii_lowercase())
            .is_some_and(|lease| generation_id == Some(lease.id()) && lease.handle().is_active())
    }

    fn is_operation_active(&self, title: &str, op: &crate::lifecycle::OperationLease) -> bool {
        self.is_generation_active(title, Some(op.id())) && op.handle().is_active()
    }

    // Purge negotiations before dropping the extracted generation leases so
    // ShutdownWaiter never observes completion while revoked cookies remain.
    fn purge_generations(
        &mut self,
        mut keep: impl FnMut(&str, &crate::lifecycle::OperationLease) -> bool,
    ) {
        let dead: Vec<_> = self
            .generations
            .extract_if(|title, lease| !keep(title, lease))
            .collect();
        if !dead.is_empty() {
            self.negotiations.retain(|(name, _), _| {
                !dead
                    .iter()
                    .any(|(title, _)| name.eq_ignore_ascii_case(title))
            });
        }
    }

    fn purge_revoked(&mut self) {
        self.purge_generations(|_, lease| lease.handle().is_active());
    }

    fn reconcile_scopes(&mut self, routes: &[ScopedRoute]) -> Vec<String> {
        self.purge_generations(|title, lease| {
            lease.handle().is_active()
                && routes.iter().any(|route| {
                    route.title.eq_ignore_ascii_case(title) && route.scope.id() == lease.id()
                })
        });
        let mut names = Vec::new();
        for route in routes {
            if !route.scope.is_active() {
                continue;
            }
            let title = route.title.to_ascii_lowercase();
            if let std::collections::hash_map::Entry::Vacant(entry) = self.generations.entry(title)
            {
                let Ok(lease) = route.scope.admit() else {
                    continue;
                };
                entry.insert(lease);
            }
            names.push(route.title.clone());
        }
        names
    }

    /// Record a peer and return the counterpart to introduce it to, if the
    /// other side is already here.
    #[cfg(test)]
    fn record(&mut self, cookie: u32, side: Side) -> Option<Side> {
        self.record_scoped("", cookie, side).partner
    }

    /// Record a peer, or say why this INIT is not one to act on.
    ///
    /// Every check runs **before** the INIT is acknowledged, which is what
    /// makes a refusal meaningful: an acknowledgement ends the peer's retry
    /// loop, so acknowledging an INIT this service then discards would leave
    /// the peer waiting on a negotiation that does not exist.
    fn accept_init(
        &mut self,
        title: &str,
        cookie: u32,
        side: &Side,
    ) -> Result<Recorded, InitRefusal> {
        let pinned = self.policy.rebinding == Rebinding::Pin;
        // Judged on the packet alone, so it needs no entry to compare against.
        if pinned
            && (!matches!(side.client_index, 0 | 1)
                || side.port_type > natneg::port_type::NEGOTIATION_3)
        {
            return Err(InitRefusal::InvalidPinnedFields);
        }
        // Expiry is measured from this INIT's own arrival, exactly as
        // `record_scoped` measures it, so admission and recording cannot
        // disagree about which sides are still here. Completed sides from a
        // finished round do not block a fresh round on the same cookie.
        let now = side.seen;
        let negotiation_key = (title.to_ascii_lowercase(), cookie);
        if let Some(negotiation) = self
            .negotiations
            .get(&negotiation_key)
            .filter(|negotiation| negotiation.has_active_side(now))
        {
            negotiation.check_init(side, pinned)?;
        } else if !self.negotiations.contains_key(&negotiation_key)
            && let Some(limit) = self.policy.max_negotiations
            && self.negotiations.len() >= limit
        {
            // Sweep expired cookies before refusing a fresh negotiation so
            // stale entries waiting for the periodic tick do not consume slots.
            self.sweep(now);
            if self.negotiations.len() >= limit {
                return Err(InitRefusal::Capacity {
                    held: self.negotiations.len(),
                    limit,
                });
            }
        }
        Ok(self.record_keyed(negotiation_key, side.clone()))
    }

    #[cfg(test)]
    fn record_scoped(&mut self, title: &str, cookie: u32, side: Side) -> Recorded {
        self.record_keyed((title.to_ascii_lowercase(), cookie), side)
    }

    fn record_keyed(&mut self, negotiation_key: (String, u32), mut side: Side) -> Recorded {
        side.completed = false;
        let created = side.seen;
        let negotiation = self
            .negotiations
            .entry(negotiation_key)
            .or_insert_with(|| Negotiation {
                sides: HashMap::new(),
                created,
                paired_at: None,
                abandoned: false,
                introduced: false,
                grace_claimed: false,
            });
        // Sweeps reclaim idle cookies, but a new INIT must not pair with a
        // peer that expired since the last sweep, nor inherit an expired or
        // fully-completed negotiation's `created` / `abandoned` / `introduced`
        // state.
        negotiation.sides.retain(|_, held| held.is_live(side.seen));
        if negotiation.sides.values().all(|held| held.completed) {
            negotiation.sides.clear();
            negotiation.created = created;
            negotiation.paired_at = None;
            negotiation.abandoned = false;
            negotiation.introduced = false;
            negotiation.grace_claimed = false;
        }
        let sides = &mut negotiation.sides;
        let key = SideKey::of(&side);
        // The latest address wins for a given side: a peer announces several
        // ports and the most recent is the one it is listening on now. A side
        // that already reported completion starts a fresh negotiation cleanly
        // rather than inheriting stale mappings or a closed socket's history.
        let replaced = sides.remove(&key).filter(|previous| !previous.completed);
        // Carry the history forward, so a log line can report how long this
        // side has been announcing and how many INITs it took, and so the
        // mappings this peer announced for its other port types survive.
        if let Some(previous) = &replaced {
            // A peer sends one INIT per port type and they can arrive in any
            // order, so a later one carrying a placeholder must not erase a
            // private address an earlier one announced: `connect_address`
            // reads it to hand a same-NAT pair each other's LAN address, and
            // losing it downgrades them to a public address that needs
            // hairpinning. Kept as announced when neither INIT had a usable
            // one, so the log line still reports what the peer actually sent.
            if usable_local(&side).is_none() {
                side.local_address = usable_local(previous).or(side.local_address);
            }
            side.first_seen = previous.first_seen;
            side.inits = previous.inits.saturating_add(1);
            for (port_type, mapping) in &previous.mappings {
                side.mappings.entry(*port_type).or_insert(*mapping);
            }
            // A resend is the same side, so whatever CONNECT it has already
            // been sent is still the one in flight: losing this would resend
            // an introduction the peer has acknowledged.
            side.connect = previous.connect.clone();
        }
        // The INIT just received is the current mapping for its own port
        // type, overriding anything carried forward for it. The socket it
        // arrived on travels with it, because that is the only socket a reply
        // to this address may leave from.
        side.mappings.insert(
            side.port_type,
            Mapping {
                socket: side.socket,
                address: side.address,
            },
        );
        let current = side.clone();
        sides.insert(key, side);
        // The most recently heard-from other active side, not an arbitrary one:
        // with three or more entries a HashMap walk would pair a different
        // peer on each INIT. Freshness is the tie-break that matters —
        // entries live for PENDING_TTL, far longer than a peer takes to
        // vanish, so the side that has been in the registry longest is the
        // one most likely to be gone. Pairing on first sighting handed a live
        // peer the oldest entry for exactly that reason. Equal timestamps
        // fall back to index then host, so the choice stays deterministic.
        let mut candidates: Vec<(&SideKey, &Side)> = sides
            .iter()
            .filter(|(held, side)| **held != key && !side.completed)
            .collect();
        candidates.sort_by_key(|(held, side)| {
            (std::cmp::Reverse(side.seen), held.client_index, held.host)
        });
        // A side in another version is not a partner unless the deployment
        // said so, but it is reported either way: to the two peers this is
        // indistinguishable from nobody having arrived.
        let mut version_mismatch = None;
        let partner = candidates
            .iter()
            .find(|(_, held)| {
                if held.version == current.version || self.policy.pair_across_versions {
                    true
                } else {
                    version_mismatch.get_or_insert((held.client_index, held.version));
                    false
                }
            })
            .map(|(_, held)| (*held).clone());
        if partner.is_some() {
            negotiation.paired_at.get_or_insert(current.seen);
        }
        let mut inventory: Vec<(u8, SocketAddr, u8)> = sides
            .iter()
            .filter(|(_, side)| !side.completed)
            .map(|(key, side)| (key.client_index, side.address, side.port_type))
            .collect();
        inventory.sort_by_key(|(index, address, _)| (*index, *address));
        Recorded {
            current,
            partner,
            replaced,
            inventory,
            version_mismatch,
        }
    }

    /// Record that a CONNECT naming `partner` is being sent to `key` now, and
    /// say whether it should go out at all.
    ///
    /// `true` means send it; `false` means an identical introduction is
    /// already being delivered, so sending again would only duplicate what
    /// the retry pass already owns. A CONNECT naming a *different* address
    /// restarts delivery while this side has not acknowledged one: the
    /// partner rebound, and the address this side was given is now wrong.
    ///
    /// Delivery whose attempts are **exhausted** is re-armed as well, even
    /// for the same address. Once [`CONNECT_ATTEMPTS`] copies have gone out
    /// unacknowledged the retry pass owns nothing, so suppressing the send
    /// would leave that side holding a CONNECT nobody will ever send again
    /// and no way to be given another. The peer this strands is the one the
    /// paragraph below is about: a peer that restarted its negotiation on
    /// this cookie names the *same* partner as before whenever that partner
    /// is a stable game host, which is the ordinary case, so the address test
    /// alone never re-arms it.
    ///
    /// A side that has already **acknowledged** a CONNECT is re-armed anyway
    /// when the address differs, and deliberately so. A peer which acted on
    /// the first one is past `ns_connectping` and will acknowledge the new
    /// introduction without adopting its address, so those sends are wasted —
    /// but the server cannot distinguish that peer from one that has
    /// restarted its negotiation on the same cookie, which does need a fresh
    /// CONNECT and has no other way to get one. Wasting packets on a peer
    /// that ignores them is the better of the two errors; suppressing the
    /// send strands the peer that restarted.
    ///
    /// Neither re-arming rule becomes a send loop: both reset the attempt
    /// count, so the next INIT finds delivery running again and is
    /// suppressed. One side therefore costs at most [`CONNECT_ATTEMPTS`]
    /// copies per [`CONNECT_RETRY`] × [`CONNECT_ATTEMPTS`] however fast its
    /// INITs arrive.
    ///
    /// A side this registry does not hold is still sent its CONNECT. The only
    /// caller that can present one is a direct introduction, and declining to
    /// deliver because there is no entry to record retries against would drop
    /// the packet rather than degrade to sending it once.
    #[cfg(test)]
    fn arm_connect(
        &mut self,
        title: &str,
        cookie: u32,
        key: SideKey,
        partner: SocketAddrV4,
        now: Instant,
    ) -> bool {
        self.arm_connect_impl(title, cookie, key, partner, None, now, false)
    }

    /// Scoped variant of [`Self::arm_connect`]: if the negotiation or side was
    /// purged (e.g. due to scope revocation), declines to send a CONNECT.
    #[cfg(test)]
    fn arm_connect_existing(
        &mut self,
        title: &str,
        cookie: u32,
        key: SideKey,
        partner: SocketAddrV4,
        now: Instant,
    ) -> bool {
        self.arm_connect_impl(title, cookie, key, partner, None, now, true)
    }

    #[allow(clippy::too_many_arguments)]
    fn arm_connect_impl(
        &mut self,
        title: &str,
        cookie: u32,
        key: SideKey,
        partner: SocketAddrV4,
        private_pair: Option<peer_nat_core::PrivatePairKey>,
        now: Instant,
        require_present: bool,
    ) -> bool {
        let Some(negotiation) = self
            .negotiations
            .get_mut(&(title.to_ascii_lowercase(), cookie))
        else {
            return !require_present;
        };
        let Some(side) = negotiation.sides.get_mut(&key) else {
            return !require_present;
        };
        if let Some(connect) = &side.connect {
            // Delivery this service has given up on is not delivery. The
            // retry pass stops at CONNECT_ATTEMPTS, so past that it owns
            // nothing and there is nothing left for a suppressed send to
            // duplicate.
            //
            // Not `abandoned`: that word is taken, by a *cookie* closed after
            // `Policy::partner_wait` ran out (`Negotiation::abandoned`,
            // `InitRefusal::Abandoned`). This is one side's CONNECT delivery
            // running out of attempts, which says nothing about the cookie.
            let exhausted = !connect.acknowledged && connect.attempts >= CONNECT_ATTEMPTS;
            if connect.partner == partner && !exhausted {
                return false;
            }
        }
        side.connect = Some(Connect {
            partner,
            private_pair,
            attempts: 1,
            last_sent: now,
            acknowledged: false,
        });
        negotiation.introduced = true;
        true
    }

    /// Pairs held under [`Readiness::AllRegistrationsOrGrace`] whose grace
    /// window has elapsed without full readiness, claimed once each.
    fn grace_ready_pairs(&mut self, now: Instant) -> Vec<GraceReadyPair> {
        let Readiness::AllRegistrationsOrGrace(grace) = self.policy.readiness else {
            return Vec::new();
        };
        let pair_across_versions = self.policy.pair_across_versions;
        let mut ready = Vec::new();
        for ((title, cookie), negotiation) in self.negotiations.iter_mut() {
            if negotiation.abandoned || negotiation.introduced || negotiation.grace_claimed {
                continue;
            }
            let Some(paired_at) = negotiation.paired_at else {
                continue;
            };
            if now.saturating_duration_since(paired_at) < grace {
                continue;
            }
            let mut active: Vec<(&SideKey, &Side)> = negotiation
                .sides
                .iter()
                .filter(|(_, side)| side.is_active(now) && !side.mappings.is_empty())
                .collect();
            if active.len() < 2 {
                continue;
            }
            active.sort_by_key(|(key, side)| {
                (std::cmp::Reverse(side.seen), key.client_index, key.host)
            });
            let mut pair = None;
            'find: for (i, (_, a)) in active.iter().enumerate() {
                for (_, b) in &active[i + 1..] {
                    if a.version == b.version || pair_across_versions {
                        pair = Some(((*a).clone(), (*b).clone()));
                        break 'find;
                    }
                }
            }
            let Some((one, two)) = pair else {
                continue;
            };
            negotiation.grace_claimed = true;
            let generation_id = self.generations.get(title).map(|lease| lease.id());
            ready.push(GraceReadyPair {
                title: title.clone(),
                generation_id,
                cookie: *cookie,
                one,
                two,
                waited: now.saturating_duration_since(paired_at),
            });
        }
        ready
    }

    /// Every CONNECT whose resend is due, counted as sent.
    ///
    /// Claim each attempt when reading it so successive passes cannot
    /// duplicate a due CONNECT.
    fn due_connects(&mut self, now: Instant) -> Vec<DueConnect> {
        let endpoint = self.policy.control_endpoint;
        let mut due = Vec::new();
        for ((title, cookie), negotiation) in self.negotiations.iter_mut() {
            if negotiation.abandoned {
                continue;
            }
            let generation_id = self.generations.get(title).map(|lease| lease.id());
            for (key, side) in negotiation.sides.iter_mut() {
                if !side.is_active(now) {
                    continue;
                }
                // Address and socket together: see `control_endpoint`.
                let Mapping {
                    socket,
                    address: target,
                } = control_endpoint(side, endpoint);
                let version = side.version;
                let Some(connect) = &mut side.connect else {
                    continue;
                };
                if connect.acknowledged
                    || connect.attempts >= CONNECT_ATTEMPTS
                    || now.duration_since(connect.last_sent) < CONNECT_RETRY
                {
                    continue;
                }
                connect.attempts += 1;
                connect.last_sent = now;
                due.push(DueConnect {
                    title: title.clone(),
                    generation_id,
                    cookie: *cookie,
                    client_index: key.client_index,
                    socket,
                    version,
                    target,
                    partner: connect.partner,
                    attempt: connect.attempts,
                    final_attempt: connect.attempts >= CONNECT_ATTEMPTS,
                });
            }
        }
        due
    }

    /// Every lone side whose partner wait has run out, claimed once.
    ///
    /// Only a negotiation still short of a second side fails this way. A pair
    /// that is present but not yet [`is_ready`] is left to the peers' own
    /// timers: this service has no evidence that the missing registration is
    /// never coming, and a failure CONNECT cannot be taken back.
    ///
    /// Nor does a negotiation that was *already* introduced and has since lost
    /// a side to expiry. Its remaining peer holds a CONNECT and may be
    /// punching right now; telling it there was never a partner would end a
    /// negotiation that is working. An armed CONNECT on any side is what marks
    /// that, and it outlives the side that was paired with.
    fn expired_partners(&mut self, now: Instant) -> Vec<FailedConnect> {
        let Some(wait) = self.policy.partner_wait else {
            return Vec::new();
        };
        let endpoint = self.policy.control_endpoint;
        let mut failed = Vec::new();
        for ((title, cookie), negotiation) in self.negotiations.iter_mut() {
            if negotiation.abandoned
                || negotiation.introduced
                || now.duration_since(negotiation.created) < wait
                || negotiation
                    .sides
                    .values()
                    .any(|side| side.connect.is_some())
            {
                continue;
            }
            let live: Vec<(&SideKey, &Side)> = negotiation
                .sides
                .iter()
                .filter(|(_, side)| side.is_active(now))
                .collect();
            if live.is_empty() {
                continue;
            }
            let has_pairable_pair = live.len() >= 2
                && (self.policy.pair_across_versions
                    || live.iter().enumerate().any(|(i, (_, a))| {
                        live[i + 1..].iter().any(|(_, b)| a.version == b.version)
                    }));
            if has_pairable_pair {
                continue;
            }
            let generation_id = self.generations.get(title).map(|lease| lease.id());
            negotiation.abandoned = true;
            for (key, side) in live {
                let reply_to = control_endpoint(side, endpoint);
                failed.push(FailedConnect {
                    title: title.clone(),
                    generation_id,
                    cookie: *cookie,
                    client_index: key.client_index,
                    socket: reply_to.socket,
                    version: side.version,
                    target: reply_to.address,
                    waited: now.duration_since(negotiation.created),
                });
            }
        }
        failed
    }

    /// Whether a live, non-completed side matching `(cookie, client_index, host)`
    /// is currently in the INIT/CONNECT phase.
    ///
    /// Used to suppress duplicate `NN_PREINIT_ACK(READY)` replies: in the v4
    /// SDK's `ProcessPreinitAckPacket` (`natneg.c:968-986`), receiving a second
    /// `PREINIT_ACK(READY)` after the client has left `ns_preinitack` resets
    /// `neg->state` back to `ns_initsent` with every `initAckRecv[]` already
    /// set, causing the client to stop sending packets and fail with
    /// `nr_inittimeout`.
    ///
    /// Sides retired by `NN_REPORT` (`completed == true`) return `false` so a
    /// v4 peer restarting on the same cookie receives `PREINIT_ACK(READY)`
    /// immediately.
    fn has_live_side(&self, cookie: u32, client_index: u8, from: SocketAddr, now: Instant) -> bool {
        let canonical_from = canonical_addr(from);
        let key = SideKey {
            client_index,
            host: canonical_from.ip(),
        };
        self.negotiations.iter().any(|((_, held), negotiation)| {
            *held == cookie
                && !negotiation.abandoned
                && negotiation
                    .active_side(&key, now)
                    .is_some_and(|side| side.has_addr(canonical_from))
        })
    }

    /// Clear a side's active CONNECT state and mark it completed when its
    /// `NN_REPORT` arrives.
    ///
    /// `NN_REPORT` is sent only once the client's negotiation has finished
    /// (`nr_success` or `nr_pingtimeout`). Clearing `side.connect` and setting
    /// `side.completed = true` stops any remaining CONNECT retries (if
    /// `CONNECT_ACK` was lost), unblocks v4 `NN_PREINIT` on the same cookie,
    /// prevents stale mappings/pins from leaking into a restart, and avoids
    /// pairing a fresh restart with a finished partner.
    /// `Negotiation::introduced` stays `true` so a remaining partner is never
    /// misclassified as a lone side by `expired_partners`.
    #[cfg(test)]
    fn complete_side(
        &mut self,
        cookie: u32,
        client_index: u8,
        from: SocketAddr,
        now: Instant,
    ) -> bool {
        self.complete_side_with_result(cookie, client_index, from, None, true, now)
    }

    #[cfg(test)]
    fn complete_side_with_title(
        &mut self,
        cookie: u32,
        client_index: u8,
        from: SocketAddr,
        game_name: Option<&str>,
        now: Instant,
    ) -> bool {
        self.complete_side_with_result(cookie, client_index, from, game_name, true, now)
    }

    fn complete_side_with_result(
        &mut self,
        cookie: u32,
        client_index: u8,
        from: SocketAddr,
        game_name: Option<&str>,
        success: bool,
        now: Instant,
    ) -> bool {
        let canonical_from = canonical_addr(from);
        let key = SideKey {
            client_index,
            host: canonical_from.ip(),
        };
        let resolve = |filter_title: Option<&str>, allow_host_fallback: bool| -> Option<String> {
            let pick_unique = |matches: Vec<(&str, bool)>| -> Option<String> {
                if matches.len() == 1 {
                    return Some(matches[0].0.to_owned());
                }
                match crate::unique_match(
                    matches
                        .into_iter()
                        .filter(|(_, unfinished)| *unfinished)
                        .map(|(title, _)| title),
                ) {
                    crate::UniqueMatch::One(title) => Some(title.to_owned()),
                    crate::UniqueMatch::None | crate::UniqueMatch::Ambiguous => None,
                }
            };
            let collect = |require_exact_addr: bool| -> Vec<(&str, bool)> {
                self.negotiations
                    .iter()
                    .filter_map(|((title, held), negotiation)| {
                        let title_ok = filter_title.is_none_or(|name| {
                            title.is_empty() || title.eq_ignore_ascii_case(name)
                        });
                        (*held == cookie && title_ok)
                            .then(|| negotiation.live_side(&key, now))
                            .flatten()
                            .filter(|side| !require_exact_addr || side.has_addr(canonical_from))
                            .map(|side| (title.as_str(), !side.completed || side.connect.is_some()))
                    })
                    .collect()
            };
            let exact_matches = collect(true);
            if !exact_matches.is_empty() {
                return pick_unique(exact_matches);
            }
            if !allow_host_fallback {
                return None;
            }
            // If the peer's NAT rebound its source port before `NN_REPORT`
            // arrived, fall back to matching `(cookie, client_index, host)`
            // when unambiguous across active titles.
            pick_unique(collect(false))
        };
        // Prefer the report's game_name to disambiguate multi-title collisions.
        // If `game_name` did not match any active title (for instance, when
        // `__GSIACGamename` left unrelated ASCII bytes in `ReportPacket.gamename`),
        // fall back ONLY to an exact `(ip, port)` socket match so an explicit
        // foreign title behind a shared NAT can never kill another title's session.
        let Some(title) =
            resolve(game_name, true).or_else(|| game_name.and_then(|_| resolve(None, false)))
        else {
            return false;
        };
        let negotiation_key = (title, cookie);
        let Some(negotiation) = self.negotiations.get_mut(&negotiation_key) else {
            return false;
        };
        let Some(side) = negotiation.sides.get_mut(&key).filter(|s| s.is_live(now)) else {
            return false;
        };
        let private_pair = side
            .connect
            .as_ref()
            .and_then(|connect| connect.private_pair);
        side.connect = None;
        side.completed = true;
        if !negotiation.has_active_side(now) {
            self.negotiations.remove(&negotiation_key);
        }
        if let Some(pair) = private_pair {
            if success {
                self.clear_failed_private_pair(&pair);
            } else {
                self.record_failed_private_pair(pair, now);
            }
        }
        true
    }

    /// Stop resending the CONNECT `from` has just acknowledged.
    ///
    /// Matched on cookie, live TTL, optional `client_index` (from the SDK's
    /// 21-byte `NN_CONNECT_ACK`), and source address: the acknowledgement
    /// carries the cookie, and it arrives from one of the mappings this side
    /// announced. Every cookie space is searched because a CONNECT_ACK carries
    /// no title — it has no body this project has read, let alone a name
    /// field — so the registry is what resolves which negotiation it belongs
    /// to.
    ///
    /// **Any** announced mapping counts, not only the latest INIT's.
    /// `SendConnectAck` always sends from `neg->negotiateSock`, whichever
    /// socket received the CONNECT — so the acknowledgement arrives from a
    /// negotiation mapping even when the CONNECT was delivered to the game
    /// port, and under [`ControlEndpoint::NegotiationMapping`] the endpoint
    /// addressed is deliberately not the most recent INIT's source either.
    /// An acknowledgement from an address this side never announced settles
    /// nothing, which is what makes this a source check rather than a cookie
    /// lookup.
    #[cfg(test)]
    fn acknowledge_connect(&mut self, cookie: u32, from: SocketAddr, now: Instant) -> Vec<Acked> {
        self.acknowledge_connect_indexed(cookie, None, from, now)
    }

    fn acknowledge_connect_indexed(
        &mut self,
        cookie: u32,
        client_index: Option<u8>,
        from: SocketAddr,
        now: Instant,
    ) -> Vec<Acked> {
        let canonical_from = canonical_addr(from);
        let side_matches = |key: &SideKey, side: &Side| {
            side.is_active(now)
                && side.connect.is_some()
                && client_index.is_none_or(|idx| key.client_index == idx)
                && side.has_addr(canonical_from)
        };
        // Resolve before mutation: collisions must not acknowledge several titles.
        let crate::UniqueMatch::One(((title, _), negotiation)) = crate::unique_match(
            self.negotiations
                .iter_mut()
                .filter(|((_, held), negotiation)| {
                    *held == cookie
                        && !negotiation.abandoned
                        && negotiation
                            .sides
                            .iter()
                            .any(|(key, side)| side_matches(key, side))
                }),
        ) else {
            return Vec::new();
        };
        let mut acked = Vec::new();
        for (key, side) in negotiation.sides.iter_mut() {
            if !side_matches(key, side) {
                continue;
            }
            // The peer is demonstrably still here, so this is the side's
            // most recent sighting as much as an INIT would be.
            side.seen = now;
            let connect = side
                .connect
                .as_mut()
                .expect("side_matches required connect.is_some()");
            let repeated = std::mem::replace(&mut connect.acknowledged, true);
            acked.push(Acked {
                title: title.clone(),
                client_index: key.client_index,
                attempts: connect.attempts,
                partner: connect.partner,
                repeated,
            });
        }
        acked
    }

    fn sweep(&mut self, now: Instant) -> Vec<u32> {
        let mut dropped = Vec::new();
        self.negotiations.retain(|cookie, negotiation| {
            let mut expired_uncompleted = false;
            negotiation.sides.retain(|_, side| {
                let live = side.is_live(now);
                if !live && !side.completed {
                    expired_uncompleted = true;
                }
                live
            });
            let has_active_side = negotiation.sides.values().any(|side| !side.completed);
            if !has_active_side {
                if expired_uncompleted {
                    dropped.push(cookie.1);
                }
                false
            } else {
                true
            }
        });
        self.sweep_preinit(now);
        self.failed_private_pairs.sweep(now);
        self.global_sym_game_ports.sweep(now);
        dropped
    }
}

/// An owned NAT negotiation service. All supplied sockets share one cookie
/// registry and are polled by one `run` future, without spawning tasks or threads.
/// Clients use `{game}.natneg1.gamespy.com` through `natneg3` on UDP 27901.
/// A reply leaves from the socket its recipient's INIT arrived on.
/// Constructors validate policy; the caller supplies bound sockets and an executor.
pub struct Server<O: Observer> {
    shared: Shared<O>,
    stop: StopSignal,
}
impl<O: Observer> Server<O> {
    pub fn new(socket: UdpSocket, observer: O) -> Result<Self, String> {
        Self::with_policy(socket, observer, Policy::default())
    }
    pub fn with_policy(socket: UdpSocket, observer: O, policy: Policy) -> Result<Self, String> {
        Self::sockets_with_policy(vec![socket], observer, policy)
    }
    pub fn with_sockets(sockets: Vec<UdpSocket>, observer: O) -> Result<Self, String> {
        Self::sockets_with_policy(sockets, observer, Policy::default())
    }
    pub fn multi(socket: UdpSocket, observer: O, names: Vec<String>) -> Result<Self, String> {
        Self::with_policy(socket, observer, Policy::default().with_titles(names))
    }
    pub fn multi_with_sockets(
        sockets: Vec<UdpSocket>,
        observer: O,
        names: Vec<String>,
    ) -> Result<Self, String> {
        Self::sockets_with_policy(sockets, observer, Policy::default().with_titles(names))
    }
    pub fn sockets_with_policy(
        sockets: Vec<UdpSocket>,
        observer: O,
        policy: Policy,
    ) -> Result<Self, String> {
        prepare(&sockets, &observer, &policy)?;
        Ok(Self {
            shared: Shared {
                pending: std::sync::Mutex::new(Pending::new(policy.clone())),
                observer,
                policy,
                sockets,
                title_provider: None,
                scope_provider: None,
                ip_limiter: None,
            },
            stop: StopSignal::default(),
        })
    }
    /// Attach an optional per-IP rate limiter checked right after `recv_from`.
    pub fn with_ip_limiter(
        mut self,
        limiter: std::sync::Arc<dyn Fn(IpAddr) -> bool + Send + Sync>,
    ) -> Self {
        self.shared.ip_limiter = Some(limiter);
        self
    }
    pub fn dynamic(
        socket: UdpSocket,
        observer: O,
        titles: impl Fn() -> Vec<String> + Send + Sync + 'static,
    ) -> Result<Self, String> {
        let mut server = Self::new(socket, observer)?;
        server.shared.title_provider = Some(std::sync::Arc::new(titles));
        Ok(server)
    }
    pub fn scoped_dynamic(
        socket: UdpSocket,
        observer: O,
        routes: impl Fn() -> Vec<ScopedRoute> + Send + Sync + 'static,
    ) -> Result<Self, String> {
        Self::scoped_dynamic_with_policy(vec![socket], observer, Policy::default(), routes)
    }
    pub fn scoped_dynamic_with_policy(
        sockets: Vec<UdpSocket>,
        observer: O,
        policy: Policy,
        routes: impl Fn() -> Vec<ScopedRoute> + Send + Sync + 'static,
    ) -> Result<Self, String> {
        let mut server = Self::sockets_with_policy(sockets, observer, policy)?;
        server.shared.scope_provider = Some(std::sync::Arc::new(routes));
        Ok(server)
    }
    pub fn local_addrs(&self) -> std::io::Result<Vec<SocketAddr>> {
        self.shared
            .sockets
            .iter()
            .map(UdpSocket::local_addr)
            .collect()
    }
    /// Explicitly request `run` to return. Drop the server to release its resources.
    pub fn stop_signal(&self) -> StopSignal {
        self.stop.clone()
    }
    /// Drive all sockets, retries and expiry on the caller's executor.
    /// Not cancellation-safe: packet processing and backend effects cannot be
    /// rolled back. The server retains sockets and pending state after cancellation;
    /// drop the server to release them and their generation leases.
    pub async fn run(&mut self) -> Result<(), String> {
        let sockets = self
            .shared
            .sockets
            .iter()
            .map(|socket| {
                socket.set_nonblocking(true)?;
                socket.set_read_timeout(None)?;
                tokio::net::UdpSocket::from_std(socket.try_clone()?)
            })
            .collect::<std::io::Result<Vec<_>>>()
            .map_err(|e| e.to_string())?;
        serve(&self.shared, &sockets, &self.stop).await;
        Ok(())
    }
}

/// A title and its registration identity. A replacement with the same title
/// name must carry a fresh scope, even if all client addresses/cookies match.
#[derive(Clone)]
pub struct ScopedRoute {
    pub title: String,
    pub scope: crate::lifecycle::ScopeHandle,
}

/// State one negotiation service owns, shared by every socket serving it.
struct Shared<O: Observer> {
    pending: std::sync::Mutex<Pending>,
    observer: O,
    policy: Policy,
    sockets: Vec<UdpSocket>,
    title_provider: Option<std::sync::Arc<dyn Fn() -> Vec<String> + Send + Sync>>,
    scope_provider: Option<std::sync::Arc<dyn Fn() -> Vec<ScopedRoute> + Send + Sync>>,
    ip_limiter: Option<IpLimiter>,
}

impl<O: Observer> Shared<O> {
    fn pending(&self) -> std::sync::MutexGuard<'_, Pending> {
        let mut pending = lock_unpoisoned(&self.pending);
        pending.purge_revoked();
        pending
    }

    fn is_generation_active(
        &self,
        title: &str,
        generation_id: Option<crate::lifecycle::ScopeId>,
    ) -> bool {
        self.scope_provider.is_none() || self.pending().is_generation_active(title, generation_id)
    }
}

/// Prepare sockets and announce what this build serves.
fn prepare<O: Observer>(
    sockets: &[UdpSocket],
    observer: &O,
    policy: &Policy,
) -> Result<Vec<SocketAddr>, String> {
    if sockets.is_empty() {
        return Err("NAT needs at least one socket".into());
    }
    policy.validate()?;
    let mut binds = Vec::with_capacity(sockets.len());
    for socket in sockets {
        let bind = socket.local_addr().map_err(|e| e.to_string())?;
        observer.event(
            "natneg",
            &format!("listening on {bind} (UDP, NAT negotiation; introduces two peers by cookie)"),
        );
        binds.push(bind);
    }
    // So a capture is self-describing: every trace line below is read against
    // what this build actually implements, and the gaps are the first things
    // to rule out when a negotiation fails.
    observer.event(
        "natneg",
        &format!(
            "capability trace: acknowledges every accepted init (type {}) with an init_ack \
             (type {}) echoing its body, which is what ends the peer's init retry loop; \
             sends connect (type {}) with zeroed flag bytes, carrying a peer's private \
             address when both peers share a public address and its game-port (NN_PT_GP) \
             public mapping otherwise, resent every {} ms up to {} times until the peer's \
             connect_ack (type {}) arrives; acknowledges every report (type {}) with a \
             report_ack (type {}), which is what lets a peer tell its game the negotiation \
             finished; answers NATify address_check (type {}) with address_reply (type {}) and \
             natify_request (type {}) with ert_test (type {}) when matching endpoints are bound; \
             predicts next port for incremental symmetric NATs when NN1..NN3 reach three distinct \
             endpoints. Preinit (type {} answered with \
             type {}) {}. Serves {} of the three ports the SDK probes ({}). Pairs on \
             cookie, client index and host, preferring the most recently heard-from side; \
             title routing {}. Accepts protocol version(s) {}, carried per \
             participant and echoed in every reply; mixed-version pairing {}. \
             Readiness {:?}, connect delivered to {:?}, rebinding {:?}, init_ack \
             {:?}, report_ack {:?}, partner wait {}, negotiation capacity {}.",
            natneg::packet_type::INIT,
            natneg::packet_type::INIT_ACK,
            natneg::packet_type::CONNECT,
            CONNECT_RETRY.as_millis(),
            CONNECT_ATTEMPTS,
            natneg::packet_type::CONNECT_ACK,
            natneg::packet_type::REPORT,
            natneg::packet_type::REPORT_ACK,
            natneg::packet_type::ADDRESS_CHECK,
            natneg::packet_type::ADDRESS_REPLY,
            natneg::packet_type::NATIFY_REQUEST,
            natneg::packet_type::ERT_TEST,
            natneg::packet_type::PREINIT,
            natneg::packet_type::PREINIT_ACK,
            if !policy.serve_preinit {
                "is NOT answered, so a version 4 peer that sends one will never send an init"
            } else if policy.sync_preinit {
                "is synchronized across both sides: the first peer waits on state 0 \
                 (WAITING_FOR_CLIENT) and both peers receive state 2 (READY) together once \
                 the partner arrives"
            } else {
                "is answered with state 2 (READY), which is what lets a version 4 peer send \
                 its inits at all"
            },
            binds.len(),
            binds
                .iter()
                .map(|bind| bind.port().to_string())
                .collect::<Vec<_>>()
                .join(", "),
            match &policy.titles {
                Some(names) => format!("restricted to [{}]", names.join(", ")),
                None => "disabled (one shared cookie space)".into(),
            },
            policy.versions_text(),
            if policy.pair_across_versions {
                "permitted"
            } else {
                "refused"
            },
            policy.readiness,
            policy.control_endpoint,
            policy.rebinding,
            policy.init_ack,
            policy.report_ack,
            match policy.partner_wait {
                Some(wait) => format!("{} ms", wait.as_millis()),
                None => "disabled (the peer times out on its own)".into(),
            },
            policy
                .max_negotiations
                .map_or_else(|| "unlimited".into(), |limit| limit.to_string()),
        ),
    );
    Ok(binds)
}

fn sync_routes<O: Observer>(shared: &Shared<O>) -> (Option<Vec<ScopedRoute>>, Option<Vec<String>>) {
    if let Some(provider) = &shared.scope_provider {
        let routes = provider();
        let names = shared.pending().reconcile_scopes(&routes);
        (Some(routes), Some(names))
    } else if let Some(provider) = &shared.title_provider {
        let names = provider();
        shared
            .pending()
            .negotiations
            .retain(|(title, _), _| names.iter().any(|n| n.eq_ignore_ascii_case(title)));
        (None, Some(names))
    } else {
        (None, None)
    }
}

async fn serve<O: Observer>(
    shared: &Shared<O>,
    sockets: &[tokio::net::UdpSocket],
    stop: &StopSignal,
) {
    let observer = &shared.observer;
    let policy = &shared.policy;
    let socket_addrs: Vec<SocketAddr> = sockets
        .iter()
        .map(|socket| {
            socket
                .local_addr()
                .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)))
        })
        .collect();

    let mut buffer = vec![0u8; MAX_DATAGRAM];

    let mut tick = tokio::time::interval(Duration::from_millis(100));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut next_socket = 0;
    let mut last_sweep = Instant::now();
    // Run initial scope/title reconciliation once before entering the receive loop;
    // periodic maintenance runs on the 100ms tick and route checks run only for INIT.
    let _ = sync_routes(shared);
    while !stop.is_stopped() {
        let received = tokio::select! {
            biased;
            () = stop.cancelled() => break,
            _ = tick.tick() => {
                let _ = sync_routes(shared);
                let now = Instant::now();
                if now.duration_since(last_sweep) >= SWEEP_INTERVAL {
                    let expired = shared.pending().sweep(now);
                    for cookie in expired {
                        observer.event("natneg", &format!("negotiation {cookie:#010x} expired"));
                    }
                    last_sweep = now;
                }
                introduce_grace_ready(shared, sockets, &socket_addrs, now).await;
                retry_connects(shared, sockets, now).await;
                fail_without_partner(shared, sockets, now).await;
                continue;
            }
            received = std::future::poll_fn(|cx| {
                // Rotate the first socket after each datagram so a busy port
                // cannot starve the other ports sharing this registry.
                for offset in 0..sockets.len() {
                    let index = (next_socket + offset) % sockets.len();
                    let mut read = tokio::io::ReadBuf::new(&mut buffer);
                    match sockets[index].poll_recv_from(cx, &mut read) {
                        std::task::Poll::Ready(result) => {
                            next_socket = (index + 1) % sockets.len();
                            return std::task::Poll::Ready(result.map(|peer| (index, read.filled().len(), peer)));
                        }
                        std::task::Poll::Pending => {}
                    }
                }
                std::task::Poll::Pending
            }) => received,
        };
        let (index, length, peer) = match received {
            Ok(received) => received,
            Err(error) => {
                observer.event(
                    "natneg",
                    &format!("datagram receive failed, packet lost: {error}"),
                );
                if error.kind() != std::io::ErrorKind::ConnectionReset {
                    tokio::select! {
                        () = stop.cancelled() => break,
                        () = tokio::time::sleep(Duration::from_millis(100)) => {},
                    }
                }
                continue;
            }
        };
        if shared
            .ip_limiter
            .as_ref()
            .is_some_and(|allow| !allow(peer.ip()))
        {
            continue;
        }
        let datagram = &buffer[..length];

        if datagram.starts_with(&natneg::MAGIC) {
            observer.peer_event(
                "natneg",
                peer,
                &format!(
                    "header trace: bytes={} version={:?} type={:?} payload=redacted",
                    datagram.len(),
                    datagram.get(6),
                    datagram.get(7)
                ),
            );
        }
        match natneg::parse_accepting(datagram, policy.versions) {
            Ok(Packet::Init(init)) => {
                handle_init(shared, sockets, &socket_addrs, index, peer, datagram, init).await;
            }
            Ok(Packet::Preinit(preinit)) => {
                handle_preinit(shared, sockets, index, peer, datagram, &preinit).await;
            }
            Ok(Packet::ConnectAck { version: _, cookie }) => {
                handle_connect_ack(shared, peer, datagram, cookie);
            }
            Ok(Packet::Report(report)) => {
                handle_report(shared, &sockets[index], peer, datagram, &report).await;
            }
            Ok(Packet::AddressCheck(check)) => {
                acknowledge_address_check(shared, &sockets[index], peer, datagram, &check).await;
            }
            Ok(Packet::NatifyRequest(request)) => {
                answer_natify_request(
                    shared,
                    sockets,
                    &socket_addrs,
                    index,
                    peer,
                    datagram,
                    &request,
                )
                .await;
            }
            Ok(Packet::Unacted {
                version,
                packet_type,
                cookie,
            }) => {
                let _ = version;
                // Protocol traffic, not a malformed datagram: recognised and
                // named rather than dumped as bytes.
                observer.peer_event(
                    "natneg",
                    peer,
                    &format!(
                        "recognised trace: type {packet_type:#04x} for {cookie:#010x} is a \
                         negotiation packet this service does not act on (a connect_ping \
                         belongs between the peers; an init_ack, connect or report_ack \
                         reaching a server is its own reply reflected back)"
                    ),
                );
            }
            Err(error) => {
                // The application decides whether to retain bounded diagnostics.
                observer.peer_event("natneg", peer, &format!("not served: {error}"));
                observer.bytes(
                    "natneg",
                    peer,
                    "unserved datagram",
                    datagram,
                    MAX_LOGGED_BYTES,
                );
            }
        }
    }
}

fn resolve_init_title<'a, O: Observer>(
    observer: &O,
    policy: &Policy,
    names: &'a [String],
    peer: SocketAddr,
    datagram: &[u8],
) -> Option<&'a str> {
    let (_, name) = match natneg::parse_named_init_accepting(datagram, policy.versions) {
        Ok(named) => named,
        Err(refusal) => {
            observer.peer_event(
                "natneg",
                peer,
                &format!("drop trace: not a routable named init: {refusal}"),
            );
            observer.bytes(
                "natneg",
                peer,
                "unroutable named init",
                datagram,
                MAX_LOGGED_BYTES,
            );
            return None;
        }
    };
    match crate::unique_match(names.iter().filter(|n| n.eq_ignore_ascii_case(name))) {
        crate::UniqueMatch::One(selected) => Some(selected.as_str()),
        crate::UniqueMatch::None => {
            observer.peer_event(
                "natneg",
                peer,
                &format!(
                    "drop trace: init names title {name:?}, which this listener does \
                     not serve (serving {})",
                    names.join(", ")
                ),
            );
            None
        }
        crate::UniqueMatch::Ambiguous => {
            observer.peer_event(
                "natneg",
                peer,
                &format!(
                    "drop trace: init names title {name:?}, which matches more than \
                     one configured name; refusing rather than guessing a cookie space"
                ),
            );
            None
        }
    }
}

async fn handle_init<O: Observer>(
    shared: &Shared<O>,
    sockets: &[tokio::net::UdpSocket],
    socket_addrs: &[SocketAddr],
    index: usize,
    peer: SocketAddr,
    datagram: &[u8],
    init: natneg::Init,
) {
    let observer = &shared.observer;
    let policy = &shared.policy;
    if policy.rebinding == Rebinding::Pin && datagram.get(14).is_none_or(|flag| *flag > 1) {
        observer.peer_event("natneg", peer, "invalid pinned usegameport field; dropped");
        return;
    }
    let (scoped_routes, live_names) = sync_routes(shared);
    let names = live_names.as_deref().or(policy.titles.as_deref());
    let now = Instant::now();
    // Title routing applies to INIT alone, because INIT is the only type that carries a name.
    let title = match names {
        Some(names) => {
            let Some(selected) = resolve_init_title(observer, policy, names, peer, datagram) else {
                return;
            };
            selected
        }
        None => "",
    };
    let operation = if let Some(routes) = &scoped_routes {
        let Some(lease) = routes
            .iter()
            .filter(|route| route.title.eq_ignore_ascii_case(title) && route.scope.is_active())
            .find_map(|route| route.scope.admit().ok())
        else {
            return;
        };
        Some(lease)
    } else {
        None
    };
    let side = Side {
        address: peer,
        client_index: init.client_index,
        version: init.version,
        seen: now,
        port_type: init.port_type,
        mappings: BTreeMap::new(),
        socket: index,
        use_game_port: init.use_game_port,
        local_address: init.local_address,
        first_seen: now,
        inits: 1,
        connect: None,
        completed: false,
    };
    // Admission runs before the acknowledgement, and the acknowledgement before pairing.
    let (recorded, released_preinit) = {
        let mut pending = shared.pending();
        if let Some(op) = &operation
            && !pending.is_operation_active(title, op)
        {
            return;
        }
        match pending.accept_init(title, init.cookie, &side) {
            Ok(recorded) => {
                let released = pending.release_preinit_for_init(init.cookie, &side, now);
                (Ok(recorded), released)
            }
            Err(refusal) => (Err(refusal), Vec::new()),
        }
    };
    let recorded = match recorded {
        Ok(recorded) => recorded,
        Err(refusal) => {
            observer.peer_event(
                "natneg",
                peer,
                &format!(
                    "drop trace: init for {:#010x} title={title:?} index={} \
                     port_type={} is not accepted, and is not acknowledged: \
                     {refusal}",
                    init.cookie, init.client_index, init.port_type,
                ),
            );
            return;
        }
    };
    acknowledge_init(shared, &sockets[index], peer, datagram, &init).await;
    for waiter in released_preinit {
        if let Some(socket) = sockets.get(waiter.socket) {
            send_preinit_ack(
                shared,
                socket,
                waiter.address,
                &waiter.datagram,
                init.cookie,
                waiter.client_index,
                waiter.version,
                natneg::preinit_state::READY,
            )
            .await;
        }
    }
    let arrived_on = socket_addrs[index].port();
    observer.peer_event(
        "natneg",
        peer,
        &format!(
            "init trace: cookie={:#010x} title={title:?} arrived_on={arrived_on} \
             port_type={} client_index={} use_game_port={} public={peer} local={} \
             init_count={} waiting_ms={}",
            init.cookie,
            init.port_type,
            init.client_index,
            init.use_game_port,
            crate::OrAbsent(init.local_address),
            recorded.current.inits,
            now.duration_since(recorded.current.first_seen).as_millis(),
        ),
    );
    observer.peer_event(
        "natneg",
        peer,
        &format!(
            "pending trace: cookie={:#010x} sides={} [{}]",
            init.cookie,
            recorded.inventory.len(),
            recorded
                .inventory
                .iter()
                .map(|(index, address, port_type)| format!(
                    "index={index} public={address} port_type={port_type}"
                ))
                .collect::<Vec<_>>()
                .join("; ")
        ),
    );
    if let Some(previous) = &recorded.replaced {
        for anomaly in anomalies(previous, &side) {
            observer.peer_event("natneg", peer, &format!("anomaly: {anomaly}"));
        }
    }
    for anomaly in duplicate_client_indices(&recorded.inventory) {
        observer.peer_event("natneg", peer, &format!("anomaly: {anomaly}"));
    }
    if let Some((other_index, other_version)) = recorded.version_mismatch {
        observer.peer_event(
            "natneg",
            peer,
            &format!(
                "anomaly: {}",
                Anomaly::MixedVersionPair {
                    this_side: (init.client_index, init.version),
                    other_side: (other_index, other_version),
                    paired: false,
                }
            ),
        );
    }
    let Some(partner) = &recorded.partner else {
        observer.peer_event(
            "natneg",
            peer,
            &format!(
                "waiting for the other side of {:#010x}; this init is \
                 acknowledged, so the peer leaves its retry loop and waits, \
                 and this listener holds the half-finished negotiation for up \
                 to {} s from its last packet",
                init.cookie,
                PENDING_TTL.as_secs(),
            ),
        );
        return;
    };
    observer.peer_event(
        "natneg",
        peer,
        &format!(
            "pairing {:#010x}: this side index {} waited {} ms, \
             partner index {} has waited {} ms over {} init(s)",
            init.cookie,
            init.client_index,
            now.duration_since(recorded.current.first_seen).as_millis(),
            partner.client_index,
            now.duration_since(partner.first_seen).as_millis(),
            partner.inits,
        ),
    );
    // Readiness is checked for both sides, not just this one: an introduction
    // names each peer to the other, so a partner that has not finished
    // announcing its sockets would be advertised at whichever mapping arrived first.
    let unready: Vec<&Side> = [&recorded.current, partner]
        .into_iter()
        .filter(|side| !is_ready(side, policy.readiness))
        .collect();
    if unready.is_empty() {
        introduce(
            shared,
            sockets,
            socket_addrs,
            title,
            init.cookie,
            (&recorded.current, partner),
            operation
                .as_ref()
                .map(ScopeCheck::Operation)
                .unwrap_or(ScopeCheck::None),
        )
        .await;
    } else {
        observer.peer_event(
            "natneg",
            peer,
            &format!(
                "pairing {:#010x} is held: {} (configured readiness is \
                 {:?}, so a side is introduced only once it has announced \
                 every negotiation port type it will use)",
                init.cookie,
                unready
                    .iter()
                    .map(|side| format!(
                        "index {} is still missing port type(s) {}",
                        side.client_index,
                        missing_registrations(side)
                            .iter()
                            .map(u8::to_string)
                            .collect::<Vec<_>>()
                            .join(", ")
                    ))
                    .collect::<Vec<_>>()
                    .join("; "),
                policy.readiness,
            ),
        );
    }
}

async fn handle_preinit<O: Observer>(
    shared: &Shared<O>,
    sockets: &[tokio::net::UdpSocket],
    socket_index: usize,
    peer: SocketAddr,
    datagram: &[u8],
    preinit: &natneg::Preinit,
) {
    if !shared.policy.serve_preinit {
        shared.observer.peer_event(
            "natneg",
            peer,
            &format!(
                "preinit trace: cookie={:#010x} index={} is not answered because \
                 this deployment disabled preinit; this peer will resend and then \
                 fail without ever sending an init",
                preinit.cookie, preinit.client_index,
            ),
        );
        return;
    }
    let now = Instant::now();
    if !shared.policy.sync_preinit {
        if shared
            .pending()
            .has_live_side(preinit.cookie, preinit.client_index, peer, now)
        {
            shared.observer.peer_event(
                "natneg",
                peer,
                &format!(
                    "preinit trace: cookie={:#010x} index={} suppressed duplicate \
                     preinit_ack because this side is already active in init phase",
                    preinit.cookie, preinit.client_index,
                ),
            );
        } else {
            acknowledge_preinit(shared, &sockets[socket_index], peer, datagram, preinit).await;
        }
        return;
    }
    let action = shared
        .pending()
        .record_preinit(socket_index, peer, datagram, preinit, now);
    match action {
        PreinitAction::SuppressDuplicate => {
            shared.observer.peer_event(
                "natneg",
                peer,
                &format!(
                    "preinit trace: cookie={:#010x} index={} suppressed duplicate \
                     preinit_ack because this side is already active in init phase",
                    preinit.cookie, preinit.client_index,
                ),
            );
        }
        PreinitAction::SendWaiting => {
            send_preinit_ack(
                shared,
                &sockets[socket_index],
                peer,
                datagram,
                preinit.cookie,
                preinit.client_index,
                preinit.version,
                natneg::preinit_state::WAITING_FOR_CLIENT,
            )
            .await;
        }
        PreinitAction::Release(waiters) => {
            for waiter in waiters {
                if let Some(socket) = sockets.get(waiter.socket) {
                    send_preinit_ack(
                        shared,
                        socket,
                        waiter.address,
                        &waiter.datagram,
                        preinit.cookie,
                        waiter.client_index,
                        waiter.version,
                        natneg::preinit_state::READY,
                    )
                    .await;
                }
            }
        }
    }
}

fn handle_connect_ack<O: Observer>(
    shared: &Shared<O>,
    peer: SocketAddr,
    datagram: &[u8],
    cookie: u32,
) {
    // The only thing that stops this service resending a CONNECT.
    let client_index = natneg::connect_ack_client_index(datagram);
    let acked =
        shared
            .pending()
            .acknowledge_connect_indexed(cookie, client_index, peer, Instant::now());
    if acked.is_empty() {
        shared.observer.peer_event(
            "natneg",
            peer,
            &format!(
                "connect_ack trace: {cookie:#010x} acknowledges a connect this \
                 listener is not delivering to {peer}; nothing to stop (an \
                 expired negotiation, or a cookie this service never paired)"
            ),
        );
    }
    for ack in acked {
        shared.observer.peer_event(
            "natneg",
            peer,
            &format!(
                "connect_ack trace: {cookie:#010x} title={:?} index {} \
                 acknowledged the connect naming {} after {} attempt(s){}",
                ack.title,
                ack.client_index,
                ack.partner,
                ack.attempts,
                if ack.repeated {
                    "; already acknowledged, so this one changed nothing"
                } else {
                    ""
                },
            ),
        );
    }
}

async fn handle_report<O: Observer>(
    shared: &Shared<O>,
    socket: &tokio::net::UdpSocket,
    peer: SocketAddr,
    datagram: &[u8],
    report: &natneg::Report,
) {
    // Answered before anything else, and whatever the registry knows about the cookie.
    acknowledge_report(shared, socket, peer, datagram, report).await;
    // Retire this side's active CONNECT so an immediate retry on the same cookie
    // against the same stable partner is not suppressed for PENDING_TTL.
    shared.pending().complete_side_with_result(
        report.cookie,
        report.client_index,
        peer,
        report.game_name.as_deref(),
        report.success,
        Instant::now(),
    );
    shared.observer.peer_event(
        "natneg",
        peer,
        &format!(
            "report trace: cookie={:#010x} index={} result={} game_name={} \
             nat_bytes={} (porttype is not reported: the SDK leaves that byte \
             unassigned)",
            report.cookie,
            report.client_index,
            if report.success { "success" } else { "failure" },
            match &report.game_name {
                Some(name) => format!("{name:?}"),
                None => "absent".into(),
            },
            crate::OrAbsent(report.nat_bytes.as_ref().map(|b| crate::observe::hex(b))),
        ),
    );
}

async fn send_reply<O: Observer>(
    observer: &O,
    socket: &tokio::net::UdpSocket,
    peer: SocketAddr,
    packet: &[u8],
    on_ok: impl FnOnce() -> String,
    on_err: impl FnOnce(std::io::Error) -> String,
) {
    let message = match socket.send_to(packet, peer).await {
        Ok(_) => on_ok(),
        Err(error) => on_err(error),
    };
    observer.peer_event("natneg", peer, &message);
}

/// Acknowledge an accepted INIT, which is what ends the peer's retry loop.
///
/// Sent from the socket the INIT arrived on and to the address it came from,
/// for the same reason a CONNECT is: to the peer's NAT a reply from another
/// port is a different mapping and would be dropped. One INIT, one
/// acknowledgement — resends included, since a resend means the peer did not
/// receive the last one.
async fn acknowledge_init<O: Observer>(
    shared: &Shared<O>,
    socket: &tokio::net::UdpSocket,
    peer: SocketAddr,
    datagram: &[u8],
    init: &natneg::Init,
) {
    let natneg::Init {
        cookie,
        port_type,
        version,
        ..
    } = *init;
    let observer = &shared.observer;
    if port_type > natneg::port_type::NEGOTIATION_3 {
        // Acknowledged anyway — refusing would be this service inventing a
        // rule — but the client discards an acknowledgement naming a type
        // above NN_PT_NN3, so this peer will resend until its budget runs
        // out and the capture has to say why.
        observer.peer_event(
            "natneg",
            peer,
            &format!(
                "anomaly: init for {cookie:#010x} announces port_type {port_type}, above \
                 NN_PT_NN3 ({}); the client refuses an acknowledgement naming it, so this \
                 port type cannot be acknowledged and the peer will keep resending it",
                natneg::port_type::NEGOTIATION_3
            ),
        );
    }
    let Some(packet) = natneg::init_ack_shaped(datagram, shared.policy.init_ack) else {
        // Unreachable for a parsed INIT, which is at least a header long.
        observer.peer_event(
            "natneg",
            peer,
            "init could not be acknowledged: shorter than a header",
        );
        return;
    };
    send_reply(
        observer,
        socket,
        peer,
        &packet,
        || {
            format!(
                "init_ack sent for {cookie:#010x}: port_type {port_type}, version {version}, \
                 {} bytes ({:?})",
                packet.len(),
                shared.policy.init_ack,
            )
        },
        |error| {
            format!(
                "init_ack could not be sent for {cookie:#010x} port_type {port_type}, \
                 the peer will resend its init and may exhaust its retry budget: {error}"
            )
        },
    )
    .await;
}

/// Answer a `NN_PREINIT`, which is what lets a version 4 peer send its INITs.
///
/// Replies [`natneg::preinit_state::READY`] immediately rather than parking
/// the peer with `WAITING` until a partner appears. Both are valid and the
/// client accepts either; READY makes a version 4 negotiation proceed exactly
/// as a version 3 one does, so the pairing engine, [`Policy::partner_wait`]
/// and the peer's own `PARTNER_WAIT_TIME` continue to decide everything about
/// waiting for a partner, and no new registry state or timer is introduced.
///
/// The cost is that preinit's own benefit is unused: `WAITING` sets the peer's
/// timer to 10 s with 12 attempts, which could hold a lone peer for about two
/// minutes instead of the roughly five seconds its init budget allows. Doing
/// that needs the cookie's two sides tracked across the preinit phase, which
/// is a separate change; see `docs/natneg-v4-open-questions.md`.
async fn acknowledge_preinit<O: Observer>(
    shared: &Shared<O>,
    socket: &tokio::net::UdpSocket,
    peer: SocketAddr,
    datagram: &[u8],
    preinit: &natneg::Preinit,
) {
    send_preinit_ack(
        shared,
        socket,
        peer,
        datagram,
        preinit.cookie,
        preinit.client_index,
        preinit.version,
        natneg::preinit_state::READY,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn send_preinit_ack<O: Observer>(
    shared: &Shared<O>,
    socket: &tokio::net::UdpSocket,
    peer: SocketAddr,
    datagram: &[u8],
    cookie: u32,
    client_index: u8,
    version: Version,
    state: u8,
) {
    let observer = &shared.observer;
    let Some(packet) = natneg::preinit_ack(datagram, state) else {
        // Unreachable for a parsed preinit, which `parse` already length-checked.
        observer.peer_event(
            "natneg",
            peer,
            "preinit could not be answered: shorter than a preinit packet",
        );
        return;
    };
    let (label, detail) = match state {
        natneg::preinit_state::READY => (
            "READY",
            "this is what releases the peer into the init phase",
        ),
        natneg::preinit_state::WAITING_FOR_CLIENT => (
            "WAITING_FOR_CLIENT",
            "parking the peer in preinit wait until its partner arrives",
        ),
        natneg::preinit_state::WAITING_FOR_MATCHUP => (
            "WAITING_FOR_MATCHUP",
            "parking the peer in preinit wait for matchup",
        ),
        _ => ("UNKNOWN", "unexpected preinit state"),
    };
    send_reply(
        observer,
        socket,
        peer,
        &packet,
        || {
            format!(
                "preinit_ack sent for {cookie:#010x}: index {client_index}, state {state} \
                 ({label}), version {version}, {} bytes; {detail}",
                packet.len(),
            )
        },
        |error| {
            format!(
                "preinit_ack could not be sent for {cookie:#010x}; the peer will resend its \
                 preinit and will never send an init until one arrives: {error}"
            )
        },
    )
    .await;
}

/// Acknowledge a REPORT, which is what lets the peer finish.
///
/// Sent from the socket the report arrived on and to the address it came
/// from, like every other reply here. The SDK sends its report to the
/// `natneg1` address alone, whichever ports its INITs went to, so on a
/// multi-socket deployment this normally leaves from the first socket
/// regardless of where that negotiation was brokered.
///
/// Not conditional on the registry holding the cookie: a peer repeats the
/// report until it is acknowledged, and by the time one arrives the
/// negotiation may well have been swept.
async fn acknowledge_report<O: Observer>(
    shared: &Shared<O>,
    socket: &tokio::net::UdpSocket,
    peer: SocketAddr,
    datagram: &[u8],
    report: &natneg::Report,
) {
    let observer = &shared.observer;
    let Some(packet) = natneg::report_ack_shaped(datagram, shared.policy.report_ack) else {
        // Unreachable for a parsed report, which is at least a header long.
        observer.peer_event(
            "natneg",
            peer,
            "report could not be acknowledged: shorter than a header",
        );
        return;
    };
    send_reply(
        observer,
        socket,
        peer,
        &packet,
        || {
            format!(
                "report_ack sent for {:#010x}: version {}, {} bytes ({:?})",
                report.cookie,
                report.version,
                packet.len(),
                shared.policy.report_ack,
            )
        },
        |error| {
            format!(
                "report_ack could not be sent for {:#010x}; the peer will resend its report \
                 and will not complete its negotiation until it is acknowledged or its five \
                 attempts run out: {error}",
                report.cookie
            )
        },
    )
    .await;
}

/// Answer a NATify `NN_ADDRESS_CHECK` (`NATify.c:DiscoverMapping`) with the
/// client's server-observed public IPv4 address and UDP port.
async fn acknowledge_address_check<O: Observer>(
    shared: &Shared<O>,
    socket: &tokio::net::UdpSocket,
    peer: SocketAddr,
    datagram: &[u8],
    check: &natneg::AddressCheck,
) {
    let observer = &shared.observer;
    let Some(ip) = ipv4_addr(peer.ip()) else {
        observer.peer_event(
            "natneg",
            peer,
            "natify address_check ignored: cannot encode non-IPv4 peer in address_reply",
        );
        return;
    };
    let Some(packet) = natneg::address_reply(datagram, ip.octets(), peer.port()) else {
        return;
    };
    send_reply(
        observer,
        socket,
        peer,
        &packet,
        || {
            format!(
                "natify address_reply sent for slot {} (port_type {}): observed {ip}:{}",
                check.cookie,
                check.port_type,
                peer.port(),
            )
        },
        |error| {
            format!(
                "natify address_reply failed for slot {}: {error}",
                check.cookie
            )
        },
    )
    .await;
}

/// Choose which bound socket should emit the `NN_ERTTEST` reply for a NATify
/// `NN_NATIFY_REQUEST` (`NATify.c:DiscoverReachability`):
/// - `NN_PT_NN1`: solicited reply from the receiving socket (same IP & port).
/// - `NN_PT_NN2`: unsolicited-IP reply from a socket with a distinct concrete
///   local IP in the same address family as `peer` (preferring the same port
///   to isolate IP restriction). Unspecified binds (`0.0.0.0` / `::`) never
///   satisfy this check because the kernel may route them out the same IP.
/// - `NN_PT_NN3`: unsolicited-port reply from a socket with a distinct local
///   port in the same address family as `peer`, **preferring the same local
///   IP** so an Address-Restricted Cone NAT accepts it and is not misclassified
///   as Port-Restricted Cone; falls back to a distinct IP + distinct port only
///   when no same-IP alternate-port socket is bound.
///
/// Never lies by replying from the same (or unspecified) IP for `NN_PT_NN2` or
/// from the same port for `NN_PT_NN3`, because doing so would falsify
/// `ipRestricted` or `portRestricted` inside `DetermineNatType`.
fn select_natify_reply_socket(
    socket_addrs: &[SocketAddr],
    socket: usize,
    peer: SocketAddr,
    port_type: u8,
) -> Option<usize> {
    let probe = match port_type {
        natneg::port_type::NEGOTIATION_1 => peer_nat_core::ReachabilityProbe::Solicited,
        natneg::port_type::NEGOTIATION_2 => peer_nat_core::ReachabilityProbe::AlternateIp,
        natneg::port_type::NEGOTIATION_3 => peer_nat_core::ReachabilityProbe::AlternatePort,
        _ => return None,
    };
    probe.select_reply_socket(socket_addrs, socket, peer)
}

/// Answer a NATify `NN_NATIFY_REQUEST` (`NATify.c:DiscoverReachability`) with
/// `NN_ERTTEST` from the endpoint matching the requested reachability test;
/// see [`select_natify_reply_socket`].
async fn answer_natify_request<O: Observer>(
    shared: &Shared<O>,
    sockets: &[tokio::net::UdpSocket],
    socket_addrs: &[SocketAddr],
    socket: usize,
    peer: SocketAddr,
    datagram: &[u8],
    request: &natneg::NatifyRequest,
) {
    let observer = &shared.observer;
    let here = socket_addrs[socket];
    let Some(reply_socket) =
        select_natify_reply_socket(socket_addrs, socket, peer, request.port_type)
    else {
        observer.peer_event(
            "natneg",
            peer,
            &format!(
                "natify ert skipped for port_type {}: no bound socket satisfies the distinct \
                 IP/port requirement relative to {here}",
                request.port_type,
            ),
        );
        return;
    };
    let Some(packet) = natneg::ert_test(datagram) else {
        return;
    };
    send_reply(
        observer,
        &sockets[reply_socket],
        peer,
        &packet,
        || {
            format!(
                "natify ert_test sent for port_type {} from socket {} ({})",
                request.port_type, reply_socket, socket_addrs[reply_socket],
            )
        },
        |error| {
            format!(
                "natify ert_test failed for port_type {}: {error}",
                request.port_type
            )
        },
    )
    .await;
}

/// One CONNECT about to go on the wire: who it is for, in which version, and
/// which attempt it is.
///
/// Grouped rather than passed as seven arguments because every field has to
/// agree with the others — the socket with the target, the version with the
/// recipient — and a struct is what makes a mismatch a compile error at the
/// call site rather than a transposition.
#[derive(Clone, Copy, Debug)]
struct Delivery {
    socket: usize,
    target: SocketAddr,
    cookie: u32,
    version: Version,
    partner: SocketAddrV4,
    attempt: u32,
    final_attempt: bool,
}

/// Send one CONNECT to one side, from the socket that side's INIT arrived on.
///
/// Delivery is retried by [`Pending::due_connects`] until the peer
/// acknowledges it, so a send failure here is not the end of the attempt.
async fn deliver_connect<O: Observer>(
    shared: &Shared<O>,
    sockets: &[tokio::net::UdpSocket],
    delivery: Delivery,
) {
    let Delivery {
        socket,
        target,
        cookie,
        version,
        partner,
        attempt,
        final_attempt,
    } = delivery;
    // In the recipient's own version, not this build's: the version byte is
    // the one field a reply must take from the peer rather than decide.
    let packet = natneg::connect_versioned(
        version,
        cookie,
        partner.ip().octets(),
        partner.port(),
        natneg::Outcome::Introduced,
    );
    send_reply(
        &shared.observer,
        &sockets[socket],
        target,
        &packet,
        || {
            format!(
                "connect sent for {cookie:#010x}: partner {partner}, version {version} \
                 (attempt {attempt} of {CONNECT_ATTEMPTS}; resent every {} ms until the \
                 peer acknowledges it){}",
                CONNECT_RETRY.as_millis(),
                if final_attempt {
                    ", the last this service will send"
                } else {
                    ""
                },
            )
        },
        |error| {
            format!(
                "connect attempt {attempt} could not be sent for {cookie:#010x}, \
                 it will be retried: {error}"
            )
        },
    )
    .await;
}

/// Resend every CONNECT that is due and not yet acknowledged.
async fn retry_connects<O: Observer>(
    shared: &Shared<O>,
    sockets: &[tokio::net::UdpSocket],
    now: Instant,
) {
    // Claimed under the lock, then sent with it released: an observer
    // callback runs application code, and holding the registry across it
    // would stall every other socket behind it.
    let due = shared.pending().due_connects(now);
    for connect in due {
        shared.observer.peer_event(
            "natneg",
            connect.target,
            &format!(
                "connect unacknowledged for {:#010x} title={:?} index {}: resending",
                connect.cookie, connect.title, connect.client_index,
            ),
        );
        // Diagnostics may call application code. Re-check the exact generation
        // after that callback so a callback paused across revocation/reload
        // cannot send a stale retry.
        if !shared.is_generation_active(&connect.title, connect.generation_id) {
            continue;
        }
        deliver_connect(shared, sockets, connect.delivery()).await;
    }
}

/// Tell every lone side whose partner never arrived, once each.
///
/// A CONNECT carrying `FINISHED_ERROR_DEADBEAT_PARTNER` is what turns a
/// silent stall into a failure the title can report: the client maps that
/// byte to `nr_deadbeatpartner` and finishes. It is deliberately **not**
/// retried — `ProcessConnectPacket` acknowledges only `FINISHED_NOERROR`, so
/// there is no acknowledgement to wait for and a retry loop would never end.
///
/// Does nothing unless [`Policy::partner_wait`] is set, which is why an
/// existing embedder sees no new packet type by upgrading.
async fn fail_without_partner<O: Observer>(
    shared: &Shared<O>,
    sockets: &[tokio::net::UdpSocket],
    now: Instant,
) {
    // Claimed under the lock and sent with it released, like the retry pass:
    // an observer callback runs application code.
    let failed = shared.pending().expired_partners(now);
    for failure in failed {
        // Re-check exact generation before sending, matching `retry_connects`,
        // so an observer callback paused across revocation/reload cannot emit
        // a stale failure.
        if !shared.is_generation_active(&failure.title, failure.generation_id) {
            continue;
        }
        let packet = natneg::connect_versioned(
            failure.version,
            failure.cookie,
            [0, 0, 0, 0],
            0,
            natneg::Outcome::NoPartner,
        );
        let sent = sockets[failure.socket]
            .send_to(&packet, failure.target)
            .await;
        shared.observer.peer_event(
            "natneg",
            failure.target,
            &format!(
                "no partner for {:#010x} title={:?} index {} after {} ms: sending a connect \
                 carrying finished={} (FINISHED_ERROR_DEADBEAT_PARTNER), which this client \
                 maps to nr_deadbeatpartner and does not acknowledge, so it is sent once and \
                 this cookie is closed to further inits{}",
                failure.cookie,
                failure.title,
                failure.client_index,
                failure.waited.as_millis(),
                natneg::finished::DEADBEAT_PARTNER,
                match sent {
                    Ok(_) => String::new(),
                    Err(error) => format!("; the send failed and will not be retried: {error}"),
                },
            ),
        );
    }
}

/// Introduce pairs whose [`Readiness::AllRegistrationsOrGrace`] grace window
/// has elapsed without receiving every secondary probe (`NN_PT_NN2`/`NN_PT_NN3`).
async fn introduce_grace_ready<O: Observer>(
    shared: &Shared<O>,
    sockets: &[tokio::net::UdpSocket],
    socket_addrs: &[SocketAddr],
    now: Instant,
) {
    let pairs = shared.pending().grace_ready_pairs(now);
    for pair in pairs {
        if !shared.is_generation_active(&pair.title, pair.generation_id) {
            continue;
        }
        let missing_one = missing_registrations(&pair.one);
        let missing_two = missing_registrations(&pair.two);
        shared.observer.event(
            "natneg",
            &format!(
                "readiness grace fallback for {:#010x} title={:?}: introducing after {} ms \
                 with available mappings (index {} missing {:?}; index {} missing {:?})",
                pair.cookie,
                pair.title,
                pair.waited.as_millis(),
                pair.one.client_index,
                missing_one,
                pair.two.client_index,
                missing_two,
            ),
        );
        let scope = match pair.generation_id {
            Some(id) if shared.scope_provider.is_some() => ScopeCheck::Generation(id),
            _ => ScopeCheck::None,
        };
        introduce(
            shared,
            sockets,
            socket_addrs,
            &pair.title,
            pair.cookie,
            (&pair.one, &pair.two),
            scope,
        )
        .await;
    }
}

/// Scope liveness guard checked atomically under the `Pending` mutex before
/// arming each `CONNECT`.
enum ScopeCheck<'a> {
    None,
    Operation(&'a crate::lifecycle::OperationLease),
    Generation(crate::lifecycle::ScopeId),
}

impl ScopeCheck<'_> {
    fn is_scoped(&self) -> bool {
        !matches!(self, Self::None)
    }

    fn is_active_under_lock(&self, pending: &Pending, title: &str) -> bool {
        match self {
            Self::None => true,
            Self::Operation(op) => pending.is_operation_active(title, op),
            Self::Generation(id) => pending.is_generation_active(title, Some(*id)),
        }
    }

    fn is_handle_active(&self) -> bool {
        match self {
            Self::Operation(op) => op.handle().is_active(),
            Self::None | Self::Generation(_) => true,
        }
    }
}

/// Tell each side how to reach the other.
async fn introduce<O: Observer>(
    shared: &Shared<O>,
    sockets: &[tokio::net::UdpSocket],
    socket_addrs: &[SocketAddr],
    title: &str,
    cookie: u32,
    (one, two): (&Side, &Side),
    scope: ScopeCheck<'_>,
) {
    let observer = &shared.observer;
    observer.event(
        "natneg",
        &format!(
            "connect trace: {cookie:#010x} index {} (port_type {}, use_game_port {}, \
             mappings {}) <-> index {} (port_type {}, use_game_port {}, mappings {})",
            one.client_index,
            one.port_type,
            one.use_game_port,
            mappings(one),
            two.client_index,
            two.port_type,
            two.use_game_port,
            mappings(two),
        ),
    );
    if one.version != two.version {
        // Reachable only with Policy::pair_across_versions, since otherwise
        // these two were never offered to each other as partners.
        observer.event(
            "natneg",
            &format!(
                "anomaly: {}",
                Anomaly::MixedVersionPair {
                    this_side: (one.client_index, one.version),
                    other_side: (two.client_index, two.version),
                    paired: true,
                }
            ),
        );
    }
    for (target, partner) in [(one, two), (two, one)] {
        // Address and socket together: see `control_endpoint`. The CONNECT
        // leaves from the socket that observed this endpoint, not from
        // whichever socket the target's latest INIT happened to arrive on.
        let Mapping {
            socket: endpoint_socket,
            address: endpoint,
        } = control_endpoint(target, shared.policy.control_endpoint);
        let now = Instant::now();
        let partner_gp = partner
            .use_game_port
            .then(|| partner.mappings.get(&natneg::port_type::GAME))
            .flatten()
            .map(|mapping| (canonical_ip(mapping.address.ip()), mapping.address.port()));
        let private_pair_candidate = (canonical_ip(target.address.ip())
            == canonical_ip(partner.address.ip()))
        .then(|| {
            peer_nat_core::PrivatePairKey::from_optional(
                target.address.ip(),
                usable_local(target),
                usable_local(partner),
            )
        })
        .flatten();
        let (known_global_game_port, private_failed) = {
            let pending = shared.pending();
            let known_global = partner_gp
                .is_some_and(|(ip, port)| pending.is_known_global_game_port(ip, port, now));
            let failed_private = private_pair_candidate
                .as_ref()
                .is_some_and(|key| pending.has_recent_failed_private_pair(key, now));
            (known_global, failed_private)
        };
        let (chosen, reason, prediction) = connect_address_resolved(
            target,
            partner,
            socket_addrs,
            known_global_game_port,
            private_failed,
        );
        let (address, port, armed_private_pair) = match chosen {
            ConnectAddress::Private(address) => {
                (*address.ip(), address.port(), private_pair_candidate)
            }
            ConnectAddress::Public(address) => {
                let Some(mapped) = ipv4_addr(address.ip()) else {
                    observer.peer_event(
                        "natneg",
                        target.address,
                        "cannot introduce an IPv6 peer: a connect packet carries a 32-bit address",
                    );
                    continue;
                };
                (mapped, address.port(), None)
            }
        };
        // Which address was chosen and why, every time, and where the packet
        // itself is going — which is a separate question. A peer that cannot
        // reach the address we named leaves no trace of its own, so this is
        // the only record of what it was told to punch.
        observer.peer_event(
            "natneg",
            endpoint,
            &format!(
                "connect address for {cookie:#010x}: {} {address}:{port} ({reason}); \
                 delivered to {endpoint} ({:?}); partner public={} local={}",
                match chosen {
                    ConnectAddress::Private(_) => "private",
                    ConnectAddress::Public(_) => "public",
                },
                shared.policy.control_endpoint,
                advertised_mapping(partner),
                crate::OrAbsent(partner.local_address),
            ),
        );
        // Record the delivery before sending it, so the retry pass owns every
        // CONNECT this service has put on the wire. A pairing that names the
        // same address as the one already in flight sends nothing: the peer
        // is being retried on a timer, and an INIT resend arriving in the
        // meantime must not turn into a second stream of CONNECTs.
        let named = SocketAddrV4::new(address, port);
        let armed = {
            let mut pending = shared.pending();
            if !scope.is_active_under_lock(&pending, title) {
                break;
            }
            if let Some(pred) = prediction
                && pred.global_allocator
                && let Some((ip, gp_port)) = partner_gp
            {
                pending.record_global_game_port(ip, gp_port, now);
            }
            pending.arm_connect_impl(
                title,
                cookie,
                SideKey::of(target),
                named,
                armed_private_pair,
                Instant::now(),
                scope.is_scoped(),
            )
        };
        if !armed {
            if !scope.is_handle_active() {
                break;
            }
            observer.peer_event(
                "natneg",
                endpoint,
                &format!(
                    "connect for {cookie:#010x} naming {named} is already being delivered \
                     or acknowledged; not duplicating it"
                ),
            );
            continue;
        }
        // From the socket that observed the endpoint being addressed, not
        // whichever socket happens to be running this pairing.
        deliver_connect(
            shared,
            sockets,
            Delivery {
                socket: endpoint_socket,
                target: endpoint,
                cookie,
                version: target.version,
                partner: named,
                attempt: 1,
                final_attempt: CONNECT_ATTEMPTS <= 1,
            },
        )
        .await;
    }
}

/// Render a side's per-port-type mappings for a log line.
fn mappings(side: &Side) -> String {
    side.mappings
        .iter()
        .map(|(port_type, mapping)| {
            // The socket is part of the line because a mapping addressed from
            // the wrong one is dropped by the peer's NAT, and that is
            // otherwise invisible in a capture.
            format!("{port_type}={}(socket {})", mapping.address, mapping.socket)
        })
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
mod tests;
