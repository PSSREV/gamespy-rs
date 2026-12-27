//! Keepalives and heartbeat refreshes: what is answered, what carries a
//! session's deadline forward, and what does neither.

use super::test_util::{
    SECRET, TITLE, Wire, answer_payload, heartbeat_with, keepalive_packet, response_packet, title,
};
use super::*;
use crate::discovery::Backend;
use crate::observe::Observer;
use crate::registry::{Policy, SessionRegistry};
use std::sync::{Arc, Mutex};

const INSTANCE: InstanceKey = [0x6e, 0x8a, 0x73, 0xcd];

#[derive(Debug, Default)]
struct Plain;

impl Policy for Plain {
    type Preferences = ();
    fn heartbeat(&mut self, _: SessionId, _: &mut SessionData, _: Instant) {}
    fn keepalive(&mut self, _: SessionId, _: &SessionData, _: Instant) {}
}

struct Live {
    registry: Mutex<SessionRegistry<Plain>>,
    clock: Mutex<Instant>,
    events: Mutex<Vec<String>>,
}

impl Live {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            registry: Mutex::new(SessionRegistry::new()),
            clock: Mutex::new(Instant::now()),
            events: Mutex::new(Vec::new()),
        })
    }
    fn now(&self) -> Instant {
        *self.clock.lock().unwrap()
    }
    fn advance(&self, by: Duration) {
        *self.clock.lock().unwrap() += by;
    }
    fn events(&self) -> Vec<String> {
        self.events.lock().unwrap().clone()
    }
    fn events_matching(&self, needle: &str) -> Vec<String> {
        self.events()
            .into_iter()
            .filter(|event| event.contains(needle))
            .collect()
    }
    fn listed(&self) -> Vec<(SessionId, SessionData)> {
        let now = self.now();
        self.registry
            .lock()
            .unwrap()
            .listable(now)
            .into_iter()
            .map(|(id, data)| (id, data.clone()))
            .collect()
    }
    fn held(&self) -> usize {
        self.registry.lock().unwrap().len()
    }
}

impl Observer for Live {
    fn peer_event(&self, service: &str, peer: SocketAddr, message: &str) {
        self.events
            .lock()
            .unwrap()
            .push(format!("[{service}] {peer} {message}"));
    }
}

impl Backend for Live {
    fn heartbeat(&self, id: SessionId, data: SessionData, _: Instant) {
        self.registry
            .lock()
            .unwrap()
            .heartbeat(id, data, self.now());
    }
    fn keepalive(&self, id: SessionId, _: Instant) -> KeepaliveOutcome {
        self.registry.lock().unwrap().keepalive(id, self.now())
    }
    fn refresh(&self, id: SessionId, _: Instant) -> KeepaliveOutcome {
        self.registry.lock().unwrap().refresh(id, self.now())
    }
    fn exit(&self, id: &SessionId) -> bool {
        self.registry.lock().unwrap().exit(id)
    }
    fn sweep(&self, _: Instant) -> Vec<SessionId> {
        self.registry.lock().unwrap().sweep(self.now())
    }
    fn availability(&self, id: &SessionId, _: Instant) -> Availability {
        self.registry.lock().unwrap().availability(id, self.now())
    }
    fn listable(&self, _: Instant) -> Vec<(SessionId, SessionData)> {
        self.listed()
    }
    fn select(
        &self,
        _: &str,
        sessions: Vec<(SessionId, SessionData)>,
    ) -> Vec<(SessionId, SessionData)> {
        sessions
    }
    fn fill_random(&self, bytes: &mut [u8]) -> Result<(), String> {
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = 0x40u8.wrapping_add(index as u8);
        }
        Ok(())
    }
    fn query_port(&self) -> u16 {
        0
    }
}

fn heartbeat(extra: &[(&str, &str)]) -> Vec<u8> {
    let mut all = vec![("hostport", "7777")];
    all.extend_from_slice(extra);
    heartbeat_with(INSTANCE, TITLE, &all)
}

fn keepalive(instance_key: InstanceKey) -> Vec<u8> {
    keepalive_packet(instance_key)
}

fn assert_is_keepalive_reply(packet: &[u8], instance_key: InstanceKey) {
    assert_eq!(packet.len(), qr2::MASTER_HEADER_LEN);
    assert_eq!(&packet[..2], &qr2::MASTER_MAGIC);
    assert_eq!(packet[2], qr2::packet_type::KEEPALIVE);
    assert_eq!(&packet[3..7], &instance_key);
}

struct KeepaliveHarness {
    wire: Wire,
    live: Arc<Live>,
    registry: SharedRegistry,
    title: DiscoveryTitle,
    challenges: Challenges,
}

impl KeepaliveHarness {
    fn new() -> Self {
        Self::with_wire(Wire::new())
    }
    fn unsendable() -> Self {
        Self::with_wire(Wire::unsendable())
    }
    fn with_wire(wire: Wire) -> Self {
        let live = Live::new();
        Self {
            wire,
            registry: live.clone(),
            live,
            title: title(),
            challenges: Challenges::new(),
        }
    }
    fn unverified(&self, datagram: &[u8]) -> bool {
        handle(&self.wire.master, self.wire.peer, datagram, &self.registry)
    }
    fn verified(&mut self, datagram: &[u8]) -> bool {
        handle_with_challenges(
            &self.wire.master,
            self.wire.peer,
            datagram,
            &self.title,
            &self.registry,
            &mut self.challenges,
        )
    }
    fn admit(&mut self) {
        assert!(self.verified(&heartbeat(&[])));
        let challenge = self.wire.challenge_sent().unwrap();
        let reply = response_packet(INSTANCE, &answer_payload(SECRET, &challenge));
        assert!(self.verified(&reply));
    }
}

#[test]
fn a_live_hosts_keepalive_is_answered_from_the_receiving_socket() {
    let fx = KeepaliveHarness::new();
    assert!(fx.unverified(&heartbeat(&[])));
    fx.wire.drain_challenge();
    let announced = fx.live.listed();
    assert_eq!(announced.len(), 1);

    fx.live.advance(Duration::from_secs(80));
    assert!(fx.unverified(&keepalive(INSTANCE)));

    let (packet, from) = fx.wire.next().expect("a live host's keepalive is answered");
    assert_is_keepalive_reply(&packet, INSTANCE);
    assert_eq!(from, fx.wire.master.local_addr().unwrap());

    fx.live.advance(Duration::from_secs(80));
    let still = fx.live.listed();
    assert_eq!(still.len(), 1);
    assert_eq!(still[0].1, announced[0].1);
}

#[test]
fn an_unknown_instance_is_not_answered_and_registers_nothing() {
    let fx = KeepaliveHarness::new();
    assert!(fx.unverified(&keepalive(INSTANCE)));
    fx.wire.assert_silent();
    assert_eq!(fx.live.held(), 0);
    assert_eq!(fx.live.events_matching("no heartbeat on record").len(), 1);
}

#[test]
fn an_expired_session_is_not_revived_and_not_answered() {
    let fx = KeepaliveHarness::new();
    assert!(fx.unverified(&heartbeat(&[])));
    fx.wire.drain_challenge();

    fx.live
        .advance(crate::registry::DEFAULT_TTL + Duration::from_secs(1));
    assert_eq!(fx.live.held(), 1);
    assert!(fx.live.listed().is_empty());

    assert!(fx.unverified(&keepalive(INSTANCE)));
    fx.wire.assert_silent();
    assert!(fx.live.listed().is_empty());
    assert_eq!(
        fx.live.events_matching("deadline had already passed").len(),
        1
    );

    let id = SessionId::new(fx.wire.peer, INSTANCE);
    assert_eq!(fx.live.sweep(fx.live.now()), vec![id]);
    assert_eq!(fx.live.held(), 0);
}

#[test]
fn a_pending_only_host_is_not_answered() {
    let mut fx = KeepaliveHarness::new();
    assert!(fx.verified(&heartbeat(&[])));
    fx.wire.drain_challenge();
    assert_eq!(fx.live.held(), 0);

    assert!(fx.verified(&keepalive(INSTANCE)));
    fx.wire.assert_silent();
    assert_eq!(fx.live.held(), 0);
    assert_eq!(fx.live.events_matching("still pending").len(), 1);
}

#[test]
fn a_keepalive_after_an_exit_is_not_answered() {
    let fx = KeepaliveHarness::new();
    assert!(fx.unverified(&heartbeat(&[])));
    fx.wire.drain_challenge();
    assert!(fx.unverified(&heartbeat(&[("statechanged", "2")])));
    assert_eq!(fx.live.held(), 0);

    assert!(fx.unverified(&keepalive(INSTANCE)));
    fx.wire.assert_silent();
    assert_eq!(fx.live.held(), 0);
}

#[test]
fn a_reply_that_cannot_be_sent_leaves_the_refreshed_deadline_intact() {
    let fx = KeepaliveHarness::unsendable();
    assert!(fx.unverified(&heartbeat(&[])));
    assert_eq!(fx.live.listed().len(), 1);

    fx.live.advance(Duration::from_secs(80));
    assert!(fx.unverified(&keepalive(INSTANCE)));
    assert_eq!(
        fx.live
            .events_matching("the answer could not be sent")
            .len(),
        1
    );
    assert_eq!(
        fx.live.events_matching("session deadline refreshed").len(),
        1
    );

    fx.live.advance(Duration::from_secs(80));
    assert_eq!(fx.live.listed().len(), 1);
}

#[test]
fn a_full_heartbeat_restores_an_expired_session_and_its_keepalives_are_answered_again() {
    let fx = KeepaliveHarness::new();
    assert!(fx.unverified(&heartbeat(&[])));
    fx.wire.drain_challenge();

    fx.live
        .advance(crate::registry::DEFAULT_TTL + Duration::from_secs(1));
    let id = SessionId::new(fx.wire.peer, INSTANCE);
    assert_eq!(fx.live.sweep(fx.live.now()), vec![id]);

    assert!(fx.unverified(&keepalive(INSTANCE)));
    fx.wire.assert_silent();
    assert_eq!(fx.live.held(), 0);

    assert!(fx.unverified(&heartbeat(&[("numplayers", "3")])));
    fx.wire.drain_challenge();
    let restored = fx.live.listed();
    assert_eq!(restored.len(), 1);
    assert_eq!(restored[0].1.baseline.numplayers, Some(3));

    assert!(fx.unverified(&keepalive(INSTANCE)));
    let (packet, _) = fx.wire.next().expect("the restored session is live");
    assert_is_keepalive_reply(&packet, INSTANCE);
}

#[test]
fn every_outcome_records_the_instance_key_and_the_source_port() {
    let fx = KeepaliveHarness::new();
    let key = crate::observe::hex(&INSTANCE);
    let port = fx.wire.peer.port().to_string();

    fx.unverified(&keepalive(INSTANCE));
    fx.unverified(&heartbeat(&[]));
    fx.wire.drain_challenge();
    fx.unverified(&keepalive(INSTANCE));
    fx.wire.next().expect("answered");
    fx.live
        .advance(crate::registry::DEFAULT_TTL + Duration::from_secs(1));
    fx.unverified(&keepalive(INSTANCE));

    let lines = fx.live.events_matching("keepalive");
    assert_eq!(lines.len(), 3, "{lines:#?}");
    for line in &lines {
        assert!(line.contains(&format!("instance {key}")), "{line:?}");
        assert!(line.contains(&port), "{line:?}");
    }
}

#[test]
fn a_verified_hosts_heartbeat_carries_its_own_deadline() {
    let mut fx = KeepaliveHarness::new();
    fx.admit();
    let admitted_snapshot = fx.live.listed();
    assert_eq!(admitted_snapshot.len(), 1);
    assert!(fx.live.events_matching("deadline refreshed").is_empty());

    for round in 1..=3 {
        fx.live.advance(Duration::from_secs(60));
        fx.challenges.cancel(fx.wire.peer, INSTANCE);
        assert!(fx.verified(&heartbeat(&[("numplayers", "4")])));
        fx.wire.drain_challenge();
        assert_eq!(
            fx.live.listed().len(),
            1,
            "the host's own heartbeat kept it listed at round {round}"
        );
    }

    assert_eq!(fx.live.listed()[0].1, admitted_snapshot[0].1);
    let refreshes = fx
        .live
        .events_matching("heartbeat: session deadline refreshed");
    assert_eq!(refreshes.len(), 3, "{refreshes:#?}");
    for line in &refreshes {
        assert!(line.contains(&crate::observe::hex(&INSTANCE)), "{line:?}");
    }
}

#[test]
fn a_heartbeat_does_not_revive_an_expired_session() {
    let mut fx = KeepaliveHarness::new();
    fx.admit();
    assert_eq!(fx.live.listed().len(), 1);

    fx.live
        .advance(crate::registry::DEFAULT_TTL + Duration::from_secs(1));
    fx.challenges.cancel(fx.wire.peer, INSTANCE);
    assert!(fx.verified(&heartbeat(&[("numplayers", "4")])));

    assert!(fx.live.listed().is_empty());
    assert_eq!(fx.live.held(), 1);
    let late = fx.live.events_matching("deadline had already passed");
    assert_eq!(late.len(), 1, "{late:#?}");
    assert!(late[0].contains("nothing refreshed"), "{:?}", late[0]);

    let challenge = fx.wire.challenge_sent().unwrap();
    let reply = response_packet(INSTANCE, &answer_payload(SECRET, &challenge));
    assert!(fx.verified(&reply));
    let relisted = fx.live.listed();
    assert_eq!(relisted.len(), 1);
    assert_eq!(relisted[0].1.baseline.numplayers, Some(4));
}
