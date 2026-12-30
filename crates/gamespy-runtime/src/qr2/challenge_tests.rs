//! Verified admission: what promotes a pending registration and what does not.
//!
//! These drive [`handle_with_challenges`] over a real loopback socket pair, so
//! the challenge each test answers is the one that actually went on the wire
//! rather than one the test computed for itself.

use super::test_util::{
    SECRET, TITLE, Wire, answer_payload, heartbeat_with, keepalive_packet, response_packet, title,
};
use super::*;
use crate::discovery::Backend;
use crate::observe::Observer;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

const OTHER_SECRET: &str = "Xn221z";
const INSTANCE: InstanceKey = [1, 2, 3, 4];

struct Recorder {
    sessions: Mutex<Vec<(SessionId, SessionData)>>,
    hook_calls: Mutex<u32>,
    keepalives: Mutex<u32>,
    exits: Mutex<u32>,
    nonce: AtomicU64,
    randomness: bool,
    registered_keys: Vec<Arc<str>>,
}

impl Recorder {
    fn with_randomness(randomness: bool) -> Arc<Self> {
        Self::with_keys(randomness, &[])
    }

    fn with_keys(randomness: bool, keys: &[&str]) -> Arc<Self> {
        Arc::new(Self {
            sessions: Mutex::new(Vec::new()),
            hook_calls: Mutex::new(0),
            keepalives: Mutex::new(0),
            exits: Mutex::new(0),
            nonce: AtomicU64::new(1),
            randomness,
            registered_keys: keys.iter().map(|&k| Arc::<str>::from(k)).collect(),
        })
    }

    fn has(&self, id: &SessionId) -> bool {
        self.sessions
            .lock()
            .unwrap()
            .iter()
            .any(|(held, _)| held == id)
    }

    fn hook_calls(&self) -> u32 {
        *self.hook_calls.lock().unwrap()
    }

    fn listed(&self) -> Vec<(SessionId, SessionData)> {
        self.sessions.lock().unwrap().clone()
    }

    fn listed_key_count(&self) -> Option<usize> {
        self.listed().first().map(|(_, data)| data.key_count())
    }
}

impl Observer for Recorder {}

impl Backend for Recorder {
    fn heartbeat(&self, id: SessionId, data: SessionData, _: Instant) {
        *self.hook_calls.lock().unwrap() += 1;
        let mut sessions = self.sessions.lock().unwrap();
        sessions.retain(|(held, _)| *held != id);
        sessions.push((id, data));
    }
    fn keepalive(&self, id: SessionId, _: Instant) -> KeepaliveOutcome {
        *self.keepalives.lock().unwrap() += 1;
        self.refresh(id, Instant::now())
    }
    fn refresh(&self, id: SessionId, _: Instant) -> KeepaliveOutcome {
        if self.has(&id) {
            KeepaliveOutcome::Refreshed
        } else {
            KeepaliveOutcome::UnknownInstance
        }
    }
    fn exit(&self, id: &SessionId) -> bool {
        *self.exits.lock().unwrap() += 1;
        let mut sessions = self.sessions.lock().unwrap();
        let before = sessions.len();
        sessions.retain(|(held, _)| held != id);
        sessions.len() != before
    }
    fn sweep(&self, _: Instant) -> Vec<SessionId> {
        Vec::new()
    }
    fn availability(&self, id: &SessionId, _: Instant) -> Availability {
        if self.has(id) {
            Availability::Listable
        } else {
            Availability::Gone
        }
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
        if !self.randomness {
            return Err("no entropy source in this test".into());
        }
        let seed = self.nonce.fetch_add(1, Ordering::Relaxed);
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = seed.wrapping_mul(0x9E37_79B9).wrapping_add(index as u64) as u8;
        }
        Ok(())
    }
    fn query_port(&self) -> u16 {
        0
    }
    fn is_registered_key(&self, key: &str) -> bool {
        self.registered_keys.iter().any(|k| k.as_ref() == key)
    }
    fn registered_key(&self, key: &str) -> Option<Arc<str>> {
        self.registered_keys
            .iter()
            .find(|k| k.as_ref() == key)
            .cloned()
    }
}

fn heartbeat(extra: &[(&str, &str)]) -> Vec<u8> {
    heartbeat_with(INSTANCE, TITLE, extra)
}

fn named_heartbeat(name: &str) -> Vec<u8> {
    heartbeat_with(INSTANCE, name, &[])
}

fn answer_packet(secret: &str, challenge: &str) -> Vec<u8> {
    response_packet(INSTANCE, &answer_payload(secret, challenge))
}

struct Harness {
    wire: Wire,
    recorder: Arc<Recorder>,
    registry: SharedRegistry,
    title: DiscoveryTitle,
    challenges: Challenges,
}

impl Harness {
    fn new() -> Self {
        Self::with_randomness(true)
    }

    fn without_randomness() -> Self {
        Self::with_randomness(false)
    }

    fn with_randomness(randomness: bool) -> Self {
        let recorder = Recorder::with_randomness(randomness);
        Self {
            wire: Wire::new(),
            registry: recorder.clone(),
            recorder,
            title: title(),
            challenges: Challenges::new(),
        }
    }

    fn feed(&mut self, datagram: &[u8]) -> bool {
        self.feed_from(self.wire.peer, datagram)
    }

    fn feed_from(&mut self, peer: SocketAddr, datagram: &[u8]) -> bool {
        handle_with_challenges(
            &self.wire.master,
            peer,
            datagram,
            &self.title,
            &self.registry,
            &mut self.challenges,
        )
    }

    fn admit(&mut self, extra: &[(&str, &str)]) -> String {
        self.feed(&heartbeat(extra));
        let challenge = self.wire.challenge_sent().unwrap();
        self.feed(&answer_packet(SECRET, &challenge));
        challenge
    }
}

#[test]
fn a_first_heartbeat_is_retained_and_listed_nowhere() {
    let mut fx = Harness::new();
    assert!(fx.feed(&heartbeat(&[])));
    assert_eq!(fx.recorder.hook_calls(), 0);
    assert!(fx.recorder.listed().is_empty());
    assert_eq!(fx.challenges.len(), 1);

    let challenge = fx.wire.challenge_sent().expect("a challenge must be sent");
    assert!(challenge.len() > qr2::CHALLENGE_TAIL_LEN);
    assert_eq!(challenge.len(), NONCE_BYTES * 2 + qr2::CHALLENGE_TAIL_LEN);
}

#[test]
fn a_correct_response_lists_the_retained_heartbeat_once() {
    let mut fx = Harness::new();
    let challenge = fx.admit(&[("hostname", "Lobby"), ("gamename", "")]);
    assert_eq!(fx.recorder.hook_calls(), 1);
    assert_eq!(fx.recorder.listed().len(), 1);
    assert_eq!(fx.challenges.len(), 0);

    // Replayed response admits nothing.
    fx.feed(&answer_packet(SECRET, &challenge));
    assert_eq!(fx.recorder.hook_calls(), 1);
}

#[test]
fn a_response_under_the_wrong_secret_admits_nothing() {
    let mut fx = Harness::new();
    fx.feed(&heartbeat(&[]));
    let challenge = fx.wire.challenge_sent().unwrap();
    fx.feed(&answer_packet(OTHER_SECRET, &challenge));
    assert_eq!(fx.recorder.hook_calls(), 0);
    assert_eq!(fx.challenges.len(), 1);
}

#[test]
fn a_malformed_response_admits_nothing() {
    let mut fx = Harness::new();
    fx.feed(&heartbeat(&[]));
    let challenge = fx.wire.challenge_sent().unwrap();
    let correct = answer_payload(SECRET, &challenge);

    for payload in [
        Vec::new(),
        b"garbage".to_vec(),
        correct[..correct.len() - 2].to_vec(),
        [correct.as_slice(), b"A"].concat(),
    ] {
        fx.feed(&response_packet(INSTANCE, &payload));
        assert_eq!(fx.recorder.hook_calls(), 0, "payload {payload:?} admitted");
    }

    fx.feed(&response_packet(INSTANCE, &correct));
    assert_eq!(fx.recorder.hook_calls(), 1);
}

#[test]
fn a_stale_response_cannot_admit_a_later_generation() {
    let mut fx = Harness::new();
    let first = fx.admit(&[]);
    assert_eq!(fx.recorder.hook_calls(), 1);

    fx.feed(&heartbeat(&[]));
    let second = fx.wire.challenge_sent().unwrap();
    assert_ne!(first, second);

    fx.feed(&answer_packet(SECRET, &first));
    assert_eq!(fx.recorder.hook_calls(), 1);
    assert_eq!(fx.recorder.listed().len(), 1);
}

#[test]
fn a_response_from_another_source_port_admits_nothing() {
    let mut fx = Harness::new();
    fx.feed(&heartbeat(&[]));
    let challenge = fx.wire.challenge_sent().unwrap();

    let elsewhere = SocketAddr::new(fx.wire.peer.ip(), fx.wire.peer.port().wrapping_add(1));
    fx.feed_from(elsewhere, &answer_packet(SECRET, &challenge));
    assert_eq!(fx.recorder.hook_calls(), 0);
    assert_eq!(fx.challenges.len(), 1);
}

#[test]
fn a_generation_is_not_admitted_against_another_title() {
    let mut fx = Harness::new();
    fx.feed(&heartbeat(&[]));
    let challenge = fx.wire.challenge_sent().unwrap();

    let beta = DiscoveryTitle::new("beta", OTHER_SECRET).unwrap();
    handle_with_challenges(
        &fx.wire.master,
        fx.wire.peer,
        &answer_packet(OTHER_SECRET, &challenge),
        &beta,
        &fx.registry,
        &mut fx.challenges,
    );
    assert_eq!(fx.recorder.hook_calls(), 0);
    assert_eq!(fx.challenges.len(), 1);
}

#[test]
fn a_retransmission_keeps_the_challenge_and_takes_the_newer_snapshot() {
    let mut fx = Harness::new();
    fx.feed(&heartbeat(&[]));
    let first = fx.wire.challenge_sent().unwrap();

    fx.feed(&heartbeat(&[("hostname", "x"), ("numplayers", "4")]));
    assert_eq!(fx.wire.challenge_sent().unwrap(), first);
    assert_eq!(fx.challenges.len(), 1);

    fx.feed(&answer_packet(SECRET, &first));
    assert_eq!(fx.recorder.hook_calls(), 1);
    assert_eq!(fx.recorder.listed_key_count(), Some(3));
}

#[test]
fn an_exit_cancels_a_pending_generation() {
    let mut fx = Harness::new();
    fx.feed(&heartbeat(&[]));
    let challenge = fx.wire.challenge_sent().unwrap();

    fx.feed(&heartbeat(&[("statechanged", "2")]));
    assert_eq!(fx.challenges.len(), 0);

    fx.feed(&answer_packet(SECRET, &challenge));
    assert_eq!(fx.recorder.hook_calls(), 0);
}

#[test]
fn an_exit_still_removes_an_admitted_session() {
    let mut fx = Harness::new();
    fx.admit(&[]);
    assert_eq!(fx.recorder.listed().len(), 1);

    fx.feed(&heartbeat(&[("statechanged", "2")]));
    assert!(fx.recorder.listed().is_empty());
}

#[test]
fn same_nat_other_port_cannot_exit_or_steal_admitted_session() {
    let mut fx = Harness::new();
    fx.admit(&[("hostname", "owner")]);
    assert_eq!(fx.recorder.listed().len(), 1);
    assert_eq!(fx.recorder.hook_calls(), 1);

    // Another host behind the same NAT with the same instance key cannot exit the live session.
    let other_host = UdpSocket::bind("127.0.0.1:0").unwrap();
    other_host
        .set_read_timeout(Some(Duration::from_millis(150)))
        .unwrap();
    let other_peer = other_host.local_addr().unwrap();
    assert_ne!(other_peer.port(), fx.wire.peer.port());
    fx.feed_from(other_peer, &heartbeat(&[("statechanged", "2")]));
    assert_eq!(
        fx.recorder.listed().len(),
        1,
        "different source port behind same NAT must not delist live owner"
    );

    // Keepalive from another port behind the same NAT must not refresh or get a reply.
    fx.feed_from(other_peer, &keepalive_packet(INSTANCE));
    assert_eq!(*fx.recorder.keepalives.lock().unwrap(), 0);
    assert!(other_host.recv_from(&mut [0u8; 256]).is_err());

    // An unverified heartbeat from another port must not overwrite the live owner's session.
    fx.feed_from(other_peer, &heartbeat(&[("hostname", "hijacked")]));
    assert_eq!(fx.recorder.hook_calls(), 1);
    assert_eq!(fx.recorder.listed()[0].1.source, fx.wire.peer);
}

#[test]
fn a_pending_keepalive_creates_nothing() {
    let mut fx = Harness::new();
    fx.feed(&heartbeat(&[]));
    assert_eq!(
        fx.challenges
            .pending_title(fx.wire.peer, INSTANCE, Instant::now()),
        Some(TITLE)
    );
    fx.feed(&keepalive_packet(INSTANCE));
    assert_eq!(fx.recorder.hook_calls(), 0);
    assert!(fx.recorder.listed().is_empty());
    assert_eq!(fx.challenges.len(), 1);
}

#[test]
fn an_admitted_host_keeps_its_session_while_re_verifying() {
    let mut fx = Harness::new();
    fx.admit(&[]);
    let admitted = fx.recorder.listed();
    assert_eq!(admitted.len(), 1);

    fx.feed(&heartbeat(&[("hostname", "renamed")]));
    assert_eq!(fx.recorder.hook_calls(), 1);
    assert_eq!(fx.recorder.listed(), admitted);
    assert_eq!(fx.challenges.len(), 1);
}

#[test]
fn an_expired_generation_admits_nothing() {
    let mut fx = Harness::new();
    fx.feed(&heartbeat(&[]));
    let challenge = fx.wire.challenge_sent().unwrap();

    let after = Instant::now() + CHALLENGE_TTL + Duration::from_secs(1);
    assert_eq!(
        fx.challenges.pending_title(fx.wire.peer, INSTANCE, after),
        None
    );
    assert_eq!(fx.challenges.sweep(after), vec![(fx.wire.peer, INSTANCE)]);
    assert_eq!(fx.challenges.len(), 0);

    fx.feed(&answer_packet(SECRET, &challenge));
    assert_eq!(fx.recorder.hook_calls(), 0);
}

#[test]
fn a_heartbeat_that_does_not_name_this_title_is_refused() {
    for datagram in [
        named_heartbeat("beta"),
        [
            &[qr2::packet_type::HEARTBEAT][..],
            &INSTANCE,
            b"hostname\0anonymous\0\0",
        ]
        .concat(),
        [
            &[qr2::packet_type::HEARTBEAT][..],
            &INSTANCE,
            b"gamename\0alpha\0gamename\0beta\0\0",
        ]
        .concat(),
    ] {
        let mut fx = Harness::new();
        assert!(fx.feed(&datagram));
        assert_eq!(fx.recorder.hook_calls(), 0);
        assert_eq!(fx.challenges.len(), 0);
        fx.wire.assert_silent();
    }
}

#[test]
fn the_gamename_check_ignores_case() {
    let mut fx = Harness::new();
    fx.feed(&named_heartbeat("ALPHA"));
    assert_eq!(fx.challenges.len(), 1);
    assert!(fx.wire.challenge_sent().is_some());
}

#[test]
fn a_randomness_failure_refuses_rather_than_sending_a_predictable_challenge() {
    let mut fx = Harness::without_randomness();
    assert!(fx.feed(&heartbeat(&[])));
    assert_eq!(fx.challenges.len(), 0);
    assert_eq!(fx.recorder.hook_calls(), 0);
    fx.wire.assert_silent();
}

#[test]
fn pending_registrations_have_no_hidden_ceiling() {
    let mut fx = Harness::new();
    for index in 0..1024 {
        let peer = SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)),
            (1024 + index) as u16,
        );
        fx.feed_from(peer, &heartbeat(&[]));
    }
    assert_eq!(fx.challenges.len(), 1024);

    let overflow = SocketAddr::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 2)),
        1024,
    );
    fx.feed_from(overflow, &heartbeat(&[]));
    assert_eq!(fx.challenges.len(), 1025);
    assert_eq!(
        fx.challenges
            .pending_title(overflow, INSTANCE, Instant::now()),
        Some(fx.title.game_name())
    );
    assert_eq!(fx.recorder.hook_calls(), 0);
}

#[test]
fn the_legacy_handler_still_lists_on_the_heartbeat_alone() {
    let fx = Harness::new();
    assert!(handle(
        &fx.wire.master,
        fx.wire.peer,
        &named_heartbeat("a-title-this-route-does-not-serve"),
        &fx.registry
    ));
    assert_eq!(fx.recorder.hook_calls(), 1);
    assert_eq!(fx.recorder.listed().len(), 1);
    assert_eq!(
        fx.wire.challenge_sent().unwrap().len(),
        qr2::CHALLENGE_TAIL_LEN
    );
}

#[test]
fn the_legacy_handler_does_not_check_a_response() {
    let fx = Harness::new();
    assert!(handle(
        &fx.wire.master,
        fx.wire.peer,
        &response_packet(INSTANCE, b"whatever\0"),
        &fx.registry
    ));
    assert_eq!(fx.recorder.hook_calls(), 0);
}

#[test]
fn verified_heartbeat_replaces_revoked_scope_pending_challenge() {
    let mut fx = Harness::new();
    let old_owner = crate::lifecycle::ScopeOwner::new();
    let old_scope = old_owner.handle();
    assert!(handle_scoped_with_challenges(
        &fx.wire.master,
        fx.wire.peer,
        &heartbeat(&[]),
        &fx.title,
        &fx.registry,
        &mut fx.challenges,
        &old_scope,
    ));
    let first_challenge = fx.wire.challenge_sent().unwrap();

    // Title reloads (old scope revoked, new generation scope active).
    old_owner.revoke();
    let new_owner = crate::lifecycle::ScopeOwner::new();
    let new_scope = new_owner.handle();
    assert!(handle_scoped_with_challenges(
        &fx.wire.master,
        fx.wire.peer,
        &heartbeat(&[]),
        &fx.title,
        &fx.registry,
        &mut fx.challenges,
        &new_scope,
    ));
    let second_challenge = fx.wire.challenge_sent().unwrap();
    assert_ne!(first_challenge, second_challenge);

    assert!(handle_scoped_with_challenges(
        &fx.wire.master,
        fx.wire.peer,
        &answer_packet(SECRET, &second_challenge),
        &fx.title,
        &fx.registry,
        &mut fx.challenges,
        &new_scope,
    ));
    assert_eq!(fx.recorder.hook_calls(), 1);
}

#[test]
fn placeholder_zero_publicport_falls_back_to_hostport() {
    let keys = qr2::KeyBlock::new(b"publicport\x000\0hostport\x007777\0localport\x000\0\0");
    let data = session_data_from(SocketAddr::from(([127, 0, 0, 1], 3074)), &keys, |_| None);
    assert_eq!(data.advertised_port, 7777);
    assert_eq!(data.local_port, None);
    assert_eq!(data.baseline.publicport, Some(0));
    assert_eq!(data.baseline.hostport, Some(7777));
    assert_eq!(data.baseline.localport, Some(0));
    assert!(data.custom.is_empty());
}

#[test]
fn baseline_keys_are_typed_and_only_registered_custom_keys_enter_wildcard_map() {
    let recorder = Recorder::with_keys(true, &["s11", "PROPERTY_OPTION_1"]);
    let registry: SharedRegistry = recorder.clone();
    let mut fx = Harness {
        wire: Wire::new(),
        recorder,
        registry,
        title: title(),
        challenges: Challenges::new(),
    };

    let mut extra: Vec<(String, String)> = vec![
        ("hostname".into(), "Lobby".into()),
        ("hostport".into(), "7777".into()),
        ("localip0".into(), "10.0.0.220".into()),
        ("localport".into(), "6500".into()),
        ("natneg".into(), "1".into()),
        ("numplayers".into(), "3".into()),
        ("maxplayers".into(), "8".into()),
        ("password".into(), "0".into()),
        ("s11".into(), "1".into()),
        ("s11".into(), "0".into()),
        ("PROPERTY_OPTION_1".into(), "arena".into()),
    ];
    for idx in 0..500 {
        extra.push((format!("unregistered_{idx}"), format!("junk_{idx}")));
    }
    let refs: Vec<(&str, &str)> = extra
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    fx.admit(&refs);

    let listed = fx.recorder.listed();
    assert_eq!(listed.len(), 1);
    let data = &listed[0].1;
    assert_eq!(data.baseline.gamename, Some(qr2::FieldValue::parse(TITLE)));
    assert_eq!(
        data.baseline.hostname,
        Some(qr2::FieldValue::parse("Lobby"))
    );
    assert_eq!(data.baseline.hostport, Some(7777));
    assert_eq!(
        data.baseline.localip0,
        Some(std::net::Ipv4Addr::new(10, 0, 0, 220))
    );
    assert_eq!(data.baseline.localport, Some(6500));
    assert_eq!(data.baseline.natneg, Some(true));
    assert_eq!(data.baseline.numplayers, Some(3));
    assert_eq!(data.baseline.maxplayers, Some(8));
    assert_eq!(data.baseline.password, Some(false));

    // Only registered qr2_register_key entries enter the wildcard map (first wins).
    assert_eq!(data.custom.len(), 2);
    assert_eq!(data.custom.get("s11"), Some(&qr2::FieldValue::Int(1)));
    assert_eq!(
        data.custom.get("PROPERTY_OPTION_1"),
        Some(&qr2::FieldValue::parse("arena"))
    );
    assert!(!data.contains_key("unregistered_0"));
    assert!(!data.contains_key("unregistered_499"));

    // Registered key handle is shared with the title's interned Arc<str>.
    let (stored_key, _) = data.custom.get_key_value("s11").unwrap();
    assert!(Arc::ptr_eq(stored_key, &fx.recorder.registered_keys[0]));
}

#[test]
fn scoped_qr2_callbacks_can_reenter_scope_without_deadlocking() {
    struct ReentrantBackend {
        inner: Arc<Recorder>,
        scope: crate::lifecycle::ScopeHandle,
    }
    impl Observer for ReentrantBackend {
        fn peer_event(&self, _: &str, _: SocketAddr, _: &str) {
            let _ = self.scope.is_active();
            let _ = self.scope.admit();
        }
    }
    impl Backend for ReentrantBackend {
        fn heartbeat(&self, id: SessionId, data: SessionData, now: Instant) {
            assert!(self.scope.is_active());
            let _nested = self.scope.admit().unwrap();
            self.inner.heartbeat(id, data, now);
        }
        fn keepalive(&self, id: SessionId, now: Instant) -> KeepaliveOutcome {
            self.inner.keepalive(id, now)
        }
        fn refresh(&self, id: SessionId, now: Instant) -> KeepaliveOutcome {
            assert!(self.scope.is_active());
            let _nested = self.scope.admit().unwrap();
            self.inner.refresh(id, now)
        }
        fn exit(&self, id: &SessionId) -> bool {
            assert!(self.scope.is_active());
            let _nested = self.scope.admit().unwrap();
            self.inner.exit(id)
        }
        fn sweep(&self, now: Instant) -> Vec<SessionId> {
            self.inner.sweep(now)
        }
        fn availability(&self, id: &SessionId, now: Instant) -> Availability {
            self.inner.availability(id, now)
        }
        fn listable(&self, now: Instant) -> Vec<(SessionId, SessionData)> {
            self.inner.listable(now)
        }
        fn select(
            &self,
            filter: &str,
            sessions: Vec<(SessionId, SessionData)>,
        ) -> Vec<(SessionId, SessionData)> {
            self.inner.select(filter, sessions)
        }
        fn fill_random(&self, bytes: &mut [u8]) -> Result<(), String> {
            self.inner.fill_random(bytes)
        }
        fn query_port(&self) -> u16 {
            self.inner.query_port()
        }
    }

    let owner = crate::lifecycle::ScopeOwner::new();
    let scope = owner.handle();
    let inner = Recorder::with_randomness(true);
    let registry: SharedRegistry = Arc::new(ReentrantBackend {
        inner: inner.clone(),
        scope: scope.clone(),
    });
    let wire = Wire::new();
    let title = title();
    let mut challenges = Challenges::new();

    // Heartbeat -> challenge -> admit -> refresh heartbeat -> exit all re-enter scope.
    assert!(handle_scoped_with_challenges(
        &wire.master,
        wire.peer,
        &heartbeat(&[("hostname", "Arena")]),
        &title,
        &registry,
        &mut challenges,
        &scope,
    ));
    let challenge = wire.challenge_sent().unwrap();
    assert!(handle_scoped_with_challenges(
        &wire.master,
        wire.peer,
        &answer_packet(SECRET, &challenge),
        &title,
        &registry,
        &mut challenges,
        &scope,
    ));
    assert_eq!(inner.listed().len(), 1);
    assert!(handle_scoped_with_challenges(
        &wire.master,
        wire.peer,
        &heartbeat(&[("hostname", "Arena2")]),
        &title,
        &registry,
        &mut challenges,
        &scope,
    ));
    wire.drain_challenge();
    assert!(handle_scoped_with_challenges(
        &wire.master,
        wire.peer,
        &heartbeat(&[("statechanged", "2")]),
        &title,
        &registry,
        &mut challenges,
        &scope,
    ));
    assert!(inner.listed().is_empty());
    drop(owner);
}

#[test]
fn verified_host_can_rebind_nat_source_port_with_matching_local_identity() {
    let mut fx = Harness::new();
    fx.admit(&[
        ("hostname", "owner"),
        ("localip0", "192.168.1.50"),
        ("localport", "6500"),
    ]);
    assert_eq!(fx.recorder.listed()[0].1.source, fx.wire.peer);

    // Another host behind the same NAT with a different localip0 still cannot take over.
    let impostor = UdpSocket::bind("127.0.0.1:0").unwrap();
    impostor
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let impostor_peer = impostor.local_addr().unwrap();
    fx.feed_from(
        impostor_peer,
        &heartbeat(&[
            ("hostname", "hijacked"),
            ("localip0", "192.168.1.51"),
            ("localport", "6500"),
        ]),
    );
    let mut buf = [0u8; 256];
    let (len, _) = impostor.recv_from(&mut buf).unwrap();
    let ch_impostor = std::str::from_utf8(&buf[7..len - 1]).unwrap().to_owned();
    fx.feed_from(impostor_peer, &answer_packet(SECRET, &ch_impostor));
    assert_eq!(fx.recorder.listed()[0].1.source, fx.wire.peer);

    // Legitimate host whose NAT rebound its UDP port sends matching localip0/localport
    // and answers the fresh challenge -> source mapping updates cleanly.
    let rebound = UdpSocket::bind("127.0.0.1:0").unwrap();
    rebound
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let rebound_peer = rebound.local_addr().unwrap();
    fx.feed_from(
        rebound_peer,
        &heartbeat(&[
            ("hostname", "owner-rebound"),
            ("localip0", "192.168.1.50"),
            ("localport", "6500"),
        ]),
    );
    let (len, _) = rebound.recv_from(&mut buf).unwrap();
    let ch_rebound = std::str::from_utf8(&buf[7..len - 1]).unwrap().to_owned();
    fx.feed_from(rebound_peer, &answer_packet(SECRET, &ch_rebound));
    assert_eq!(fx.recorder.listed().len(), 1);
    assert_eq!(fx.recorder.listed()[0].1.source, rebound_peer);
}
