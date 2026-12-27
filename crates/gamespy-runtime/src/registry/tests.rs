use super::*;
#[derive(Debug, Default)]
struct Metadata {
    heartbeats: usize,
    keepalives: usize,
    refreshes: usize,
}
impl Policy for Metadata {
    type Preferences = ();
    fn heartbeat(&mut self, _: SessionId, _: &mut SessionData, _: Instant) {
        self.heartbeats += 1;
    }
    fn keepalive(&mut self, _: SessionId, _: &SessionData, _: Instant) {
        self.keepalives += 1;
    }
    fn refresh(&mut self, _: SessionId, _: &SessionData, _: Instant) {
        self.refreshes += 1;
    }
}
#[test]
fn registration_stores_typed_baseline_and_custom_keys_and_emits_policy_callbacks() {
    let mut registry = SessionRegistry::<Metadata>::with_ttl(Duration::from_secs(5));
    let now = Instant::now();
    let peer = "127.0.0.1:1234".parse().unwrap();
    let id = SessionId::new(peer, [1, 2, 3, 4]);
    assert_eq!(
        registry.keepalive(id, now),
        KeepaliveOutcome::UnknownInstance
    );
    let baseline = qr2::BaselineKeys {
        hostport: Some(1234),
        natneg: Some(true),
        ..Default::default()
    };
    let mut custom = HashMap::new();
    custom.insert(Arc::<str>::from("s11"), qr2::FieldValue::Int(1));
    registry.heartbeat(
        id,
        SessionData {
            preferences: (),
            source: peer,
            advertised_port: 1234,
            local_port: None,
            natneg: true,
            baseline: baseline.clone(),
            custom: custom.clone(),
        },
        now,
    );
    let stored = registry.listable(now)[0].1;
    assert_eq!(stored.baseline, baseline);
    assert_eq!(stored.custom, custom);
    assert_eq!(stored.key_count(), 3);
    assert_eq!(stored.get("hostport"), Some(qr2::FieldValue::Int(1234)));
    assert_eq!(stored.get("s11"), Some(qr2::FieldValue::Int(1)));
    assert_eq!(registry.policy().heartbeats, 1);
    registry.keepalive(id, now + Duration::from_secs(2));
    assert_eq!(registry.policy().keepalives, 1);
    assert_eq!(
        registry.availability(&id, now + Duration::from_secs(7)),
        Availability::Listable
    );
    assert!(registry.listable(now + Duration::from_secs(8)).is_empty());
    assert_eq!(registry.sweep(now + Duration::from_secs(8)), vec![id]);
}

/// Liveness is decided by the entry's own deadline, not by whether the sweep
/// has run. Reviving one here would put a host back into list replies, with
/// whatever metadata it last announced, on a packet carrying no session data.
#[test]
fn a_keepalive_past_the_deadline_does_not_revive_the_session() {
    let mut registry = SessionRegistry::<Metadata>::with_ttl(Duration::from_secs(90));
    let start = Instant::now();
    let peer = "127.0.0.1:1234".parse().unwrap();
    let id = SessionId::new(peer, [1, 2, 3, 4]);
    let mut baseline = qr2::BaselineKeys::default();
    baseline.set("gamename", "alpha");
    registry.heartbeat(
        id,
        SessionData {
            preferences: (),
            source: peer,
            advertised_port: 1234,
            local_port: None,
            natneg: true,
            baseline,
            custom: HashMap::new(),
        },
        start,
    );

    let late = start + Duration::from_secs(91);
    assert_eq!(registry.keepalive(id, late), KeepaliveOutcome::Expired);
    assert_eq!(registry.availability(&id, late), Availability::Gone);
    assert!(registry.listable(late).is_empty());

    // The deadline did not move, so the entry is still the sweep's to remove
    // and report — a keepalive is not a cleanup path.
    assert_eq!(registry.len(), 1);
    assert_eq!(registry.sweep(late), vec![id]);
    assert!(registry.is_empty());

    // The policy hook still saw it: it observes the packet, not the listing.
    assert_eq!(registry.policy().keepalives, 1);
}

/// One second inside the deadline is still a refresh. The boundary is the
/// same one [`SessionRegistry::listable`] applies, so a session cannot be
/// listable and unrefreshable at the same instant.
#[test]
fn a_keepalive_on_the_deadline_still_refreshes() {
    let mut registry = SessionRegistry::<Metadata>::with_ttl(Duration::from_secs(90));
    let start = Instant::now();
    let peer = "127.0.0.1:1234".parse().unwrap();
    let id = SessionId::new(peer, [1, 2, 3, 4]);
    registry.heartbeat(
        id,
        SessionData {
            preferences: (),
            source: peer,
            advertised_port: 1234,
            local_port: None,
            natneg: true,
            baseline: qr2::BaselineKeys::default(),
            custom: HashMap::new(),
        },
        start,
    );

    let edge = start + Duration::from_secs(90);
    assert_eq!(registry.availability(&id, edge), Availability::Listable);
    assert_eq!(registry.keepalive(id, edge), KeepaliveOutcome::Refreshed);
    assert_eq!(
        registry.availability(&id, edge + Duration::from_secs(90)),
        Availability::Listable,
        "the refresh carried the deadline forward from the keepalive"
    );
}

/// `refresh` is `keepalive`'s deadline rule reached by another packet: it
/// moves a live session's deadline, leaves what the session advertises alone,
/// does not revive an expired entry and creates nothing for an instance it
/// holds no session for. The hook it reports through is its own.
#[test]
fn a_refresh_moves_a_live_deadline_and_revives_nothing() {
    let ttl = Duration::from_secs(90);
    let mut registry = SessionRegistry::<Metadata>::with_ttl(ttl);
    let start = Instant::now();
    let peer = "127.0.0.1:1234".parse().unwrap();
    let id = SessionId::new(peer, [9, 9, 9, 9]);

    // Nothing is held, so nothing is refreshed and nothing is created.
    assert_eq!(
        registry.refresh(id, start),
        KeepaliveOutcome::UnknownInstance
    );
    assert!(registry.is_empty(), "a refresh creates no session");
    assert_eq!(
        registry.policy().refreshes,
        0,
        "the hook observes a session, and there was none"
    );

    let mut baseline = qr2::BaselineKeys::default();
    baseline.set("gamename", "alpha");
    let data = SessionData {
        preferences: (),
        source: peer,
        advertised_port: 7777,
        local_port: None,
        natneg: true,
        baseline,
        custom: HashMap::new(),
    };
    registry.heartbeat(id, data.clone(), start);

    // Inside the deadline: it moves, and the session is untouched otherwise.
    let later = start + Duration::from_secs(80);
    assert_eq!(registry.refresh(id, later), KeepaliveOutcome::Refreshed);
    assert_eq!(registry.policy().refreshes, 1);
    assert_eq!(
        registry.policy().keepalives,
        0,
        "a refresh is not reported as a keepalive"
    );
    assert_eq!(
        registry.listable(later)[0].1,
        &data,
        "metadata is unchanged"
    );

    // 80 seconds past that refresh is 160 past the heartbeat, and the
    // session is still listed: the deadline really moved.
    let carried = later + Duration::from_secs(80);
    assert_eq!(registry.availability(&id, carried), Availability::Listable);

    // Past the deadline it refreshes nothing, and leaves the entry for the
    // sweep to remove and report — exactly as a late keepalive does.
    let expired = carried + ttl + Duration::from_secs(1);
    assert_eq!(registry.refresh(id, expired), KeepaliveOutcome::Expired);
    assert_eq!(
        registry.policy().refreshes,
        2,
        "the hook sees a packet that arrived too late to list anything"
    );
    assert_eq!(registry.availability(&id, expired), Availability::Gone);
    assert_eq!(registry.len(), 1, "the entry is the sweep's to remove");
    assert_eq!(registry.sweep(expired), vec![id]);
}

#[test]
fn earlier_instant_from_concurrent_reader_never_panics_or_rewinds_deadline() {
    let ttl = Duration::from_secs(90);
    let mut registry = SessionRegistry::<Metadata>::with_ttl(ttl);
    let t1 = Instant::now();
    let t2 = t1 + Duration::from_secs(10);
    let peer: SocketAddr = "[::ffff:203.0.113.5]:3074".parse().unwrap();
    let id = SessionId::new(peer, [1, 2, 3, 4]);
    assert_eq!(id.peer_ip, IpAddr::V4([203, 0, 113, 5].into()));

    registry.heartbeat(
        id,
        SessionData {
            preferences: (),
            source: peer,
            advertised_port: 7777,
            local_port: None,
            natneg: false,
            baseline: qr2::BaselineKeys::default(),
            custom: HashMap::new(),
        },
        t2,
    );

    // A concurrent task captured `t1 < t2` before acquiring the registry lock.
    assert_eq!(registry.availability(&id, t1), Availability::Listable);
    assert_eq!(registry.listable(t1).len(), 1);
    assert!(registry.sweep(t1).is_empty());
    assert_eq!(registry.keepalive(id, t1), KeepaliveOutcome::Refreshed);

    // `last_seen` must stay at `t2`, not rewind to `t1`.
    assert_eq!(
        registry.availability(&id, t1 + ttl + Duration::from_secs(5)),
        Availability::Listable
    );
}

#[test]
fn new_instance_from_same_source_socket_replaces_unexited_session_while_preserving_other_nat_ports()
{
    let mut registry = SessionRegistry::<Metadata>::with_ttl(Duration::from_secs(90));
    let start = Instant::now();
    let host_a: SocketAddr = "203.0.113.5:6500".parse().unwrap();
    let host_a_v6_mapped: SocketAddr = "[::ffff:203.0.113.5]:6500".parse().unwrap();
    let host_b: SocketAddr = "203.0.113.5:51002".parse().unwrap();

    let id_a_old = SessionId::new(host_a, [0, 0, 0, 1]);
    let id_b = SessionId::new(host_b, [0, 0, 0, 2]);
    let id_a_new = SessionId::new(host_a_v6_mapped, [0, 0, 0, 3]);

    let make = |source: SocketAddr, hostport: u16| SessionData {
        preferences: (),
        source,
        advertised_port: hostport,
        local_port: Some(6500),
        natneg: true,
        baseline: qr2::BaselineKeys {
            hostport: Some(hostport),
            ..Default::default()
        },
        custom: HashMap::new(),
    };

    registry.heartbeat(id_a_old, make(host_a, 5476), start);
    registry.heartbeat(id_b, make(host_b, 5476), start + Duration::from_secs(1));
    assert_eq!(registry.listable(start + Duration::from_secs(1)).len(), 2);

    // Same source socket re-announces with a new instance key (unacknowledged exit).
    let later = start + Duration::from_secs(5);
    registry.heartbeat(id_a_new, make(host_a_v6_mapped, 5476), later);

    assert_eq!(registry.availability(&id_a_old, later), Availability::Gone);
    assert_eq!(
        registry.availability(&id_a_new, later),
        Availability::Listable
    );
    assert_eq!(registry.availability(&id_b, later), Availability::Listable);
    assert_eq!(registry.len(), 2);
}

#[test]
fn locate_ref_prefers_most_recently_seen_session_on_same_ip_and_port_tie() {
    let mut registry = SessionRegistry::<Metadata>::with_ttl(Duration::from_secs(90));
    let t0 = Instant::now();
    let t1 = t0 + Duration::from_secs(10);
    let t2 = t0 + Duration::from_secs(20);

    let ghost_peer: SocketAddr = "203.0.113.5:51001".parse().unwrap();
    let fresh_peer: SocketAddr = "203.0.113.5:51002".parse().unwrap();
    let sibling_peer: SocketAddr = "203.0.113.5:51003".parse().unwrap();

    // Lexicographically smaller instance key is older; newer session must win ties.
    let ghost_id = SessionId::new(ghost_peer, [0x00, 0x00, 0x00, 0x01]);
    let fresh_id = SessionId::new(fresh_peer, [0xff, 0xff, 0xff, 0xff]);
    let sibling_id = SessionId::new(sibling_peer, [0x00, 0x00, 0x00, 0x02]);

    let make = |source: SocketAddr, hostport: u16| SessionData {
        preferences: (),
        source,
        advertised_port: hostport,
        local_port: Some(6500),
        natneg: true,
        baseline: qr2::BaselineKeys {
            hostport: Some(hostport),
            ..Default::default()
        },
        custom: HashMap::new(),
    };

    registry.heartbeat(ghost_id, make(ghost_peer, 5476), t0);
    registry.heartbeat(sibling_id, make(sibling_peer, 7777), t0);
    registry.heartbeat(fresh_id, make(fresh_peer, 5476), t1);

    assert_eq!(
        registry
            .locate_ref([203, 0, 113, 5], Some(5476), 6500, t1)
            .unwrap()
            .0,
        fresh_id
    );
    assert_eq!(
        registry
            .locate_ref([203, 0, 113, 5], None, 6500, t1)
            .unwrap()
            .0,
        fresh_id
    );
    // Distinct explicit port behind the same NAT still resolves accurately despite being older.
    assert_eq!(
        registry
            .locate_ref([203, 0, 113, 5], Some(7777), 6500, t1)
            .unwrap()
            .0,
        sibling_id
    );

    // Refreshing the older entry makes it fresher and wins the same-port tie.
    assert_eq!(
        registry.keepalive(ghost_id, t2),
        KeepaliveOutcome::Refreshed
    );
    assert_eq!(
        registry
            .locate_ref([203, 0, 113, 5], Some(5476), 6500, t2)
            .unwrap()
            .0,
        ghost_id
    );
}

#[test]
fn heartbeat_with_zero_source_port_does_not_evict_sibling_sessions() {
    let mut registry = SessionRegistry::<Metadata>::with_ttl(Duration::from_secs(60));
    let t0 = Instant::now();
    let placeholder_source: SocketAddr = "203.0.113.9:0".parse().unwrap();
    let first = SessionId::new(placeholder_source, [1, 1, 1, 1]);
    let second = SessionId::new(placeholder_source, [2, 2, 2, 2]);
    let make = || SessionData {
        preferences: (),
        source: placeholder_source,
        advertised_port: 6500,
        local_port: None,
        natneg: false,
        baseline: qr2::BaselineKeys::default(),
        custom: HashMap::new(),
    };

    registry.heartbeat(first, make(), t0);
    registry.heartbeat(second, make(), t0);
    assert_eq!(registry.listable(t0).len(), 2);
}
