use super::*;
use crate::test_support::start;

#[test]
fn unpolled_multi_socket_server_releases_every_port_without_a_runtime() {
    let sockets: Vec<_> = (0..3)
        .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();
    let mut server = Server::with_sockets(sockets, crate::observe::Noop).unwrap();
    let addresses = server.local_addrs().unwrap();
    drop(server.run());
    drop(server);
    for address in addresses {
        UdpSocket::bind(address).unwrap();
    }
}

#[tokio::test]
async fn cancelling_run_retains_sockets_until_owner_drop() {
    let sockets: Vec<_> = (0..3)
        .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();
    let mut server = Server::with_sockets(sockets, crate::observe::Noop).unwrap();
    let addresses = server.local_addrs().unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(20), server.run())
            .await
            .is_err()
    );
    for address in &addresses {
        assert!(UdpSocket::bind(address).is_err());
    }
    drop(server);
    for address in addresses {
        UdpSocket::bind(address).unwrap();
    }
}

#[test]
fn pinned_index_cannot_be_claimed_by_another_host() {
    let mut pending = Pending::new(Policy::v3_compatible());
    let first = side(1, 0).with_version(Version::V3);
    pending.accept_init("test", 7, &first).unwrap();
    let impostor = first
        .clone()
        .with_address(SocketAddr::from(([10, 0, 0, 2], 7777)));
    assert!(pending.accept_init("test", 7, &impostor).is_err());
    assert_eq!(pending.negotiations[&("test".into(), 7)].sides.len(), 1);
}

/// A sweep runs every few seconds, so an expired side can still be in the
/// registry when an init arrives. Pairing already ignores one that old, and
/// admission has to ignore it too: refusing the index its abandoned
/// predecessor held would lock a live peer out until the next sweep.
#[test]
fn an_expired_side_does_not_keep_its_pinned_index() {
    let mut pending = Pending::new(Policy::v3_compatible());
    let gone = side(1, 0).with_version(Version::V3);
    pending.accept_init("test", 7, &gone).unwrap();

    let successor = gone
        .clone()
        .with_address(SocketAddr::from(([10, 0, 0, 2], 7777)))
        .with_seen(gone.seen + PENDING_TTL + Duration::from_secs(1));
    let recorded = pending
        .accept_init("test", 7, &successor)
        .expect("the index is free once its holder has expired");
    assert_eq!(recorded.current.address, successor.address);
    assert_eq!(
        pending.negotiations[&("test".into(), 7)].sides.len(),
        1,
        "the expired side is gone, not kept alongside its successor"
    );
}

#[test]
fn late_placeholder_does_not_erase_a_usable_private_address() {
    let mut pending = Pending::new(Policy::v3_compatible());
    let first = side(1, 0)
        .with_version(Version::V3)
        .with_port_type(3)
        .with_local([192, 168, 1, 10], 3658);
    pending.accept_init("test", 7, &first).unwrap();
    let late = first.clone().with_port_type(1).with_local([0, 0, 0, 0], 0);
    let recorded = pending.accept_init("test", 7, &late).unwrap();
    assert_eq!(usable_local(&recorded.current), first.local_address);
}

#[test]
fn title_scopes_survive_cookie_collisions_retries_and_expiry() {
    let mut pending = Pending::default();
    let first = side(1, 0);
    let second = side(2, 1);
    assert!(
        pending
            .record_scoped("alpha", 7, first.clone())
            .partner
            .is_none()
    );
    assert!(
        pending
            .record_scoped("beta", 7, second.clone())
            .partner
            .is_none()
    );
    assert!(
        pending
            .record_scoped("ALPHA", 7, first.clone())
            .partner
            .is_none()
    );
    assert_eq!(
        pending
            .record_scoped("alpha", 7, side(3, 1))
            .partner
            .unwrap()
            .address,
        first.address
    );
    assert_eq!(
        pending
            .record_scoped("beta", 7, side(4, 0))
            .partner
            .unwrap()
            .address,
        second.address
    );
    pending.sweep(Instant::now() + PENDING_TTL + Duration::from_secs(1));
    assert!(pending.negotiations.is_empty());
    assert!(
        pending
            .record_scoped("alpha", 7, side(3, 1))
            .partner
            .is_none()
    );
}

/// A mapping observed on the first socket, for the tests that do not care
/// which socket it was.
fn mapped(address: SocketAddr) -> Mapping {
    Mapping { socket: 0, address }
}

fn side(last: u8, index: u8) -> Side {
    let now = Instant::now();
    Side {
        address: SocketAddr::from(([10, 0, 0, last], 7777)),
        client_index: index,
        version: Version::V4,
        seen: now,
        port_type: 0,
        mappings: BTreeMap::new(),
        socket: 0,
        use_game_port: false,
        local_address: None,
        first_seen: now,
        inits: 1,
        connect: None,
        completed: false,
    }
}

impl Side {
    fn with_version(mut self, version: Version) -> Self {
        self.version = version;
        self
    }
    fn with_address(mut self, address: SocketAddr) -> Self {
        self.address = address;
        self
    }
    fn at_port(mut self, port: u16) -> Self {
        self.address.set_port(port);
        self
    }
    fn with_port_type(mut self, port_type: u8) -> Self {
        self.port_type = port_type;
        self
    }
    fn with_seen(mut self, seen: Instant) -> Self {
        self.seen = seen;
        self
    }
    fn with_local(mut self, ip: [u8; 4], port: u16) -> Self {
        self.local_address = Some(SocketAddrV4::new(ip.into(), port));
        self
    }
}

fn bind_udp() -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socket
}

fn peer_pair() -> (UdpSocket, UdpSocket) {
    (bind_udp(), bind_udp())
}

fn init_packet(
    version: u8,
    cookie: u32,
    port_type: u8,
    index: u8,
    use_game_port: u8,
    local: Option<([u8; 4], u16)>,
    title: Option<&[u8]>,
) -> Vec<u8> {
    let mut packet = natneg::MAGIC.to_vec();
    packet.extend_from_slice(&[version, natneg::packet_type::INIT]);
    packet.extend_from_slice(&cookie.to_be_bytes());
    packet.extend_from_slice(&[port_type, index, use_game_port]);
    if let Some((ip, port)) = local {
        packet.extend_from_slice(&ip);
        packet.extend_from_slice(&port.to_be_bytes());
    }
    if let Some(name) = title {
        packet.extend_from_slice(name);
        packet.push(0);
    }
    packet
}

fn report_packet(
    version: u8,
    cookie: u32,
    port_type: u8,
    index: u8,
    result: u8,
    name: Option<&str>,
) -> Vec<u8> {
    let mut report = natneg::MAGIC.to_vec();
    report.extend_from_slice(&[version, natneg::packet_type::REPORT]);
    report.extend_from_slice(&cookie.to_be_bytes());
    report.extend_from_slice(&[port_type, index, result]);
    if let Some(title) = name {
        report.resize(natneg::REPORT_LEN, 0);
        report[23..23 + title.len()].copy_from_slice(title.as_bytes());
    }
    report
}

fn wait_connect_resends_stop(peer: &UdpSocket) {
    let deadline = Instant::now() + Duration::from_secs(3);
    peer.set_read_timeout(Some(CONNECT_RETRY * 3)).unwrap();
    let mut buffer = [0u8; 256];
    while peer.recv_from(&mut buffer).is_ok() {
        assert!(
            Instant::now() < deadline,
            "connects kept being resent after the acknowledgement"
        );
    }
}

/// The next datagram a peer receives.
fn recv(peer: &UdpSocket, what: &str) -> Vec<u8> {
    let mut buffer = [0u8; 256];
    let (length, _) = peer
        .recv_from(&mut buffer)
        .unwrap_or_else(|error| panic!("{what} must arrive: {error}"));
    buffer[..length].to_vec()
}

/// The acknowledgement of an init, which must arrive before anything else:
/// it is the packet that ends the peer's own retry loop, and it is owed
/// whether or not a partner is there to be introduced.
fn recv_init_ack(peer: &UdpSocket, init: &[u8]) -> Vec<u8> {
    let packet = recv(peer, "an init_ack");
    assert_eq!(
        packet[7],
        natneg::packet_type::INIT_ACK,
        "the first reply to an init is its acknowledgement: {packet:02x?}"
    );
    assert_eq!(
        packet,
        natneg::init_ack(init).unwrap(),
        "an init_ack echoes the body of the init it answers"
    );
    packet
}

/// The connect that follows, skipping acknowledgements of a peer's other
/// port types but refusing anything else ahead of it.
fn recv_connect(peer: &UdpSocket) -> Vec<u8> {
    for _ in 0..8 {
        let packet = recv(peer, "a connect");
        if packet[7] == natneg::packet_type::CONNECT {
            return packet;
        }
        assert_eq!(
            packet[7],
            natneg::packet_type::INIT_ACK,
            "only acknowledgements may precede a connect: {packet:02x?}"
        );
    }
    panic!("no connect arrived");
}

/// Nothing more arrives within `patience`.
fn expect_silence(peer: &UdpSocket, patience: Duration, what: &str) {
    peer.set_read_timeout(Some(patience)).unwrap();
    let mut buffer = [0u8; 256];
    let error = peer
        .recv_from(&mut buffer)
        .map(|(length, _)| format!("{:02x?}", &buffer[..length]))
        .expect_err(what);
    assert!(
        matches!(
            error.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        ),
        "{error}"
    );
}

#[test]
fn one_side_waits_and_the_second_gets_a_partner() {
    let mut pending = Pending::default();
    assert!(
        pending.record(0x1234, side(220, 0)).is_none(),
        "nobody to introduce yet"
    );
    let partner = pending
        .record(0x1234, side(221, 1))
        .expect("the first side is the partner");
    assert_eq!(partner.address.ip(), IpAddr::from([10, 0, 0, 220]));
}

/// A peer sends one INIT per port type and resends on a timer, so the
/// same side must not be mistaken for the second participant.
#[test]
fn a_repeated_init_from_one_side_is_not_a_second_peer() {
    let mut pending = Pending::default();
    assert!(pending.record(0x1234, side(220, 0)).is_none());
    assert!(
        pending.record(0x1234, side(220, 0)).is_none(),
        "the same console is still only one side"
    );
    assert_eq!(
        pending.negotiations[&(String::new(), 0x1234)].sides.len(),
        1
    );
}

/// Two consoles behind one NAT share a public address and are told apart
/// only by their client index — which is the case this protocol is for.
#[test]
fn two_sides_sharing_an_address_are_still_two_sides() {
    let mut pending = Pending::default();
    let mut first = side(220, 0);
    let mut second = side(220, 1);
    first.address = SocketAddr::from(([203, 0, 113, 7], 7777));
    second.address = SocketAddr::from(([203, 0, 113, 7], 7778));

    assert!(pending.record(0x1234, first).is_none());
    let partner = pending
        .record(0x1234, second)
        .expect("the other index is the partner");
    assert_eq!(partner.client_index, 0);
    assert_eq!(partner.address.port(), 7777);
}

#[test]
fn negotiations_are_kept_apart_by_cookie() {
    let mut pending = Pending::default();
    assert!(pending.record(0x1111, side(220, 0)).is_none());
    assert!(
        pending.record(0x2222, side(221, 1)).is_none(),
        "a different cookie is a different negotiation"
    );
    assert_eq!(pending.negotiations.len(), 2);
}

#[test]
fn a_half_finished_negotiation_expires() {
    let mut pending = Pending::default();
    pending.record(0x1234, side(220, 0));
    let later = Instant::now() + PENDING_TTL + Duration::from_secs(1);
    assert_eq!(pending.sweep(later), vec![0x1234]);
    assert!(pending.negotiations.is_empty());
}

#[test]
fn a_completed_pair_still_expires_rather_than_leaking() {
    let mut pending = Pending::default();
    pending.record(0x1234, side(220, 0));
    pending.record(0x1234, side(221, 1));
    let later = Instant::now() + PENDING_TTL + Duration::from_secs(1);
    assert_eq!(pending.sweep(later), vec![0x1234]);
}

#[test]
fn an_expired_peer_is_not_introduced_between_sweeps() {
    let mut pending = Pending::default();
    let first = side(220, 0);
    let mut second = side(221, 1);
    second.seen = first.seen + PENDING_TTL + Duration::from_nanos(1);
    pending.record(0x1234, first);

    assert!(pending.record(0x1234, second).is_none());
    assert_eq!(
        pending.negotiations[&(String::new(), 0x1234)].sides.len(),
        1
    );

    // A later resend of the first peer can pair with the fresh second peer.
    let mut resend = side(220, 0);
    resend.seen = pending.negotiations[&(String::new(), 0x1234)].sides[&SideKey {
        client_index: 1,
        host: IpAddr::from([10, 0, 0, 221]),
    }]
        .seen
        + Duration::from_secs(1);
    assert_eq!(pending.record(0x1234, resend).unwrap().client_index, 1);
}

#[test]
fn a_peer_at_the_ttl_boundary_is_still_available() {
    let mut pending = Pending::default();
    let first = side(220, 0);
    let mut second = side(221, 1);
    second.seen = first.seen + PENDING_TTL;
    pending.record(0x1234, first);

    assert_eq!(pending.record(0x1234, second).unwrap().client_index, 0);
}

#[tokio::test]
async fn an_ipv4_mapped_partner_is_encoded_as_ipv4() {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let server_addr = server.local_addr().unwrap();
    server.set_nonblocking(true).unwrap();
    let async_sockets = vec![tokio::net::UdpSocket::from_std(server.try_clone().unwrap()).unwrap()];
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let other = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = other.local_addr().unwrap().port();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    // Dual-stack sockets represent IPv4 peers using IPv4-mapped IPv6.
    let partner = SocketAddr::from((std::net::Ipv4Addr::new(127, 0, 0, 1).to_ipv6_mapped(), port));
    let mut one = side(0, 0);
    one.address = peer.local_addr().unwrap();
    let mut two = side(0, 1);
    two.address = partner;
    let shared = harness(vec![server], crate::observe::Noop);
    introduce(
        &shared,
        &async_sockets,
        &[server_addr],
        "",
        123,
        (&one, &two),
        ScopeCheck::None,
    )
    .await;

    let mut buffer = [0; 64];
    let (length, _) = peer.recv_from(&mut buffer).expect("a connect must arrive");
    assert_eq!(
        &buffer[..length],
        natneg::connect(123, [127, 0, 0, 1], port).as_slice()
    );
}

/// End to end over real sockets: two peers send INIT with one cookie and
/// both must receive a CONNECT naming the other.
#[test]
fn two_peers_are_introduced_to_each_other() {
    let server = bind_udp();
    let bind = server.local_addr().unwrap();
    let _listener = start(Server::new(server, crate::observe::Noop)).unwrap();
    let (one, two) = peer_pair();

    let cookie = 0x6E8A73CDu32;
    let init = init_packet(natneg::VERSION, cookie, 0, 0, 1, None, None);
    let other = init_packet(natneg::VERSION, cookie, 0, 1, 1, None, None);
    one.send_to(&init, bind).unwrap();
    two.send_to(&other, bind).unwrap();

    for (peer, partner, sent) in [(&one, &two, &init), (&two, &one, &other)] {
        recv_init_ack(peer, sent);
        let packet = recv_connect(peer);
        assert_eq!(packet.len(), natneg::CONNECT_LEN);
        assert_eq!(natneg::cookie_of(&packet), Some(cookie));
        let port = u16::from_be_bytes(packet[16..18].try_into().unwrap());
        assert_eq!(port, partner.local_addr().unwrap().port());
    }
}

#[test]
fn shutdown_and_drop_release_the_socket_for_restart() {
    let socket = bind_udp();
    let address = socket.local_addr().unwrap();
    let listener = start(Server::new(socket, crate::observe::Noop)).unwrap();
    listener.shutdown().unwrap();
    let socket = UdpSocket::bind(address).expect("explicit shutdown releases port");
    let listener = start(Server::new(socket, crate::observe::Noop)).unwrap();
    drop(listener);
    UdpSocket::bind(address).expect("drop releases port");
}

#[test]
fn separate_listeners_do_not_share_cookies_and_restart_forgets_them() {
    let init = |index: u8| init_packet(natneg::VERSION, 123, 0, index, 1, None, None);
    let (a, b) = peer_pair();
    let (addr_a, addr_b) = (a.local_addr().unwrap(), b.local_addr().unwrap());
    let first = start(Server::new(a, crate::observe::Noop)).unwrap();
    let second = start(Server::new(b, crate::observe::Noop)).unwrap();
    let (one, two) = peer_pair();
    two.set_read_timeout(Some(Duration::from_millis(250)))
        .unwrap();
    one.send_to(&init(0), addr_a).unwrap();
    two.send_to(&init(1), addr_b).unwrap();
    recv_init_ack(&two, &init(1));
    expect_silence(
        &two,
        Duration::from_millis(250),
        "a cookie held by another listener cannot be introduced",
    );
    one.send_to(b"malformed", addr_b).unwrap();
    one.send_to(&init(0), addr_b).unwrap();
    two.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    assert_eq!(
        recv_connect(&two),
        natneg::connect(123, [127, 0, 0, 1], one.local_addr().unwrap().port())
    );
    first.shutdown().unwrap();
    let restarted = start(Server::new(
        UdpSocket::bind(addr_a).unwrap(),
        crate::observe::Noop,
    ))
    .unwrap();
    two.send_to(&init(1), addr_a).unwrap();
    recv_init_ack(&two, &init(1));
    expect_silence(
        &two,
        Duration::from_millis(250),
        "a restarted listener has forgotten the cookie",
    );
    restarted.shutdown().unwrap();
    second.shutdown().unwrap();
}

/// Collects every diagnostic line so a test can assert on what a capture
/// would contain.
#[derive(Clone, Default)]
struct Capture(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

impl Capture {
    fn lines(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
    fn find(&self, needle: &str) -> Option<String> {
        self.lines().into_iter().find(|line| line.contains(needle))
    }
    /// [`Capture::find`], but waiting for a line the listener thread emits
    /// after the packet that let this thread continue. A test that reads a
    /// reply and then reads the log is racing the thread that sent it.
    fn find_soon(&self, needle: &str) -> Option<String> {
        for _ in 0..200 {
            if let Some(line) = self.find(needle) {
                return Some(line);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        None
    }
    fn push(&self, line: String) {
        self.0.lock().unwrap().push(line);
    }
}

impl crate::observe::Observer for Capture {
    fn event(&self, service: &str, message: &str) {
        self.push(format!("{service}: {message}"));
    }
    fn peer_event(&self, service: &str, peer: SocketAddr, message: &str) {
        self.push(format!("{service}: {peer}: {message}"));
    }
    fn bytes(&self, service: &str, peer: SocketAddr, label: &str, data: &[u8], _max: usize) {
        self.push(format!(
            "{service}: {peer}: {label}: {}",
            crate::observe::hex(data)
        ));
    }
}

struct TestServer {
    addr: SocketAddr,
    capture: Capture,
    listener: crate::test_support::RunningService,
}

impl TestServer {
    fn start_with(
        build: impl FnOnce(UdpSocket, Capture) -> Result<Server<Capture>, String>,
    ) -> Self {
        let socket = bind_udp();
        let addr = socket.local_addr().unwrap();
        let capture = Capture::default();
        let listener = start(build(socket, capture.clone())).unwrap();
        Self {
            addr,
            capture,
            listener,
        }
    }

    fn new() -> Self {
        Self::start_with(Server::new)
    }

    fn with_policy(policy: Policy) -> Self {
        Self::start_with(|socket, capture| Server::with_policy(socket, capture, policy))
    }

    fn multi(titles: &[&str]) -> Self {
        let titles = titles.iter().map(|t| (*t).to_owned()).collect();
        Self::start_with(|socket, capture| Server::multi(socket, capture, titles))
    }

    fn shutdown(self) -> Capture {
        self.listener.shutdown().unwrap();
        self.capture
    }
}

fn natify_packet(packet_type: u8, cookie: u32, port_type: u8) -> Vec<u8> {
    let mut packet = vec![0u8; natneg::REPORT_LEN];
    packet[..natneg::MAGIC.len()].copy_from_slice(&natneg::MAGIC);
    packet[6] = Version::V4.as_byte();
    packet[7] = packet_type;
    packet[8..12].copy_from_slice(&cookie.to_be_bytes());
    packet[12] = port_type;
    packet
}

#[test]
fn two_peers_under_one_client_index_still_pair() {
    let mut pending = Pending::default();
    // Both peers announce client index 0, which the protocol says should name
    // one side. Keying on the index alone displaced the first peer and the
    // negotiation could never complete.
    let first = side(220, 0);
    let second = side(221, 0);
    assert!(pending.record(0x1234, first.clone()).is_none());
    let partner = pending
        .record(0x1234, second.clone())
        .expect("a second host must pair even when it claims the same index");
    assert_eq!(partner.address, first.address);
    assert_eq!(
        pending.negotiations[&(String::new(), 0x1234)].sides.len(),
        2,
        "neither peer displaces the other"
    );

    // Still reported: the peers disagree with the protocol about which side
    // each one is, which is worth a capture even though pairing works.
    let recorded = pending.record_scoped("", 0x1234, second);
    assert_eq!(
        duplicate_client_indices(&recorded.inventory),
        vec![Anomaly::DuplicateClientIndex {
            client_index: 0,
            hosts: vec![IpAddr::from([10, 0, 0, 220]), IpAddr::from([10, 0, 0, 221])],
        }]
    );
}

#[test]
fn distinct_client_indices_report_no_duplicate() {
    let mut pending = Pending::default();
    pending.record(0x1234, side(220, 0));
    let recorded = pending.record_scoped("", 0x1234, side(221, 1));
    assert_eq!(recorded.inventory.len(), 2);
    assert!(duplicate_client_indices(&recorded.inventory).is_empty());
}

/// A peer announcing several ports under one index is one side, not two.
#[test]
fn one_host_resending_from_many_ports_stays_a_single_side() {
    let mut pending = Pending::default();
    for port in [7777u16, 40001, 40002] {
        assert!(
            pending.record(0x1234, side(220, 0).at_port(port)).is_none(),
            "port {port} must not look like a second peer"
        );
    }
    assert_eq!(
        pending.negotiations[&(String::new(), 0x1234)].sides.len(),
        1
    );
}

#[test]
fn one_peer_mapped_to_a_different_port_per_port_type_is_reported() {
    let first = side(220, 0).with_port_type(0).at_port(7777);
    let second = side(220, 0).with_port_type(3).at_port(40001);
    assert_eq!(
        anomalies(&first, &second),
        vec![Anomaly::MappingVariesByPortType {
            previous: (0, 7777),
            current: (3, 40001),
        }]
    );

    // The same port type on a new port is a rebinding, not a per-socket
    // mapping: a capture has to tell those apart.
    let rebound = side(220, 0).with_port_type(0).at_port(40002);
    assert_eq!(
        anomalies(&first, &rebound),
        vec![Anomaly::Rebound {
            port_type: 0,
            previous: 7777,
            current: 40002,
        }]
    );
}

#[test]
fn an_unchanged_resend_is_not_an_anomaly() {
    let first = side(220, 0);
    let mut resend = first.clone();
    resend.seen = first.seen + Duration::from_secs(1);
    assert!(anomalies(&first, &resend).is_empty());
}

#[test]
fn a_resend_carries_its_history_forward_for_the_log() {
    let mut pending = Pending::default();
    let first = side(220, 0);
    let mut resend = side(220, 0);
    resend.seen = first.seen + Duration::from_secs(2);
    assert_eq!(pending.record_scoped("", 9, first.clone()).current.inits, 1);
    let recorded = pending.record_scoped("", 9, resend);
    assert_eq!(recorded.current.inits, 2);
    assert_eq!(
        recorded.current.first_seen, first.seen,
        "the first sighting survives a resend, so a log line can report the wait"
    );
    assert_eq!(recorded.inventory.len(), 1);
}

#[test]
fn a_negotiation_is_traced_field_by_field() {
    let server = TestServer::new();
    let (one, two) = peer_pair();

    let first = init_packet(
        natneg::VERSION,
        0x6E8A73CD,
        0,
        0,
        1,
        Some(([192, 168, 1, 50], 7777)),
        None,
    );
    let second = init_packet(
        natneg::VERSION,
        0x6E8A73CD,
        3,
        1,
        1,
        Some(([192, 168, 1, 51], 7777)),
        None,
    );
    one.send_to(&first, server.addr).unwrap();
    two.send_to(&second, server.addr).unwrap();
    recv_init_ack(&one, &first);
    assert_eq!(
        recv_connect(&one),
        natneg::connect(0x6E8A73CD, [192, 168, 1, 51], 7777)
    );
    recv_init_ack(&two, &second);
    assert_eq!(
        recv_connect(&two),
        natneg::connect(0x6E8A73CD, [192, 168, 1, 50], 7777)
    );
    let capture = server.shutdown();

    let trace = capture.find("init trace:").unwrap();
    assert!(trace.contains("port_type=0") && trace.contains("use_game_port=true"));
    assert!(trace.contains("local=192.168.1.50:7777"));
    assert!(capture.find("pending trace:").is_some());
    assert!(capture.find("capability trace:").is_some());
    let chosen = capture.find("connect address for").unwrap();
    assert!(chosen.contains("private 192.168.1.50:7777") && chosen.contains("behind one NAT"));
    let pair = capture.find("connect trace:").unwrap();
    assert!(pair.contains("mappings 0=") && pair.contains("mappings 3="));
}

#[test]
fn separate_networks_still_get_the_public_mapping() {
    let now = Instant::now();
    let one = side(220, 0).with_local([192, 168, 1, 50], 7777);
    let two = side(221, 1)
        .with_local([192, 168, 1, 50], 7777)
        .with_seen(now);

    let (chosen, reason) = connect_address(&one, &two);
    assert_eq!(chosen, ConnectAddress::Public(two.address));
    assert!(reason.contains("different public addresses"), "{reason}");

    // Same public address, but a placeholder local address is not somewhere a
    // partner can punch, so the public mapping stands and says why.
    let shared = side(220, 1).with_local([0, 0, 0, 0], 0);
    let (chosen, reason) = connect_address(&one, &shared);
    assert_eq!(chosen, ConnectAddress::Public(shared.address));
    assert!(reason.contains("no usable local address"), "{reason}");
    assert_eq!(usable_local(&shared), None);
}

#[test]
fn the_advertised_mapping_is_the_game_port_not_the_latest_init() {
    let mut pending = Pending::default();
    // A negotiation probe arrives first, then the game port from a different
    // public port — the peer's NAT maps its sockets separately. Arrival order
    // used to decide what a connect carried.
    let negotiation = side(220, 0)
        .with_port_type(natneg::port_type::NEGOTIATION_3)
        .at_port(40003);
    pending.record(0x1234, negotiation);

    let game = side(220, 0)
        .with_port_type(natneg::port_type::GAME)
        .at_port(7777);
    let recorded = pending.record_scoped("", 0x1234, game);

    assert_eq!(recorded.current.mappings.len(), 2, "both are kept");
    assert_eq!(
        advertised_mapping(&recorded.current),
        SocketAddr::from(([10, 0, 0, 220], 7777)),
        "NN_PT_GP is port type 0, so the lowest type is the game port"
    );

    // And the other way round, so arrival order is demonstrably not what
    // decides it.
    let mut pending = Pending::default();
    pending.record(
        0x1234,
        side(221, 0)
            .with_port_type(natneg::port_type::GAME)
            .at_port(7777),
    );
    let recorded = pending.record_scoped(
        "",
        0x1234,
        side(221, 0)
            .with_port_type(natneg::port_type::NEGOTIATION_1)
            .at_port(40001),
    );
    assert_eq!(
        advertised_mapping(&recorded.current),
        SocketAddr::from(([10, 0, 0, 221], 7777))
    );
}

#[test]
fn every_refused_named_init_says_which_check_refused_it() {
    let server = TestServer::multi(&["ServedTitle"]);
    let peer = bind_udp();
    let named = |name: &[u8]| {
        init_packet(
            natneg::VERSION,
            7,
            0,
            0,
            1,
            Some(([192, 168, 1, 50], 7777)),
            Some(name),
        )
    };
    peer.send_to(&named(b"bad name"), server.addr).unwrap();
    peer.send_to(&named(b"OtherTitle"), server.addr).unwrap();
    let mut padded = named(b"ServedTitle");
    padded.extend_from_slice(&[0, 0]);
    peer.send_to(&padded, server.addr).unwrap();
    peer.set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let _ = peer.recv_from(&mut [0u8; 64]);
    let capture = server.shutdown();

    for expected in [
        "which a routing name may not contain",
        "does not serve",
        "bytes after the title name's NUL",
    ] {
        assert!(capture.find(expected).is_some(), "missing {expected:?}");
    }
}

/// A service with no title routing, for exercising `introduce` directly.
fn harness<O: crate::observe::Observer>(sockets: Vec<UdpSocket>, observer: O) -> Shared<O> {
    harness_with(sockets, observer, Policy::default())
}

/// [`harness`] under a chosen policy.
fn harness_with<O: crate::observe::Observer>(
    sockets: Vec<UdpSocket>,
    observer: O,
    policy: Policy,
) -> Shared<O> {
    Shared {
        pending: std::sync::Mutex::new(Pending::new(policy.clone())),
        observer,
        policy,
        sockets,
        title_provider: None,
        scope_provider: None,
        ip_limiter: None,
    }
}

/// A connect must leave from the socket the target's own init arrived on: to
/// the peer's NAT a reply from another port is a different mapping.
#[tokio::test]
async fn a_connect_leaves_from_the_socket_its_target_used() {
    let first = UdpSocket::bind("127.0.0.1:0").unwrap();
    let second = UdpSocket::bind("127.0.0.1:0").unwrap();
    let first_addr = first.local_addr().unwrap();
    let second_addr = second.local_addr().unwrap();
    first.set_nonblocking(true).unwrap();
    second.set_nonblocking(true).unwrap();
    let async_sockets = vec![
        tokio::net::UdpSocket::from_std(first.try_clone().unwrap()).unwrap(),
        tokio::net::UdpSocket::from_std(second.try_clone().unwrap()).unwrap(),
    ];

    let one_peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let two_peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    for peer in [&one_peer, &two_peer] {
        peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    }

    // Each side reached a different one of this service's ports.
    let mut one = side(0, 0);
    one.address = one_peer.local_addr().unwrap();
    one.socket = 0;
    let mut two = side(0, 1);
    two.address = two_peer.local_addr().unwrap();
    two.socket = 1;

    let shared = harness(vec![first, second], crate::observe::Noop);
    introduce(
        &shared,
        &async_sockets,
        &[first_addr, second_addr],
        "",
        7,
        (&one, &two),
        ScopeCheck::None,
    )
    .await;

    let mut buffer = [0u8; 64];
    let (_, from) = one_peer.recv_from(&mut buffer).unwrap();
    assert_eq!(
        from.port(),
        first_addr.port(),
        "the side that used the first port must be answered from it"
    );
    let (_, from) = two_peer.recv_from(&mut buffer).unwrap();
    assert_eq!(from.port(), second_addr.port());
}

#[test]
fn three_ports_share_one_cookie_registry() {
    let sockets: Vec<UdpSocket> = (0..3).map(|_| bind_udp()).collect();
    let binds: Vec<SocketAddr> = sockets.iter().map(|s| s.local_addr().unwrap()).collect();
    let capture = Capture::default();
    let listeners = start(Server::with_sockets(sockets, capture.clone())).unwrap();
    let (one, two) = peer_pair();

    one.send_to(
        &init_packet(natneg::VERSION, 0x0BADF00D, 0, 0, 1, None, None),
        binds[0],
    )
    .unwrap();
    two.send_to(
        &init_packet(natneg::VERSION, 0x0BADF00D, 2, 1, 1, None, None),
        binds[2],
    )
    .unwrap();

    for peer in [&one, &two] {
        assert_eq!(
            natneg::cookie_of(&recv(peer, "a peer that probed any port")),
            Some(0x0BADF00D)
        );
    }
    drop(listeners);

    let capability = capture.find("capability trace:").unwrap();
    assert!(capability.contains("Serves 3 of the three ports"));
    assert!(
        capture
            .find(&format!("arrived_on={}", binds[0].port()))
            .is_some()
    );
    assert!(
        capture
            .find(&format!("arrived_on={}", binds[2].port()))
            .is_some()
    );
}

/// A local address a partner could not reach is refused, so the connect falls
/// back to the public mapping rather than naming somewhere useless.
#[test]
fn unreachable_local_addresses_are_not_substituted() {
    for unusable in [
        SocketAddrV4::new(std::net::Ipv4Addr::UNSPECIFIED, 7777),
        SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 7777),
        SocketAddrV4::new(std::net::Ipv4Addr::BROADCAST, 7777),
        SocketAddrV4::new(std::net::Ipv4Addr::new(224, 0, 0, 1), 7777),
        SocketAddrV4::new(std::net::Ipv4Addr::new(192, 168, 1, 50), 0),
    ] {
        let mut side = side(220, 0);
        side.local_address = Some(unusable);
        assert_eq!(usable_local(&side), None, "{unusable}");

        // Same public address, so this is the case that would substitute.
        let other = side_sharing_host(&side, 1);
        let (chosen, reason) = connect_address(&other, &side);
        assert_eq!(chosen, ConnectAddress::Public(side.address), "{unusable}");
        assert!(reason.contains("no usable local address"), "{reason}");
    }

    let mut reachable = side(220, 0);
    reachable.local_address = Some(SocketAddrV4::new([192, 168, 1, 50].into(), 7777));
    assert!(usable_local(&reachable).is_some());
}

/// Another side on the same host, for exercising the shared-address branch.
fn side_sharing_host(with: &Side, index: u8) -> Side {
    let mut other = side(0, index);
    other.address = SocketAddr::new(with.address.ip(), 50000);
    other
}

/// A header-only control packet, which is all a connect_ack is.
fn control(packet_type: u8, cookie: u32) -> Vec<u8> {
    let mut packet = natneg::MAGIC.to_vec();
    packet.push(natneg::VERSION);
    packet.push(packet_type);
    packet.extend_from_slice(&cookie.to_be_bytes());
    packet
}

/// A version 4 `NN_PREINIT`, the packet a Homefront-generation client sends
/// before any init.
fn preinit(cookie: u32, index: u8, state: u8) -> Vec<u8> {
    let mut packet = natneg::MAGIC.to_vec();
    packet.extend_from_slice(&[natneg::VERSION, natneg::packet_type::PREINIT]);
    packet.extend_from_slice(&cookie.to_be_bytes());
    packet.extend_from_slice(&[index, state]);
    packet.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]);
    assert_eq!(packet.len(), natneg::PREINIT_LEN);
    packet
}

/// A preinit is answered with state 2, which is the only thing that lets a
/// version 4 peer send an init at all.
///
/// Read from the Homefront PS3 EBOOT: `SendInitPackets` (`0x00865b18`) has
/// two callers, the preinit-ack handler at `0x00866318` and the retry loop at
/// `0x00866d0c`, and both require the negotiator's post-preinit state. An
/// unanswered peer resends `NN_PREINIT` and then fails, so the listener never
/// sees an init and nothing in the pairing engine runs.
#[test]
fn a_preinit_is_answered_so_a_version_4_peer_can_send_its_inits() {
    let server = TestServer::new();
    let peer = bind_udp();
    peer.send_to(&preinit(0x0BAD_F00D, 1, 0), server.addr)
        .unwrap();
    let reply = recv(&peer, "a preinit ack");

    assert_eq!(reply.len(), natneg::PREINIT_LEN);
    assert_eq!(&reply[..natneg::MAGIC.len()], &natneg::MAGIC);
    assert_eq!(reply[6], natneg::VERSION, "the peer's own version");
    assert_eq!(reply[7], natneg::packet_type::PREINIT_ACK);
    assert_eq!(&reply[8..12], &0x0BAD_F00Du32.to_be_bytes());
    assert_eq!(reply[12], 1, "client index echoed");
    assert_eq!(
        reply[13],
        natneg::preinit_state::READY,
        "state 2 is what calls SendInitPackets"
    );
    assert_eq!(
        &reply[14..18],
        &[0xAA, 0xBB, 0xCC, 0xDD],
        "client id echoed"
    );

    // Joined before reading the capture: the observer callback runs after the
    // datagram is on the wire, so the peer can receive the reply first.
    let capture = server.shutdown();
    let trace = capture
        .find("preinit_ack sent")
        .unwrap_or_else(|| panic!("no preinit_ack trace in {:#?}", capture.lines()));
    assert!(
        trace.contains("releases the peer into the init phase"),
        "{trace}"
    );

    // A deployment can turn it off, and then says so rather than going quiet.
    let off = TestServer::with_policy(Policy {
        serve_preinit: false,
        ..Policy::default()
    });
    peer.send_to(&preinit(0x0BAD_F00D, 1, 0), off.addr).unwrap();
    expect_silence(
        &peer,
        Duration::from_millis(250),
        "preinit is not answered when disabled",
    );
    let capture = off.shutdown();
    assert!(
        capture.find("disabled preinit").is_some(),
        "the refusal is recorded: {:#?}",
        capture.lines()
    );
}

/// An init for a listener that routes titles.
fn named_init(cookie: u32, index: u8, title: &str) -> Vec<u8> {
    init_packet(
        natneg::VERSION,
        cookie,
        0,
        index,
        1,
        Some(([192, 168, 1, 50 + index], 7777)),
        Some(title.as_bytes()),
    )
}

#[test]
fn a_lone_init_is_acknowledged_before_any_partner_exists() {
    let server = TestServer::new();
    let peer = bind_udp();

    for port_type in [0u8, 1, 2] {
        let init = init_packet(
            natneg::VERSION,
            0x0BADF00D,
            port_type,
            0,
            1,
            Some(([192, 168, 1, 50], 7777)),
            None,
        );
        peer.send_to(&init, server.addr).unwrap();
        recv_init_ack(&peer, &init);
    }
    expect_silence(
        &peer,
        Duration::from_millis(250),
        "there is nobody to introduce this peer to yet",
    );
    let capture = server.shutdown();

    let waiting = capture.find("waiting for the other side").unwrap();
    assert!(waiting.contains("this init is acknowledged"), "{waiting}");
    assert!(
        capture
            .find("init_ack sent for 0x0badf00d: port_type 2")
            .is_some()
    );
}

#[test]
fn a_connect_is_resent_until_the_peer_acknowledges_it() {
    let server = TestServer::new();
    let (one, two) = peer_pair();
    let cookie = 0x6E8A73CDu32;
    let first = init_packet(
        natneg::VERSION,
        cookie,
        0,
        0,
        1,
        Some(([192, 168, 1, 50], 7777)),
        None,
    );
    let second = init_packet(
        natneg::VERSION,
        cookie,
        0,
        1,
        1,
        Some(([192, 168, 1, 51], 7777)),
        None,
    );
    one.send_to(&first, server.addr).unwrap();
    two.send_to(&second, server.addr).unwrap();
    recv_init_ack(&one, &first);
    recv_init_ack(&two, &second);

    let connect = recv_connect(&one);
    assert_eq!(recv_connect(&one), connect);

    one.send_to(
        &control(natneg::packet_type::CONNECT_ACK, cookie),
        server.addr,
    )
    .unwrap();
    wait_connect_resends_stop(&one);
    let capture = server.shutdown();

    let lines = capture.lines();
    assert!(
        capture
            .find("connect unacknowledged")
            .unwrap()
            .contains("resending")
    );
    assert!(
        capture
            .find("connect_ack trace:")
            .unwrap()
            .contains("acknowledged the connect naming")
    );
    assert!(capture.find("attempt 2 of").is_some(), "{lines:#?}");
}

#[test]
fn a_connect_ack_is_honoured_on_a_title_routing_listener() {
    let server = TestServer::multi(&["SyntheticTitle"]);
    let (one, two) = peer_pair();
    let cookie = 0x11223344u32;
    let first = named_init(cookie, 0, "SyntheticTitle");
    let second = named_init(cookie, 1, "SyntheticTitle");
    one.send_to(&first, server.addr).unwrap();
    two.send_to(&second, server.addr).unwrap();
    recv_init_ack(&one, &first);
    recv_init_ack(&two, &second);
    recv_connect(&one);

    one.send_to(
        &control(natneg::packet_type::CONNECT_ACK, cookie),
        server.addr,
    )
    .unwrap();
    wait_connect_resends_stop(&one);
    let capture = server.shutdown();

    let acked = capture.find("connect_ack trace:").unwrap();
    assert!(acked.contains("title=\"synthetictitle\""), "{acked}");
}

/// An acknowledgement for a negotiation this listener is not delivering is
/// said to be exactly that, rather than silently discarded.
#[test]
fn an_unmatched_connect_ack_is_reported() {
    let server = TestServer::new();
    let peer = bind_udp();
    peer.send_to(
        &control(natneg::packet_type::CONNECT_ACK, 0xDEADBEEF),
        server.addr,
    )
    .unwrap();
    expect_silence(
        &peer,
        Duration::from_millis(250),
        "an acknowledgement is not answered",
    );
    let capture = server.shutdown();
    let lines = capture.lines();
    let trace = capture
        .find("connect_ack trace:")
        .unwrap_or_else(|| panic!("nothing recorded in {lines:#?}"));
    assert!(trace.contains("nothing to stop"), "{trace}");
}

/// Types the protocol defines but this service acts on none of are recognised
/// as protocol traffic. Reporting them as malformed put a byte dump in the
/// capture for every normal negotiation.
#[test]
fn defined_types_this_service_does_not_serve_are_not_called_malformed() {
    let server = TestServer::new();
    let peer = bind_udp();
    for packet_type in [
        natneg::packet_type::INIT_ACK,
        natneg::packet_type::CONNECT,
        natneg::packet_type::CONNECT_PING,
        natneg::packet_type::PREINIT_ACK,
    ] {
        peer.send_to(&control(packet_type, 0x5A5A5A5A), server.addr)
            .unwrap();
    }
    // An undefined type is still malformed, and still dumped.
    peer.send_to(&control(0x42, 0x5A5A5A5A), server.addr)
        .unwrap();
    expect_silence(
        &peer,
        Duration::from_millis(250),
        "none of these are answered",
    );
    let capture = server.shutdown();

    let lines = capture.lines();
    for expected in ["type 0x01", "type 0x05", "type 0x07", "type 0x10"] {
        let trace = capture
            .find(&format!("recognised trace: {expected}"))
            .unwrap_or_else(|| panic!("{expected} not recognised in {lines:#?}"));
        assert!(trace.contains("does not act on"), "{trace}");
    }
    assert!(
        capture
            .find("not served: unhandled negotiation packet type 0x42")
            .is_some(),
        "{lines:#?}"
    );
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.contains("unserved datagram"))
            .count(),
        1,
        "only the undefined type is dumped as bytes: {lines:#?}"
    );
}

/// Entries outlive the peers that made them, so the side heard from most
/// recently is the one still likely to be there. Pairing on first sighting
/// handed a live peer the oldest entry, which is the likeliest corpse.
#[test]
fn the_freshest_side_is_the_partner() {
    let mut pending = Pending::default();
    let stale = side(220, 0);
    let mut fresher = side(221, 1);
    fresher.seen = stale.seen + Duration::from_secs(20);
    pending.record(0x1234, stale.clone());
    pending.record(0x1234, fresher.clone());

    let mut arriving = side(222, 2);
    arriving.seen = fresher.seen + Duration::from_secs(1);
    let partner = pending
        .record(0x1234, arriving)
        .expect("two sides are already waiting");
    assert_eq!(
        partner.address, fresher.address,
        "the side heard from most recently is the partner"
    );
}

/// Delivery of one connect is owned by the retry pass. An init resend
/// arriving mid-delivery must not start a second stream of them.
#[test]
fn an_identical_introduction_is_not_delivered_twice() {
    let mut pending = Pending::default();
    let side = side(220, 0);
    let key = SideKey::of(&side);
    pending.record(0x1234, side.clone());
    let partner = SocketAddrV4::new([192, 168, 1, 50].into(), 7777);
    let now = Instant::now();
    assert!(pending.arm_connect("", 0x1234, key, partner, now));
    assert!(
        !pending.arm_connect("", 0x1234, key, partner, now),
        "the same introduction is already being delivered"
    );

    // A partner that rebound is a different introduction: the address this
    // side was given is now wrong, so delivery restarts.
    let moved = SocketAddrV4::new([192, 168, 1, 50].into(), 7778);
    assert!(pending.arm_connect("", 0x1234, key, moved, now));

    // Acknowledged, and so not armed again by a later resend.
    assert_eq!(
        pending.acknowledge_connect(0x1234, side.address, now).len(),
        1
    );
    assert!(!pending.arm_connect("", 0x1234, key, moved, now));
    assert!(
        pending.due_connects(now + CONNECT_RETRY * 4).is_empty(),
        "an acknowledged connect is never due again"
    );
}

/// Resends are bounded: a peer that has gone away must not hold a socket
/// resending into nothing.
#[test]
fn connect_resends_are_bounded_and_claimed_once() {
    let mut pending = Pending::default();
    let side = side(220, 0);
    let key = SideKey::of(&side);
    pending.record(0x1234, side.clone());
    let partner = SocketAddrV4::new([192, 168, 1, 50].into(), 7777);
    let start = Instant::now();
    assert!(pending.arm_connect("", 0x1234, key, partner, start));

    let mut sent = 1;
    let mut at = start;
    for _ in 0..CONNECT_ATTEMPTS + 4 {
        at += CONNECT_RETRY;
        let due = pending.due_connects(at);
        // Claimed under the lock, so a second pass at the same instant finds
        // nothing: every socket thread runs this against one registry.
        assert!(pending.due_connects(at).is_empty(), "claimed twice");
        sent += due.len() as u32;
    }
    assert_eq!(sent, CONNECT_ATTEMPTS, "resends stop at the budget");
    let last = pending
        .negotiations
        .values()
        .flat_map(|negotiation| negotiation.sides.values())
        .next()
        .and_then(|side| side.connect.clone())
        .unwrap();
    assert_eq!(last.attempts, CONNECT_ATTEMPTS);
    assert!(!last.acknowledged);
}

/// The client refuses an acknowledgement whose port type is above
/// `NN_PT_NN3`, so such an init cannot be acknowledged usefully however this
/// service replies. It is still answered — refusing would be inventing a
/// rule — and the capture says why that peer keeps resending.
#[test]
fn an_init_above_the_last_port_type_is_answered_and_reported() {
    let server = TestServer::new();
    let peer = bind_udp();

    let mut init = named_init(0x33445566, 0, "ignored");
    init.truncate(21);
    init[12] = natneg::port_type::NEGOTIATION_3 + 1;
    peer.send_to(&init, server.addr).unwrap();
    recv_init_ack(&peer, &init);
    let capture = server.shutdown();

    let lines = capture.lines();
    let anomaly = capture
        .find("above NN_PT_NN3")
        .unwrap_or_else(|| panic!("the port type is not reported in {lines:#?}"));
    assert!(anomaly.contains("port_type 4"), "{anomaly}");
    assert!(anomaly.contains("keep resending"), "{anomaly}");
}

#[test]
fn a_report_is_acknowledged_even_for_a_cookie_that_was_never_paired() {
    let server = TestServer::new();
    let peer = bind_udp();

    let report = report_packet(
        natneg::VERSION,
        0x6E8A73CD,
        0xA5,
        1,
        1,
        Some("SyntheticTitle"),
    );
    peer.send_to(&report, server.addr).unwrap();
    let ack = recv(&peer, "a report_ack");
    assert_eq!(ack, natneg::report_ack(&report).unwrap());
    assert_eq!(ack[7], natneg::packet_type::REPORT_ACK);

    let trace = server.capture.find_soon("report trace").expect("recorded");
    assert!(
        trace.contains("result=success")
            && trace.contains("index=1")
            && trace.contains("SyntheticTitle")
    );
    assert!(server.capture.find("not served").is_none());
    server.shutdown();
}

#[test]
fn a_failure_report_is_acknowledged_and_recorded_as_a_failure() {
    let server = TestServer::new();
    let peer = bind_udp();

    let report = report_packet(natneg::VERSION, 1, 0, 2, 0, None);
    peer.send_to(&report, server.addr).unwrap();
    assert_eq!(
        recv(&peer, "a report_ack")[7],
        natneg::packet_type::REPORT_ACK
    );

    let trace = server.capture.find_soon("report trace").expect("recorded");
    assert!(trace.contains("result=failure") && trace.contains("game_name=absent"));
    server.shutdown();
}

// ---------------------------------------------------------------------------
// Version coexistence and the policies that are not derived from the version.
//
// The deterministic tests below drive the shared engine directly with an
// injected `Instant`, so retries, partner timeouts and expiry are exact rather
// than slept through. The loopback tests that follow check the bytes that
// actually leave a socket. Every identifier and address here is synthetic.
// ---------------------------------------------------------------------------

/// A side announcing a chosen version.
fn versioned_side(last: u8, index: u8, version: Version) -> Side {
    side(last, index).with_version(version)
}

/// One registry, two negotiations in different generations, neither aware of
/// the other. This is what "runtime coexistence" has to mean before any of the
/// per-version encoding matters.
#[test]
fn independent_v3_and_v4_negotiations_share_one_registry() {
    let mut pending = Pending::new(Policy::default().accepting(BOTH_VERSIONS));
    for (cookie, version) in [(0x3333u32, Version::V3), (0x4444, Version::V4)] {
        let first = versioned_side(10, 0, version);
        let second = versioned_side(20, 1, version);
        assert!(
            pending
                .accept_init("", cookie, &first)
                .unwrap()
                .partner
                .is_none(),
            "version {version} first side has nobody to pair with yet"
        );
        let recorded = pending.accept_init("", cookie, &second).unwrap();
        let partner = recorded.partner.expect("the first side is the partner");
        assert_eq!(partner.address, first.address);
        assert_eq!(partner.version, version, "the partner's own version");
        assert_eq!(recorded.current.version, version);
        assert!(recorded.version_mismatch.is_none());
    }
    assert_eq!(pending.negotiations.len(), 2);
}

/// Serving both generations on one listener is not evidence that a version 3
/// console and a version 4 console can play together, so such a pair is not
/// introduced — and the refusal is recorded, because to the two peers it looks
/// exactly like a partner that never arrived.
#[test]
fn a_mixed_version_pair_is_refused_unless_the_deployment_asks_for_it() {
    let v3 = versioned_side(10, 0, Version::V3);
    let v4 = versioned_side(20, 1, Version::V4);

    let mut refusing = Pending::new(Policy::default());
    assert!(!refusing.policy.pair_across_versions);
    refusing.accept_init("", 7, &v3).unwrap();
    let recorded = refusing.accept_init("", 7, &v4).unwrap();
    assert!(
        recorded.partner.is_none(),
        "a version 3 side is not a partner for a version 4 side"
    );
    assert_eq!(recorded.version_mismatch, Some((0, Version::V3)));
    let anomaly = Anomaly::MixedVersionPair {
        this_side: (1, Version::V4),
        other_side: (0, Version::V3),
        paired: false,
    };
    assert!(anomaly.to_string().contains("not introduced"), "{anomaly}");

    let mut pairing = Pending::new(Policy {
        pair_across_versions: true,
        ..Policy::default()
    });
    pairing.accept_init("", 7, &v3).unwrap();
    let recorded = pairing.accept_init("", 7, &v4).unwrap();
    assert_eq!(
        recorded.partner.map(|partner| partner.version),
        Some(Version::V3),
        "the deployment asked for it, so the pair is introduced"
    );
    assert!(recorded.version_mismatch.is_none());
}

/// A participant whose version changes is a different client, not a resend of
/// the one already held. Overwriting in place would hide that, and the INIT is
/// not acknowledged — so the peer keeps resending rather than being told its
/// retry loop is over for a negotiation this service did not record.
#[test]
fn a_side_that_changes_version_mid_negotiation_is_refused() {
    let mut pending = Pending::new(Policy::default());
    let mut peer = versioned_side(10, 0, Version::V3);
    pending.accept_init("", 7, &peer).unwrap();

    peer.version = Version::V4;
    let refusal = pending.accept_init("", 7, &peer).expect_err("a new client");
    assert_eq!(
        refusal,
        InitRefusal::VersionChanged {
            held: Version::V3,
            announced: Version::V4,
        }
    );
    assert!(refusal.to_string().contains("not a resend"), "{refusal}");

    // The held side is untouched, so the original client can still complete.
    peer.version = Version::V3;
    assert!(pending.accept_init("", 7, &peer).is_ok());
    assert_eq!(
        pending.negotiations[&(String::new(), 7)].sides.len(),
        1,
        "the refusal created nothing"
    );
}

#[test]
fn default_and_v3_policies_do_not_limit_negotiation_capacity() {
    for policy in [Policy::default(), Policy::v3_compatible()] {
        assert_eq!(policy.max_negotiations, None);
        let mut pending = Pending::new(policy);
        let mut peer = side(10, 0);
        peer.version = Version::V3;
        for cookie in 0..4097 {
            pending.accept_init("", cookie, &peer).unwrap();
        }
        assert_eq!(pending.negotiations.len(), 4097);
    }
}

/// Capacity is explicitly selected. A new cookie is refused at the limit; a cookie
/// already held is never disturbed by the bound, because evicting a
/// negotiation in progress to admit an unknown one is strictly worse.
#[test]
fn a_full_registry_refuses_new_cookies_and_keeps_the_ones_it_holds() {
    let mut pending = Pending::new(Policy {
        max_negotiations: Some(2),
        ..Policy::default()
    });
    for cookie in 0..2u32 {
        pending
            .accept_init("", cookie, &side(10, 0))
            .expect("inside the bound");
    }
    let refusal = pending
        .accept_init("", 99, &side(11, 0))
        .expect_err("the registry is full");
    assert_eq!(refusal, InitRefusal::Capacity { held: 2, limit: 2 });
    assert!(
        refusal.to_string().contains("rather than evicting"),
        "{refusal}"
    );
    // Both held negotiations still accept inits, including a second side.
    for cookie in 0..2u32 {
        assert!(pending.accept_init("", cookie, &side(10, 0)).is_ok());
        assert!(
            pending
                .accept_init("", cookie, &side(20, 1))
                .unwrap()
                .partner
                .is_some()
        );
    }
    assert_eq!(pending.negotiations.len(), 2);
    // Capacity is per title cookie space, and a title's name is part of the
    // key, so a second title cannot borrow room from the first.
    assert!(pending.accept_init("other", 0, &side(10, 0)).is_err());
}

/// A lone side is told once that no partner arrived, and the cookie is then
/// closed: the peer has already reported the failure to its title, so a late
/// partner must not be introduced to a console that has given up.
#[test]
fn a_lone_side_is_told_no_partner_arrived_exactly_once() {
    let wait = Duration::from_secs(30);
    let mut pending = Pending::new(Policy {
        partner_wait: Some(wait),
        ..Policy::default()
    });
    let lone = side(10, 0);
    let start = lone.seen;
    pending.accept_init("alpha", 7, &lone).unwrap();

    assert!(
        pending
            .expired_partners(start + wait - Duration::from_millis(1))
            .is_empty(),
        "not yet"
    );
    let failed = pending.expired_partners(start + wait);
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0].title, "alpha");
    assert_eq!(failed[0].cookie, 7);
    assert_eq!(failed[0].client_index, 0);
    assert_eq!(failed[0].version, Version::V4);
    assert_eq!(failed[0].target, lone.address);
    assert_eq!(failed[0].waited, wait);

    // Said once. There is no acknowledgement for a failure CONNECT, so there
    // is nothing to retry towards.
    assert!(
        pending.expired_partners(start + wait * 2).is_empty(),
        "a failure connect is not retried"
    );
    // And the cookie is closed to later inits, from either side.
    assert_eq!(
        pending.accept_init("alpha", 7, &side(20, 1)).err(),
        Some(InitRefusal::Abandoned)
    );
    assert_eq!(
        pending.accept_init("alpha", 7, &lone).err(),
        Some(InitRefusal::Abandoned)
    );
    // No connect of any kind follows for an abandoned cookie.
    assert!(pending.due_connects(start + wait * 2).is_empty());
}

/// A negotiation that has both sides never fails this way, even if one side is
/// not yet ready: this service has no evidence that the missing registration
/// is never coming, and a failure CONNECT cannot be taken back.
#[test]
fn a_pair_that_is_merely_unready_is_not_abandoned() {
    let wait = Duration::from_secs(30);
    let mut pending = Pending::new(Policy {
        partner_wait: Some(wait),
        readiness: Readiness::AllRegistrations,
        ..Policy::default()
    });
    let first = side(10, 0);
    let start = first.seen;
    pending.accept_init("", 7, &first).unwrap();
    pending.accept_init("", 7, &side(20, 1)).unwrap();
    assert!(pending.expired_partners(start + wait).is_empty());
    assert!(!pending.negotiations[&(String::new(), 7)].abandoned);
}

/// Without a configured wait nothing is sent, which is what an existing
/// embedder sees: upgrading introduces no new packet type.
#[test]
fn a_partner_timeout_is_off_unless_configured() {
    let mut pending = Pending::default();
    assert!(pending.policy.partner_wait.is_none());
    let lone = side(10, 0);
    let start = lone.seen;
    pending.accept_init("", 7, &lone).unwrap();
    assert!(
        pending
            .expired_partners(start + Duration::from_secs(3600))
            .is_empty()
    );
    assert!(!pending.negotiations[&(String::new(), 7)].abandoned);
}

/// Source rebinding is a decision, not something inherited from whichever
/// pairing rule happened to be permissive.
#[test]
fn the_rebinding_policy_decides_whether_a_moved_source_is_followed() {
    let first = side(10, 0);
    let mut moved = first.clone();
    moved.address = SocketAddr::new(first.address.ip(), 50001);

    // Follow: the new address becomes the mapping, and the move is reported
    // as an anomaly rather than passed over.
    let mut following = Pending::new(Policy::default());
    following.accept_init("", 7, &first).unwrap();
    let recorded = following.accept_init("", 7, &moved).unwrap();
    assert_eq!(recorded.current.address, moved.address);
    let reported = anomalies(recorded.replaced.as_ref().unwrap(), &recorded.current);
    assert!(
        matches!(reported.as_slice(), [Anomaly::Rebound { .. }]),
        "{reported:?}"
    );

    // Pin: the first address for that port type stands, and the init is
    // refused rather than acknowledged.
    let mut pinning = Pending::new(Policy {
        rebinding: Rebinding::Pin,
        ..Policy::default()
    });
    pinning.accept_init("", 7, &first).unwrap();
    assert_eq!(
        pinning.accept_init("", 7, &moved).err(),
        Some(InitRefusal::SourcePinned {
            port_type: 0,
            held: first.address,
            announced: moved.address,
        })
    );
    assert_eq!(
        pinning.negotiations[&(String::new(), 7)].sides[&SideKey::of(&first)].address,
        first.address
    );
    // An unchanged resend is still a resend under Pin.
    assert!(pinning.accept_init("", 7, &first).is_ok());
    // A different port type from a new address is a new mapping, not a move.
    let mut other_type = moved.clone();
    other_type.port_type = natneg::port_type::NEGOTIATION_2;
    assert!(pinning.accept_init("", 7, &other_type).is_ok());

    // Pin also refuses a changed usegameport, because it changes which of the
    // peer's sockets a partner would be told to punch.
    let mut flipped = first.clone();
    flipped.use_game_port = !first.use_game_port;
    assert_eq!(
        pinning.accept_init("", 7, &flipped).err(),
        Some(InitRefusal::GamePortChanged {
            held: first.use_game_port,
            announced: flipped.use_game_port,
        })
    );
}

/// The readiness rule the v3 consumer established: all three negotiation
/// registrations, plus the game port when the peer asked for one.
#[test]
fn readiness_requires_every_registration_the_peer_will_use() {
    let mut partial = side(10, 0);
    partial.use_game_port = true;
    partial
        .mappings
        .insert(natneg::port_type::NEGOTIATION_1, mapped(partial.address));
    assert!(
        is_ready(&partial, Readiness::OnFirstInit),
        "the default introduces from the first init"
    );
    assert!(!is_ready(&partial, Readiness::AllRegistrations));
    assert_eq!(
        missing_registrations(&partial),
        vec![
            natneg::port_type::GAME,
            natneg::port_type::NEGOTIATION_2,
            natneg::port_type::NEGOTIATION_3
        ]
    );

    for port_type in [
        natneg::port_type::NEGOTIATION_2,
        natneg::port_type::NEGOTIATION_3,
    ] {
        partial.mappings.insert(port_type, mapped(partial.address));
    }
    // Still short of the game port it said it would use.
    assert!(!is_ready(&partial, Readiness::AllRegistrations));
    assert_eq!(
        missing_registrations(&partial),
        vec![natneg::port_type::GAME]
    );
    partial
        .mappings
        .insert(natneg::port_type::GAME, mapped(partial.address));
    assert!(is_ready(&partial, Readiness::AllRegistrations));
    assert!(missing_registrations(&partial).is_empty());

    // A peer that negotiates without a game socket is ready on the three
    // negotiation probes alone, exactly as the SDK's own condition is.
    let mut no_game_port = side(11, 1);
    no_game_port.use_game_port = false;
    for port_type in natneg::port_type::NEGOTIATION_1..=natneg::port_type::NEGOTIATION_3 {
        no_game_port
            .mappings
            .insert(port_type, mapped(no_game_port.address));
    }
    assert!(is_ready(&no_game_port, Readiness::AllRegistrations));
    assert!(missing_registrations(&no_game_port).is_empty());
}

/// Gameplay and control mappings are tracked apart, and a CONNECT is
/// delivered to the control endpoint while advertising the gameplay one.
#[test]
fn a_connect_goes_to_the_control_mapping_and_advertises_the_game_mapping() {
    let host: IpAddr = [10, 0, 0, 10].into();
    let game = SocketAddr::new(host, 3658);
    let negotiate = SocketAddr::new(host, 50000);

    let mut peer = side(10, 0);
    peer.use_game_port = true;
    peer.mappings.insert(natneg::port_type::GAME, mapped(game));
    peer.mappings
        .insert(natneg::port_type::NEGOTIATION_1, mapped(negotiate));
    // The latest init happened to be the game port's.
    peer.address = game;
    peer.port_type = natneg::port_type::GAME;

    assert_eq!(
        control_endpoint(&peer, ControlEndpoint::LatestInit),
        mapped(game)
    );
    assert_eq!(
        control_endpoint(&peer, ControlEndpoint::NegotiationMapping),
        mapped(negotiate),
        "control traffic belongs on the socket the negotiation state machine owns"
    );
    // What a partner is told to punch is a separate question, and is the
    // game port either way.
    assert_eq!(advertised_mapping(&peer), game);

    // A side that announced no NN1 mapping falls back to its latest init
    // rather than having nowhere to be reached.
    let bare = side(11, 1);
    assert_eq!(
        control_endpoint(&bare, ControlEndpoint::NegotiationMapping),
        Mapping {
            socket: bare.socket,
            address: bare.address
        }
    );

    // And the retry pass sends to the configured endpoint, not to whichever
    // init arrived last.
    let mut pending = Pending::new(Policy {
        control_endpoint: ControlEndpoint::NegotiationMapping,
        ..Policy::default()
    });
    let now = peer.seen;
    pending.accept_init("", 7, &peer).unwrap();
    let key = SideKey::of(&peer);
    let partner = SocketAddrV4::new([203, 0, 113, 9].into(), 3658);
    assert!(pending.arm_connect("", 7, key, partner, now));
    let due = pending.due_connects(now + CONNECT_RETRY);
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].target, negotiate);
    assert_eq!(due[0].partner, partner);
}

/// A CONNECT leaves from the socket that observed the endpoint it is
/// addressed to, not from whichever socket the latest init arrived on.
///
/// `SendInitPackets` sends `NN_PT_NN2` to matchup2 and `NN_PT_NN3` to
/// matchup3, and NN3 last — so on a deployment that binds one socket per
/// matchup address, the latest init is normally the natneg3 one. Addressing
/// the NN1 mapping while sending from that socket put the packet on the wire
/// from an address the peer's NAT never opened a mapping for, and a
/// port-restricted or symmetric NAT drops it.
#[test]
fn a_connect_leaves_from_the_socket_that_observed_its_endpoint() {
    let host: IpAddr = [10, 0, 0, 12].into();
    let negotiate = SocketAddr::new(host, 50000);
    let via_matchup3 = SocketAddr::new(host, 50002);

    let mut peer = side(12, 0);
    // One socket per matchup address: GP and NN1 both go to matchup1.
    peer.mappings.insert(
        natneg::port_type::NEGOTIATION_1,
        Mapping {
            socket: 0,
            address: negotiate,
        },
    );
    peer.mappings.insert(
        natneg::port_type::NEGOTIATION_3,
        Mapping {
            socket: 2,
            address: via_matchup3,
        },
    );
    // NN3 went out last, so the side's own socket and address are natneg3's.
    peer.port_type = natneg::port_type::NEGOTIATION_3;
    peer.address = via_matchup3;
    peer.socket = 2;

    assert_eq!(
        control_endpoint(&peer, ControlEndpoint::NegotiationMapping),
        Mapping {
            socket: 0,
            address: negotiate
        },
        "the NN1 mapping must carry the socket that observed it, not socket 2"
    );

    let mut pending = Pending::new(Policy {
        control_endpoint: ControlEndpoint::NegotiationMapping,
        ..Policy::default()
    });
    let now = peer.seen;
    pending.accept_init("", 9, &peer).unwrap();
    let partner = SocketAddrV4::new([203, 0, 113, 20].into(), 3658);
    assert!(pending.arm_connect("", 9, SideKey::of(&peer), partner, now));
    let due = pending.due_connects(now + CONNECT_RETRY);
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].target, negotiate);
    assert_eq!(
        due[0].socket, 0,
        "a connect addressed to the natneg1 mapping must leave the natneg1 socket"
    );

    // The same pairing under LatestInit addresses natneg3's mapping, and must
    // then leave natneg3's socket.
    let mut latest = Pending::new(Policy {
        control_endpoint: ControlEndpoint::LatestInit,
        ..Policy::default()
    });
    latest.accept_init("", 9, &peer).unwrap();
    assert!(latest.arm_connect("", 9, SideKey::of(&peer), partner, now));
    let due = latest.due_connects(now + CONNECT_RETRY);
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].target, via_matchup3);
    assert_eq!(due[0].socket, 2);
}

/// Re-arming is decided by the address alone, not by whether the side already
/// acknowledged a CONNECT.
///
/// An identical introduction is never duplicated, so an init resend arriving
/// while a CONNECT is being retried does not start a second stream. A
/// *different* address is armed even after an acknowledgement: a peer that
/// acted on the first CONNECT is past `ns_connectping` and will acknowledge
/// the new one without adopting it, but a peer that restarted its negotiation
/// on the same cookie has no other way to be introduced, and suppressing the
/// send strands it.
#[test]
fn re_arming_a_connect_depends_on_the_address_not_the_acknowledgement() {
    let mut pending = Pending::default();
    let peer = side(13, 0);
    let now = peer.seen;
    pending.accept_init("", 11, &peer).unwrap();
    let key = SideKey::of(&peer);

    let first = SocketAddrV4::new([203, 0, 113, 30].into(), 3658);
    assert!(pending.arm_connect("", 11, key, first, now));
    assert!(
        !pending.arm_connect("", 11, key, first, now),
        "the same introduction is not duplicated"
    );

    let acked = pending.acknowledge_connect(11, peer.address, now);
    assert_eq!(acked.len(), 1);
    assert!(!acked[0].repeated);
    assert!(
        pending.due_connects(now + CONNECT_RETRY * 2).is_empty(),
        "an acknowledged delivery is not retried"
    );
    assert!(
        !pending.arm_connect("", 11, key, first, now),
        "and re-pairing to the same address still changes nothing"
    );

    // A different address is a different introduction, so it goes out.
    let moved = SocketAddrV4::new([203, 0, 113, 30].into(), 7777);
    assert!(pending.arm_connect("", 11, key, moved, now));
    let due = pending.due_connects(now + CONNECT_RETRY);
    assert_eq!(due.len(), 1, "the new introduction is delivered");
    assert_eq!(due[0].partner, moved);
}

/// A CONNECT_ACK is honoured from any mapping its side announced, and from
/// nowhere else. Both halves matter: under
/// [`ControlEndpoint::NegotiationMapping`] the acknowledgement deliberately
/// arrives from an address that is not the latest init's source, while an
/// acknowledgement from an unrelated address must settle nothing.
#[test]
fn a_connect_ack_is_bound_to_the_sources_its_side_announced() {
    let host: IpAddr = [10, 0, 0, 10].into();
    let game = SocketAddr::new(host, 3658);
    let negotiate = SocketAddr::new(host, 50000);
    let partner = SocketAddrV4::new([203, 0, 113, 9].into(), 3658);

    let mut pending = Pending::new(Policy::default());
    let mut peer = side(10, 0);
    peer.address = negotiate;
    peer.port_type = natneg::port_type::NEGOTIATION_1;
    let now = peer.seen;
    pending.accept_init("", 7, &peer).unwrap();
    peer.address = game;
    peer.port_type = natneg::port_type::GAME;
    pending.accept_init("", 7, &peer).unwrap();
    assert!(pending.arm_connect("", 7, SideKey::of(&peer), partner, now));

    // An unrelated source: right cookie, wrong address. Nothing is settled.
    let stranger = SocketAddr::new([198, 51, 100, 7].into(), 50000);
    assert!(pending.acknowledge_connect(7, stranger, now).is_empty());
    // A different cookie from the real peer settles nothing either.
    assert!(pending.acknowledge_connect(8, negotiate, now).is_empty());
    assert_eq!(
        pending.due_connects(now + CONNECT_RETRY).len(),
        1,
        "neither of those stopped the resends"
    );

    // The negotiation mapping, which is not this side's latest init source.
    let acked = pending.acknowledge_connect(7, negotiate, now + CONNECT_RETRY);
    assert_eq!(acked.len(), 1);
    assert!(!acked[0].repeated);
    assert_eq!(acked[0].partner, partner);
    assert!(
        pending.due_connects(now + CONNECT_RETRY * 4).is_empty(),
        "an acknowledged connect is not resent"
    );
    // A duplicate acknowledgement is reported as one and changes nothing.
    let again = pending.acknowledge_connect(7, game, now + CONNECT_RETRY * 2);
    assert_eq!(again.len(), 1);
    assert!(again[0].repeated);
}

/// A full registration sequence in each generation, out of order, with a
/// duplicate and a missing registration, driven through the engine.
#[test]
fn registrations_may_arrive_out_of_order_and_repeat() {
    let mut pending = Pending::new(Policy {
        readiness: Readiness::AllRegistrations,
        ..Policy::default()
    });
    let mut peer = versioned_side(10, 0, Version::V3);
    peer.use_game_port = true;
    // Backwards, with the second probe repeated.
    for port_type in [3u8, 2, 2, 1] {
        peer.port_type = port_type;
        let recorded = pending.accept_init("", 7, &peer).unwrap();
        assert!(
            !is_ready(&recorded.current, Readiness::AllRegistrations),
            "the game port it asked for has not arrived"
        );
    }
    peer.port_type = natneg::port_type::GAME;
    let recorded = pending.accept_init("", 7, &peer).unwrap();
    assert!(is_ready(&recorded.current, Readiness::AllRegistrations));
    assert_eq!(recorded.current.inits, 5, "every init counts, repeats too");
    assert_eq!(recorded.current.mappings.len(), 4);
}

// --- loopback transport -----------------------------------------------------

fn versioned_named_init(
    version: Version,
    cookie: u32,
    index: u8,
    port_type: u8,
    title: &str,
) -> Vec<u8> {
    init_packet(
        version.as_byte(),
        cookie,
        port_type,
        index,
        1,
        Some(([192, 168, 1, 50 + index], 7777)),
        Some(title.as_bytes()),
    )
}

/// Announce every port type from one socket and return the last init's bytes.
fn announce_all(
    peer: &UdpSocket,
    service: SocketAddr,
    version: Version,
    cookie: u32,
    index: u8,
    title: &str,
) {
    for port_type in natneg::port_type::GAME..=natneg::port_type::NEGOTIATION_3 {
        let init = versioned_named_init(version, cookie, index, port_type, title);
        peer.send_to(&init, service).unwrap();
        let ack = recv(peer, "an init_ack");
        assert_eq!(ack[7], natneg::packet_type::INIT_ACK);
        assert_eq!(ack[6], version.as_byte(), "answered in the peer's version");
        assert_eq!(ack[12], port_type, "the port type it ticks off");
        assert_eq!(ack.len(), natneg::INIT_WITH_ADDRESS_LEN);
    }
}

/// One listener, one registry, two negotiations in different generations
/// completing without touching each other. This is the result the task is
/// for: runtime coexistence, with the version retained per participant.
#[test]
fn one_listener_serves_a_v3_and_a_v4_negotiation_side_by_side() {
    let server = TestServer::with_policy(
        Policy::v3_compatible()
            .accepting(BOTH_VERSIONS)
            .with_titles(vec!["synthetictitle".into()])
            .with_partner_wait(None),
    );

    for (cookie, version) in [(0x3333u32, Version::V3), (0x4444, Version::V4)] {
        let (one, two) = peer_pair();
        announce_all(&one, server.addr, version, cookie, 0, "synthetictitle");
        announce_all(&two, server.addr, version, cookie, 1, "synthetictitle");

        // Each peer is told where the *other* one is. Both reach this
        // service from 127.0.0.1, so they are behind one address as far as
        // this service can tell, and each is handed its partner's announced
        // private address rather than a public one needing hairpinning.
        for (peer, partner_host) in [(&one, 51u8), (&two, 50)] {
            let connect = recv_connect(peer);
            assert_eq!(connect.len(), natneg::CONNECT_LEN);
            assert_eq!(
                connect[6],
                version.as_byte(),
                "a connect is encoded in its recipient's version, not this build's"
            );
            assert_eq!(connect[7], natneg::packet_type::CONNECT);
            assert_eq!(&connect[8..12], &cookie.to_be_bytes());
            assert_eq!(
                connect[natneg::CONNECT_LEN - 1],
                natneg::finished::NO_ERROR,
                "a successful introduction, which is the only kind a client acknowledges"
            );
            assert_eq!(&connect[12..16], &[192, 168, 1, partner_host]);
            assert_eq!(u16::from_be_bytes([connect[16], connect[17]]), 7777);
        }
    }

    // Nothing crossed over: each cookie was brokered in its own version.
    assert!(
        server
            .capture
            .find_soon("anomaly: index")
            .is_none_or(|line| !line.contains("protocol version")),
        "no mixed-version pairing was attempted: {:?}",
        server.capture.find("anomaly: index")
    );
    server.shutdown();
}

/// A version this listener was not configured to accept is refused with the
/// byte it sent, and — crucially — is **not** acknowledged: an init_ack would
/// end the peer's retry loop for a negotiation this service never recorded.
#[test]
fn an_unaccepted_version_is_refused_and_never_acknowledged() {
    let server = TestServer::with_policy(Policy::v3_compatible().with_partner_wait(None));
    let peer = bind_udp();

    // Version 4 is a generation this crate serves, but not one this
    // deployment accepts.
    let mut v4 = versioned_named_init(Version::V4, 0x4444, 0, 1, "synthetictitle");
    v4.truncate(21);
    peer.send_to(&v4, server.addr).unwrap();
    expect_silence(
        &peer,
        Duration::from_millis(400),
        "a version this listener does not accept is not answered",
    );
    let refusal = server
        .capture
        .find_soon("not accepted by this deployment")
        .expect("the refusal names the version and what is accepted");
    assert!(refusal.contains("version 4"), "{refusal}");

    // And a generation nothing has evidence for.
    let mut unknown = v4.clone();
    unknown[6] = 9;
    peer.send_to(&unknown, server.addr).unwrap();
    expect_silence(
        &peer,
        Duration::from_millis(400),
        "an unknown generation is not answered either",
    );

    // The accepted version still works on the same listener.
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let v3 = versioned_named_init(Version::V3, 0x3333, 0, 1, "synthetictitle");
    peer.send_to(&v3, server.addr).unwrap();
    let ack = recv(&peer, "an init_ack for the accepted version");
    assert_eq!(ack[6], 3);
    assert_eq!(ack[7], natneg::packet_type::INIT_ACK);
    server.shutdown();
}

/// The exact reply bytes a v3 deployment puts on the wire, which are the ones
/// the mkvsdcu listener emits today: 21-byte acknowledgements with the fields
/// set rather than the body echoed, and a 20-byte version 3 connect.
#[test]
fn a_v3_policy_emits_the_consumer_reply_shapes() {
    let server = TestServer::with_policy(
        Policy::v3_compatible()
            .with_titles(vec!["synthetictitle".into()])
            .with_partner_wait(Some(Duration::from_millis(250))),
    );
    let peer = bind_udp();

    // INIT_ACK: the field-built 21 bytes, not the echo.
    let init = versioned_named_init(Version::V3, 0x1234, 1, 3, "synthetictitle");
    peer.send_to(&init, server.addr).unwrap();
    let ack = recv(&peer, "an init_ack");
    assert_eq!(
        ack,
        natneg::init_ack_fields(Version::V3, 0x1234, 3, 1),
        "the v3 policy builds an init_ack from fields"
    );
    assert_eq!(ack.len(), 21);
    assert_eq!(&ack[14..], &[0u8; 7], "the echoed body bytes are zero here");

    // The lone side is then told no partner arrived, once.
    let failure = recv(&peer, "a deadbeat-partner connect");
    assert_eq!(failure.len(), natneg::CONNECT_LEN);
    assert_eq!(failure[6], 3);
    assert_eq!(failure[7], natneg::packet_type::CONNECT);
    assert_eq!(&failure[8..12], &0x1234u32.to_be_bytes());
    assert_eq!(
        failure[natneg::CONNECT_LEN - 1],
        natneg::finished::DEADBEAT_PARTNER
    );
    assert_eq!(&failure[12..18], &[0, 0, 0, 0, 0, 0], "nothing to punch");
    expect_silence(
        &peer,
        Duration::from_millis(600),
        "a failure connect is never acknowledged, so it is sent once",
    );
    assert!(
        server
            .capture
            .find_soon("FINISHED_ERROR_DEADBEAT_PARTNER")
            .is_some_and(|line| line.contains("closed to further inits")),
        "the capture says the cookie is closed: {:?}",
        server.capture.lines()
    );

    // REPORT_ACK: the 21-byte init-body shape, in version 3.
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let report = report_packet(3, 0x5678, 0, 1, 1, Some(""));
    peer.send_to(&report, server.addr).unwrap();
    let report_ack = recv(&peer, "a report_ack");
    let mut expected = natneg::init_ack_fields(Version::V3, 0x5678, 0, 1);
    expected[7] = natneg::packet_type::REPORT_ACK;
    assert_eq!(report_ack, expected);
    assert_eq!(report_ack.len(), 21);
    for _ in 0..2 {
        peer.send_to(&report, server.addr).unwrap();
        assert_eq!(recv(&peer, "a repeated report_ack"), expected);
    }
    server.shutdown();
}

#[test]
fn the_default_policy_keeps_the_existing_v4_reply_shapes() {
    let server = TestServer::new();
    let peer = bind_udp();

    let init = versioned_named_init(Version::V4, 0x1234, 0, 1, "ignored");
    peer.send_to(&init, server.addr).unwrap();
    assert_eq!(
        recv_init_ack(&peer, &init),
        natneg::init_ack(&init).unwrap()
    );

    let report = report_packet(4, 0x1234, 0, 0, 0, Some(""));
    peer.send_to(&report, server.addr).unwrap();
    let ack = recv(&peer, "a report_ack");
    assert_eq!(ack, natneg::report_ack(&report).unwrap());
    assert_eq!(ack.len(), natneg::REPORT_LEN);

    expect_silence(
        &peer,
        Duration::from_millis(400),
        "the default policy introduces no new packet type",
    );
    server.shutdown();
}

/// A policy that cannot be served is refused at startup rather than halfway
/// through a negotiation.
#[test]
fn an_unservable_policy_is_refused_at_startup() {
    for (policy, expected) in [
        (
            Policy::default().accepting(&[]),
            "at least one accepted protocol version",
        ),
        (
            Policy {
                max_negotiations: Some(0),
                ..Policy::default()
            },
            "room for at least one negotiation",
        ),
        (Policy::default().with_titles(vec![]), "at least one title"),
        (
            Policy::default().with_titles(vec!["same".into(), "SAME".into()]),
            "more than one route",
        ),
    ] {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let error = match start(Server::with_policy(socket, crate::observe::Noop, policy)) {
            Ok(_) => panic!("an unservable policy must not start a listener"),
            Err(error) => error,
        };
        assert!(error.contains(expected), "{error}");
    }
}

/// The startup capability trace says what this build serves, including the
/// version set and every policy that is not derived from it. A capture that
/// does not say so cannot be read against the implementation.
#[test]
fn the_capability_trace_states_the_versions_and_policies() {
    let server = TestServer::with_policy(Policy::v3_compatible().accepting(BOTH_VERSIONS));
    let capture = server.shutdown();
    let trace = capture
        .find("capability trace")
        .expect("a capability trace on startup");
    for needle in [
        "protocol version(s) 3, 4",
        "mixed-version pairing refused",
        "Readiness AllRegistrations",
        "connect delivered to NegotiationMapping",
        "rebinding Pin",
        "init_ack Fields",
        "report_ack InitBody",
        "partner wait 30000 ms",
        "negotiation capacity unlimited",
    ] {
        assert!(trace.contains(needle), "missing {needle:?} from {trace}");
    }
}

/// A negotiation that was introduced and then lost a side to expiry is not
/// told its partner never arrived: the surviving peer holds a CONNECT and may
/// be punching, and a failure CONNECT cannot be taken back.
#[test]
fn an_introduced_side_left_alone_is_not_told_there_was_no_partner() {
    let wait = Duration::from_secs(30);
    let mut pending = Pending::new(Policy {
        partner_wait: Some(wait),
        ..Policy::default()
    });
    let first = side(10, 0);
    let start = first.seen;
    pending.accept_init("", 7, &first).unwrap();
    let second = side(20, 1);
    assert!(
        pending
            .accept_init("", 7, &second)
            .unwrap()
            .partner
            .is_some()
    );
    // Both sides are armed with their introduction.
    let partner = SocketAddrV4::new([203, 0, 113, 9].into(), 3658);
    assert!(pending.arm_connect("", 7, SideKey::of(&first), partner, start));
    assert!(pending.arm_connect("", 7, SideKey::of(&second), partner, start));

    // The second side goes quiet and is swept, leaving one side behind.
    let later = start + PENDING_TTL + Duration::from_secs(1);
    pending
        .negotiations
        .get_mut(&(String::new(), 7))
        .unwrap()
        .sides
        .remove(&SideKey::of(&second));
    assert_eq!(pending.negotiations[&(String::new(), 7)].sides.len(), 1);

    assert!(
        pending.expired_partners(later).is_empty(),
        "an introduced side is not told its partner never arrived"
    );
    assert!(!pending.negotiations[&(String::new(), 7)].abandoned);
}

/// A CONNECT whose delivery attempts ran out is re-armed when the side
/// announces again, even though the partner's address has not changed.
///
/// The address test alone never catches this. A peer that restarted its
/// negotiation on the same cookie is introduced to the same partner as
/// before whenever that partner is a stable game host, which is the ordinary
/// case — so suppressing the send on a matching address would strand exactly
/// the peer [`Pending::arm_connect`] says it must not strand.
#[test]
fn an_exhausted_connect_is_rearmed_when_the_side_announces_again() {
    let mut pending = Pending::default();
    let peer = side(31, 0);
    let key = SideKey::of(&peer);
    let start = peer.seen;
    pending.accept_init("", 0x900d, &peer).unwrap();
    let partner = SocketAddrV4::new([203, 0, 113, 40].into(), 7777);
    assert!(pending.arm_connect("", 0x900d, key, partner, start));

    // Spend the whole delivery budget with no acknowledgement.
    let mut at = start;
    let mut sent = 1;
    for _ in 0..CONNECT_ATTEMPTS + 2 {
        at += CONNECT_RETRY;
        sent += pending.due_connects(at).len() as u32;
    }
    assert_eq!(sent, CONNECT_ATTEMPTS, "the budget is spent");
    assert!(
        pending.due_connects(at + CONNECT_RETRY).is_empty(),
        "and the retry pass owns nothing further"
    );

    // The side is still here and announcing, and is paired again with the
    // same partner at the same address.
    let mut again = side(31, 0);
    again.seen = at;
    again.port_type = natneg::port_type::NEGOTIATION_2;
    pending.accept_init("", 0x900d, &again).unwrap();
    assert!(
        pending.arm_connect("", 0x900d, key, partner, at),
        "a delivery whose attempts ran out is restarted rather than suppressed"
    );

    // Delivery really restarted: a full fresh budget, not a counter still
    // sitting at its limit.
    let due = pending.due_connects(at + CONNECT_RETRY);
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].partner, partner);
    assert_eq!(
        due[0].attempt, 2,
        "this is the second copy of a new delivery"
    );
    assert!(!due[0].final_attempt);
}

/// The counterpart: while delivery is still running, a re-pairing to the same
/// address changes nothing, so an init resend cannot turn one introduction
/// into two streams of CONNECTs.
#[test]
fn a_connect_still_being_delivered_is_not_restarted_by_a_resend() {
    let mut pending = Pending::default();
    let peer = side(32, 0);
    let key = SideKey::of(&peer);
    let start = peer.seen;
    pending.accept_init("", 0x900e, &peer).unwrap();
    let partner = SocketAddrV4::new([203, 0, 113, 41].into(), 7777);
    assert!(pending.arm_connect("", 0x900e, key, partner, start));

    // Part-way through the budget, well short of it.
    let mut at = start;
    for _ in 0..3 {
        at += CONNECT_RETRY;
        assert_eq!(pending.due_connects(at).len(), 1);
    }

    let mut again = side(32, 0);
    again.seen = at;
    again.port_type = natneg::port_type::NEGOTIATION_2;
    pending.accept_init("", 0x900e, &again).unwrap();
    assert!(
        !pending.arm_connect("", 0x900e, key, partner, at),
        "delivery the retry pass still owns is not duplicated"
    );
    let due = pending.due_connects(at + CONNECT_RETRY);
    assert_eq!(due.len(), 1, "one stream of connects, not two");
    assert_eq!(due[0].attempt, 5, "the original delivery simply continued");
}

#[test]
fn ambiguous_connect_ack_does_not_touch_either_title() {
    let mut pending = Pending::default();
    let first = side(1, 0);
    let seen = first.seen;
    pending.record_scoped("alpha", 77, first.clone());
    pending.record_scoped("beta", 77, first.clone());
    let result = pending.acknowledge_connect(77, first.address, seen + Duration::from_secs(1));
    assert!(result.is_empty());
    for negotiation in pending.negotiations.values() {
        assert!(negotiation.sides.values().all(|s| s.seen == seen));
    }
}

#[tokio::test]
async fn registration_replacement_never_inherits_cookie_state() {
    let old = crate::lifecycle::ScopeOwner::new();
    let other = crate::lifecycle::ScopeOwner::new();
    let replacement = crate::lifecycle::ScopeOwner::new();
    let mut pending = Pending::default();
    let route = |title: &str, owner: &crate::lifecycle::ScopeOwner| ScopedRoute {
        title: title.into(),
        scope: owner.handle(),
    };
    pending.reconcile_scopes(&[route("alpha", &old), route("beta", &other)]);
    pending.record_scoped("alpha", 7, side(1, 0));
    pending.record_scoped("beta", 7, side(2, 0));
    old.revoke();
    let waiter = old.waiter();
    let mut waiting = Box::pin(waiter.wait());
    assert!(
        std::future::poll_fn(|cx| std::task::Poll::Ready(
            std::future::Future::poll(waiting.as_mut(), cx).is_pending()
        ))
        .await
    );
    pending.reconcile_scopes(&[route("alpha", &replacement), route("beta", &other)]);
    waiting.await;
    assert!(!pending.negotiations.contains_key(&("alpha".into(), 7)));
    assert!(pending.negotiations.contains_key(&("beta".into(), 7)));
    assert!(
        pending
            .record_scoped("alpha", 7, side(1, 0))
            .partner
            .is_none()
    );
    pending.purge_revoked();
    assert!(pending.negotiations.contains_key(&("alpha".into(), 7)));
    assert_eq!(pending.generations["alpha"].id(), replacement.handle().id());
}

#[test]
fn revoked_generation_is_purged_even_if_provider_retains_its_route() {
    let owner = crate::lifecycle::ScopeOwner::new();
    let route = ScopedRoute {
        title: "alpha".into(),
        scope: owner.handle(),
    };
    let mut pending = Pending::default();
    pending.reconcile_scopes(std::slice::from_ref(&route));
    pending.record_scoped("alpha", 7, side(1, 0));
    drop(owner);
    assert!(pending.reconcile_scopes(&[route]).is_empty());
    assert!(pending.negotiations.is_empty());
    assert!(pending.generations.is_empty());
}

#[test]
fn idle_scoped_worker_acknowledges_purge_before_shutdown_completes() {
    let owner = crate::lifecycle::ScopeOwner::new();
    let scope = owner.handle();
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    let listener = start(Server::scoped_dynamic(
        socket,
        Capture::default(),
        move || {
            vec![ScopedRoute {
                title: "alpha".into(),
                scope: scope.clone(),
            }]
        },
    ))
    .unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let init = named_init(7, 0, "alpha");
    peer.send_to(&init, address).unwrap();
    recv_init_ack(&peer, &init);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(2), owner.close())
            .await
            .unwrap();
    });
    // Scope completion purges its negotiation; the shared listener still owns
    // its socket until the application explicitly drops the listener boundary.
    assert!(UdpSocket::bind(address).is_err());
    drop(listener);
    assert!(UdpSocket::bind(address).is_ok());
}

/// In the official v4 SDK (`natneg.c:968-986`), receiving a duplicate
/// `NN_PREINIT_ACK(READY)` after the peer has already moved into the INIT
/// phase resets `neg->state` back to `ns_initsent` while every `initAckRecv[]`
/// remains set, killing the negotiation with `nr_inittimeout`.
#[test]
fn duplicate_preinit_after_init_is_suppressed_to_avoid_v4_client_state_reset() {
    let server = TestServer::new();
    let peer = bind_udp();

    // First PREINIT before any INIT is answered with READY.
    peer.send_to(&preinit(0x7777, 0, 0), server.addr).unwrap();
    let ack = recv(&peer, "initial preinit_ack");
    assert_eq!(ack[7], natneg::packet_type::PREINIT_ACK);
    assert_eq!(ack[13], natneg::preinit_state::READY);

    // Peer enters the INIT phase.
    let mut init = named_init(0x7777, 0, "ignored");
    init.truncate(21);
    peer.send_to(&init, server.addr).unwrap();
    recv_init_ack(&peer, &init);

    // A delayed duplicate PREINIT arriving now must NOT receive another READY.
    peer.send_to(&preinit(0x7777, 0, 0), server.addr).unwrap();
    expect_silence(
        &peer,
        Duration::from_millis(250),
        "duplicate preinit while side is live in INIT phase must be suppressed",
    );
    let capture = server.shutdown();
    assert!(
        capture.find("suppressed duplicate preinit_ack").is_some(),
        "expected suppression trace in {:?}",
        capture.lines()
    );
}

#[test]
fn symmetric_nat_port_prediction_handles_global_per_socket_mixed_and_cone() {
    let sockets = [
        SocketAddr::from(([198, 51, 100, 1], 27901)),
        SocketAddr::from(([198, 51, 100, 2], 27901)),
        SocketAddr::from(([198, 51, 100, 3], 27901)),
    ];
    let target = side(10, 0);
    let ip: IpAddr = [203, 0, 113, 50].into();
    let mapped_side = |game_port: Option<u16>, nn_ports: [u16; 3], local: Option<u16>| {
        let mut s = side(50, 1);
        s.address = SocketAddr::new(ip, nn_ports[2]);
        s.use_game_port = game_port.is_some();
        s.local_address = local.map(|p| SocketAddrV4::new([192, 168, 1, 50].into(), p));
        if let Some(gp) = game_port {
            s.mappings.insert(
                natneg::port_type::GAME,
                Mapping {
                    socket: 0,
                    address: SocketAddr::new(ip, gp),
                },
            );
        }
        for (idx, (pt, port)) in [
            (natneg::port_type::NEGOTIATION_1, nn_ports[0]),
            (natneg::port_type::NEGOTIATION_2, nn_ports[1]),
            (natneg::port_type::NEGOTIATION_3, nn_ports[2]),
        ]
        .into_iter()
        .enumerate()
        {
            s.mappings.insert(
                pt,
                Mapping {
                    socket: idx,
                    address: SocketAddr::new(ip, port),
                },
            );
        }
        s
    };

    // 1. Cone NAT -> no adjustment.
    let cone = mapped_side(Some(3658), [40000, 40000, 40000], None);
    assert_eq!(predict_symmetric_port(&cone, &sockets), None);
    assert_eq!(
        connect_address_with_sockets(&target, &cone, &sockets).0,
        ConnectAddress::Public(SocketAddr::new(ip, 3658))
    );

    // 2. Global sequential (+1 across GP, NN1..NN3) -> p3 + 1; single-endpoint stays None.
    let global_sym = mapped_side(Some(50000), [50001, 50002, 50003], None);
    assert_eq!(
        connect_address_with_sockets(&target, &global_sym, &sockets).0,
        ConnectAddress::Public(SocketAddr::new(ip, 50004))
    );
    assert_eq!(predict_symmetric_port(&global_sym, &[sockets[0]; 3]), None);

    // 3. Per-socket sequential (+2 stride on NN1..NN3, separate GP) -> p0 + 2.
    let per_socket_sym = mapped_side(Some(30000), [50000, 50002, 50004], None);
    assert_eq!(
        connect_address_with_sockets(&target, &per_socket_sym, &sockets).0,
        ConnectAddress::Public(SocketAddr::new(ip, 30002))
    );

    // 4. Mixed scheme (no game port: NN1 preserves private port, NN2/NN3 +1) -> p3 + 1.
    let mixed = mapped_side(None, [7777, 45000, 45001], Some(7777));
    assert_eq!(
        connect_address_with_sockets(&target, &mixed, &sockets).0,
        ConnectAddress::Public(SocketAddr::new(ip, 45002))
    );
}

/// NATify `NN_ADDRESS_CHECK` returns the observed public IP:port, and
/// `NN_NATIFY_REQUEST` replies from the receiving socket for NN1 and from a
/// distinct port for NN3 while refusing to falsify NN2 on a single-IP bind.
#[test]
fn natify_address_check_and_ert_requests_follow_sdk_rules() {
    let (s1, s2) = peer_pair();
    let (addr1, addr2) = (s1.local_addr().unwrap(), s2.local_addr().unwrap());
    let capture = Capture::default();
    let listener = start(Server::with_sockets(vec![s1, s2], capture.clone())).unwrap();

    let peer = bind_udp();
    let peer_addr = peer.local_addr().unwrap();

    // ADDRESS_CHECK -> ADDRESS_REPLY carrying observed 127.0.0.1:<peer_port>.
    let check = natify_packet(
        natneg::packet_type::ADDRESS_CHECK,
        2,
        natneg::port_type::NEGOTIATION_3,
    );
    peer.send_to(&check, addr1).unwrap();
    let mut buf = [0u8; 64];
    let (len, from) = peer.recv_from(&mut buf).unwrap();
    assert_eq!(from, addr1);
    assert_eq!(len, natneg::INIT_WITH_ADDRESS_LEN);
    assert_eq!(buf[7], natneg::packet_type::ADDRESS_REPLY);
    assert_eq!(natneg::cookie_of(&buf[..len]), Some(2));
    assert_eq!(
        natneg::local_address_of(&buf[..len]),
        Some(SocketAddrV4::new([127, 0, 0, 1].into(), peer_addr.port()))
    );

    // NATIFY_REQUEST port_type 1 (solicited) -> ERT_TEST from addr1.
    let mut ert = natify_packet(
        natneg::packet_type::NATIFY_REQUEST,
        777,
        natneg::port_type::NEGOTIATION_1,
    );
    peer.send_to(&ert, addr1).unwrap();
    let (len, from) = peer.recv_from(&mut buf).unwrap();
    assert_eq!(from, addr1);
    assert_eq!(len, natneg::INIT_WITH_ADDRESS_LEN);
    assert_eq!(buf[7], natneg::packet_type::ERT_TEST);
    assert_eq!(buf[12], natneg::port_type::NEGOTIATION_1);

    // NATIFY_REQUEST port_type 3 (different port) -> ERT_TEST from addr2.
    ert[12] = natneg::port_type::NEGOTIATION_3;
    peer.send_to(&ert, addr1).unwrap();
    let (len, from) = peer.recv_from(&mut buf).unwrap();
    assert_eq!(
        from, addr2,
        "port-restricted ERT must leave from a different port"
    );
    assert_eq!(len, natneg::INIT_WITH_ADDRESS_LEN);
    assert_eq!(buf[7], natneg::packet_type::ERT_TEST);
    assert_eq!(buf[12], natneg::port_type::NEGOTIATION_3);

    // NATIFY_REQUEST port_type 2 (different IP): both sockets are on 127.0.0.1,
    // so replying would falsely clear `ipRestricted`; must stay silent.
    ert[12] = natneg::port_type::NEGOTIATION_2;
    peer.send_to(&ert, addr1).unwrap();
    expect_silence(
        &peer,
        Duration::from_millis(250),
        "NN_PT_NN2 ERT must not lie from the same IP",
    );
    listener.shutdown().unwrap();
}

/// Receiving `NN_REPORT` retires that side's active CONNECT so a peer restarting
/// on the same cookie against the same stable partner is re-introduced right away,
/// while preserving `Negotiation::introduced` so the remaining side never receives
/// a spurious `DEADBEAT_PARTNER`.
#[test]
fn report_clears_armed_connect_so_same_cookie_restart_is_reintroduced() {
    let wait = Duration::from_secs(30);
    let mut pending = Pending::new(Policy {
        partner_wait: Some(wait),
        ..Policy::default()
    });
    let one = side(10, 0);
    let two = side(20, 1);
    let start = one.seen;
    pending.accept_init("alpha", 0xCAFE, &one).unwrap();
    pending.accept_init("alpha", 0xCAFE, &two).unwrap();
    let partner = SocketAddrV4::new([10, 0, 0, 20].into(), 7777);
    assert!(pending.arm_connect("alpha", 0xCAFE, SideKey::of(&one), partner, start));
    assert_eq!(
        pending
            .acknowledge_connect(0xCAFE, one.address, start)
            .len(),
        1
    );
    assert!(
        !pending.arm_connect("alpha", 0xCAFE, SideKey::of(&one), partner, start),
        "still suppressed before report"
    );

    // Peer 0 finishes and reports; its active CONNECT is cleared.
    assert!(pending.complete_side(0xCAFE, 0, one.address, start + Duration::from_secs(1)));
    assert!(
        pending.arm_connect(
            "alpha",
            0xCAFE,
            SideKey::of(&one),
            partner,
            start + Duration::from_secs(2)
        ),
        "restarted negotiation on same cookie against unchanged partner must re-arm"
    );

    // Even if peer 1 later vanishes leaving peer 0 with connect == None after another report,
    // `Negotiation::introduced` prevents sending a spurious DEADBEAT_PARTNER.
    assert!(pending.complete_side(0xCAFE, 0, one.address, start + Duration::from_secs(3)));
    pending
        .negotiations
        .get_mut(&("alpha".into(), 0xCAFE))
        .unwrap()
        .sides
        .remove(&SideKey::of(&two));
    assert!(
        pending
            .expired_partners(start + wait + Duration::from_secs(5))
            .is_empty()
    );
}

/// If a negotiation's sides expired before the periodic sweep ran, reusing that
/// cookie must reset `created` and `abandoned` so the fresh peer is neither
/// refused as abandoned nor immediately killed with `DEADBEAT_PARTNER`.
#[test]
fn expired_cookie_resets_created_and_abandoned_before_sweep() {
    let wait = Duration::from_secs(30);
    let mut pending = Pending::new(Policy {
        partner_wait: Some(wait),
        ..Policy::default()
    });
    let old = side(10, 0);
    let start = old.seen;
    pending.accept_init("alpha", 42, &old).unwrap();
    assert_eq!(pending.expired_partners(start + wait).len(), 1);
    assert_eq!(
        pending.accept_init("alpha", 42, &old).err(),
        Some(InitRefusal::Abandoned)
    );

    // Past PENDING_TTL, before `sweep()` has run.
    let later = start + PENDING_TTL + Duration::from_secs(1);
    let mut fresh = side(11, 0);
    fresh.seen = later;
    fresh.first_seen = later;
    pending
        .accept_init("alpha", 42, &fresh)
        .expect("expired abandoned cookie must accept a fresh peer before sweep");
    assert!(
        pending
            .expired_partners(later + Duration::from_secs(1))
            .is_empty(),
        "fresh peer must not inherit the old cookie's creation timestamp"
    );
    assert_eq!(pending.expired_partners(later + wait).len(), 1);
}

/// Mixed-version sides that cannot pair under `pair_across_versions = false`
/// receive `DEADBEAT_PARTNER` at `partner_wait` instead of stalling 60 seconds.
#[test]
fn mixed_version_pair_fails_with_deadbeat_partner_at_partner_wait() {
    let wait = Duration::from_secs(30);
    let mut pending = Pending::new(Policy {
        partner_wait: Some(wait),
        ..Policy::default()
    });
    let v3 = versioned_side(10, 0, Version::V3);
    let v4 = versioned_side(20, 1, Version::V4);
    let start = v3.seen;
    pending.accept_init("alpha", 99, &v3).unwrap();
    pending.accept_init("alpha", 99, &v4).unwrap();
    let failed = pending.expired_partners(start + wait);
    assert_eq!(failed.len(), 2);
}

/// An interleaved probe on another port type must not hide a genuine rebind on
/// an earlier port type.
#[test]
fn interleaved_port_type_does_not_hide_rebind_anomaly() {
    let mut pending = Pending::default();
    pending.record_scoped(
        "",
        1,
        side(220, 0)
            .with_port_type(natneg::port_type::GAME)
            .at_port(7777),
    );

    let after_nn1 = pending.record_scoped(
        "",
        1,
        side(220, 0)
            .with_port_type(natneg::port_type::NEGOTIATION_1)
            .at_port(50000),
    );
    assert_eq!(
        anomalies(after_nn1.replaced.as_ref().unwrap(), &after_nn1.current),
        vec![Anomaly::MappingVariesByPortType {
            previous: (natneg::port_type::GAME, 7777),
            current: (natneg::port_type::NEGOTIATION_1, 50000),
        }]
    );

    // Now GP rebinds to 7778 after NN1 intervened: must classify as Rebound!
    let after_rebind = pending.record_scoped(
        "",
        1,
        side(220, 0)
            .with_port_type(natneg::port_type::GAME)
            .at_port(7778),
    );
    assert_eq!(
        anomalies(
            after_rebind.replaced.as_ref().unwrap(),
            &after_rebind.current
        ),
        vec![Anomaly::Rebound {
            port_type: natneg::port_type::GAME,
            previous: 7777,
            current: 7778,
        }]
    );
}

/// Simulates real SDK `SendInitPackets` behavior (localport = 0 on GP and NN1,
/// real private port only on NN2 and NN3) for two consoles behind the same NAT
/// under `scoped_dynamic_with_policy` + `Readiness::AllRegistrations` +
/// `ControlEndpoint::NegotiationMapping`: both peers must receive each other's
/// real private address on their negotiation socket, never the public address.
#[test]
fn scoped_dynamic_with_policy_handles_real_sdk_same_nat_localport_zero_on_gp_and_nn1() {
    let owner = crate::lifecycle::ScopeOwner::new();
    let scope = owner.handle();
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let service = socket.local_addr().unwrap();
    let policy = Policy {
        readiness: Readiness::AllRegistrations,
        control_endpoint: ControlEndpoint::NegotiationMapping,
        ..Policy::default()
    };
    let listener = start(Server::scoped_dynamic_with_policy(
        vec![socket],
        Capture::default(),
        policy,
        move || {
            vec![ScopedRoute {
                title: "alpha".into(),
                scope: scope.clone(),
            }]
        },
    ))
    .unwrap();

    let send_sdk_burst =
        |game: &UdpSocket, neg: &UdpSocket, index: u8, local_ip: [u8; 4], local_port: u16| {
            for (port_type, sock, port_field) in [
                (natneg::port_type::GAME, game, 0u16),
                (natneg::port_type::NEGOTIATION_1, neg, 0u16),
                (natneg::port_type::NEGOTIATION_2, neg, local_port),
                (natneg::port_type::NEGOTIATION_3, neg, local_port),
            ] {
                let packet = init_packet(
                    Version::V4.as_byte(),
                    0x5555,
                    port_type,
                    index,
                    1,
                    Some((local_ip, port_field)),
                    Some(b"alpha"),
                );
                sock.send_to(&packet, service).unwrap();
                let ack = recv(sock, "init_ack");
                assert_eq!(ack[7], natneg::packet_type::INIT_ACK);
                assert_eq!(ack[12], port_type);
            }
        };

    let p0_game = UdpSocket::bind("127.0.0.1:0").unwrap();
    let p0_neg = UdpSocket::bind("127.0.0.1:0").unwrap();
    let p1_game = UdpSocket::bind("127.0.0.1:0").unwrap();
    let p1_neg = UdpSocket::bind("127.0.0.1:0").unwrap();
    for s in [&p0_game, &p0_neg, &p1_game, &p1_neg] {
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    }

    send_sdk_burst(&p0_game, &p0_neg, 0, [192, 168, 1, 10], 7777);
    send_sdk_burst(&p1_game, &p1_neg, 1, [192, 168, 1, 11], 7778);

    // CONNECT arrives on each peer's negotiateSock (NN1 mapping), carrying the
    // partner's real private LAN address learned from NN2/NN3.
    assert_eq!(
        recv_connect(&p0_neg),
        natneg::connect(0x5555, [192, 168, 1, 11], 7778)
    );
    assert_eq!(
        recv_connect(&p1_neg),
        natneg::connect(0x5555, [192, 168, 1, 10], 7777)
    );
    listener.shutdown().unwrap();
}

#[test]
fn natify_reply_socket_selection_preserves_address_restricted_and_rejects_wildcard_or_family_mismatch()
 {
    let peer_v4: SocketAddr = "198.51.100.10:40000".parse().unwrap();

    // Primary layout: NN1..NN3 on distinct concrete IPs + alternate port on primary IP
    // (plus another alternate port on IP2 listed earlier to verify same-IP preference).
    let sockets: Vec<SocketAddr> = vec![
        "192.0.2.1:27901".parse().unwrap(),
        "192.0.2.2:27902".parse().unwrap(),
        "192.0.2.2:27901".parse().unwrap(),
        "192.0.2.1:27902".parse().unwrap(),
    ];
    assert_eq!(
        select_natify_reply_socket(&sockets, 0, peer_v4, natneg::port_type::NEGOTIATION_1),
        Some(0),
        "NN1 must reply from the receiving socket"
    );
    assert_eq!(
        select_natify_reply_socket(&sockets, 0, peer_v4, natneg::port_type::NEGOTIATION_2),
        Some(2),
        "NN2 must pick a distinct concrete IP and prefer the same port"
    );
    assert_eq!(
        select_natify_reply_socket(&sockets, 0, peer_v4, natneg::port_type::NEGOTIATION_3),
        Some(3),
        "NN3 must prefer same IP + different port so Address-Restricted Cone NAT passes"
    );

    // Fallback when only different-IP alternate-port is bound.
    let fallback_only: Vec<SocketAddr> = vec![
        "192.0.2.1:27901".parse().unwrap(),
        "192.0.2.2:27902".parse().unwrap(),
    ];
    assert_eq!(
        select_natify_reply_socket(&fallback_only, 0, peer_v4, natneg::port_type::NEGOTIATION_3),
        Some(1)
    );

    // Wildcard bind (0.0.0.0) cannot prove a distinct IP for NN2, but same-IP
    // alternate port on wildcard still satisfies NN3.
    let wildcard_ip: Vec<SocketAddr> = vec![
        "0.0.0.0:27901".parse().unwrap(),
        "192.0.2.1:27901".parse().unwrap(),
    ];
    assert_eq!(
        select_natify_reply_socket(&wildcard_ip, 0, peer_v4, natneg::port_type::NEGOTIATION_2),
        None,
        "unspecified receiving bind must not lie for NN2"
    );
    assert_eq!(
        select_natify_reply_socket(&wildcard_ip, 1, peer_v4, natneg::port_type::NEGOTIATION_2),
        None,
        "unspecified candidate bind must not lie for NN2"
    );
    let wildcard_ports: Vec<SocketAddr> = vec![
        "0.0.0.0:27901".parse().unwrap(),
        "0.0.0.0:27902".parse().unwrap(),
    ];
    assert_eq!(
        select_natify_reply_socket(
            &wildcard_ports,
            0,
            peer_v4,
            natneg::port_type::NEGOTIATION_3
        ),
        Some(1)
    );

    // Address-family mismatch: IPv4 peer must never be answered from an IPv6 socket.
    let mixed_family: Vec<SocketAddr> = vec![
        "192.0.2.1:27901".parse().unwrap(),
        "[2001:db8::2]:27901".parse().unwrap(),
        "[2001:db8::1]:27902".parse().unwrap(),
    ];
    assert_eq!(
        select_natify_reply_socket(&mixed_family, 0, peer_v4, natneg::port_type::NEGOTIATION_2),
        None
    );
    assert_eq!(
        select_natify_reply_socket(&mixed_family, 0, peer_v4, natneg::port_type::NEGOTIATION_3),
        None
    );
}

#[test]
fn report_unblocks_v4_preinit_resets_stale_mappings_and_does_not_pair_with_completed_partner() {
    let wait = Duration::from_secs(30);
    let mut pending = Pending::new(Policy {
        readiness: Readiness::AllRegistrations,
        rebinding: Rebinding::Pin,
        partner_wait: Some(wait),
        ..Policy::default()
    });
    let start = Instant::now();
    let cookie = 0xBEEF;

    let make_side = |ip: u8, index: u8, port: u16, port_type: u8, seen: Instant| {
        let mut s = side(ip, index);
        s.address = SocketAddr::from(([10, 0, 0, ip], port));
        s.port_type = port_type;
        s.seen = seen;
        s.first_seen = seen;
        s
    };

    for pt in natneg::port_type::NEGOTIATION_1..=natneg::port_type::NEGOTIATION_3 {
        pending
            .accept_init("alpha", cookie, &make_side(10, 0, 50001, pt, start))
            .unwrap();
        pending
            .accept_init("alpha", cookie, &make_side(20, 1, 50002, pt, start))
            .unwrap();
    }
    assert!(pending.has_live_side(cookie, 0, SocketAddr::from(([10, 0, 0, 10], 50001)), start));
    assert!(
        !pending.has_live_side(cookie, 0, SocketAddr::from(([10, 0, 0, 10], 61000)), start),
        "a different port behind the same NAT must not have its v4 PREINIT_ACK suppressed"
    );

    // Peer 0 reports from its known port; Peer 1 reports after NAT port rebind.
    let report_at = start + Duration::from_secs(2);
    assert!(pending.complete_side_with_title(
        cookie,
        0,
        SocketAddr::from(([10, 0, 0, 10], 50001)),
        Some("alpha"),
        report_at,
    ));
    assert!(pending.complete_side_with_title(
        cookie,
        1,
        SocketAddr::from(([10, 0, 0, 20], 59999)),
        Some("alpha"),
        report_at,
    ));
    assert!(
        !pending.has_live_side(
            cookie,
            0,
            SocketAddr::from(([10, 0, 0, 10], 50001)),
            report_at
        ),
        "completed side must not suppress v4 PREINIT_ACK on same-cookie restart"
    );

    // Peer 0 restarts on the same cookie with a brand-new negotiateSock port.
    let restart_at = report_at + Duration::from_secs(1);
    let restarted = pending
        .accept_init(
            "alpha",
            cookie,
            &make_side(10, 0, 61000, natneg::port_type::NEGOTIATION_1, restart_at),
        )
        .expect("restarted peer after NN_REPORT must not hit SourcePinned");
    assert!(
        restarted.partner.is_none(),
        "restarted peer must not pair with a completed partner from the previous round"
    );
    assert!(
        !is_ready(&restarted.current, Readiness::AllRegistrations),
        "restarted peer must not inherit stale mappings from its closed socket"
    );

    // Fresh round gets a fresh partner_wait deadline.
    assert!(
        pending
            .expired_partners(restart_at + Duration::from_secs(5))
            .is_empty()
    );
    assert_eq!(pending.expired_partners(restart_at + wait).len(), 1);
}

#[test]
fn connect_ack_respects_pending_ttl_and_client_index() {
    let mut pending = Pending::default();
    let mut alpha_side = side(10, 0);
    let start = alpha_side.seen;
    let partner = SocketAddrV4::new([203, 0, 113, 40].into(), 7777);

    // Title "alpha" holds an expired side on cookie 77; "beta" holds a fresh side
    // on the same cookie and address.
    pending.accept_init("alpha", 77, &alpha_side).unwrap();
    pending.arm_connect("alpha", 77, SideKey::of(&alpha_side), partner, start);

    let later = start + PENDING_TTL + Duration::from_secs(5);
    alpha_side.seen = later;
    alpha_side.first_seen = later;
    pending.accept_init("beta", 77, &alpha_side).unwrap();
    pending.arm_connect("beta", 77, SideKey::of(&alpha_side), partner, later);

    // Wrong client_index in 21-byte SDK CONNECT_ACK must not acknowledge index 0.
    assert!(
        pending
            .acknowledge_connect_indexed(77, Some(1), alpha_side.address, later)
            .is_empty()
    );

    // Expired "alpha" entry must not block or collide with live "beta" entry.
    let acked = pending.acknowledge_connect_indexed(77, Some(0), alpha_side.address, later);
    assert_eq!(acked.len(), 1);
    assert_eq!(acked[0].title, "beta");
    assert_eq!(acked[0].client_index, 0);
}

#[test]
fn accept_init_sweeps_expired_cookies_before_capacity_refusal() {
    let mut pending = Pending::new(Policy {
        max_negotiations: Some(1),
        ..Policy::default()
    });
    let old = side(10, 0);
    let start = old.seen;
    pending.accept_init("alpha", 1, &old).unwrap();

    // Still live -> capacity refused.
    let mut second = side(20, 0);
    second.seen = start + Duration::from_secs(1);
    second.first_seen = second.seen;
    assert!(matches!(
        pending.accept_init("alpha", 2, &second),
        Err(InitRefusal::Capacity { held: 1, limit: 1 })
    ));

    // Past PENDING_TTL (before periodic sweep) -> swept and accepted.
    second.seen = start + PENDING_TTL + Duration::from_secs(1);
    second.first_seen = second.seen;
    pending
        .accept_init("alpha", 2, &second)
        .expect("expired cookie must be swept before refusing capacity");
}

#[test]
fn scoped_dynamic_hot_reload_skips_revoked_route_before_active_replacement() {
    let old_owner = crate::lifecycle::ScopeOwner::new();
    let old_scope = old_owner.handle();
    old_owner.revoke();
    let new_owner = crate::lifecycle::ScopeOwner::new();
    let new_scope = new_owner.handle();

    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let service = socket.local_addr().unwrap();
    let listener = start(Server::scoped_dynamic_with_policy(
        vec![socket],
        Capture::default(),
        Policy::default(),
        move || {
            vec![
                ScopedRoute {
                    title: "alpha".into(),
                    scope: old_scope.clone(),
                },
                ScopedRoute {
                    title: "alpha".into(),
                    scope: new_scope.clone(),
                },
            ]
        },
    ))
    .unwrap();

    let one = UdpSocket::bind("127.0.0.1:0").unwrap();
    let two = UdpSocket::bind("127.0.0.1:0").unwrap();
    one.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    two.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

    let first = named_init(0x7777, 0, "alpha");
    let second = named_init(0x7777, 1, "alpha");
    one.send_to(&first, service).unwrap();
    recv_init_ack(&one, &first);
    two.send_to(&second, service).unwrap();
    recv_init_ack(&two, &second);
    let _ = recv_connect(&one);
    let _ = recv_connect(&two);
    listener.shutdown().unwrap();
}

#[test]
fn arm_connect_existing_refuses_purged_scoped_negotiation() {
    let owner = crate::lifecycle::ScopeOwner::new();
    let scope = owner.handle();
    let mut pending = Pending::default();
    pending.reconcile_scopes(&[ScopedRoute {
        title: "alpha".into(),
        scope,
    }]);
    let peer = side(10, 0);
    let now = peer.seen;
    pending.accept_init("alpha", 0xABCD, &peer).unwrap();

    owner.revoke();
    pending.purge_revoked();
    let partner = SocketAddrV4::new([203, 0, 113, 50].into(), 7777);
    assert!(
        !pending.arm_connect_existing("alpha", 0xABCD, SideKey::of(&peer), partner, now),
        "scoped arm_connect_existing must refuse to send CONNECT after scope revocation purged the negotiation"
    );
}

#[test]
fn completed_negotiation_frees_capacity_and_tolerates_uninitialized_report_gamename() {
    let mut pending = Pending::new(Policy {
        max_negotiations: Some(1),
        ..Policy::default()
    });
    let one = side(10, 0);
    let two = side(20, 1);
    let now = one.seen;
    pending.accept_init("alpha", 0x1111, &one).unwrap();
    pending.accept_init("alpha", 0x1111, &two).unwrap();

    // Uninitialized stack bytes in NN_REPORT's gamename[50] happen to decode
    // as an unrelated ASCII string: completion must still find the unique side by exact socket,
    // while a mismatched gamename from a different port behind the same NAT must NOT complete it.
    let other_port_same_nat = SocketAddr::new(one.address.ip(), one.address.port().wrapping_add(1));
    assert!(!pending.complete_side_with_title(
        0x1111,
        0,
        other_port_same_nat,
        Some("unrelated"),
        now + Duration::from_secs(1),
    ));
    assert!(pending.complete_side_with_title(
        0x1111,
        0,
        one.address,
        Some("natneg1.gamespy.com"),
        now + Duration::from_secs(1),
    ));
    assert!(pending.complete_side_with_title(
        0x1111,
        1,
        two.address,
        Some("garbage"),
        now + Duration::from_secs(1),
    ));

    // All sides completed: slot must be reclaimed immediately for a new cookie.
    let mut next = side(30, 0);
    next.seen = now + Duration::from_secs(2);
    next.first_seen = next.seen;
    pending
        .accept_init("alpha", 0x2222, &next)
        .expect("completed negotiation must not occupy max_negotiations until PENDING_TTL");
    assert!(
        pending
            .sweep(now + PENDING_TTL + Duration::from_secs(1))
            .iter()
            .all(|&cookie| cookie != 0x1111),
        "completed negotiation must not be reported as expired"
    );
}

#[test]
fn abandoned_negotiation_does_not_suppress_preinit_and_completed_title_does_not_block_sibling_report()
 {
    let wait = Duration::from_secs(30);
    let mut pending = Pending::new(Policy {
        partner_wait: Some(wait),
        ..Policy::default()
    });
    let lone = side(10, 0);
    let start = lone.seen;
    pending.accept_init("alpha", 0x4444, &lone).unwrap();
    assert!(pending.has_live_side(0x4444, 0, lone.address, start));

    // Lone side times out at partner_wait without sending NN_REPORT.
    let abandoned_at = start + wait;
    assert_eq!(pending.expired_partners(abandoned_at).len(), 1);
    assert!(
        !pending.has_live_side(0x4444, 0, lone.address, abandoned_at),
        "abandoned negotiation must not suppress PREINIT_ACK for fresh v4 attempts"
    );

    // Multi-title NN_REPORT disambiguation when Title A already completed side 0
    // (while waiting on side 1) and Title B now reports for side 0 on the same NAT IP.
    let a0 = side(20, 0);
    let a1 = side(21, 1);
    let b0 = side(20, 0);
    let b1 = side(22, 1);
    pending.accept_init("alpha", 0x5555, &a0).unwrap();
    pending.accept_init("alpha", 0x5555, &a1).unwrap();
    pending.accept_init("beta", 0x5555, &b0).unwrap();
    pending.accept_init("beta", 0x5555, &b1).unwrap();

    // Complete alpha's side 0 explicitly by title.
    assert!(pending.complete_side_with_title(
        0x5555,
        0,
        a0.address,
        Some("alpha"),
        start + Duration::from_secs(1),
    ));
    // Now beta's side 0 sends an unnamed NN_REPORT: alpha's already-completed side 0
    // must not make beta's active side 0 ambiguous.
    assert!(pending.complete_side_with_title(
        0x5555,
        0,
        b0.address,
        None,
        start + Duration::from_secs(2),
    ));
    assert!(
        !pending.has_live_side(0x5555, 0, b0.address, start + Duration::from_secs(2)),
        "both alpha and beta side 0 are now completed"
    );
}

#[test]
fn connect_ack_does_not_refresh_unconnected_or_abandoned_side() {
    let mut pending = Pending::default();
    let peer = side(10, 0);
    let start = peer.seen;
    pending.accept_init("alpha", 0xABCD, &peer).unwrap();

    // No CONNECT has been armed yet -> CONNECT_ACK must not extend `seen`.
    let later = start + Duration::from_secs(10);
    assert!(
        pending
            .acknowledge_connect_indexed(0xABCD, Some(0), peer.address, later)
            .is_empty()
    );
    assert_eq!(
        pending.negotiations[&("alpha".into(), 0xABCD)].sides[&SideKey::of(&peer)].seen,
        start
    );
}

#[tokio::test]
async fn natneg_ip_limiter_drops_over_limit_datagrams() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut server = Server::new(socket, crate::observe::Noop)
        .unwrap()
        .with_ip_limiter(std::sync::Arc::new(|_| false));
    let address = server.local_addrs().unwrap()[0];
    let stop = server.stop_signal();
    let task = tokio::spawn(async move { server.run().await.unwrap() });

    let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut init = natneg::MAGIC.to_vec();
    init.extend_from_slice(&[4, natneg::packet_type::INIT]);
    init.extend_from_slice(&77u32.to_be_bytes());
    init.extend_from_slice(&[0, 0, 1, 192, 168, 1, 50]);
    init.extend_from_slice(&7777u16.to_be_bytes());
    client.send_to(&init, address).await.unwrap();

    let mut buf = [0u8; 64];
    assert!(
        tokio::time::timeout(Duration::from_millis(80), client.recv_from(&mut buf))
            .await
            .is_err(),
        "rate-limited NATNeg packet must be dropped without reply"
    );
    stop.stop();
    task.await.unwrap();
}

#[test]
fn symmetric_nat_port_prediction_handles_v4_preinit_persistent_gamesock_and_mixed_with_game_port() {
    let sockets = [
        SocketAddr::from(([198, 51, 100, 1], 27901)),
        SocketAddr::from(([198, 51, 100, 2], 27901)),
        SocketAddr::from(([198, 51, 100, 3], 27901)),
    ];
    let ip: IpAddr = [203, 0, 113, 88].into();
    let mapped_side = |game_port: Option<u16>, nn_ports: [u16; 3], local: Option<u16>| {
        let mut s = side(88, 1);
        s.address = SocketAddr::new(ip, nn_ports[2]);
        s.use_game_port = game_port.is_some();
        s.local_address = local.map(|p| SocketAddrV4::new([192, 168, 1, 88].into(), p));
        if let Some(gp) = game_port {
            s.mappings.insert(
                natneg::port_type::GAME,
                Mapping {
                    socket: 0,
                    address: SocketAddr::new(ip, gp),
                },
            );
        }
        for (idx, (pt, port)) in [
            (natneg::port_type::NEGOTIATION_1, nn_ports[0]),
            (natneg::port_type::NEGOTIATION_2, nn_ports[1]),
            (natneg::port_type::NEGOTIATION_3, nn_ports[2]),
        ]
        .into_iter()
        .enumerate()
        {
            s.mappings.insert(
                pt,
                Mapping {
                    socket: idx,
                    address: SocketAddr::new(ip, port),
                },
            );
        }
        s
    };

    // 1. v4 NN_PREINIT + use_game_port on global sequential (+1):
    // PREINIT allocates 50000 (NN1), GP allocates 50001, NN2=50002, NN3=50003 -> 50004.
    let v4_preinit = mapped_side(Some(50001), [50000, 50002, 50003], Some(3658));
    let pred = predict_symmetric_port_detailed(&v4_preinit, &sockets, false).unwrap();
    assert_eq!(pred.address, SocketAddr::new(ip, 50004));
    assert_eq!(pred.delta, 1);
    assert!(pred.global_allocator);

    // 2. v4 NN_PREINIT + use_game_port with stride +2 -> 50008.
    let v4_stride2 = mapped_side(Some(50002), [50000, 50004, 50006], Some(3658));
    let pred = predict_symmetric_port_detailed(&v4_stride2, &sockets, false).unwrap();
    assert_eq!(pred.address, SocketAddr::new(ip, 50008));
    assert_eq!(pred.delta, 2);
    assert!(pred.global_allocator);

    // 3. GP arriving between NN2 and NN3 -> 50004.
    let gp_mid = mapped_side(Some(50002), [50000, 50001, 50003], None);
    let pred = predict_symmetric_port_detailed(&gp_mid, &sockets, false).unwrap();
    assert_eq!(pred.address, SocketAddr::new(ip, 50004));
    assert!(pred.global_allocator);

    // 4. Persistent host gameSock reuse on a peer already proven to be global sequential:
    // GP reused 50001 from player 1 while negotiateSock got 50010..50012 -> 50013 (not stale 50002).
    let persistent_host = mapped_side(Some(50001), [50010, 50011, 50012], Some(3658));
    let mut pending = Pending::default();
    let now = Instant::now();
    pending.record_global_game_port(ip, 50001, now);
    assert!(pending.is_known_global_game_port(ip, 50001, now));
    let pred = predict_symmetric_port_detailed(
        &persistent_host,
        &sockets,
        pending.is_known_global_game_port(ip, 50001, now),
    )
    .unwrap();
    assert_eq!(pred.address, SocketAddr::new(ip, 50013));
    assert!(pred.global_allocator);

    // 5. SDK mixed scheme with use_game_port=true (GP preserves private port 3658, NN2/NN3 +1).
    let mixed_gp = mapped_side(Some(3658), [40000, 45000, 45001], Some(3658));
    let pred = predict_symmetric_port_detailed(&mixed_gp, &sockets, false).unwrap();
    assert_eq!(pred.address, SocketAddr::new(ip, 45002));
}

#[test]
fn synchronized_v4_preinit_waits_for_partner_then_releases_both() {
    let server = TestServer::with_policy(Policy::default().with_sync_preinit(true));
    let (peer_a, peer_b) = peer_pair();
    let cookie = 0xCAFE_1234;

    // Peer A arrives first -> receives WAITING_FOR_CLIENT (0).
    let mut pre_a = preinit(cookie, 0, 0);
    pre_a[14..18].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
    peer_a.send_to(&pre_a, server.addr).unwrap();
    let ack_a1 = recv(&peer_a, "waiting preinit_ack for peer A");
    assert_eq!(ack_a1[7], natneg::packet_type::PREINIT_ACK);
    assert_eq!(ack_a1[12], 0);
    assert_eq!(ack_a1[13], natneg::preinit_state::WAITING_FOR_CLIENT);
    assert_eq!(&ack_a1[14..18], &[0x11, 0x22, 0x33, 0x44]);

    // Peer A resending while still alone stays in WAITING_FOR_CLIENT.
    peer_a.send_to(&pre_a, server.addr).unwrap();
    let ack_a2 = recv(&peer_a, "second waiting preinit_ack for peer A");
    assert_eq!(ack_a2[13], natneg::preinit_state::WAITING_FOR_CLIENT);

    // Peer B arrives -> BOTH Peer A and Peer B receive READY (2) simultaneously.
    let mut pre_b = preinit(cookie, 1, 0);
    pre_b[14..18].copy_from_slice(&[0x55, 0x66, 0x77, 0x88]);
    peer_b.send_to(&pre_b, server.addr).unwrap();

    let ready_a = recv(&peer_a, "synchronized READY for peer A");
    assert_eq!(ready_a[7], natneg::packet_type::PREINIT_ACK);
    assert_eq!(ready_a[12], 0);
    assert_eq!(ready_a[13], natneg::preinit_state::READY);
    assert_eq!(&ready_a[14..18], &[0x11, 0x22, 0x33, 0x44]);

    let ready_b = recv(&peer_b, "synchronized READY for peer B");
    assert_eq!(ready_b[7], natneg::packet_type::PREINIT_ACK);
    assert_eq!(ready_b[12], 1);
    assert_eq!(ready_b[13], natneg::preinit_state::READY);
    assert_eq!(&ready_b[14..18], &[0x55, 0x66, 0x77, 0x88]);

    // Once Peer A enters INIT, a duplicate PREINIT from Peer A is still suppressed,
    // while a lost-READY resend from Peer B immediately gets READY because Peer A is in INIT.
    let init_a = init_packet(
        natneg::VERSION,
        cookie,
        natneg::port_type::NEGOTIATION_1,
        0,
        0,
        Some(([192, 168, 1, 50], 7777)),
        None,
    );
    peer_a.send_to(&init_a, server.addr).unwrap();
    recv_init_ack(&peer_a, &init_a);

    peer_a.send_to(&pre_a, server.addr).unwrap();
    expect_silence(
        &peer_a,
        Duration::from_millis(200),
        "duplicate preinit after INIT must stay suppressed under sync_preinit",
    );

    peer_b.send_to(&pre_b, server.addr).unwrap();
    let ready_b_retry = recv(&peer_b, "resend READY while partner is in INIT");
    assert_eq!(ready_b_retry[13], natneg::preinit_state::READY);

    let capture = server.shutdown();
    assert!(capture.find("WAITING_FOR_CLIENT").is_some());
    assert!(capture.find("synchronized across both sides").is_some());
}

#[test]
fn readiness_grace_fallback_introduces_pair_missing_nn2_and_nn3() {
    let server = TestServer::with_policy(Policy {
        readiness: Readiness::AllRegistrationsOrGrace(Duration::from_millis(150)),
        control_endpoint: ControlEndpoint::NegotiationMapping,
        ..Policy::default()
    });
    let (gp_a, nn1_a) = peer_pair();
    let (gp_b, nn1_b) = peer_pair();
    let cookie = 0x55AA_1234;

    // Both sides announce GP and NN1 only (simulating NN2/NN3 never reaching the server).
    for (gp_sock, nn1_sock, idx, ip_last) in
        [(&gp_a, &nn1_a, 0u8, 50u8), (&gp_b, &nn1_b, 1u8, 51u8)]
    {
        let gp = init_packet(
            natneg::VERSION,
            cookie,
            natneg::port_type::GAME,
            idx,
            1,
            Some(([192, 168, 1, ip_last], 3658)),
            None,
        );
        let nn1 = init_packet(
            natneg::VERSION,
            cookie,
            natneg::port_type::NEGOTIATION_1,
            idx,
            1,
            Some(([192, 168, 1, ip_last], 3658)),
            None,
        );
        gp_sock.send_to(&gp, server.addr).unwrap();
        recv_init_ack(gp_sock, &gp);
        nn1_sock.send_to(&nn1, server.addr).unwrap();
        recv_init_ack(nn1_sock, &nn1);
    }

    // Before the grace window expires, no CONNECT should be sent yet.
    expect_silence(
        &nn1_a,
        Duration::from_millis(50),
        "pair must wait during grace period for NN2/NN3",
    );
    nn1_a
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    // Once grace elapses, both peers are introduced on NN1 naming each other's LAN address.
    let conn_a = recv(&nn1_a, "grace fallback CONNECT for A");
    let conn_b = recv(&nn1_b, "grace fallback CONNECT for B");
    assert_eq!(conn_a, natneg::connect(cookie, [192, 168, 1, 51], 3658));
    assert_eq!(conn_b, natneg::connect(cookie, [192, 168, 1, 50], 3658));

    let capture = server.shutdown();
    assert!(
        capture.find("readiness grace fallback").is_some(),
        "expected grace fallback trace in {:?}",
        capture.lines()
    );
}

#[test]
fn cgnat_guards_and_failed_private_report_steer_retries_to_public() {
    // 1. Identical private endpoint (192.168.1.2:3658 on both CGNAT peers) -> Public.
    let a = side(10, 0).with_local([192, 168, 1, 2], 3658);
    let b = side(10, 1).with_local([192, 168, 1, 2], 3658);
    let (chosen, reason) = connect_address(&a, &b);
    assert_eq!(chosen, ConnectAddress::Public(b.address));
    assert!(reason.contains("identical local endpoints"), "{reason}");

    // 2. Incompatible RFC1918 ranges (192.168.x vs 10.x behind one CGNAT) -> Public.
    let c = side(10, 0).with_local([192, 168, 1, 2], 3658);
    let d = side(10, 1).with_local([10, 0, 0, 5], 3658);
    let (chosen, reason) = connect_address(&c, &d);
    assert_eq!(chosen, ConnectAddress::Public(d.address));
    assert!(
        reason.contains("incompatible private IPv4 ranges"),
        "{reason}"
    );

    // 3. Same RFC1918 family with distinct IPs: attempt 1 tries Private; after
    // NN_REPORT { success: false }, attempt 2 automatically switches to Public hairpinning!
    let server = TestServer::new();
    let (peer_a, peer_b) = peer_pair();
    let addr_a = peer_a.local_addr().unwrap();
    let addr_b = peer_b.local_addr().unwrap();

    let cookie1 = 0x1111_2222;
    let init_a1 = init_packet(
        natneg::VERSION,
        cookie1,
        natneg::port_type::GAME,
        0,
        1,
        Some(([192, 168, 1, 20], 3658)),
        None,
    );
    let init_b1 = init_packet(
        natneg::VERSION,
        cookie1,
        natneg::port_type::GAME,
        1,
        1,
        Some(([192, 168, 1, 21], 3658)),
        None,
    );
    peer_a.send_to(&init_a1, server.addr).unwrap();
    peer_b.send_to(&init_b1, server.addr).unwrap();
    recv_init_ack(&peer_a, &init_a1);
    recv_init_ack(&peer_b, &init_b1);
    assert_eq!(
        recv_connect(&peer_a),
        natneg::connect(cookie1, [192, 168, 1, 21], 3658)
    );
    assert_eq!(
        recv_connect(&peer_b),
        natneg::connect(cookie1, [192, 168, 1, 20], 3658)
    );

    // Peer A reports private introduction failed (`success = false`).
    let mut report = natneg::MAGIC.to_vec();
    report.extend_from_slice(&[natneg::VERSION, natneg::packet_type::REPORT]);
    report.extend_from_slice(&cookie1.to_be_bytes());
    report.push(0); // port_type
    report.push(0); // client_index = 0
    report.push(0); // negResult = false
    report.resize(natneg::REPORT_LEN, 0);
    peer_a.send_to(&report, server.addr).unwrap();
    let report_ack = recv(&peer_a, "report_ack for failed private connect");
    assert_eq!(report_ack[7], natneg::packet_type::REPORT_ACK);

    // Retry on a fresh cookie: both sides now receive Public addresses for hairpinning!
    let cookie2 = 0x1111_2223;
    let init_a2 = init_packet(
        natneg::VERSION,
        cookie2,
        natneg::port_type::GAME,
        0,
        1,
        Some(([192, 168, 1, 20], 3658)),
        None,
    );
    let init_b2 = init_packet(
        natneg::VERSION,
        cookie2,
        natneg::port_type::GAME,
        1,
        1,
        Some(([192, 168, 1, 21], 3658)),
        None,
    );
    peer_a.send_to(&init_a2, server.addr).unwrap();
    peer_b.send_to(&init_b2, server.addr).unwrap();
    recv_init_ack(&peer_a, &init_a2);
    recv_init_ack(&peer_b, &init_b2);
    assert_eq!(
        recv_connect(&peer_a),
        natneg::connect(cookie2, [127, 0, 0, 1], addr_b.port())
    );
    assert_eq!(
        recv_connect(&peer_b),
        natneg::connect(cookie2, [127, 0, 0, 1], addr_a.port())
    );

    let capture = server.shutdown();
    assert!(
        capture
            .find("recent private introduction failed (likely CGNAT)")
            .is_some(),
        "expected CGNAT fallback trace in {:?}",
        capture.lines()
    );
}
