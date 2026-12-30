use super::*;
use crate::discovery::Backend;
use crate::observe::Observer;
use crate::registry::{Availability, KeepaliveOutcome, SessionData, SessionId};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

#[tokio::test]
async fn relay_retries_require_caller_polling_and_last_owner_releases_queue() {
    let host = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let qr2 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let relay = Relay::from_qr2_socket(&qr2).unwrap();
    let registry: SharedRegistry = holding(host.local_addr().unwrap(), false);
    let context = FollowUpContext {
        registry: &registry,
        declared: &[],
        relay: &relay,
    };
    relay_to_host(CLIENT, &context, [127, 0, 0, 1], 7777, b"cookie");
    let mut bytes = [0; 128];
    let first = host.recv_from(&mut bytes).await.unwrap();
    tokio::time::sleep(RELAY_RETRY + Duration::from_millis(20)).await;
    assert_eq!(
        host.try_recv_from(&mut bytes).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    tokio::select! {
        result = relay.run() => panic!("unexpected relay exit: {result:?}"),
        result = tokio::time::timeout(Duration::from_secs(2), host.recv_from(&mut bytes)) => {
            assert_eq!(result.unwrap().unwrap(), first);
        }
    }
    // Cancelling run did not schedule hidden cleanup or discard the queued work.
    assert_eq!(relay.shared.pending.lock().unwrap().len(), 1);
    let table = relay.shared.outstanding.clone();
    drop(relay);
    assert!(table.lock().unwrap().is_empty());
}

#[tokio::test]
async fn dropping_a_relay_clone_leaves_other_owners_and_socket_alive() {
    let qr2 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = qr2.local_addr().unwrap();
    let relay = Relay::from_qr2_socket(&qr2).unwrap();
    let remaining = relay.clone();
    drop(qr2);
    drop(relay);
    let host = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    remaining
        .send_to(b"alive", host.local_addr().unwrap())
        .unwrap();
    let mut bytes = [0; 5];
    let (len, source) = tokio::time::timeout(Duration::from_secs(2), host.recv_from(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(source, address);
    assert_eq!(&bytes[..len], b"alive");
    drop(remaining);
    UdpSocket::bind(address).unwrap();
}

fn connection_pair() -> (crate::tcp::Connection, tokio::net::TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    client.set_nonblocking(true).unwrap();
    (
        crate::tcp::Connection::from_stream(server).unwrap(),
        tokio::net::TcpStream::from_std(client).unwrap(),
    )
}

fn scoped_browser_request(title: &str) -> Vec<u8> {
    let mut request = vec![0, 0, 0, 1, 1, 0, 0, 0, 1];
    request.extend_from_slice(title.as_bytes());
    request.push(0);
    request.extend_from_slice(title.as_bytes());
    request.push(0);
    request.extend_from_slice(b"12345678\0\0");
    request.extend_from_slice(&browser::options::NO_SERVER_LIST.to_be_bytes());
    let len = request.len() as u16;
    request[..2].copy_from_slice(&len.to_be_bytes());
    request
}

#[tokio::test]
async fn accepted_browser_session_runs_after_listener_drop() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    tokio::time::timeout(Duration::from_secs(3), async {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let registry: SharedRegistry = holding("127.0.0.1:7777".parse().unwrap(), false);
        let socket = SessionSocket::new(
            Config {
                game_name: "title".into(),
                secret_key: Some("ABC123".into()),
            },
            registry.clone(),
            listener,
            None,
        )
        .unwrap();
        let address = socket.local_addr().unwrap();
        let (client, session) =
            tokio::join!(tokio::net::TcpStream::connect(address), socket.accept());
        let mut client = client.unwrap();
        let mut session = session.unwrap();
        drop(socket);
        let replacement = TcpListener::bind(address).unwrap();
        let bytes = scoped_browser_request("title");
        let request = ListRequest::parse(&bytes).unwrap();
        let reply_len = build_list_reply(&request, "ABC123", CLIENT.ip(), &registry)
            .unwrap()
            .0
            .len();
        let (result, ()) = tokio::join!(session.run(), async {
            client.write_all(&bytes).await.unwrap();
            client.read_exact(&mut vec![0; reply_len]).await.unwrap();
            client.shutdown().await.unwrap();
        });
        result.unwrap();
        drop(session);
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        drop(replacement);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn relay_queue_has_no_hidden_capacity_limit() {
    let host = UdpSocket::bind("127.0.0.1:0").unwrap();
    let qr2 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let relay = Relay::from_qr2_socket(&qr2).unwrap();
    let owner = crate::lifecycle::ScopeOwner::new();
    let mut scoped = relay.clone();
    scoped.scope = Some(owner.handle());
    let registry: SharedRegistry = holding(host.local_addr().unwrap(), false);
    let context = FollowUpContext {
        registry: &registry,
        declared: &[],
        relay: &scoped,
    };
    for _ in 0..257 {
        relay_to_host(CLIENT, &context, [127, 0, 0, 1], 7777, b"cookie");
    }
    let waiter = owner.waiter();
    assert_eq!(waiter.remaining(), 257);
    drop(scoped);
    assert_eq!(waiter.remaining(), 257);
    drop(relay);
    drop(owner);
    assert!(waiter.is_complete());
}

#[tokio::test]
async fn revoking_browser_title_a_closes_a_while_b_still_answers_followups() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    tokio::time::timeout(Duration::from_secs(3), async {
        let a = crate::lifecycle::ScopeOwner::new();
        let b = crate::lifecycle::ScopeOwner::new();
        let qr2 = UdpSocket::bind("127.0.0.1:0").unwrap();
        let relay = Relay::from_qr2_socket(&qr2).unwrap();
        let registry: SharedRegistry = holding("127.0.0.1:7777".parse().unwrap(), false);
        let mut clients = Vec::new();
        let mut tasks = Vec::new();
        for title in ["a", "b"] {
            let routes = vec![
                Route {
                    config: Config {
                        game_name: "a".into(),
                        secret_key: Some("ABC123".into()),
                    },
                    registry: registry.clone(),
                    scope: Some(a.handle()),
                },
                Route {
                    config: Config {
                        game_name: "b".into(),
                        secret_key: Some("ABC123".into()),
                    },
                    registry: registry.clone(),
                    scope: Some(b.handle()),
                },
            ];
            let (server, mut client) = connection_pair();
            let mut session = Session::new(server, routes, relay.clone());
            tasks.push(tokio::spawn(async move {
                let result = session.run().await;
                session.close().await.unwrap();
                result
            }));
            let bytes = scoped_browser_request(title);
            let request = ListRequest::parse(&bytes).unwrap();
            let reply_len = build_list_reply(&request, "ABC123", CLIENT.ip(), &registry)
                .unwrap()
                .0
                .len();
            client.write_all(&bytes).await.unwrap();
            client.read_exact(&mut vec![0; reply_len]).await.unwrap();
            clients.push(client);
        }
        let waiter = a.waiter();
        drop(a);
        waiter.wait().await;
        assert_eq!(clients[0].read(&mut [0; 1]).await.unwrap(), 0);
        assert!(!tasks[1].is_finished());
        clients[1]
            .write_all(&[0, 9, 1, 127, 0, 0, 1, 0x1e, 0x61])
            .await
            .unwrap();
        assert!(clients[1].read(&mut [0; 128]).await.unwrap() > 0);
        drop(b);
        for task in tasks {
            assert_eq!(task.await.unwrap(), Err(crate::lifecycle::Revoked));
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn scoped_relay_revocation_releases_queued_retry_when_driven() {
    let host = UdpSocket::bind("127.0.0.1:0").unwrap();
    let qr2 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut relay = Relay::from_qr2_socket(&qr2).unwrap();
    let owner = crate::lifecycle::ScopeOwner::new();
    relay.scope = Some(owner.handle());
    let registry: SharedRegistry = holding(host.local_addr().unwrap(), false);
    let context = FollowUpContext {
        registry: &registry,
        declared: &[],
        relay: &relay,
    };
    relay_to_host(CLIENT, &context, [127, 0, 0, 1], 7777, b"cookie");
    assert_eq!(relay.lock().len(), 1);
    // The retry is queued; only the application can drive its cleanup.
    let waiter = owner.waiter();
    drop(owner);
    tokio::select! {
        result = relay.run() => panic!("retry loop ended unexpectedly: {result:?}"),
        result = tokio::time::timeout(Duration::from_secs(2), waiter.wait()) => result.unwrap(),
    }
    assert!(relay.lock().is_empty());
    relay_to_host(CLIENT, &context, [127, 0, 0, 1], 7777, b"later");
    assert!(relay.lock().is_empty());
}

#[tokio::test]
async fn identical_wire_relay_ids_remain_isolated_between_generations() {
    let host = UdpSocket::bind("127.0.0.1:0").unwrap();
    let qr2 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let a = crate::lifecycle::ScopeOwner::new();
    let b = crate::lifecycle::ScopeOwner::new();
    let mut relay_a = Relay::from_qr2_socket(&qr2).unwrap();
    let mut relay_b = relay_a.clone();
    relay_a.scope = Some(a.handle());
    relay_b.scope = Some(b.handle());
    let registry: SharedRegistry = holding(host.local_addr().unwrap(), false);
    for relay in [&relay_a, &relay_b] {
        let context = FollowUpContext {
            registry: &registry,
            declared: &[],
            relay,
        };
        relay_to_host(CLIENT, &context, [127, 0, 0, 1], 7777, b"cookie");
    }
    assert_eq!(relay_a.lock().len(), 2);
    let waiter = a.waiter();
    drop(a);
    tokio::select! {
        result = relay_a.run() => panic!("retry loop ended unexpectedly: {result:?}"),
        result = tokio::time::timeout(Duration::from_secs(2), waiter.wait()) => result.unwrap(),
    }
    assert_eq!(relay_b.lock().len(), 1);
    let waiter = b.waiter();
    drop(b);
    tokio::select! {
        result = relay_b.run() => panic!("retry loop ended unexpectedly: {result:?}"),
        result = tokio::time::timeout(Duration::from_secs(2), waiter.wait()) => result.unwrap(),
    }
    assert!(relay_b.lock().is_empty());
}

#[tokio::test]
async fn dropping_last_external_relay_cancels_retries_without_owner_cycle() {
    let host = UdpSocket::bind("127.0.0.1:0").unwrap();
    let qr2 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let relay = Relay::from_qr2_socket(&qr2).unwrap();
    let table = relay.shared.outstanding.clone();
    let registry: SharedRegistry = holding(host.local_addr().unwrap(), false);
    let context = FollowUpContext {
        registry: &registry,
        declared: &[],
        relay: &relay,
    };
    relay_to_host(CLIENT, &context, [127, 0, 0, 1], 7777, b"cookie");
    drop(relay);
    assert!(table.lock().unwrap().is_empty());
}

#[test]
fn old_retry_guard_cannot_remove_same_key_replacement() {
    let table = Arc::new(Mutex::new(std::collections::HashMap::new()));
    let owner = crate::lifecycle::ScopeOwner::new();
    let key = (Some(owner.handle().id()), (CLIENT, [1; 4], [2; 4]));
    let old = Arc::new(());
    table.lock().unwrap().insert(key, old.clone());
    let guard = OutstandingRelay {
        table: table.clone(),
        key,
        identity: old,
    };
    let replacement = Arc::new(());
    table.lock().unwrap().insert(key, replacement.clone());
    drop(guard);
    assert!(Arc::ptr_eq(
        table.lock().unwrap().get(&key).unwrap(),
        &replacement
    ));
}

/// One session, with a count of how often the whole registry was asked for.
#[derive(Default)]
struct Registry {
    entries: Vec<(SessionId, SessionData)>,
    listings: AtomicUsize,
    /// When set, `listable` answers nothing and `locate` answers from
    /// `entries`, standing in for a backend with an index of its own.
    indexed: bool,
    /// Every peer event, so a test can assert what was decided rather than
    /// what some unrelated socket happened to receive.
    events: Mutex<Vec<String>>,
}

impl Observer for Registry {
    fn peer_event(&self, _service: &str, _peer: SocketAddr, message: &str) {
        self.events.lock().unwrap().push(message.to_owned());
    }
    fn event(&self, _service: &str, message: &str) {
        self.events.lock().unwrap().push(message.to_owned());
    }
    fn bytes(&self, _service: &str, _peer: SocketAddr, label: &str, data: &[u8], max: usize) {
        self.events.lock().unwrap().push(format!(
            "{label}: {}",
            crate::observe::hex(&data[..data.len().min(max)])
        ));
    }
}

impl Registry {
    fn said(&self, fragment: &str) -> bool {
        self.events
            .lock()
            .unwrap()
            .iter()
            .any(|event| event.contains(fragment))
    }
}

impl Backend for Registry {
    fn heartbeat(&self, _: SessionId, _: SessionData, _: Instant) {}
    fn keepalive(&self, _: SessionId, _: Instant) -> KeepaliveOutcome {
        KeepaliveOutcome::UnknownInstance
    }
    fn exit(&self, _: &SessionId) -> bool {
        false
    }
    fn sweep(&self, _: Instant) -> Vec<SessionId> {
        Vec::new()
    }
    fn availability(&self, _: &SessionId, _: Instant) -> Availability {
        Availability::Gone
    }
    fn listable(&self, _: Instant) -> Vec<(SessionId, SessionData)> {
        self.listings.fetch_add(1, Ordering::Relaxed);
        if self.indexed {
            Vec::new()
        } else {
            self.entries.clone()
        }
    }
    fn locate(
        &self,
        address: [u8; 4],
        port: Option<u16>,
        now: Instant,
    ) -> Option<(SessionId, SessionData)> {
        if !self.indexed {
            // Exercise the trait's own default, which is what an application
            // that writes no index gets.
            return self.listable(now).into_iter().find(|(id, data)| {
                ipv4_octets(id.peer_ip) == Some(address)
                    && port.is_none_or(|port| {
                        port == data.advertised_port || port == self.query_port()
                    })
            });
        }
        self.entries
            .iter()
            .find(|(id, _)| ipv4_octets(id.peer_ip) == Some(address))
            .cloned()
    }
    fn select(
        &self,
        _: &str,
        sessions: Vec<(SessionId, SessionData)>,
    ) -> Vec<(SessionId, SessionData)> {
        sessions
    }
    fn fill_random(&self, _: &mut [u8]) -> Result<(), String> {
        Ok(())
    }
    fn query_port(&self) -> u16 {
        6500
    }
}

struct RelayFx {
    host: UdpSocket,
    qr2: UdpSocket,
    relay: Relay,
    backend: Arc<Registry>,
    registry: SharedRegistry,
}

impl RelayFx {
    fn new(indexed: bool) -> Self {
        let host = UdpSocket::bind("127.0.0.1:0").unwrap();
        host.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let qr2 = UdpSocket::bind("127.0.0.1:0").unwrap();
        let relay = Relay::from_qr2_socket(&qr2).unwrap();
        let backend = holding(host.local_addr().unwrap(), indexed);
        Self {
            host,
            qr2,
            relay,
            registry: backend.clone(),
            backend,
        }
    }

    fn send(&self, addr: [u8; 4], port: u16, payload: &[u8]) {
        let context = FollowUpContext {
            registry: &self.registry,
            declared: &[],
            relay: &self.relay,
        };
        relay_to_host(CLIENT, &context, addr, port, payload);
    }
}

fn make_session(
    source: SocketAddr,
    advertised_port: u16,
    local_port: Option<u16>,
    keys: &[(&str, &str)],
) -> SessionData {
    let mut baseline = qr2::BaselineKeys::default();
    let mut custom = std::collections::HashMap::new();
    for &(k, v) in keys {
        if !baseline.set_if_absent(k, v) {
            custom
                .entry(Arc::<str>::from(k))
                .or_insert_with(|| qr2::FieldValue::parse(v));
        }
    }
    SessionData {
        preferences: (),
        source,
        advertised_port,
        local_port,
        natneg: true,
        baseline,
        custom,
    }
}

fn list_request(
    game: &'static str,
    options: u32,
    max_servers: Option<u32>,
) -> ListRequest<'static> {
    ListRequest {
        request_type: 0,
        protocol_version: 1,
        encoding_version: 3,
        game_version: 0,
        from_game: game,
        for_game: game,
        challenge: *b"abcdefgh",
        filter: "",
        fields: "\\hostname",
        options,
        source_ip: None,
        max_servers,
        trailing: &[],
    }
}

/// A registry holding one host that heartbeats from `source`.
fn holding(source: SocketAddr, indexed: bool) -> Arc<Registry> {
    Arc::new(Registry {
        entries: vec![(
            SessionId::new(source, INSTANCE_KEY),
            make_session(source, 7777, Some(7777), &[("hostname", "a")]),
        )],
        listings: AtomicUsize::new(0),
        indexed,
        events: Mutex::new(Vec::new()),
    })
}

const INSTANCE_KEY: [u8; 4] = [0x11, 0x22, 0x33, 0x44];
const CLIENT: SocketAddr = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 50000);

#[test]
fn no_server_list_sends_only_the_fixed_header_and_preserves_the_cipher() {
    let backend = holding("127.0.0.1:7777".parse().unwrap(), false);
    let registry: SharedRegistry = backend.clone();
    let request = list_request("samplegamex", browser::options::NO_SERVER_LIST, None);
    let (reply, mut encoder, declared, listed) =
        build_list_reply(&request, "ABC123", CLIENT.ip(), &registry).unwrap();
    assert_eq!(listed, 0);
    assert!(declared.is_empty());
    assert_eq!(backend.listings.load(Ordering::Relaxed), 0);

    let len1 = (reply[0] ^ browser_crypt::LEN1_XOR).wrapping_add(2) as usize;
    let len2 = (reply[len1 - 1] ^ browser_crypt::LEN2_XOR) as usize;
    let key =
        browser_crypt::derive_key(request.challenge, b"ABC123", &reply[len1..len1 + len2]).unwrap();
    let mut decoder = browser_crypt::Cipher::new(&key).unwrap();
    let mut payload = reply[len1 + len2..].to_vec();
    decoder.apply_decrypt(&mut payload);
    assert_eq!(payload, [127, 0, 0, 1, 0x19, 0x64]);
    let push = [0, 8, 4, 1, 2, 3, 4, 5];
    let mut encrypted = push;
    encoder.apply(&mut encrypted);
    decoder.apply_decrypt(&mut encrypted);
    assert_eq!(encrypted, push);
}

#[tokio::test]
async fn a_relay_leaves_from_the_qr2_socket_the_host_heartbeats_to() {
    let fx = RelayFx::new(false);
    let qr2_address = fx.qr2.local_addr().unwrap();
    assert!(fx.relay.origin().contains(&qr2_address.to_string()));
    fx.send([127, 0, 0, 1], 7777, b"cookie");

    let mut buffer = [0u8; 64];
    let (read, from) = fx.host.recv_from(&mut buffer).unwrap();
    assert_eq!(from, qr2_address);
    let relayed = &buffer[..read];
    assert_eq!(&relayed[..3], &[0xFE, 0xFD, 0x06]);
    assert_eq!(&relayed[3..7], &INSTANCE_KEY);
    assert_eq!(&relayed[11..], b"cookie");
}

#[tokio::test]
async fn relays_share_one_socket_rather_than_one_each() {
    let fx = RelayFx::new(false);
    let mut sources = Vec::new();
    for _ in 0..3 {
        fx.send([127, 0, 0, 1], 7777, b"x");
        let mut buffer = [0u8; 64];
        let (_, from) = fx.host.recv_from(&mut buffer).unwrap();
        sources.push(from);
    }
    assert_eq!(sources, [fx.qr2.local_addr().unwrap(); 3]);
}

#[tokio::test]
async fn an_unknown_host_is_not_relayed_to() {
    let fx = RelayFx::new(false);
    fx.send([192, 0, 2, 222], 7777, b"cookie");
    assert!(fx.backend.said("relay refused"));
    assert!(!fx.backend.said("relay sent"));
    fx.host
        .set_read_timeout(Some(Duration::from_millis(250)))
        .unwrap();
    assert!(fx.host.recv_from(&mut [0u8; 64]).is_err());
}

#[tokio::test]
async fn a_follow_up_asks_for_one_session_not_the_whole_registry() {
    let fx = RelayFx::new(true);
    fx.send([127, 0, 0, 1], 7777, b"cookie");
    assert!(fx.host.recv_from(&mut [0u8; 64]).is_ok());
    assert_eq!(fx.backend.listings.load(Ordering::Relaxed), 0);
}

/// The default `locate` keeps the port rule the browser used to apply inline:
/// a client names either the port its list entry carried or, when the entry
/// had none, the query port from the reply header. Both identify the session,
/// and a port identifying neither finds nothing.
#[test]
fn the_default_locate_matches_the_advertised_port_or_the_query_port() {
    let source: SocketAddr = "127.0.0.1:7777".parse().unwrap();
    let backend = holding(source, false);
    let now = Instant::now();

    assert!(backend.locate([127, 0, 0, 1], Some(7777), now).is_some());
    assert!(backend.locate([127, 0, 0, 1], Some(6500), now).is_some());
    assert!(
        backend.locate([127, 0, 0, 1], Some(1234), now).is_none(),
        "a port identifying neither must not match"
    );
    assert!(
        backend.locate([127, 0, 0, 1], None, now).is_some(),
        "a relay matches on address alone"
    );
    assert!(
        backend.locate([192, 0, 2, 222], None, now).is_none(),
        "another address is another host"
    );
}

/// Same for the server-info path, which is the hotter one: a console asks for
/// it the moment it accepts a list. It cloned the whole registry to pick one
/// session and then cloned that session's key block a second time.
#[tokio::test]
async fn a_server_info_follow_up_asks_for_one_session_not_the_whole_registry() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let mut client = std::net::TcpStream::connect(address).unwrap();
    let (server, _) = listener.accept().unwrap();
    let mut connection = crate::tcp::Connection::from_stream(server).unwrap();

    let host: SocketAddr = "127.0.0.1:7777".parse().unwrap();
    let backend = holding(host, true);
    let registry: SharedRegistry = backend.clone();
    let declared = vec!["hostname".to_string()];
    let qr2 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let relay = Relay::from_qr2_socket(&qr2).unwrap();
    let context = FollowUpContext {
        registry: &registry,
        declared: &declared,
        relay: &relay,
    };
    let mut cipher = browser_crypt::Cipher::new(&[7u8; KEY_LEN]).unwrap();

    assert!(
        answer_server_info(
            &mut connection,
            CLIENT,
            &mut cipher,
            &context,
            [127, 0, 0, 1],
            7777,
        )
        .await,
        "the connection must stay open"
    );
    assert_eq!(
        backend.listings.load(Ordering::Relaxed),
        0,
        "the whole registry must not be listed to answer one server-info request"
    );

    // A reply at all is the proof the session was found: an indexed backend
    // lists nothing, so a caller still going through `listable` would have
    // answered with silence, which is what left a console searching.
    use std::io::Read;
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut buffer = [0u8; 512];
    assert!(
        client.read(&mut buffer).unwrap_or(0) > 0,
        "a located session must produce a server-info reply"
    );
}

/// A deployment with no QR2 listener still gets one socket for the listener's
/// life, and the startup line says plainly that it is not the QR2 socket —
/// because relays from it do not reach a host whose NAT restricts by port, and
/// a successful `send_to` would otherwise read as a delivery.
#[test]
fn a_listener_without_a_qr2_socket_says_where_relays_come_from() {
    let fallback = Relay::unrelated().unwrap();
    assert!(
        fallback.origin().contains("not the QR2 socket"),
        "got {:?}",
        fallback.origin()
    );

    let qr2 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let wired = Relay::from_qr2_socket(&qr2).unwrap();
    assert!(
        wired.origin().contains("the QR2 socket") && !wired.origin().contains("not the QR2 socket"),
        "got {:?}",
        wired.origin()
    );
    assert!(
        wired
            .origin()
            .contains(&qr2.local_addr().unwrap().to_string())
    );
}

#[test]
fn a_list_reply_records_each_entry_and_its_composed_payload() {
    let source = SocketAddr::from(([10, 0, 0, 220], 6500));
    let registry = Arc::new(Registry {
        entries: vec![(
            SessionId::new(source, INSTANCE_KEY),
            make_session(
                source,
                5476,
                Some(6500),
                &[
                    ("hostname", "fakesha0w"),
                    ("hostport", "5476"),
                    ("natneg", "1"),
                    ("localip0", "10.0.0.220"),
                    ("localport", "6500"),
                ],
            ),
        )],
        listings: AtomicUsize::new(0),
        indexed: false,
        events: Mutex::new(Vec::new()),
    });
    let shared: SharedRegistry = registry.clone();
    let request = list_request("kaosmpr", 0x80, Some(8));
    let (reply, _, declared, listed) =
        build_list_reply(&request, "secret", IpAddr::from([10, 0, 0, 100]), &shared)
            .expect("a reply must be composed");
    assert_eq!(listed, 1);
    assert_eq!(declared, vec!["hostname".to_string()]);
    assert!(!reply.is_empty());

    for needle in [
        "entry trace: address=10.0.0.220",
        "flags=0x76",
        "has_port=true",
        "has_full_rules=false",
        "connect_negotiate=true",
        "private_ip=true",
        "advertised_natneg=1",
        "advertised_localip0=10.0.0.220",
        "composed list payload (plaintext;",
        "payload trace:",
    ] {
        assert!(registry.said(needle), "missing {needle:?}");
    }
}

/// A query for a title this listener does not serve is the likeliest
/// misconfiguration there is, and it used to be the one outcome with no
/// diagnostic: the request was dropped by a bare `return`, while the
/// impossible version of the same condition had the only log line.
#[tokio::test]
async fn a_query_for_an_unserved_title_says_so() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let registry = holding("127.0.0.1:7777".parse().unwrap(), false);
    let shared: SharedRegistry = registry.clone();
    let config = Config {
        game_name: "samplegamex".into(),
        secret_key: Some("secret".into()),
    };
    let socket = SessionSocket::multi(vec![(config, shared)], listener, None).unwrap();
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(async move {
        let mut session = socket.accept().await.unwrap();
        drop(socket);
        session.run().await.unwrap();
        session.close().await.unwrap();
    });

    // A syntactically valid list request for another game.
    let mut body = vec![0u8, 1, 3];
    body.extend_from_slice(&0u32.to_be_bytes());
    body.extend_from_slice(b"othergame\0othergame\0");
    body.extend_from_slice(b"abcdefgh");
    body.extend_from_slice(b"\0\\hostname\0");
    body.extend_from_slice(&0u32.to_be_bytes());
    let mut request = ((body.len() + 2) as u16).to_be_bytes().to_vec();
    request.extend_from_slice(&body);

    let mut stream = std::net::TcpStream::connect(address).unwrap();
    std::io::Write::write_all(&mut stream, &request).unwrap();
    let _ = std::io::Write::flush(&mut stream);

    // The connection is closed without a reply, which is correct; what must
    // not happen is that it closes without saying why.
    for _ in 0..200 {
        if registry
            .events
            .lock()
            .unwrap()
            .iter()
            .any(|line| line.contains("does not serve") && line.contains("othergame"))
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "an unserved title must be recorded, got {:?}",
        registry.events.lock().unwrap()
    );
}

/// Two routes for one title make every query for it ambiguous and dropped, so
/// the listener refuses to start rather than serving a title that cannot work.
#[test]
fn duplicate_titles_are_refused_when_the_listener_starts() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let registry: SharedRegistry = holding("127.0.0.1:7777".parse().unwrap(), false);
    let route = |name: &str| {
        (
            Config {
                game_name: name.into(),
                secret_key: Some("secret".into()),
            },
            registry.clone(),
        )
    };
    let error = SessionSocket::multi(
        vec![route("samplegamex"), route("SampleGameX")],
        listener,
        None,
    )
    .map(|_| ())
    .expect_err("two routes for one title cannot be served");
    assert!(error.contains("more than one route"), "{error}");
}

#[test]
fn default_locate_matches_hostport_and_source_port_when_publicport_differs() {
    struct DefaultLocateRegistry(Vec<(SessionId, SessionData)>);
    impl Observer for DefaultLocateRegistry {}
    impl Backend for DefaultLocateRegistry {
        fn heartbeat(&self, _: SessionId, _: SessionData, _: Instant) {}
        fn keepalive(&self, _: SessionId, _: Instant) -> KeepaliveOutcome {
            KeepaliveOutcome::UnknownInstance
        }
        fn exit(&self, _: &SessionId) -> bool {
            false
        }
        fn sweep(&self, _: Instant) -> Vec<SessionId> {
            Vec::new()
        }
        fn availability(&self, _: &SessionId, _: Instant) -> Availability {
            Availability::Gone
        }
        fn listable(&self, _: Instant) -> Vec<(SessionId, SessionData)> {
            self.0.clone()
        }
        fn select(
            &self,
            _: &str,
            sessions: Vec<(SessionId, SessionData)>,
        ) -> Vec<(SessionId, SessionData)> {
            sessions
        }
        fn fill_random(&self, _: &mut [u8]) -> Result<(), String> {
            Ok(())
        }
        fn query_port(&self) -> u16 {
            6500
        }
    }

    let source: SocketAddr = "203.0.113.5:51234".parse().unwrap();
    let backend = DefaultLocateRegistry(vec![(
        SessionId::new(source, INSTANCE_KEY),
        make_session(
            source,
            51234,
            Some(7777),
            &[("publicport", "51234"), ("hostport", "7777")],
        ),
    )]);
    let now = Instant::now();
    assert!(backend.locate([203, 0, 113, 5], Some(7777), now).is_some());
    assert!(backend.locate([203, 0, 113, 5], Some(51234), now).is_some());
    assert!(backend.locate([203, 0, 113, 5], Some(6500), now).is_some());
    assert!(backend.locate([203, 0, 113, 5], Some(9999), now).is_none());

    // Two consoles behind the same NAT: Host A's ephemeral source port (7777) must not
    // shadow Host B's explicit advertised/host port (7777), and Host A's explicit 7778
    // must not shadow Host B's fallback query port 6500.
    let host_a = SocketAddr::from(([203, 0, 113, 5], 7777));
    let host_b = SocketAddr::from(([203, 0, 113, 5], 50002));
    let id_a = SessionId::new(host_a, [0, 0, 0, 1]);
    let id_b = SessionId::new(host_b, [0, 0, 0, 2]);
    let shared_nat = DefaultLocateRegistry(vec![
        (
            id_a,
            make_session(host_a, 7778, Some(7778), &[("hostport", "7778")]),
        ),
        (id_b, make_session(host_b, 0, None, &[])),
    ]);
    assert_eq!(
        shared_nat
            .locate([203, 0, 113, 5], Some(6500), now)
            .unwrap()
            .0,
        id_b
    );
    assert_eq!(
        shared_nat
            .locate([203, 0, 113, 5], Some(7778), now)
            .unwrap()
            .0,
        id_a
    );

    let explicit_vs_source = DefaultLocateRegistry(vec![
        (
            id_a,
            make_session(host_a, 7778, Some(7778), &[("hostport", "7778")]),
        ),
        (
            id_b,
            make_session(host_b, 7777, Some(7777), &[("hostport", "7777")]),
        ),
    ]);
    assert_eq!(
        explicit_vs_source
            .locate([203, 0, 113, 5], Some(7777), now)
            .unwrap()
            .0,
        id_b
    );
    assert_eq!(
        ipv4_octets("::ffff:203.0.113.5".parse().unwrap()),
        Some([203, 0, 113, 5])
    );
}

#[tokio::test]
async fn oversized_or_undersized_followup_frame_closes_connection_without_misframing() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    for bad_len in [2u16, 0x1001] {
        let host = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let host_addr = host.local_addr().unwrap();
        let qr2 = UdpSocket::bind("127.0.0.1:0").unwrap();
        let relay = Relay::from_qr2_socket(&qr2).unwrap();
        let backend = holding(host_addr, false);
        let registry: SharedRegistry = backend.clone();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let socket = SessionSocket::new(
            Config {
                game_name: "title".into(),
                secret_key: Some("ABC123".into()),
            },
            registry.clone(),
            listener,
            Some(relay),
        )
        .unwrap();
        let addr = socket.local_addr().unwrap();
        let (client, session) = tokio::join!(tokio::net::TcpStream::connect(addr), socket.accept());
        let mut client = client.unwrap();
        let mut session = session.unwrap();
        let req_bytes = scoped_browser_request("title");
        let req = ListRequest::parse(&req_bytes).unwrap();
        let reply_len = build_list_reply(&req, "ABC123", CLIENT.ip(), &registry)
            .unwrap()
            .0
            .len();

        // Pad > 512 bytes and embed a valid SendMessage frame inside the payload to
        // verify interior bytes are never parsed as new frames on subsequent reads.
        let mut payload = vec![0u8; 600];
        let mut forged_relay = Vec::new();
        forged_relay.extend_from_slice(&15u16.to_be_bytes());
        forged_relay.push(browser::REQUEST_TYPE_SEND_MESSAGE);
        forged_relay.extend_from_slice(&[127, 0, 0, 1]);
        forged_relay.extend_from_slice(&host_addr.port().to_be_bytes());
        forged_relay.extend_from_slice(b"forged");
        payload[520..520 + forged_relay.len()].copy_from_slice(&forged_relay);

        let mut bad_frame = bad_len.to_be_bytes().to_vec();
        bad_frame.extend_from_slice(&payload);

        let (run_res, ()) = tokio::join!(
            async {
                let res = session.run().await;
                session.close().await.unwrap();
                res
            },
            async {
                client.write_all(&req_bytes).await.unwrap();
                client.read_exact(&mut vec![0; reply_len]).await.unwrap();
                let _ = client.write_all(&bad_frame).await;
                let mut eof = [0u8; 16];
                assert_eq!(client.read(&mut eof).await.unwrap(), 0);
            }
        );
        run_res.unwrap();
        assert!(
            backend.said("invalid follow-up frame"),
            "expected framing error event, got {:?}",
            backend.events.lock().unwrap()
        );
        assert!(
            !backend.said("relay sent"),
            "interior bytes of invalid frame must never trigger a relay"
        );
    }
}

#[test]
fn list_reply_and_server_info_emit_advertised_port_without_hostport_key() {
    let host_a = SocketAddr::from(([203, 0, 113, 9], 51001));
    let host_b = SocketAddr::from(([203, 0, 113, 9], 51002));
    let registry = Arc::new(Registry {
        entries: vec![
            (
                SessionId::new(host_a, [0, 0, 0, 1]),
                make_session(
                    host_a,
                    51001,
                    Some(7777),
                    &[("hostname", "alpha-a"), ("publicport", "51001")],
                ),
            ),
            (
                SessionId::new(host_b, [0, 0, 0, 2]),
                make_session(
                    host_b,
                    51002,
                    Some(7777),
                    &[("hostname", "alpha-b"), ("publicport", "51002")],
                ),
            ),
        ],
        listings: AtomicUsize::new(0),
        indexed: false,
        events: Mutex::new(Vec::new()),
    });
    let shared: SharedRegistry = registry.clone();
    let request = list_request("kaosmpr", 0, None);
    let (_, _, _, listed) =
        build_list_reply(&request, "secret", IpAddr::from([198, 51, 100, 2]), &shared).unwrap();
    assert_eq!(listed, 2);
    assert!(registry.said("address=203.0.113.9 port=51001"));
    assert!(registry.said("address=203.0.113.9 port=51002"));
}

#[tokio::test]
async fn browser_ip_limiter_closes_connection_on_denied_follow_up() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let registry: SharedRegistry = holding("127.0.0.1:7777".parse().unwrap(), false);
    let socket = SessionSocket::new(
        Config {
            game_name: "title".into(),
            secret_key: Some("ABC123".into()),
        },
        registry,
        listener,
        None,
    )
    .unwrap()
    .with_ip_limiter(Arc::new(|_| false));

    let server_task = tokio::spawn(async move {
        let mut session = socket.accept().await.unwrap();
        assert!(session.peer_addr().is_ok());
        session.run().await.unwrap();
        session.close().await.unwrap();
    });

    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    client
        .write_all(&scoped_browser_request("title"))
        .await
        .unwrap();
    let mut header = [0u8; 64];
    let _ = tokio::time::timeout(Duration::from_secs(2), client.read(&mut header))
        .await
        .unwrap()
        .unwrap();

    // Follow-up ServerInfo frame (len=9, type=1, ip=127.0.0.1, port=7777).
    let mut follow_up = vec![0, 9, 1, 127, 0, 0, 1];
    follow_up.extend_from_slice(&7777u16.to_be_bytes());
    client.write_all(&follow_up).await.unwrap();

    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut rest))
        .await
        .expect("rate-limited browser follow-up must close connection")
        .unwrap();
    assert!(rest.is_empty());
    server_task.await.unwrap();
}

#[test]
fn list_reply_encodes_typed_baseline_and_custom_keys_directly() {
    let source = SocketAddr::from(([10, 0, 0, 220], 6500));
    let registry = Arc::new(Registry {
        entries: vec![(
            SessionId::new(source, INSTANCE_KEY),
            make_session(
                source,
                7777,
                Some(6500),
                &[
                    ("hostname", "Arena"),
                    ("hostport", "7777"),
                    ("numplayers", "3"),
                    ("maxplayers", "8"),
                    ("s11", "1"),
                    ("PROPERTY_OPTION_1", "ranked"),
                ],
            ),
        )],
        listings: AtomicUsize::new(0),
        indexed: false,
        events: Mutex::new(Vec::new()),
    });
    let shared: SharedRegistry = registry.clone();
    let mut request = list_request("kaosmpr", 0, None);
    request.fields = "\\hostname\\numplayers\\s11\\PROPERTY_OPTION_1\\absent_key";
    let (reply, _, declared, listed) =
        build_list_reply(&request, "secret", IpAddr::from([10, 0, 0, 100]), &shared)
            .expect("a reply must be composed");
    assert_eq!(listed, 1);
    assert_eq!(
        declared,
        vec![
            "hostname".to_string(),
            "numplayers".to_string(),
            "s11".to_string(),
            "PROPERTY_OPTION_1".to_string(),
        ]
    );

    // Decrypt the composed reply and verify the exact wire values for both
    // typed baseline fields and registered custom fields.
    let len1 = (reply[0] ^ browser_crypt::LEN1_XOR).wrapping_add(2) as usize;
    let len2 = (reply[len1 - 1] ^ browser_crypt::LEN2_XOR) as usize;
    let key =
        browser_crypt::derive_key(request.challenge, b"secret", &reply[len1..len1 + len2]).unwrap();
    let mut decoder = browser_crypt::Cipher::new(&key).unwrap();
    let mut payload = reply[len1 + len2..].to_vec();
    decoder.apply_decrypt(&mut payload);
    assert!(payload.windows(7).any(|w| w == b"\xffArena\0"));
    assert!(payload.windows(3).any(|w| w == b"\xff3\0"));
    assert!(payload.windows(3).any(|w| w == b"\xff1\0"));
    assert!(payload.windows(8).any(|w| w == b"\xffranked\0"));
}

#[test]
fn partial_session_does_not_strip_requested_fields_from_other_sessions() {
    let host_a = SocketAddr::from(([203, 0, 113, 10], 6500));
    let host_b = SocketAddr::from(([203, 0, 113, 11], 6500));
    let registry = Arc::new(Registry {
        entries: vec![
            (
                SessionId::new(host_a, [0, 0, 0, 1]),
                make_session(
                    host_a,
                    5476,
                    Some(6500),
                    &[
                        ("hostname", "HealthyLobby"),
                        ("NpId", "?Np1=hostA"),
                        ("PROPERTY_OPTION_1", "ranked"),
                    ],
                ),
            ),
            (
                SessionId::new(host_b, [0, 0, 0, 2]),
                make_session(host_b, 5476, Some(6500), &[("hostname", "PartialLobby")]),
            ),
        ],
        listings: AtomicUsize::new(0),
        indexed: false,
        events: Mutex::new(Vec::new()),
    });
    let shared: SharedRegistry = registry.clone();
    let mut request = list_request("kaosmpr", 0, None);
    request.fields = "\\hostname\\NpId\\PROPERTY_OPTION_1\\absent_key";
    let (reply, _, declared, listed) =
        build_list_reply(&request, "secret", IpAddr::from([198, 51, 100, 2]), &shared)
            .expect("a reply must be composed");
    assert_eq!(listed, 2);
    assert_eq!(
        declared,
        vec![
            "hostname".to_string(),
            "NpId".to_string(),
            "PROPERTY_OPTION_1".to_string(),
        ]
    );

    let len1 = (reply[0] ^ browser_crypt::LEN1_XOR).wrapping_add(2) as usize;
    let len2 = (reply[len1 - 1] ^ browser_crypt::LEN2_XOR) as usize;
    let key =
        browser_crypt::derive_key(request.challenge, b"secret", &reply[len1..len1 + len2]).unwrap();
    let mut decoder = browser_crypt::Cipher::new(&key).unwrap();
    let mut payload = reply[len1 + len2..].to_vec();
    decoder.apply_decrypt(&mut payload);

    // HealthyLobby retains its NpId and custom property; PartialLobby encodes
    // missing declared keys as empty literals (`0xFF 0x00`).
    let healthy_wire = b"\xffHealthyLobby\0\xff?Np1=hostA\0\xffranked\0";
    let partial_wire = b"\xffPartialLobby\0\xff\0\xff\0";
    assert!(
        payload
            .windows(healthy_wire.len())
            .any(|w| w == healthy_wire),
        "healthy session must keep its declared field values"
    );
    assert!(
        payload
            .windows(partial_wire.len())
            .any(|w| w == partial_wire),
        "partial session must encode absent declared fields as empty literals"
    );
}

#[tokio::test]
async fn server_info_encodes_empty_literal_when_declared_key_is_absent_on_target_session() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let mut client = std::net::TcpStream::connect(address).unwrap();
    let (server, _) = listener.accept().unwrap();
    let mut connection = crate::tcp::Connection::from_stream(server).unwrap();

    let host: SocketAddr = "127.0.0.1:6500".parse().unwrap();
    let backend = Arc::new(Registry {
        entries: vec![(
            SessionId::new(host, INSTANCE_KEY),
            make_session(host, 5476, Some(6500), &[("hostname", "PartialLobby")]),
        )],
        listings: AtomicUsize::new(0),
        indexed: true,
        events: Mutex::new(Vec::new()),
    });
    let registry: SharedRegistry = backend.clone();
    let declared = vec!["hostname".to_string(), "NpId".to_string()];
    let qr2 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let relay = Relay::from_qr2_socket(&qr2).unwrap();
    let context = FollowUpContext {
        registry: &registry,
        declared: &declared,
        relay: &relay,
    };
    let mut encoder = browser_crypt::Cipher::new(&[9u8; KEY_LEN]).unwrap();
    let mut decoder = browser_crypt::Cipher::new(&[9u8; KEY_LEN]).unwrap();

    assert!(
        answer_server_info(
            &mut connection,
            CLIENT,
            &mut encoder,
            &context,
            [127, 0, 0, 1],
            5476,
        )
        .await
    );

    use std::io::Read;
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut buf = [0u8; 512];
    let n = client.read(&mut buf).unwrap();
    assert!(n > 0);
    let mut plain = buf[..n].to_vec();
    decoder.apply_decrypt(&mut plain);
    assert_eq!(plain[2], browser_response::PUSH_SERVER_INFO);
    assert_ne!(plain[3] & browser_response::ENTRY_HAS_FULL_RULES, 0);
    let declared_values = b"\xffPartialLobby\0\xff\0";
    assert!(
        plain
            .windows(declared_values.len())
            .any(|w| w == declared_values),
        "declared slot for absent NpId must encode as empty literal"
    );
}

#[tokio::test]
async fn no_server_list_server_info_omits_has_keys_flag_and_delivers_full_rules() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let host: SocketAddr = "127.0.0.1:6500".parse().unwrap();
    let backend = Arc::new(Registry {
        entries: vec![(
            SessionId::new(host, INSTANCE_KEY),
            make_session(
                host,
                7777,
                Some(6500),
                &[
                    ("hostname", "LobbyOne"),
                    ("hostport", "7777"),
                    ("NpId", "?Np1=host?Np2=1?Np3=2"),
                ],
            ),
        )],
        listings: AtomicUsize::new(0),
        indexed: true,
        events: Mutex::new(Vec::new()),
    });
    let registry: SharedRegistry = backend.clone();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let socket = SessionSocket::new(
        Config {
            game_name: "title".into(),
            secret_key: Some("ABC123".into()),
        },
        registry,
        listener,
        None,
    )
    .unwrap();

    let server_task = tokio::spawn(async move {
        let mut session = socket.accept().await.unwrap();
        session.run().await.unwrap();
        session.close().await.unwrap();
    });

    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req_bytes = scoped_browser_request("title");
    let req = ListRequest::parse(&req_bytes).unwrap();
    client.write_all(&req_bytes).await.unwrap();

    // Read the NO_SERVER_LIST encrypted 6-byte header (header + 6 bytes).
    let mut first = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(2), client.read(&mut first))
        .await
        .unwrap()
        .unwrap();
    let len1 = (first[0] ^ browser_crypt::LEN1_XOR).wrapping_add(2) as usize;
    let len2 = (first[len1 - 1] ^ browser_crypt::LEN2_XOR) as usize;
    let key =
        browser_crypt::derive_key(req.challenge, b"ABC123", &first[len1..len1 + len2]).unwrap();
    let mut decoder = browser_crypt::Cipher::new(&key).unwrap();
    let mut header_plain = first[len1 + len2..n].to_vec();
    decoder.apply_decrypt(&mut header_plain);
    assert_eq!(header_plain.len(), 6);

    // Send FollowUp::ServerInfo for 127.0.0.1:7777.
    let mut follow_up = vec![0, 9, browser::REQUEST_TYPE_SERVER_INFO, 127, 0, 0, 1];
    follow_up.extend_from_slice(&7777u16.to_be_bytes());
    client.write_all(&follow_up).await.unwrap();

    let mut reply_buf = [0u8; 512];
    let m = tokio::time::timeout(Duration::from_secs(2), client.read(&mut reply_buf))
        .await
        .unwrap()
        .unwrap();
    let mut plain = reply_buf[..m].to_vec();
    decoder.apply_decrypt(&mut plain);

    assert_eq!(
        u16::from_be_bytes([plain[0], plain[1]]) as usize,
        plain.len()
    );
    assert_eq!(plain[2], browser_response::PUSH_SERVER_INFO);
    assert_eq!(
        plain[3] & browser_response::ENTRY_HAS_KEYS,
        0,
        "NO_SERVER_LIST PUSH_SERVER_INFO must not set ENTRY_HAS_KEYS"
    );
    assert_ne!(plain[3] & browser_response::ENTRY_HAS_FULL_RULES, 0);
    assert_ne!(plain[3] & browser_response::ENTRY_HAS_PORT, 0);
    assert!(
        plain
            .windows(b"NpId\0?Np1=host?Np2=1?Np3=2\0".len())
            .any(|w| w == b"NpId\0?Np1=host?Np2=1?Np3=2\0"),
        "full-rules block must carry host custom keys"
    );

    client.shutdown().await.unwrap();
    server_task.await.unwrap();
}

#[test]
fn entry_nat_sets_unsolicited_udp_for_natneg_zero_and_falls_back_to_localip1() {
    // Explicit natneg=0 sets ENTRY_UNSOLICITED_UDP (0x01) and falls back to localip1.
    let baseline = gamespy_proto::qr2::BaselineKeys {
        natneg: Some(false),
        localip0: Some(std::net::Ipv4Addr::UNSPECIFIED),
        localip1: Some(std::net::Ipv4Addr::new(192, 168, 2, 15)),
        localport: Some(7777),
        ..Default::default()
    };
    let nat = entry_nat(false, None, &baseline);
    assert!(nat.unsolicited_udp);
    assert!(!nat.connect_negotiate);
    assert_eq!(nat.private_ip, Some([192, 168, 2, 15]));
    assert_eq!(nat.private_port, Some(7777));
    assert_eq!(
        nat.flags(),
        browser_response::ENTRY_UNSOLICITED_UDP
            | browser_response::ENTRY_HAS_PRIVATE_IP
            | browser_response::ENTRY_HAS_PRIVATE_PORT
    );

    // Omitted natneg sets neither CONNECT_NEGOTIATE nor UNSOLICITED_UDP.
    let omitted = entry_nat(false, None, &gamespy_proto::qr2::BaselineKeys::default());
    assert!(!omitted.unsolicited_udp);
    assert!(!omitted.connect_negotiate);
    assert_eq!(omitted.flags(), 0);
}

#[test]
fn colliding_same_nat_hosts_are_disambiguated_by_source_port() {
    let source1 = SocketAddr::from(([203, 0, 113, 10], 5476));
    let source2 = SocketAddr::from(([203, 0, 113, 10], 41002));
    let registry = Arc::new(Registry {
        entries: vec![
            (
                SessionId::new(source1, [1, 2, 3, 4]),
                make_session(
                    source1,
                    5476,
                    Some(6500),
                    &[
                        ("hostname", "HostOne"),
                        ("hostport", "5476"),
                        ("natneg", "1"),
                        ("localip0", "192.168.1.10"),
                        ("localport", "6500"),
                    ],
                ),
            ),
            (
                SessionId::new(source2, [5, 6, 7, 8]),
                make_session(
                    source2,
                    5476,
                    Some(6500),
                    &[
                        ("hostname", "HostTwo"),
                        ("hostport", "5476"),
                        ("natneg", "1"),
                        ("localip0", "192.168.1.11"),
                        ("localport", "6500"),
                    ],
                ),
            ),
        ],
        listings: AtomicUsize::new(0),
        indexed: false,
        events: Mutex::new(Vec::new()),
    });
    let shared: SharedRegistry = registry.clone();
    let request = list_request("kaosmpr", 0x80, Some(8));
    let (_, _, _, listed) =
        build_list_reply(&request, "secret", IpAddr::from([198, 51, 100, 5]), &shared)
            .expect("list reply");
    assert_eq!(listed, 2);
    assert!(registry.said("entry trace: address=203.0.113.10 port=5476"));
    assert!(registry.said("entry trace: address=203.0.113.10 port=41002"));

    // Both ports resolve unambiguously back to their distinct hosts through the
    // real SessionRegistry::locate_ref / select_located_index path (even when
    // Host 2 has a fresher last_seen timestamp than Host 1!).
    let mut real_registry = crate::registry::SessionRegistry::<NoopRegistryPolicy>::new();
    let t0 = Instant::now();
    real_registry.heartbeat(registry.entries[0].0, registry.entries[0].1.clone(), t0);
    real_registry.heartbeat(
        registry.entries[1].0,
        registry.entries[1].1.clone(),
        t0 + Duration::from_secs(1),
    );
    let now = t0 + Duration::from_secs(2);
    let (id1, _) = real_registry
        .locate_ref([203, 0, 113, 10], Some(5476), 6500, now)
        .unwrap();
    let (id2, _) = real_registry
        .locate_ref([203, 0, 113, 10], Some(41002), 6500, now)
        .unwrap();
    assert_eq!(id1.instance_key, [1, 2, 3, 4]);
    assert_eq!(id2.instance_key, [5, 6, 7, 8]);
}

#[derive(Default)]
struct NoopRegistryPolicy;

impl crate::registry::Policy for NoopRegistryPolicy {
    type Preferences = ();
    fn heartbeat(&mut self, _: SessionId, _: &mut SessionData<()>, _: Instant) {}
    fn keepalive(&mut self, _: SessionId, _: &SessionData<()>, _: Instant) {}
}

#[test]
fn relay_private_ip_fallback_matches_only_same_public_ip() {
    let host_public = SocketAddr::from(([203, 0, 113, 20], 41234));
    let registry = Arc::new(Registry {
        entries: vec![(
            SessionId::new(host_public, INSTANCE_KEY),
            make_session(
                host_public,
                7777,
                Some(6500),
                &[
                    ("hostname", "LanHost"),
                    ("hostport", "7777"),
                    ("natneg", "1"),
                    ("localip0", "192.168.1.50"),
                    ("localport", "6500"),
                ],
            ),
        )],
        listings: AtomicUsize::new(0),
        indexed: false,
        events: Mutex::new(Vec::new()),
    });
    let shared: SharedRegistry = registry;
    let now = Instant::now();

    // Same public IP client naming host's private IP succeeds.
    let same_nat_peer = SocketAddr::from(([203, 0, 113, 20], 55555));
    let matched = locate_same_nat_private(&shared, same_nat_peer, [192, 168, 1, 50], 6500, now);
    assert_eq!(matched.unwrap().0.instance_key, INSTANCE_KEY);

    // Different public IP client naming the same private IP is refused (no cross-NAT reflection).
    let remote_peer = SocketAddr::from(([198, 51, 100, 99], 55555));
    assert!(locate_same_nat_private(&shared, remote_peer, [192, 168, 1, 50], 6500, now).is_none());
}
