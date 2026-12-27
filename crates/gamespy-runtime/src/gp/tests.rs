use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn accepted_session_is_idle_until_the_caller_runs_it() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let backend = Arc::new(ScopedBackend {
        tickets: Arc::new(AtomicU32::new(0)),
        lookup: Arc::new(tokio::sync::Notify::new()),
    });
    let socket = SessionSocket::new(
        Config {
            game_name: "title".into(),
            game_id: 1,
        },
        backend,
        listener,
    )
    .unwrap();
    let address = socket.local_addr().unwrap();
    let (client, session) = tokio::join!(tokio::net::TcpStream::connect(address), socket.accept());
    let mut client = client.unwrap();
    let mut session = session.unwrap();
    drop(socket);
    assert!(
        tokio::time::timeout(Duration::from_millis(20), client.read(&mut [0]))
            .await
            .is_err()
    );
    tokio::time::timeout(Duration::from_secs(2), async {
        let (result, ()) = tokio::join!(session.run(), async {
            assert!(client_message(&mut client).await.contains("challenge"));
            client.shutdown().await.unwrap();
        });
        result.unwrap();
    })
    .await
    .unwrap();
    session.close().await.unwrap();
    TcpListener::bind(address).unwrap();
}

#[tokio::test]
async fn accept_pins_routes_and_session_survives_listener_drop() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let generation = Arc::new(AtomicU32::new(1));
    let current = generation.clone();
    let socket = SessionSocket::dynamic(
        move || {
            vec![(
                Config {
                    game_name: "title".into(),
                    game_id: current.load(Ordering::SeqCst) as i64,
                },
                Arc::new(NoEntropy),
            )]
        },
        listener,
    )
    .unwrap();
    let (client, session) = tokio::join!(
        tokio::net::TcpStream::connect(socket.local_addr().unwrap()),
        socket.accept()
    );
    let mut client = client.unwrap();
    let mut session = session.unwrap();
    generation.store(2, Ordering::SeqCst);
    assert_eq!(session.routes[0].config.game_id, 1);
    drop(socket);
    session.connection.write_all(b"alive").await.unwrap();
    let mut bytes = [0; 5];
    client.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"alive");
    drop(session.run());
    session.close().await.unwrap();
    assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
}

struct ScopedBackend {
    tickets: Arc<AtomicU32>,
    lookup: Arc<tokio::sync::Notify>,
}
impl observe::Observer for ScopedBackend {}
struct ScopedTicket(Arc<AtomicU32>);
impl Ticket for ScopedTicket {
    type Active = Self;
    fn value(&self) -> &str {
        "ticket"
    }
    fn deliver(self) -> Self::Active {
        self
    }
}
impl ActiveTicket for ScopedTicket {}
impl Drop for ScopedTicket {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}
impl Backend for ScopedBackend {
    type Record = StoredAccount;
    type Ticket<'a> = ScopedTicket;
    fn resolve(&self, _: &str, _: i64) -> Option<Self::Record> {
        Some(StoredAccount)
    }
    fn issue_login_ticket_for_peer(
        &self,
        _: Self::Record,
        _: std::net::IpAddr,
    ) -> Result<Self::Ticket<'_>, String> {
        self.tickets.fetch_add(1, Ordering::SeqCst);
        Ok(ScopedTicket(self.tickets.clone()))
    }
    fn account_for_profile(&self, _: u32) -> Option<Profile> {
        None
    }
    async fn account_for_profile_async(&self, _: u32) -> Option<Profile> {
        self.lookup.notify_one();
        std::future::pending().await
    }
    fn fill_random(&self, bytes: &mut [u8]) -> Result<(), String> {
        bytes.fill(7);
        Ok(())
    }
}

async fn client_message(client: &mut tokio::net::TcpStream) -> String {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\\final\\") {
        bytes.push(client.read_u8().await.unwrap());
    }
    String::from_utf8(bytes).unwrap()
}

#[tokio::test]
async fn scoped_session_cancels_pending_profile_lookup_ticket_and_socket() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let (server, mut client) = pair();
        let owner = crate::lifecycle::ScopeOwner::new();
        let tickets = Arc::new(AtomicU32::new(0));
        let lookup = Arc::new(tokio::sync::Notify::new());
        let backend = Arc::new(ScopedBackend { tickets: tickets.clone(), lookup: lookup.clone() });
        let mut session = Session::new(server, vec![Route {
            config: Config { game_name: "title".into(), game_id: 1 }, backend,
            scope: Some(owner.handle()),
        }]);
        let task = tokio::spawn(async move {
            let result = session.run().await;
            session.close().await.unwrap();
            result
        });
        client_message(&mut client).await;
        let response = gp::expected_client_response("challenge", "token", &"07".repeat(SERVER_CHALLENGE_BYTES), "client");
        client.write_all(format!("\\login\\\\challenge\\client\\authtoken\\token\\response\\{response}\\gamename\\title\\final\\").as_bytes()).await.unwrap();
        let login = client_message(&mut client).await;
        let fields: Vec<_> = login.split('\\').collect();
        let key = fields.windows(2).find(|pair| pair[0] == "sesskey").unwrap()[1];
        assert_eq!(tickets.load(Ordering::SeqCst), 1);
        client.write_all(format!("\\getprofile\\\\profileid\\7\\sesskey\\{key}\\id\\2\\final\\").as_bytes()).await.unwrap();
        lookup.notified().await;
        let waiter = owner.waiter();
        drop(owner);
        waiter.wait().await;
        assert_eq!(tickets.load(Ordering::SeqCst), 0);
        assert_eq!(client.read(&mut [0u8; 1]).await.unwrap(), 0);
        assert_eq!(task.await.unwrap(), Err(crate::lifecycle::Revoked));
    }).await.unwrap();
}

#[tokio::test]
async fn unpolled_gp_run_leaves_owner_available_for_explicit_close() {
    let (server, mut client) = pair();
    let mut session = Session::new(
        server,
        vec![Route {
            config: Config {
                game_name: "title".into(),
                game_id: 1,
            },
            backend: Arc::new(NoEntropy),
            scope: None,
        }],
    );
    drop(session.run());
    session.close().await.unwrap();
    assert_eq!(client.read(&mut [0u8; 1]).await.unwrap(), 0);
}

fn pair() -> (crate::tcp::Connection, tokio::net::TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    client.set_nonblocking(true).unwrap();
    (
        crate::tcp::Connection::from_stream(server).unwrap(),
        tokio::net::TcpStream::from_std(client).unwrap(),
    )
}

#[tokio::test]
async fn coalesced_keepalives_preserve_login_and_following_frame() {
    let (mut server, mut client) = pair();
    let peer = server.peer_addr().unwrap();
    let login = "\\login\\\\challenge\\synthetic\\final\\";
    let next = "\\logout\\\\final\\";
    let ka = gp::keepalive_message();
    client
        .write_all(format!("{ka}{ka}{login}{next}").as_bytes())
        .await
        .unwrap();
    let mut buffered = Vec::new();
    let message = read_login_message(
        &mut server,
        &mut buffered,
        &observe::Noop,
        peer,
        LOGIN_TIMEOUT,
    )
    .await
    .unwrap();
    assert_eq!(message, login);
    assert_eq!(
        read_message(&mut server, &mut buffered).await.as_deref(),
        Some(next)
    );
    let mut replies = vec![0; ka.len() * 2];
    client.read_exact(&mut replies).await.unwrap();
    assert_eq!(replies, format!("{ka}{ka}").as_bytes());
}

#[tokio::test]
async fn fragmented_keepalive_is_acknowledged_but_other_commands_still_require_login() {
    let (mut server, mut client) = pair();
    let peer = server.peer_addr().unwrap();
    let client_task = tokio::spawn(async move {
        let ka = gp::keepalive_message().as_bytes();
        client.write_all(&ka[..4]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        client.write_all(&ka[4..]).await.unwrap();
        let mut ack = vec![0; ka.len()];
        client.read_exact(&mut ack).await.unwrap();
        assert_eq!(ack, ka);
        client
            .write_all(b"\\ka\\unexpected\\final\\")
            .await
            .unwrap();
    });
    let message = read_login_message(
        &mut server,
        &mut Vec::new(),
        &observe::Noop,
        peer,
        LOGIN_TIMEOUT,
    )
    .await
    .unwrap();
    assert_eq!(message, "\\ka\\unexpected\\final\\");
    assert!(gp::parse_login(&message).is_err());
    client_task.await.unwrap();
}

#[tokio::test]
async fn keepalives_and_partial_reads_do_not_extend_the_login_deadline() {
    for partial in [false, true] {
        let (mut server, mut client) = pair();
        let peer = server.peer_addr().unwrap();
        let sender = tokio::spawn(async move {
            if partial && client.write_all(b"\\login\\\\challenge\\").await.is_err() {
                return;
            }
            loop {
                let bytes = if partial {
                    b"x".as_slice()
                } else {
                    gp::keepalive_message().as_bytes()
                };
                if client.write_all(bytes).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            read_login_message(
                &mut server,
                &mut Vec::new(),
                &observe::Noop,
                peer,
                Duration::from_millis(120),
            ),
        )
        .await
        .expect("absolute deadline must expire despite ongoing traffic");
        assert_eq!(result, Err(LoginReadError::Timeout));
        sender.abort();
    }
}

#[tokio::test]
async fn prelogin_keepalives_have_no_hidden_count_limit() {
    let (mut server, mut client) = pair();
    let peer = server.peer_addr().unwrap();
    client
        .write_all((gp::keepalive_message().repeat(64) + "\\login\\\\final\\").as_bytes())
        .await
        .unwrap();
    assert_eq!(
        read_login_message(
            &mut server,
            &mut Vec::new(),
            &observe::Noop,
            peer,
            LOGIN_TIMEOUT
        )
        .await,
        Ok("\\login\\\\final\\".into())
    );
}

/// `read_message` rescans only the bytes a new read could have completed, so
/// it has to keep back enough of the buffer for a terminator split across two
/// reads. A split inside `\final\` is what catches a keep-back that is off by
/// even one byte: the message is complete but never recognised, so the
/// connection stalls rather than failing.
#[tokio::test]
async fn a_terminator_split_across_two_reads_is_still_found() {
    let (mut server, mut client) = pair();
    let message = "\\login\\\\challenge\\synthetic\\final\\";
    let (head, tail) = message.split_at(message.len() - 3);
    assert!(
        head.ends_with("\\fin"),
        "the split must fall inside the terminator"
    );

    let mut buffered = Vec::new();
    let (read, ()) = tokio::join!(read_message(&mut server, &mut buffered), async {
        client.write_all(head.as_bytes()).await.unwrap();
        client.flush().await.unwrap();
        // Long enough that the server's first read returns only the head.
        tokio::time::sleep(Duration::from_millis(20)).await;
        client.write_all(tail.as_bytes()).await.unwrap();
        client.flush().await.unwrap();
    });
    assert_eq!(read.as_deref(), Some(message));
}

#[derive(Clone)]
struct StoredAccount;
impl Record for StoredAccount {
    fn partner_challenge(&self) -> &str {
        "challenge"
    }
    fn user_id(&self) -> u32 {
        1
    }
    fn profile_id(&self) -> u32 {
        7
    }
    fn nick(&self) -> &str {
        "stored"
    }
}
struct StoredTicket;
impl Ticket for StoredTicket {
    type Active = Self;
    fn value(&self) -> &str {
        ""
    }
    fn deliver(self) -> Self::Active {
        self
    }
}
impl ActiveTicket for StoredTicket {}
/// A backend whose stored nickname the test chooses.
struct StoredNick(String);
impl observe::Observer for StoredNick {}
impl Backend for StoredNick {
    type Record = StoredAccount;
    type Ticket<'a>
        = StoredTicket
    where
        Self: 'a;
    fn resolve(&self, _token: &str, _game_id: i64) -> Option<Self::Record> {
        None
    }
    fn issue_login_ticket_for_peer(
        &self,
        _record: Self::Record,
        _peer: std::net::IpAddr,
    ) -> Result<Self::Ticket<'_>, String> {
        Ok(StoredTicket)
    }
    fn account_for_profile(&self, profile_id: u32) -> Option<Profile> {
        Some(Profile {
            profile_id,
            nick: self.0.clone(),
        })
    }
    fn fill_random(&self, bytes: &mut [u8]) -> Result<(), String> {
        bytes.fill(7);
        Ok(())
    }
}

/// The nickname comes from the application, which may hold one GP cannot
/// carry. That used to reach an `expect` and panic the connection task; a
/// logged-in console has to be answered instead, and the unusable value must
/// not be echoed into the reply or the log.
#[tokio::test]
async fn a_stored_nickname_gp_cannot_carry_is_answered_not_panicked() {
    for nick in ["John Doe", "back\\slash", &"x".repeat(31), ""] {
        let (mut server, mut client) = pair();
        let peer = server.peer_addr().unwrap();
        let tokens = StoredNick(nick.to_owned());
        client
            .write_all(b"\\getprofile\\\\profileid\\7\\sesskey\\1\\id\\2\\final\\")
            .await
            .unwrap();
        client.shutdown().await.unwrap();

        serve_session(
            &mut server,
            &mut Vec::new(),
            &tokens,
            &StoredTicket,
            1,
            peer,
            SessionTiming::default(),
            None,
        )
        .await;
        // Close the write side so the client sees the reply then EOF.
        server.shutdown().await.unwrap();

        let mut reply = String::new();
        client.read_to_string(&mut reply).await.unwrap();
        assert!(
            reply.starts_with("\\error\\") && reply.ends_with("\\id\\2\\final\\"),
            "{nick:?} answered with {reply:?}"
        );
        if !nick.is_empty() {
            assert!(!reply.contains(nick), "{nick:?} leaked into {reply:?}");
        }
    }
}

/// The control: a nickname GP can carry is still answered with profile info.
#[tokio::test]
async fn a_usable_stored_nickname_is_answered_with_profile_info() {
    let (mut server, mut client) = pair();
    let peer = server.peer_addr().unwrap();
    let tokens = StoredNick("GoodNick".to_owned());
    client
        .write_all(b"\\getprofile\\\\profileid\\7\\sesskey\\1\\id\\2\\final\\")
        .await
        .unwrap();
    client.shutdown().await.unwrap();

    serve_session(
        &mut server,
        &mut Vec::new(),
        &tokens,
        &StoredTicket,
        1,
        peer,
        SessionTiming::default(),
        None,
    )
    .await;
    server.shutdown().await.unwrap();

    let mut reply = String::new();
    client.read_to_string(&mut reply).await.unwrap();
    assert_eq!(
        reply,
        "\\pi\\\\profileid\\7\\nick\\GoodNick\\uniquenick\\GoodNick\\sig\\\\id\\2\\final\\"
    );
}

/// A backend whose entropy source fails. `fill_random` returning an error is a
/// documented outcome, so it must not be turned into a panic: under
/// `panic = "abort"` that would take the embedding process down.
struct NoEntropy;
impl observe::Observer for NoEntropy {}
impl Backend for NoEntropy {
    type Record = StoredAccount;
    type Ticket<'a>
        = StoredTicket
    where
        Self: 'a;
    fn resolve(&self, _token: &str, _game_id: i64) -> Option<Self::Record> {
        None
    }
    fn issue_login_ticket_for_peer(
        &self,
        _record: Self::Record,
        _peer: std::net::IpAddr,
    ) -> Result<Self::Ticket<'_>, String> {
        Ok(StoredTicket)
    }
    fn account_for_profile(&self, _profile_id: u32) -> Option<Profile> {
        None
    }
    fn fill_random(&self, _bytes: &mut [u8]) -> Result<(), String> {
        Err("entropy pool unavailable".to_owned())
    }
}

#[tokio::test]
async fn a_backend_without_entropy_closes_the_connection_instead_of_panicking() {
    let (server, mut client) = pair();
    let config = Config {
        game_name: "title".to_owned(),
        game_id: 1,
    };
    let sessions = AtomicU32::new(1);

    serve_connection(&[(config, Arc::new(NoEntropy))], &sessions, server).await;

    // No challenge is offered, and the connection is closed rather than left
    // waiting for a login it cannot verify.
    let mut offered = String::new();
    client.read_to_string(&mut offered).await.unwrap();
    assert_eq!(offered, "", "a predictable challenge must never be sent");
}

/// The control: entropy available means a challenge is offered.
#[tokio::test]
async fn a_backend_with_entropy_offers_a_challenge() {
    let (server, mut client) = pair();
    let config = Config {
        game_name: "title".to_owned(),
        game_id: 1,
    };
    let sessions = AtomicU32::new(1);
    let tokens = StoredNick("unused".to_owned());

    let routes = [(config, Arc::new(tokens))];
    let serve = serve_connection(&routes, &sessions, server);
    let read = async {
        let mut offered = vec![0u8; "\\lc\\1\\challenge\\".len()];
        client.read_exact(&mut offered).await.unwrap();
        // Close rather than waiting out the login deadline.
        client.shutdown().await.unwrap();
        offered
    };
    let (_, offered) = tokio::join!(serve, read);
    assert_eq!(String::from_utf8(offered).unwrap(), "\\lc\\1\\challenge\\");
}

#[tokio::test]
async fn ticket_mark_delivered_only_runs_after_login_reply_is_written() {
    #[derive(Clone)]
    struct CustomAccount(String);
    impl Record for CustomAccount {
        fn partner_challenge(&self) -> &str {
            "challenge"
        }
        fn user_id(&self) -> u32 {
            1
        }
        fn profile_id(&self) -> u32 {
            7
        }
        fn nick(&self) -> &str {
            &self.0
        }
    }
    struct DeliveryTicket(Arc<std::sync::atomic::AtomicBool>);
    impl Ticket for DeliveryTicket {
        type Active = Self;
        fn value(&self) -> &str {
            "00112233445566778899aabb"
        }
        fn deliver(self) -> Self::Active {
            self.0.store(true, Ordering::SeqCst);
            self
        }
    }
    impl ActiveTicket for DeliveryTicket {}
    struct DeliveryBackend {
        nick: String,
        delivered: Arc<std::sync::atomic::AtomicBool>,
        events: Arc<std::sync::Mutex<Vec<String>>>,
    }
    impl observe::Observer for DeliveryBackend {
        fn peer_event(&self, _service: &str, _peer: SocketAddr, message: &str) {
            self.events.lock().unwrap().push(message.to_owned());
        }
    }
    impl Backend for DeliveryBackend {
        type Record = CustomAccount;
        type Ticket<'a> = DeliveryTicket;
        fn resolve(&self, _: &str, _: i64) -> Option<Self::Record> {
            Some(CustomAccount(self.nick.clone()))
        }
        fn issue_login_ticket_for_peer(
            &self,
            _: Self::Record,
            _: std::net::IpAddr,
        ) -> Result<Self::Ticket<'_>, String> {
            Ok(DeliveryTicket(self.delivered.clone()))
        }
        fn account_for_profile(&self, _: u32) -> Option<Profile> {
            None
        }
        fn fill_random(&self, bytes: &mut [u8]) -> Result<(), String> {
            bytes.fill(7);
            Ok(())
        }
    }

    // Valid 20-byte nick -> \lc\2 written -> mark_delivered called.
    let delivered_ok = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let events_ok = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (server, mut client) = pair();
    let backend = Arc::new(DeliveryBackend {
        nick: "GoodNick".into(),
        delivered: delivered_ok.clone(),
        events: events_ok.clone(),
    });
    let routes = [(
        Config {
            game_name: "title".into(),
            game_id: 1,
        },
        backend,
    )];
    let sessions = AtomicU32::new(1);
    let response = gp::expected_client_response(
        "challenge",
        "token",
        &"07".repeat(SERVER_CHALLENGE_BYTES),
        "client",
    );
    let login = format!(
        "\\login\\\\challenge\\client\\authtoken\\token\\response\\{response}\\gamename\\title\\final\\"
    );
    tokio::join!(serve_connection(&routes, &sessions, server), async {
        let _ = client_message(&mut client).await;
        client.write_all(login.as_bytes()).await.unwrap();
        let reply = client_message(&mut client).await;
        assert!(reply.contains("\\lt\\00112233445566778899aabb"));
        client.write_all(b"\\logout\\\\final\\").await.unwrap();
    });
    assert!(delivered_ok.load(Ordering::SeqCst));

    // Overlong 21-byte nick -> gp::login_response fails -> fatal GP error sent,
    // redacted peer_event logged, mark_delivered NOT called.
    let delivered_bad = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let events_bad = Arc::new(std::sync::Mutex::new(Vec::new()));
    let bad_nick = "SECRET_OVERLONG_NICK!".to_owned();
    assert_eq!(bad_nick.len(), gp::MAX_UNIQUE_NICK_BYTES + 1);
    let (server, mut client) = pair();
    let backend = Arc::new(DeliveryBackend {
        nick: bad_nick.clone(),
        delivered: delivered_bad.clone(),
        events: events_bad.clone(),
    });
    let routes = [(
        Config {
            game_name: "title".into(),
            game_id: 1,
        },
        backend,
    )];
    let mut eof = Vec::new();
    tokio::join!(serve_connection(&routes, &sessions, server), async {
        let _ = client_message(&mut client).await;
        client.write_all(login.as_bytes()).await.unwrap();
        let _ = client.read_to_end(&mut eof).await;
    });
    assert!(!delivered_bad.load(Ordering::SeqCst));
    assert_eq!(
        std::str::from_utf8(&eof).unwrap(),
        gp::error_message(error_code::BAD_PROFILE, "Profile unavailable")
    );
    {
        let bad_events = events_bad.lock().unwrap();
        assert!(
            bad_events
                .iter()
                .any(|event| event.contains("stored nickname this protocol cannot carry")),
            "expected redacted invalid-nick peer_event, got {bad_events:?}"
        );
        assert!(
            !bad_events.iter().any(|event| event.contains(&bad_nick)),
            "peer_event must not log raw invalid nickname: {bad_events:?}"
        );
    }

    // Rejected login (wrong response) -> fatal GP error sent AND logged via peer_event.
    let events_rejected = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (server, mut client) = pair();
    let backend = Arc::new(DeliveryBackend {
        nick: "GoodNick".into(),
        delivered: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        events: events_rejected.clone(),
    });
    let routes = [(
        Config {
            game_name: "title".into(),
            game_id: 1,
        },
        backend,
    )];
    let bad_login = "\\login\\\\challenge\\client\\authtoken\\token\\response\\00000000000000000000000000000000\\gamename\\title\\final\\";
    let mut rejected_eof = Vec::new();
    tokio::join!(serve_connection(&routes, &sessions, server), async {
        let _ = client_message(&mut client).await;
        client.write_all(bad_login.as_bytes()).await.unwrap();
        let _ = client.read_to_end(&mut rejected_eof).await;
    });
    assert!(
        std::str::from_utf8(&rejected_eof)
            .unwrap()
            .contains(&format!("\\err\\{}", error_code::BAD_PASSWORD))
    );
    let rejected_events = events_rejected.lock().unwrap();
    assert!(
        rejected_events
            .iter()
            .any(|event| event.starts_with("login rejected: sent ")),
        "expected login rejected peer_event, got {rejected_events:?}"
    );
}

#[test]
fn next_session_key_wraps_within_positive_i32_range() {
    let counter = AtomicU32::new(i32::MAX as u32);
    assert_eq!(next_session_key(&counter), i32::MAX as u32);
    assert_eq!(next_session_key(&counter), 1);
    assert_eq!(next_session_key(&counter), 2);

    let zero = AtomicU32::new(0);
    assert_eq!(next_session_key(&zero), 1);
}

#[tokio::test]
async fn multi_title_listener_preserves_specific_rejection_for_matched_title() {
    let routes = [
        (
            Config {
                game_name: "alpha".into(),
                game_id: 1,
            },
            Arc::new(StoredNick("AlphaNick".into())),
        ),
        (
            Config {
                game_name: "beta".into(),
                game_id: 2,
            },
            Arc::new(StoredNick("BetaNick".into())),
        ),
    ];
    let sessions = AtomicU32::new(1);

    // Unambiguously matched `\gamename\beta` with unrecognised token -> TIMEOUT (267),
    // not masked as generic BAD_PROFILE (265).
    let (server, mut client) = pair();
    let mut reply = Vec::new();
    tokio::join!(serve_connection(&routes, &sessions, server), async {
        let _ = client_message(&mut client).await;
        client
            .write_all(
                b"\\login\\\\challenge\\c\\authtoken\\missing\\response\\00\\gamename\\beta\\final\\",
            )
            .await
            .unwrap();
        let _ = client.read_to_end(&mut reply).await;
    });
    assert!(
        std::str::from_utf8(&reply)
            .unwrap()
            .contains(&format!("\\err\\{}", error_code::TIMEOUT)),
        "expected TIMEOUT (267), got {:?}",
        std::str::from_utf8(&reply)
    );

    // Unknown `\gamename\gamma` still returns BAD_PROFILE (265).
    let (server, mut client) = pair();
    let mut unknown_reply = Vec::new();
    tokio::join!(serve_connection(&routes, &sessions, server), async {
        let _ = client_message(&mut client).await;
        client
            .write_all(
                b"\\login\\\\challenge\\c\\authtoken\\missing\\response\\00\\gamename\\gamma\\final\\",
            )
            .await
            .unwrap();
        let _ = client.read_to_end(&mut unknown_reply).await;
    });
    assert!(
        std::str::from_utf8(&unknown_reply)
            .unwrap()
            .contains(&format!("\\err\\{}", error_code::BAD_PROFILE))
    );
}

#[derive(Default)]
struct LifecycleState {
    activities: AtomicU32,
    ended: std::sync::Mutex<Option<SessionEndReason>>,
    events: std::sync::Mutex<Vec<String>>,
    superseded: crate::listener::StopSignal,
}

struct LifecycleTicket(Arc<LifecycleState>);
struct ActiveLifecycleTicket(Option<Arc<LifecycleState>>);

impl Ticket for LifecycleTicket {
    type Active = ActiveLifecycleTicket;
    fn value(&self) -> &str {
        "00112233445566778899aabb"
    }
    fn deliver(self) -> Self::Active {
        ActiveLifecycleTicket(Some(self.0))
    }
}

impl ActiveTicket for ActiveLifecycleTicket {
    fn superseded(&self) -> Option<crate::listener::StopSignal> {
        self.0.as_ref().map(|state| state.superseded.clone())
    }
    fn record_activity(&self) {
        if let Some(state) = &self.0 {
            state.activities.fetch_add(1, Ordering::SeqCst);
        }
    }
    fn finish(mut self, reason: SessionEndReason) {
        if let Some(state) = self.0.take() {
            *state.ended.lock().unwrap() = Some(reason);
        }
    }
}

impl Drop for ActiveLifecycleTicket {
    fn drop(&mut self) {
        if let Some(state) = self.0.take() {
            *state.ended.lock().unwrap() = Some(SessionEndReason::Revoked);
        }
    }
}

struct LifecycleBackend {
    state: Arc<LifecycleState>,
    issue_error: Option<String>,
}
impl observe::Observer for LifecycleBackend {
    fn peer_event(&self, _service: &str, _peer: SocketAddr, message: &str) {
        self.state.events.lock().unwrap().push(message.to_owned());
    }
}
impl Backend for LifecycleBackend {
    type Record = StoredAccount;
    type Ticket<'a> = LifecycleTicket;
    fn resolve(&self, _: &str, _: i64) -> Option<Self::Record> {
        Some(StoredAccount)
    }
    fn issue_login_ticket_for_peer(
        &self,
        _: Self::Record,
        _: std::net::IpAddr,
    ) -> Result<Self::Ticket<'_>, String> {
        if let Some(err) = &self.issue_error {
            return Err(err.clone());
        }
        Ok(LifecycleTicket(self.state.clone()))
    }
    fn account_for_profile(&self, _: u32) -> Option<Profile> {
        None
    }
    fn fill_random(&self, bytes: &mut [u8]) -> Result<(), String> {
        bytes.fill(7);
        Ok(())
    }
}

fn valid_stored_login() -> String {
    let response = gp::expected_client_response(
        "challenge",
        "token",
        &"07".repeat(SERVER_CHALLENGE_BYTES),
        "client",
    );
    format!(
        "\\login\\\\challenge\\client\\authtoken\\token\\response\\{response}\\gamename\\title\\final\\"
    )
}

struct LifecycleHarness {
    client: tokio::net::TcpStream,
    state: Arc<LifecycleState>,
    task: tokio::task::JoinHandle<()>,
}

impl LifecycleHarness {
    fn spawn(timing: Option<SessionTiming>, limiter: Option<crate::net::IpLimiter>) -> Self {
        let (server, client) = pair();
        let state = Arc::new(LifecycleState::default());
        let backend = Arc::new(LifecycleBackend {
            state: state.clone(),
            issue_error: None,
        });
        let mut session = Session::new(
            server,
            vec![Route {
                config: Config {
                    game_name: "title".into(),
                    game_id: 1,
                },
                backend,
                scope: None,
            }],
        );
        if let Some(timing) = timing {
            session = session.with_timing(timing);
        }
        if let Some(limiter) = limiter {
            session = session.with_ip_limiter(limiter);
        }
        let task = tokio::spawn(async move {
            session.run().await.unwrap();
            session.close().await.unwrap();
        });
        Self {
            client,
            state,
            task,
        }
    }

    async fn login(&mut self) -> String {
        let _ = client_message(&mut self.client).await;
        self.client
            .write_all(valid_stored_login().as_bytes())
            .await
            .unwrap();
        client_message(&mut self.client).await
    }
}

#[test]
fn default_gp_timing_constants_match_two_phase_passive_policy() {
    assert_eq!(LOGIN_TIMEOUT, Duration::from_secs(60));
    assert_eq!(SESSION_TIMEOUT, Duration::from_secs(360));
    assert_eq!(
        SessionTiming::default(),
        SessionTiming {
            login_timeout: Duration::from_secs(60),
            session_timeout: Duration::from_secs(360),
        }
    );
}

#[tokio::test]
async fn passive_session_never_probes_echoes_client_ka_and_resets_idle_on_any_valid_message() {
    let mut fx = LifecycleHarness::spawn(
        Some(SessionTiming {
            login_timeout: Duration::from_secs(2),
            session_timeout: Duration::from_millis(120),
        }),
        None,
    );
    assert!(fx.login().await.starts_with("\\lc\\2\\"));

    // No server-initiated keepalive probe during silence inside the idle window.
    assert!(
        tokio::time::timeout(Duration::from_millis(75), fx.client.read(&mut [0u8; 32]))
            .await
            .is_err(),
        "server must never initiate keepalive probes"
    );

    // Non-keepalive valid GP message resets the idle timer past the original 120 ms deadline.
    fx.client
        .write_all(b"\\status\\1\\statstring\\Online\\final\\")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(75)).await;

    // Client-initiated \ka\\final\ also resets the idle timer and is always echoed back.
    fx.client
        .write_all(gp::keepalive_message().as_bytes())
        .await
        .unwrap();
    let echoed = tokio::time::timeout(Duration::from_millis(500), client_message(&mut fx.client))
        .await
        .expect("client-initiated keepalive must be echoed");
    assert_eq!(echoed, gp::keepalive_message());

    // Another valid message (e.g. \bm\) keeps the session alive again.
    tokio::time::sleep(Duration::from_millis(75)).await;
    fx.client
        .write_all(b"\\bm\\1\\t\\2\\msg\\hi\\final\\")
        .await
        .unwrap();

    // Immediate second client \ka\\final\ is also echoed back (no probe-reply suppression).
    fx.client
        .write_all(gp::keepalive_message().as_bytes())
        .await
        .unwrap();
    let echoed2 = tokio::time::timeout(Duration::from_millis(500), client_message(&mut fx.client))
        .await
        .expect("subsequent client keepalive must also be echoed");
    assert_eq!(echoed2, gp::keepalive_message());

    fx.client.write_all(b"\\logout\\\\final\\").await.unwrap();
    fx.task.await.unwrap();
    assert_eq!(
        *fx.state.ended.lock().unwrap(),
        Some(SessionEndReason::Logout)
    );
    assert_eq!(fx.state.activities.load(Ordering::SeqCst), 5);
}

#[tokio::test]
async fn idle_session_times_out_silently_without_probes() {
    let mut fx = LifecycleHarness::spawn(
        Some(SessionTiming {
            login_timeout: Duration::from_secs(2),
            session_timeout: Duration::from_millis(100),
        }),
        None,
    );
    let _ = fx.login().await;

    let mut client = fx.client;
    let reader = tokio::spawn(async move {
        let mut remaining = String::new();
        let _ = client.read_to_string(&mut remaining).await;
        remaining
    });

    tokio::time::timeout(Duration::from_secs(2), fx.task)
        .await
        .expect("idle session must close without server probes")
        .unwrap();
    assert!(reader.await.unwrap().is_empty());
    assert_eq!(
        *fx.state.ended.lock().unwrap(),
        Some(SessionEndReason::IdleTimeout)
    );
    assert_eq!(fx.state.activities.load(Ordering::SeqCst), 0);
    assert!(
        fx.state
            .events
            .lock()
            .unwrap()
            .iter()
            .any(|event| event == "presence session timed out")
    );
}

#[tokio::test]
async fn malformed_framing_closes_immediately_with_protocol_error() {
    let mut fx = LifecycleHarness::spawn(
        Some(SessionTiming {
            login_timeout: Duration::from_secs(2),
            session_timeout: Duration::from_secs(5),
        }),
        None,
    );
    let _ = fx.login().await;

    let _ = fx.client.write_all(b"not_a_gp_command\\final\\").await;
    let mut tail = String::new();
    tokio::time::timeout(Duration::from_secs(2), fx.client.read_to_string(&mut tail))
        .await
        .expect("malformed framing must close immediately")
        .unwrap();
    assert!(tail.is_empty());
    fx.task.await.unwrap();
    assert_eq!(
        *fx.state.ended.lock().unwrap(),
        Some(SessionEndReason::ProtocolError)
    );
    assert_eq!(fx.state.activities.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn read_message_does_not_split_on_final_in_value_position_across_chunks() {
    let (mut server, mut client) = pair();
    let frame = "\\status\\1\\statstring\\final\\locstring\\final\\final\\";
    let next = "\\logout\\\\final\\";
    let mut buffered = Vec::new();

    let (first, ()) = tokio::join!(read_message(&mut server, &mut buffered), async {
        for byte in frame.as_bytes().iter().chain(next.as_bytes()) {
            client.write_all(&[*byte]).await.unwrap();
            tokio::task::yield_now().await;
        }
    });
    assert_eq!(first.as_deref(), Some(frame));
    assert_eq!(
        read_message(&mut server, &mut buffered).await.as_deref(),
        Some(next)
    );
}

#[tokio::test]
async fn phase1_absolute_login_timeout_closes_unfinished_login() {
    let mut fx = LifecycleHarness::spawn(
        Some(SessionTiming {
            login_timeout: Duration::from_millis(90),
            session_timeout: Duration::from_secs(5),
        }),
        None,
    );
    assert!(
        client_message(&mut fx.client)
            .await
            .starts_with("\\lc\\1\\")
    );
    fx.client
        .write_all(gp::keepalive_message().as_bytes())
        .await
        .unwrap();
    assert_eq!(
        client_message(&mut fx.client).await,
        gp::keepalive_message()
    );

    let mut remaining = String::new();
    tokio::time::timeout(
        Duration::from_secs(2),
        fx.client.read_to_string(&mut remaining),
    )
    .await
    .expect("unfinished login must close at login_timeout")
    .unwrap();
    fx.task.await.unwrap();
    assert!(remaining.is_empty());
    assert_eq!(*fx.state.ended.lock().unwrap(), None);
}

#[tokio::test]
async fn ip_limiter_closes_over_limit_gp_session_with_rate_limited_reason() {
    let calls = Arc::new(AtomicU32::new(0));
    let mut fx = LifecycleHarness::spawn(
        None,
        Some(Arc::new(move |_ip: IpAddr| {
            calls.fetch_add(1, Ordering::SeqCst) < 2
        })),
    );
    assert!(fx.login().await.starts_with("\\lc\\2\\"));

    fx.client
        .write_all(gp::keepalive_message().as_bytes())
        .await
        .unwrap();
    assert_eq!(
        client_message(&mut fx.client).await,
        gp::keepalive_message()
    );

    fx.client
        .write_all(gp::keepalive_message().as_bytes())
        .await
        .unwrap();
    let mut tail = String::new();
    tokio::time::timeout(Duration::from_secs(2), fx.client.read_to_string(&mut tail))
        .await
        .expect("rate-limited GP session must close")
        .unwrap();
    fx.task.await.unwrap();
    assert!(tail.is_empty());
    assert_eq!(
        *fx.state.ended.lock().unwrap(),
        Some(SessionEndReason::RateLimited)
    );
    assert!(
        fx.state
            .events
            .lock()
            .unwrap()
            .iter()
            .any(|event| event == "presence session rate limited")
    );
}

#[tokio::test]
async fn superseded_session_sends_fatal_error_and_closes_immediately() {
    let mut fx = LifecycleHarness::spawn(None, None);
    let _ = fx.login().await;

    fx.state.superseded.stop();
    let mut closing = String::new();
    tokio::time::timeout(
        Duration::from_secs(2),
        fx.client.read_to_string(&mut closing),
    )
    .await
    .expect("superseded session must close immediately")
    .unwrap();
    fx.task.await.unwrap();
    assert_eq!(
        closing,
        gp::error_message(error_code::GENERAL, "Session replaced by newer login")
    );
    assert_eq!(
        *fx.state.ended.lock().unwrap(),
        Some(SessionEndReason::Superseded)
    );
    assert!(
        fx.state
            .events
            .lock()
            .unwrap()
            .iter()
            .any(|event| event == "presence session superseded")
    );
}

#[tokio::test]
async fn oversized_post_login_frame_closes_with_protocol_error() {
    let mut fx = LifecycleHarness::spawn(None, None);
    let _ = fx.login().await;

    // Frame slightly over MAX_MESSAGE_BYTES (16 KiB) with valid terminator must be rejected.
    let mut oversized = vec![b'a'; gp::MAX_MESSAGE_BYTES];
    oversized.extend_from_slice(b"\\final\\");
    let _ = fx.client.write_all(&oversized).await;
    let mut tail = String::new();
    tokio::time::timeout(Duration::from_secs(2), fx.client.read_to_string(&mut tail))
        .await
        .expect("oversized post-login GP frame must close connection")
        .unwrap();
    fx.task.await.unwrap();
    assert_eq!(
        *fx.state.ended.lock().unwrap(),
        Some(SessionEndReason::ProtocolError)
    );
}

#[tokio::test]
async fn ticket_issuance_failure_sends_timeout_error_and_closes() {
    let (server, mut client) = pair();
    let state = Arc::new(LifecycleState::default());
    let backend = Arc::new(LifecycleBackend {
        state: state.clone(),
        issue_error: Some("authority closed".to_owned()),
    });
    let routes = [(
        Config {
            game_name: "title".into(),
            game_id: 1,
        },
        backend,
    )];
    let sessions = AtomicU32::new(1);
    let login = valid_stored_login();
    let mut reply = String::new();
    tokio::join!(serve_connection(&routes, &sessions, server), async {
        let _ = client_message(&mut client).await;
        client.write_all(login.as_bytes()).await.unwrap();
        client.read_to_string(&mut reply).await.unwrap();
    });
    assert_eq!(
        reply,
        gp::error_message(error_code::TIMEOUT, "Login ticket unavailable")
    );
    assert!(
        state
            .events
            .lock()
            .unwrap()
            .iter()
            .any(|event| event == "login ticket unavailable; closing")
    );
}

#[tokio::test]
async fn scope_revocation_revokes_delivered_ticket_without_detaching_or_sliding_auth_token() {
    use crate::session::{
        Account, DeliveredTicket, DetachedPolicy, LoginTicket, ProfileAccount, Random,
        TokenAuthority, TokenError, TokenRecord,
    };

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct TestUser(u32);
    impl Account for TestUser {
        fn profile_id(&self) -> u32 {
            self.0
        }
    }
    impl ProfileAccount for TestUser {
        fn user_id(&self) -> u32 {
            1
        }
        fn nick(&self) -> &str {
            "TestPlayer"
        }
    }

    struct SeqRandom(std::sync::atomic::AtomicU64);
    impl Random for SeqRandom {
        fn fill(&self, bytes: &mut [u8]) {
            let n = self.0.fetch_add(1, Ordering::Relaxed).to_be_bytes();
            for (idx, byte) in bytes.iter_mut().enumerate() {
                *byte = n[idx % n.len()];
            }
        }
    }

    struct DetachedTicket<'a> {
        inner: LoginTicket<'a, TestUser, SeqRandom>,
        policy: DetachedPolicy,
    }
    struct ActiveDetachedTicket<'a> {
        inner: Option<DeliveredTicket<'a, TestUser, SeqRandom>>,
        policy: DetachedPolicy,
    }
    impl<'a> Ticket for DetachedTicket<'a> {
        type Active = ActiveDetachedTicket<'a>;
        fn value(&self) -> &str {
            self.inner.value()
        }
        fn deliver(self) -> Self::Active {
            ActiveDetachedTicket {
                inner: Some(self.inner.deliver().0),
                policy: self.policy,
            }
        }
    }
    impl ActiveTicket for ActiveDetachedTicket<'_> {
        fn superseded(&self) -> Option<crate::listener::StopSignal> {
            self.inner.as_ref().map(DeliveredTicket::superseded)
        }
        fn record_activity(&self) {
            if let Some(inner) = &self.inner {
                inner.record_gp_activity();
            }
        }
        fn finish(mut self, reason: SessionEndReason) {
            if let Some(inner) = self.inner.take() {
                let _ = inner.finish_with_policy(reason, Some(self.policy));
            }
        }
    }
    // Dropping ActiveDetachedTicket without finish drops `DeliveredTicket`, which
    // automatically fails closed as SessionEndReason::Revoked without detaching!

    struct UnscopedAuthBackend {
        auth: TokenAuthority<TestUser, SeqRandom>,
        policy: DetachedPolicy,
    }
    impl observe::Observer for UnscopedAuthBackend {}
    impl Backend for UnscopedAuthBackend {
        type Record = TokenRecord<TestUser>;
        type Ticket<'a> = DetachedTicket<'a>;

        fn resolve(&self, token: &str, game_id: i64) -> Option<Self::Record> {
            self.auth.resolve(token, game_id).ok()
        }
        fn issue_login_ticket_for_peer(
            &self,
            record: Self::Record,
            peer: IpAddr,
        ) -> Result<Self::Ticket<'_>, String> {
            let inner = self
                .auth
                .issue_login_ticket_for_peer(record, peer)
                .map_err(|e| format!("{e:?}"))?;
            Ok(DetachedTicket {
                inner,
                policy: self.policy,
            })
        }
        fn issue_login_ticket_for_preauth(
            &self,
            record: Self::Record,
            peer: IpAddr,
            auth_token: &str,
        ) -> Result<Self::Ticket<'_>, String> {
            let inner = self
                .auth
                .issue_login_ticket_for_preauth(record, peer, auth_token)
                .map_err(|e| format!("{e:?}"))?;
            Ok(DetachedTicket {
                inner,
                policy: self.policy,
            })
        }
        fn account_for_profile(&self, _: u32) -> Option<Profile> {
            None
        }
        fn fill_random(&self, bytes: &mut [u8]) -> Result<(), String> {
            bytes.fill(7);
            Ok(())
        }
    }

    let policy = DetachedPolicy::sliding(Duration::from_secs(60)).unwrap();
    let backend = Arc::new(UnscopedAuthBackend {
        // Deliberately UNSCOPED TokenAuthority with short auth_token TTL so we
        // verify scope revocation relies on Ticket RAII rather than authority closure.
        auth: TokenAuthority::new(
            SeqRandom(std::sync::atomic::AtomicU64::new(1)),
            Duration::from_millis(150),
        ),
        policy,
    });

    // 1. Scope revocation during an active session must immediately revoke the ticket
    //    (NOT detach), record Revoked in profile_history, and NOT slide auth_token TTL.
    let issued = backend.auth.issue(TestUser(7), 1, 2).unwrap();
    let owner = crate::lifecycle::ScopeOwner::new();
    let (server, mut client) = pair();
    let mut session = Session::new(
        server,
        vec![Route {
            config: Config {
                game_name: "title".into(),
                game_id: 1,
            },
            backend: backend.clone(),
            scope: Some(owner.handle()),
        }],
    );
    let task = tokio::spawn(async move {
        let result = session.run().await;
        session.close().await.unwrap();
        result
    });

    let _challenge = client_message(&mut client).await;
    let proof = gp::expected_client_response(
        &issued.partner_challenge,
        &issued.auth_token,
        &"07".repeat(SERVER_CHALLENGE_BYTES),
        "client",
    );
    client
        .write_all(
            format!(
                "\\login\\\\challenge\\client\\authtoken\\{}\\response\\{proof}\\gamename\\title\\final\\",
                issued.auth_token
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let reply = client_message(&mut client).await;
    let fields: Vec<_> = reply.split('\\').collect();
    let ticket_val = fields.windows(2).find(|pair| pair[0] == "lt").unwrap()[1].to_owned();
    assert!(backend.auth.resolve_login_ticket(&ticket_val, 1).is_ok());

    // Wait over half the auth_token TTL before revoking the route scope.
    tokio::time::sleep(Duration::from_millis(90)).await;
    owner.close().await;
    assert_eq!(task.await.unwrap(), Err(crate::lifecycle::Revoked));

    // Ticket is revoked immediately (NOT detached), and profile_history records Revoked.
    assert_eq!(
        backend.auth.resolve_login_ticket(&ticket_val, 1),
        Err(TokenError::Unknown)
    );
    assert_eq!(backend.auth.live_tickets(), 0);
    assert_eq!(
        backend.auth.profile_history(1, 7).unwrap().last_end_reason,
        Some(SessionEndReason::Revoked)
    );

    // Waiting past the original 150ms TTL (90ms + 90ms = 180ms) must expire auth_token,
    // proving revocation did NOT slide its TTL forward at t=90ms.
    tokio::time::sleep(Duration::from_millis(90)).await;
    assert_eq!(
        backend.auth.resolve(&issued.auth_token, 1),
        Err(TokenError::Expired)
    );

    // 2. Control: normal \logout\ on the same backend DOES detach the ticket.
    let issued2 = backend.auth.issue(TestUser(8), 1, 2).unwrap();
    let owner2 = crate::lifecycle::ScopeOwner::new();
    let (server2, mut client2) = pair();
    let mut session2 = Session::new(
        server2,
        vec![Route {
            config: Config {
                game_name: "title".into(),
                game_id: 1,
            },
            backend: backend.clone(),
            scope: Some(owner2.handle()),
        }],
    );
    let task2 = tokio::spawn(async move {
        let result = session2.run().await;
        session2.close().await.unwrap();
        result
    });
    let _ = client_message(&mut client2).await;
    let proof2 = gp::expected_client_response(
        &issued2.partner_challenge,
        &issued2.auth_token,
        &"07".repeat(SERVER_CHALLENGE_BYTES),
        "client",
    );
    client2
        .write_all(
            format!(
                "\\login\\\\challenge\\client\\authtoken\\{}\\response\\{proof2}\\gamename\\title\\final\\",
                issued2.auth_token
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let reply2 = client_message(&mut client2).await;
    let fields2: Vec<_> = reply2.split('\\').collect();
    let ticket2_val = fields2.windows(2).find(|pair| pair[0] == "lt").unwrap()[1].to_owned();
    client2.write_all(b"\\logout\\\\final\\").await.unwrap();
    assert_eq!(task2.await.unwrap(), Ok(()));
    assert!(backend.auth.resolve_login_ticket(&ticket2_val, 1).is_ok());
    assert_eq!(
        backend.auth.profile_history(1, 8).unwrap().last_end_reason,
        Some(SessionEndReason::Logout)
    );
    owner2.close().await;
}

#[tokio::test]
async fn post_login_updatepro_status_and_updateui_are_accepted_and_validate_sesskey() {
    let (server, mut client) = pair();
    let backend = Arc::new(ScopedBackend {
        tickets: Arc::new(AtomicU32::new(0)),
        lookup: Arc::new(tokio::sync::Notify::new()),
    });
    let mut session = Session::new(
        server,
        vec![Route {
            config: Config {
                game_name: "title".into(),
                game_id: 1,
            },
            backend,
            scope: None,
        }],
    );
    let task = tokio::spawn(async move {
        let result = session.run().await;
        session.close().await.unwrap();
        result
    });

    let _challenge = client_message(&mut client).await;
    let response = gp::expected_client_response(
        "challenge",
        "token",
        &"07".repeat(SERVER_CHALLENGE_BYTES),
        "client",
    );
    client
        .write_all(
            format!(
                "\\login\\\\challenge\\client\\authtoken\\token\\response\\{response}\\gamename\\title\\final\\"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let login = client_message(&mut client).await;
    let fields: Vec<_> = login.split('\\').collect();
    let key: u32 = fields.windows(2).find(|pair| pair[0] == "sesskey").unwrap()[1]
        .parse()
        .unwrap();
    let wrong_key = key.wrapping_add(1).max(1);

    // Valid fire-and-forget updates (including `\status\` without `sesskey`) produce
    // no reply and keep the session alive.
    client
        .write_all(
            format!(
                "\\updatepro\\\\sesskey\\{key}\\publicmask\\0\\partnerid\\33\\final\\\
                 \\status\\2\\sesskey\\{key}\\statstring\\Playing\\locstring\\fxtrt\\final\\\
                 \\status\\1\\statstring\\Online\\final\\\
                 \\updateui\\\\sesskey\\{key}\\nick\\Tester\\final\\\
                 \\ka\\\\final\\"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    assert_eq!(client_message(&mut client).await, "\\ka\\\\final\\");

    // Wrong session key on updatepro, status, and updateui gets non-fatal GP_BAD_SESSKEY (3)
    // without closing the session.
    for frame in [
        format!("\\updatepro\\\\sesskey\\{wrong_key}\\publicmask\\0\\final\\"),
        format!("\\status\\2\\sesskey\\{wrong_key}\\statstring\\Playing\\final\\"),
        format!("\\updateui\\\\sesskey\\{wrong_key}\\nick\\Tester\\final\\"),
    ] {
        client.write_all(frame.as_bytes()).await.unwrap();
        let err = client_message(&mut client).await;
        assert!(err.starts_with("\\error\\\\err\\3\\errmsg\\"), "{err}");
        assert!(!err.contains("\\fatal\\"), "{err}");
    }

    // Malformed command closes the session cleanly with ProtocolError.
    client
        .write_all(b"\\updatepro\\\\publicmask\\0\\final\\")
        .await
        .unwrap();
    assert_eq!(task.await.unwrap(), Ok(()));
    assert_eq!(client.read(&mut [0u8; 1]).await.unwrap(), 0);

    // Malformed `\status\` and `\updateui\` likewise close their sessions cleanly.
    for bad_frame in [
        b"\\status\\notanint\\final\\".as_slice(),
        b"\\updateui\\\\nick\\Tester\\final\\".as_slice(),
    ] {
        let (server, mut client) = pair();
        let backend = Arc::new(ScopedBackend {
            tickets: Arc::new(AtomicU32::new(0)),
            lookup: Arc::new(tokio::sync::Notify::new()),
        });
        let mut session = Session::new(
            server,
            vec![Route {
                config: Config {
                    game_name: "title".into(),
                    game_id: 1,
                },
                backend,
                scope: None,
            }],
        );
        let task = tokio::spawn(async move {
            let result = session.run().await;
            session.close().await.unwrap();
            result
        });
        let _challenge = client_message(&mut client).await;
        let response = gp::expected_client_response(
            "challenge",
            "token",
            &"07".repeat(SERVER_CHALLENGE_BYTES),
            "client",
        );
        client
            .write_all(
                format!(
                    "\\login\\\\challenge\\client\\authtoken\\token\\response\\{response}\\gamename\\title\\final\\"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let _login = client_message(&mut client).await;
        client.write_all(bad_frame).await.unwrap();
        assert_eq!(task.await.unwrap(), Ok(()));
        assert_eq!(client.read(&mut [0u8; 1]).await.unwrap(), 0);
    }
}
