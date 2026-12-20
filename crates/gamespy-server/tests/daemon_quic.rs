//! Synthetic peers only. Public HTTP and AuthService share one plain-HTTP listener.
mod common;
use common::*;
use gamespy_frontend_proto::*;
use gamespy_server::rpc::Peer;
use std::{
    net::SocketAddr,
    process::{Child, Command, Stdio},
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

static GAME_PORTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Daemon {
    child: Child,
    ready: serde_json::Value,
}
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl Daemon {
    async fn start(certs: &Certificates) -> Self {
        let ready = certs.dir.path().join("ready.json");
        match std::fs::remove_file(&ready) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => panic!("remove stale ready file: {error}"),
        }
        let config = certs.dir.path().join("server.toml");
        let log_path = certs.dir.path().join("daemon.log");
        let log = std::fs::File::create(&log_path).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_gamespy-server"))
            .arg("--config")
            .arg(&config)
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log))
            .spawn()
            .unwrap();
        let mut daemon = Self {
            child,
            ready: serde_json::Value::Null,
        };
        tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                if let Some(status) = daemon.child.try_wait().unwrap() {
                    panic!(
                        "daemon exited {status}: {}",
                        std::fs::read_to_string(&log_path).unwrap()
                    );
                }
                if let Ok(bytes) = std::fs::read(&ready)
                    && let Ok(value) = serde_json::from_slice(&bytes)
                {
                    daemon.ready = value;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        daemon
    }
    fn address(&self, service: &str) -> SocketAddr {
        self.ready[service].as_str().unwrap().parse().unwrap()
    }
    async fn peer(&self, certs: &Certificates) -> (quinn::Endpoint, Peer) {
        let endpoint = certs.client(true, ALPN);
        let address = self.ready["frontend_service"]["address"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let connection = endpoint
            .connect(address, "localhost")
            .unwrap()
            .await
            .unwrap();
        (endpoint, Peer::new(connection, Duration::from_secs(5)))
    }
}
fn configure(certs: &Certificates) {
    std::fs::write(certs.dir.path().join("authority.pem"), test_authority_pem()).unwrap();
    std::fs::write(
        certs.dir.path().join("registry.json"),
        b"old registry must never be read or rewritten",
    )
    .unwrap();
    std::fs::write(
        certs.dir.path().join("server.toml"),
        r#"
authority_pem = "authority.pem"
bind = "127.0.0.1"
ready_file = "ready.json"
[http]
bind = "127.0.0.1:0"
[frontend_service]
bind = "127.0.0.1:0"
[frontend_service.tls]
certificate_chain_pem = "cert.pem"
private_key_pem = "key.pem"
"#,
    )
    .unwrap();
}
async fn http(address: SocketAddr, body: &[u8]) -> Vec<u8> {
    tokio::time::timeout(Duration::from_secs(15), async {
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        stream.write_all(body).await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        response
    })
    .await
    .unwrap()
}
async fn auth_login(address: SocketAddr) -> String {
    let body = r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><LoginPs3Cert xmlns="http://gamespy.net/AuthService/"><version>1</version><gameid>1</gameid><partnercode>0</partnercode><namespaceid>0</namespaceid><npticket><Value>c3ludGhldGlj</Value></npticket></LoginPs3Cert></s:Body></s:Envelope>"#;
    let request = format!(
        "POST /AuthService/AuthService.asmx HTTP/1.1\r\nHost: alpha.invalid\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    String::from_utf8(http(address, request.as_bytes()).await).unwrap()
}
async fn gp_message(stream: &mut tokio::net::TcpStream, stage: &str) -> String {
    tokio::time::timeout(Duration::from_secs(3), async {
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\\final\\") {
            bytes.push(
                stream
                    .read_u8()
                    .await
                    .unwrap_or_else(|e| panic!("GP {stage}: {e}; received {} bytes", bytes.len())),
            );
        }
        String::from_utf8(bytes).unwrap()
    })
    .await
    .unwrap()
}
async fn auth_tokens(address: SocketAddr) -> (String, String) {
    let login = auth_login(address).await;
    (
        gamespy_proto::http::find_element(&login, "authToken")
            .expect("AuthService token")
            .to_owned(),
        gamespy_proto::http::find_element(&login, "partnerChallenge")
            .expect("AuthService challenge")
            .to_owned(),
    )
}
async fn gp_login(
    address: SocketAddr,
    token: &str,
    challenge: &str,
    client_challenge: &str,
) -> (tokio::net::TcpStream, String, String) {
    let mut gp = tokio::net::TcpStream::connect(address).await.unwrap();
    let server_challenge = gp_message(&mut gp, "challenge").await;
    let proof = gamespy_proto::gp::expected_client_response(
        challenge,
        token,
        gp_field(&server_challenge, "challenge"),
        client_challenge,
    );
    gp.write_all(
        format!(
            "\\login\\\\challenge\\{client_challenge}\\authtoken\\{token}\\response\\{proof}\\gamename\\alpha\\final\\"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let logged_in = gp_message(&mut gp, "login").await;
    (gp, logged_in, proof)
}
async fn wait_eof(stream: &mut tokio::net::TcpStream) {
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), stream.read(&mut [0]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
}
async fn has_ticket(peer: &Peer, ticket: &str) -> bool {
    matches!(
        peer.call(TicketRequest {
            ticket: ticket.into(),
            peer: None,
        })
        .await
        .unwrap()
        .result,
        Some(ticket_response::Result::Account(_))
    )
}
fn gp_field<'a>(message: &'a str, key: &str) -> &'a str {
    let fields: Vec<_> = message.split('\\').collect();
    fields
        .windows(2)
        .find_map(|pair| (pair[0] == key).then_some(pair[1]))
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_public_dispatch_gp_cleanup_and_fresh_registration_after_restart() {
    let _ports = GAME_PORTS.lock().await;
    let certs = Certificates::new();
    configure(&certs);
    let daemon = Daemon::start(&certs).await;
    assert_eq!(daemon.ready["frontend_service"]["transport"], "udp/quic");
    assert_eq!(
        daemon.ready["frontend_service"]["authentication"],
        "noop-unimplemented"
    );
    assert!(daemon.ready.get("management").is_none());
    assert!(daemon.ready.get("auth").is_none());
    let request = b"GET /content HTTP/1.1\r\nHost: alpha.invalid\r\n\r\n";
    assert!(
        http(daemon.address("http"), request)
            .await
            .starts_with(b"HTTP/1.1 404")
    );
    let (_endpoint, peer) = daemon.peer(&certs).await;
    authenticate(&peer, "").await;
    register(&peer, registration("alpha", 1)).await;
    let responder = tokio::spawn(respond(peer.connection.clone()));
    // The synthetic handler echoes bytes, allowing exact verification of the opaque bridge.
    assert_eq!(http(daemon.address("http"), request).await, request);
    let binary =
        b"POST /content HTTP/1.1\r\nHost: alpha.invalid\r\nContent-Length: 4\r\n\r\n\0\xff\x80\0";
    assert_eq!(http(daemon.address("http"), binary).await, binary);
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    udp.send_to(
        b"\x03\x01\x02\x03\x04gamename\0alpha\0hostport\x007777\0\0",
        daemon.address("availability"),
    )
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let response = peer.call(ActiveHostsRequest {}).await.unwrap();
            if matches!(response.result, Some(active_hosts_response::Result::Hosts(Hosts { hosts })) if !hosts.is_empty()) { break; }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.unwrap();
    let nat = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut init = gamespy_proto::natneg::MAGIC.to_vec();
    init.extend_from_slice(&[4, gamespy_proto::natneg::packet_type::INIT]);
    init.extend_from_slice(&77u32.to_be_bytes());
    init.extend_from_slice(&[0, 0, 1, 192, 168, 1, 50]);
    init.extend_from_slice(&7777u16.to_be_bytes());
    init.extend_from_slice(b"alpha\0");
    nat.send_to(&init, daemon.address("natneg")).await.unwrap();
    let mut ack = [0; 64];
    let (len, _) = tokio::time::timeout(Duration::from_secs(2), nat.recv_from(&mut ack))
        .await
        .unwrap()
        .unwrap();
    assert!(len >= 12 && ack[7] == gamespy_proto::natneg::packet_type::INIT_ACK);
    let (token, challenge) = auth_tokens(daemon.address("http")).await;
    let (mut gp, logged_in, proof) =
        gp_login(daemon.address("gp"), &token, &challenge, "synthetic").await;
    let ticket = gp_field(&logged_in, "lt");
    assert!(has_ticket(&peer, ticket).await);
    gp.write_all(
        format!(
            "\\getprofile\\\\profileid\\{}\\sesskey\\{}\\id\\2\\final\\",
            account().profile_id,
            gp_field(&logged_in, "sesskey")
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    assert!(gp_message(&mut gp, "profile").await.contains("Synthetic"));
    assert!(
        peer.call(DeregisterRequest {})
            .await
            .unwrap()
            .outcome
            .unwrap()
            .is_accepted()
    );
    wait_eof(&mut gp).await;
    assert!(
        http(daemon.address("http"), request)
            .await
            .starts_with(b"HTTP/1.1 404")
    );
    responder.await.unwrap();
    let (_endpoint2, peer2) = daemon.peer(&certs).await;
    authenticate(&peer2, "arbitrary").await;
    register(&peer2, registration("alpha", 1)).await;
    assert!(
        matches!(peer2.call(ActiveHostsRequest {}).await.unwrap().result, Some(active_hosts_response::Result::Hosts(Hosts { hosts })) if hosts.is_empty())
    );
    assert!(!has_ticket(&peer2, ticket).await);
    drop(daemon);
    let log = std::fs::read_to_string(certs.dir.path().join("daemon.log")).unwrap();
    for (span, outcome) in [("rpc_out", "reply_received"), ("rpc_in", "reply_sent")] {
        assert!(
            log.lines().any(|line| line.contains(span)
                && line.contains(outcome)
                && line.contains("close"))
        );
    }
    for secret in [token.as_str(), ticket, proof.as_str()] {
        assert!(
            !log.contains(secret),
            "daemon log disclosed a login credential"
        );
    }
    tokio::time::timeout(Duration::from_secs(3), peer2.connection.closed())
        .await
        .ok();
    let restarted = Daemon::start(&certs).await;
    assert!(
        http(restarted.address("http"), request)
            .await
            .starts_with(b"HTTP/1.1 404")
    );
    let (_endpoint3, peer3) = restarted.peer(&certs).await;
    authenticate(&peer3, "").await;
    register(&peer3, registration("alpha", 1)).await;
    assert!(
        matches!(peer3.call(ActiveAccountsRequest {}).await.unwrap().result, Some(active_accounts_response::Result::Accounts(Accounts { accounts })) if accounts.is_empty())
    );
    assert_eq!(
        std::fs::read(certs.dir.path().join("registry.json")).unwrap(),
        b"old registry must never be read or rewritten"
    );
}

#[test]
fn invalid_private_tls_never_publishes_readiness() {
    let certs = Certificates::new();
    configure(&certs);
    std::fs::write(certs.dir.path().join("key.pem"), b"invalid private key").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_gamespy-server"))
        .arg("--config")
        .arg(certs.dir.path().join("server.toml"))
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!certs.dir.path().join("ready.json").exists());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("invalid private key\n"));
}

// This ignored entry is a subprocess fixture, explicitly invoked by the test below.
#[test]
#[ignore = "subprocess fixture for abrupt_frontend_exit_is_cleaned_up_on_request_timeout"]
fn synthetic_peer_child() {
    use std::sync::Arc;
    let dir = std::path::PathBuf::from(std::env::var_os("GAMESPY_TEST_PEER_DIR").unwrap());
    let address: SocketAddr = std::env::var("GAMESPY_TEST_ADDRESS")
        .unwrap()
        .parse()
        .unwrap();
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let bytes = std::fs::read(dir.join("cert.pem")).unwrap();
        let cert = rustls_pemfile::certs(&mut bytes.as_slice())
            .next()
            .unwrap()
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        let mut crypto = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        crypto.alpn_protocols = vec![ALPN.to_vec()];
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(crypto).unwrap(),
        )));
        let connection = endpoint
            .connect(address, "localhost")
            .unwrap()
            .await
            .unwrap();
        let peer = Peer::new(connection, Duration::from_secs(3));
        authenticate(&peer, "").await;
        register(&peer, registration("gamma", 3)).await;
        std::fs::write(dir.join("peer-ready"), b"registered").unwrap();
        peer.connection.closed().await;
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn abrupt_frontend_exit_is_cleaned_up_on_request_timeout() {
    let _ports = GAME_PORTS.lock().await;
    let certs = Certificates::new();
    configure(&certs);
    let daemon = Daemon::start(&certs).await;
    let (_endpoint, other) = daemon.peer(&certs).await;
    authenticate(&other, "").await;
    register(&other, registration("beta", 2)).await;
    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "synthetic_peer_child",
            "--nocapture",
        ])
        .env("GAMESPY_TEST_PEER_DIR", certs.dir.path())
        .env(
            "GAMESPY_TEST_ADDRESS",
            daemon.ready["frontend_service"]["address"]
                .as_str()
                .unwrap(),
        )
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut fixture = Daemon {
        child,
        ready: serde_json::Value::Null,
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        while !certs.dir.path().join("peer-ready").exists() {
            assert!(
                fixture.child.try_wait().unwrap().is_none(),
                "synthetic peer exited before registration"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    drop(fixture); // Kill without sending a QUIC close frame.
    let request = b"GET /content HTTP/1.1\r\nHost: gamma.invalid\r\n\r\n";
    let _ = http(daemon.address("http"), request).await;
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if http(daemon.address("http"), request)
                .await
                .starts_with(b"HTTP/1.1 404")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(other.call(ActiveAccountsRequest {}).await.is_ok());
    let (_replacement_endpoint, replacement) = daemon.peer(&certs).await;
    authenticate(&replacement, "").await;
    register(&replacement, registration("gamma", 3)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_detached_gp_logout_and_inlined_motd() {
    let _ports = GAME_PORTS.lock().await;
    let certs = Certificates::new();
    configure(&certs);
    let daemon = Daemon::start(&certs).await;

    // Register a detached-session title without Http capability so MOTD falls back to empty 200 OK.
    let (_endpoint, peer) = daemon.peer(&certs).await;
    authenticate(&peer, "").await;
    let mut reg = registration("alpha", 1);
    reg.capabilities = vec![Capability::Login as i32, Capability::Profile as i32];
    reg.detached_session_ttl_seconds = 300;
    register(&peer, reg).await;
    let responder = tokio::spawn(respond(peer.connection.clone()));

    // Inlined MOTD routing on shared unclaimed host returns empty 200 OK for registered title.
    let motd_req = b"GET /motd/motd.asp?userid=1&productid=1&gamename=alpha HTTP/1.1\r\nHost: motd.gamespy.com\r\n\r\n";
    let motd_reply = http(daemon.address("http"), motd_req).await;
    assert_eq!(
        motd_reply,
        gamespy_proto::http::response(200, "OK", "text/plain", "", false)
    );

    // Login via AuthService -> GP -> immediate \logout\ -> wait for GP EOF -> Ticket stays live.
    let (token, challenge) = auth_tokens(daemon.address("http")).await;
    let (mut gp, logged_in, _) =
        gp_login(daemon.address("gp"), &token, &challenge, "synthetic").await;
    let ticket = gp_field(&logged_in, "lt").to_owned();
    let sesskey = gp_field(&logged_in, "sesskey");
    gp.write_all(format!("\\logout\\\\sesskey\\{sesskey}\\final\\").as_bytes())
        .await
        .unwrap();
    // Wait until the daemon has actually processed \logout\ and closed the GP socket.
    wait_eof(&mut gp).await;
    assert!(has_ticket(&peer, &ticket).await);

    // Deregistering immediately purges the detached ticket.
    assert!(
        peer.call(DeregisterRequest {})
            .await
            .unwrap()
            .outcome
            .unwrap()
            .is_accepted()
    );
    drop(daemon);
    responder.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemon_same_auth_token_gp_reconnect_after_logout_and_unbounded_http_concurrency() {
    use std::sync::Arc;
    let _ports = GAME_PORTS.lock().await;
    let certs = Certificates::new();
    configure(&certs);
    let daemon = Daemon::start(&certs).await;
    let (_endpoint, peer) = daemon.peer(&certs).await;
    authenticate(&peer, "").await;
    register(&peer, registration("alpha", 1)).await;

    // Barrier responder holds 140 simultaneous HTTP requests (> legacy HTTP_CONCURRENCY=128
    // and > legacy QUIC MAX_CONCURRENT_CALLS=16) in flight at once before releasing them.
    const CONCURRENT_HTTP: usize = 140;
    let barrier = Arc::new(tokio::sync::Barrier::new(CONCURRENT_HTTP));
    let conn = peer.connection.clone();
    let responder_barrier = barrier.clone();
    let responder = tokio::spawn(async move {
        let mut workers = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                stream = conn.accept_bi() => {
                    let Ok((mut send, mut recv)) = stream else { break };
                    let barrier = responder_barrier.clone();
                    workers.spawn(async move {
                        let (method, body) = gamespy_server::rpc::read_request(&mut recv).await.unwrap();
                        let bytes = match method {
                            Method::Login => LoginResponse {
                                result: Some(login_response::Result::Account(account())),
                            }
                            .encode_to_vec(),
                            Method::Profile => ProfileResponse {
                                result: Some(profile_response::Result::Account(account())),
                            }
                            .encode_to_vec(),
                            Method::Http => {
                                let request = HttpRequest::decode(body.as_slice()).unwrap();
                                if request.raw.starts_with(b"GET /barrier ") {
                                    barrier.wait().await;
                                }
                                HttpResponse {
                                    result: Some(http_response::Result::Raw(request.raw)),
                                }
                                .encode_to_vec()
                            }
                            _ => panic!("unexpected method: {method:?}"),
                        };
                        let _ = gamespy_server::rpc::reply(&mut send, method, &bytes).await;
                    });
                }
                _ = workers.join_next(), if !workers.is_empty() => {}
            }
        }
        workers.shutdown().await;
    });

    // 1. End-to-end: LoginPs3Cert -> GP login -> GP \logout\ -> GP reconnect with SAME auth_token.
    let (token, challenge) = auth_tokens(daemon.address("http")).await;
    let gp_addr = daemon.address("gp");
    let (mut gp1, logged_in1, _) = gp_login(gp_addr, &token, &challenge, "synthetic1").await;
    let sesskey1 = gp_field(&logged_in1, "sesskey");
    gp1.write_all(format!("\\logout\\\\sesskey\\{sesskey1}\\final\\").as_bytes())
        .await
        .unwrap();
    wait_eof(&mut gp1).await;

    // Reconnect GP reusing the exact same auth_token without re-calling LoginPs3Cert.
    let (mut gp2, logged_in2, _) = gp_login(gp_addr, &token, &challenge, "synthetic2").await;
    assert!(has_ticket(&peer, gp_field(&logged_in2, "lt")).await);
    gp2.write_all(b"\\logout\\\\final\\").await.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(3), gp2.read(&mut [0])).await;

    // 2. Verify >128 simultaneous HTTP requests AND >16 simultaneous QUIC RPC calls succeed.
    let http_addr = daemon.address("http");
    let mut http_tasks = tokio::task::JoinSet::new();
    for i in 0..CONCURRENT_HTTP {
        let req = format!(
            "GET /barrier HTTP/1.1\r\nHost: alpha.invalid\r\nX-Forwarded-For: 198.51.100.{}\r\n\r\n",
            (i % 250) + 1
        );
        http_tasks.spawn(async move {
            let reply = http(http_addr, req.as_bytes()).await;
            assert_eq!(reply, req.as_bytes());
        });
    }
    tokio::time::timeout(Duration::from_secs(15), async {
        while let Some(res) = http_tasks.join_next().await {
            res.unwrap();
        }
    })
    .await
    .expect("140 simultaneous HTTP requests must complete without internal concurrency limits");

    drop(daemon);
    responder.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_global_200_rps_rate_limit_shares_budget_across_services() {
    let _ports = GAME_PORTS.lock().await;
    let certs = Certificates::new();
    configure(&certs);
    let daemon = Daemon::start(&certs).await;
    let (_endpoint, peer) = daemon.peer(&certs).await;
    authenticate(&peer, "").await;
    register(&peer, registration("alpha", 1)).await;
    let responder = tokio::spawn(respond(peer.connection.clone()));

    let avail_addr = daemon.address("availability");
    let http_addr = daemon.address("http");
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let probe = b"\x09\0\0\0\0alpha\0";

    // Saturate the 200 RPS bucket for 127.0.0.1 using UDP availability probes while
    // issuing direct HTTP requests (no X-Forwarded-For, so keyed on 127.0.0.1).
    let flood_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flood_flag = flood_stop.clone();
    let flooder = tokio::spawn(async move {
        while !flood_flag.load(std::sync::atomic::Ordering::Relaxed) {
            for _ in 0..250 {
                let _ = udp.send_to(probe, avail_addr).await;
            }
            tokio::task::yield_now().await;
        }
    });

    // Wait until a direct 127.0.0.1 HTTP request observes 429 Too Many Requests from the shared budget.
    let direct_req = b"GET /content HTTP/1.1\r\nHost: alpha.invalid\r\n\r\n";
    let mut saw_429 = false;
    tokio::time::timeout(Duration::from_secs(5), async {
        for _ in 0..30 {
            let reply = http(http_addr, direct_req).await;
            if reply.starts_with(b"HTTP/1.1 429 Too Many Requests\r\n") {
                let text = String::from_utf8_lossy(&reply);
                assert!(text.contains("Retry-After: 1\r\n"), "{text}");
                assert!(text.contains("Connection: close\r\n"), "{text}");
                saw_429 = true;
                break;
            }
        }
    })
    .await
    .unwrap();
    assert!(
        saw_429,
        "shared 200 RPS limiter across UDP + HTTP must return 429 for saturated 127.0.0.1"
    );

    // While 127.0.0.1 is saturated, an HTTP request carrying a distinct forwarded client IP succeeds.
    let forwarded_req =
        b"GET /content HTTP/1.1\r\nHost: alpha.invalid\r\nX-Forwarded-For: 203.0.113.77\r\n\r\n";
    assert_eq!(http(http_addr, forwarded_req).await, forwarded_req);

    flood_stop.store(true, std::sync::atomic::Ordering::Relaxed);
    flooder.await.unwrap();
    drop(daemon);
    responder.await.unwrap();
}
