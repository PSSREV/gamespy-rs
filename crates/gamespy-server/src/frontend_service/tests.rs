use super::*;
use crate::api::{
    ActiveAccountsRequest, ActiveHostsRequest, Capability, CredentialActiveRequest, HttpResponse,
    LoginRequest, LoginResponse, MAX_MESSAGE_BYTES, Refusal, Registration, TicketRequest,
    VerifyCredentialRequest, active_accounts_response, active_hosts_response, http_response,
    login_response, outcome, ticket_response, verify_credential_response,
};
use crate::state::Player;
use gamespy_runtime::{
    discovery::Backend,
    registry::{SessionData, SessionId},
};
use std::fmt::Write as _;

#[path = "../../tests/common/mod.rs"]
mod common;
use common::*;
use gamespy_proto::http::find_element;
use gamespy_runtime::auth::{Runtime as AuthRuntime, authority::Authority};
use rpc::Peer;

trait CertificatesExt {
    fn config(&self) -> Config;
}

impl CertificatesExt for Certificates {
    fn config(&self) -> Config {
        Config {
            bind: "127.0.0.1:0".parse().unwrap(),
            tls: TlsConfig {
                certificate_chain_pem: self.dir.path().join("cert.pem"),
                private_key_pem: self.dir.path().join("key.pem"),
            },
        }
    }
}

struct Service {
    certs: Certificates,
    endpoint: quinn::Endpoint,
    registry: Arc<Registry>,
    task: tokio::task::JoinHandle<rootcause::Result<()>>,
}
impl Service {
    fn new(timeout: u64) -> Self {
        Self::timeouts(timeout, 3000)
    }
    fn timeouts(timeout: u64, registration_timeout: u64) -> Self {
        Self::with_registry(timeout, registration_timeout, Registry::default())
    }
    fn with_registry(timeout: u64, registration_timeout: u64, registry: Registry) -> Self {
        let certs = Certificates::new();
        let config = certs.config();
        let endpoint =
            quinn::Endpoint::server(config.server_config().unwrap(), config.bind).unwrap();
        let registry = Arc::new(registry);
        let task = tokio::spawn(serve_with_timeouts(
            endpoint.clone(),
            registry.clone(),
            Duration::from_millis(timeout),
            Duration::from_millis(registration_timeout),
        ));
        Self {
            certs,
            endpoint,
            registry,
            task,
        }
    }
    async fn peer(&self) -> (quinn::Endpoint, Peer) {
        let endpoint = self.certs.client(true, ALPN);
        let connection = endpoint
            .connect(self.endpoint.local_addr().unwrap(), "localhost")
            .unwrap()
            .await
            .unwrap();
        (endpoint, Peer::new(connection, Duration::from_secs(5)))
    }
    async fn title(&self, name: &str, id: i64) -> (quinn::Endpoint, Peer, Arc<Title>) {
        self.register_title(registration(name, id)).await
    }
    async fn register_title(&self, reg: Registration) -> (quinn::Endpoint, Peer, Arc<Title>) {
        let id = reg.game_id;
        let (endpoint, peer) = self.peer().await;
        authenticate(&peer, "").await;
        register(&peer, reg).await;
        let title = self.registry.by_game(id).unwrap();
        (endpoint, peer, title)
    }
    async fn finish(self) {
        self.endpoint.close(0u32.into(), b"test complete");
        tokio::time::timeout(Duration::from_secs(5), self.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        self.endpoint.wait_idle().await;
    }
}
async fn removed(service: &Service, id: i64) {
    tokio::time::timeout(Duration::from_secs(3), async {
        while service.registry.by_game(id).is_some() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
}
fn refusal(outcome: Outcome) -> RefusalCode {
    let outcome::Result::Refused(r) = outcome.result.unwrap() else {
        panic!("expected refusal")
    };
    RefusalCode::try_from(r.code).unwrap()
}

fn test_authority() -> Arc<AuthRuntime> {
    Arc::new(AuthRuntime::new(
        Authority::from_pem(crate::test_authority_pem()).unwrap(),
    ))
}

async fn auth_http_for_host_raw(
    service: &Service,
    authority: &Arc<AuthRuntime>,
    host: &str,
    method: &str,
    fields: &str,
    peer: SocketAddr,
) -> Vec<u8> {
    let body = format!(
        "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><{method} xmlns=\"http://gamespy.net/AuthService/\">{fields}</{method}></s:Body></s:Envelope>"
    );
    let raw = format!(
        "POST /AuthService/AuthService.asmx HTTP/1.1\r\nHost: {host}\r\nContent-Type: text/xml\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let request = gamespy_proto::http::parse_request(raw.as_bytes()).unwrap();
    match crate::daemon::handle_auth(authority, &service.registry, request, raw.len(), peer).await {
        crate::daemon::AuthReply::RawXml(body) => body,
        crate::daemon::AuthReply::Handled(handled) => match handled.outcome {
            gamespy_runtime::auth::Outcome::Reply { body, .. } => body.into_bytes(),
            _ => panic!("expected HTTP SOAP response"),
        },
    }
}

async fn auth_http_raw(
    service: &Service,
    authority: &Arc<AuthRuntime>,
    method: &str,
    fields: &str,
    peer: SocketAddr,
) -> Vec<u8> {
    auth_http_for_host_raw(service, authority, "alpha-auth.invalid", method, fields, peer).await
}

async fn auth_http(
    service: &Service,
    authority: &Arc<AuthRuntime>,
    method: &str,
    fields: &str,
    peer: SocketAddr,
) -> String {
    String::from_utf8(auth_http_raw(service, authority, method, fields, peer).await).unwrap()
}

fn dime_record(flags: u8, type_t: u8, id: &[u8], kind: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = vec![flags, type_t, 0, 0];
    out.extend_from_slice(&(id.len() as u16).to_be_bytes());
    out.extend_from_slice(&(kind.len() as u16).to_be_bytes());
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    for chunk in [id, kind, data] {
        out.extend_from_slice(chunk);
        out.resize(out.len().next_multiple_of(4), 0);
    }
    out
}

fn competition_verify_body(game_id: i64, cert: &str, peer_private_hex: &str) -> Vec<u8> {
    let private = crate::credentials::decode_hex(peer_private_hex).unwrap();
    let digest = md5::compute(&private).0;
    let mut proof = String::with_capacity(digest.len() * 2);
    for byte in digest {
        write!(&mut proof, "{byte:02x}").unwrap();
    }
    format!(
        "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><CreateSession xmlns=\"{}\"><gameid>{game_id}</gameid><certificate>{cert}</certificate><proof>{proof}</proof></CreateSession></s:Body></s:Envelope>",
        gamespy_proto::competition::NAMESPACE
    )
    .into_bytes()
}

struct HttpServer<'a> {
    listener: gamespy_runtime::tcp::ManagedListener,
    addr: SocketAddr,
    authority: &'a Arc<AuthRuntime>,
    registry: &'a Arc<Registry>,
}

impl<'a> HttpServer<'a> {
    fn new(authority: &'a Arc<AuthRuntime>, registry: &'a Arc<Registry>) -> Self {
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = std_listener.local_addr().unwrap();
        Self {
            listener: gamespy_runtime::tcp::ManagedListener::from_listener(std_listener).unwrap(),
            addr,
            authority,
            registry,
        }
    }

    async fn send(&self, raw: &[u8]) -> (rootcause::Result<()>, Vec<u8>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let addr = self.addr;
        let payload = raw.to_vec();
        let client = tokio::spawn(async move {
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            stream.write_all(&payload).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut reply = Vec::new();
            stream.read_to_end(&mut reply).await.unwrap();
            reply
        });
        let mut conn = self.listener.accept().await.unwrap();
        let limiter = crate::rate_limit::IpRateLimiter::new();
        let result = crate::daemon::handle_http(&mut conn, self.authority, self.registry, &limiter)
            .await;
        conn.close().await.unwrap();
        (result, client.await.unwrap())
    }
}

fn spawn_http_responder(
    conn: quinn::Connection,
    handler: impl Fn(Vec<u8>) -> http_response::Result + Send + Sync + 'static,
) -> tokio::task::JoinHandle<()> {
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        let mut workers = tokio::task::JoinSet::new();
        while let Ok((mut send, mut recv)) = conn.accept_bi().await {
            let handler = handler.clone();
            workers.spawn(async move {
                let (method, body) = rpc::read_request(&mut recv).await.unwrap();
                assert_eq!(method, Method::Http);
                let reply = HttpResponse {
                    result: Some(handler(body)),
                }
                .encode_to_vec();
                let _ = rpc::reply(&mut send, method, &reply).await;
            });
        }
        workers.shutdown().await;
    })
}

struct RemoteAuthFixture {
    authority: Arc<AuthRuntime>,
    service: Service,
    _endpoint: quinn::Endpoint,
    peer: Peer,
    title: Arc<Title>,
    responder: tokio::task::JoinHandle<()>,
}

impl RemoteAuthFixture {
    async fn alpha(game_ids: Vec<u32>) -> Self {
        let mut config = registration("alpha", 1);
        config.http_hosts.push("alpha-auth.invalid".into());
        Self::with_config(game_ids, 123, 7, Some(300), config, None).await
    }

    async fn alpha_with_bootstrap(title_ids: &[&str], response: &[u8]) -> Self {
        let mut config = registration("alpha", 1);
        config.http_hosts.push("alpha-auth.invalid".into());
        let bootstrap = crate::bootstrap::Policy::for_test(title_ids, response);
        Self::with_config(vec![1], 123, 7, Some(300), config, Some(bootstrap)).await
    }

    async fn with_config(
        game_ids: Vec<u32>,
        length: u32,
        version: u32,
        legacy_lifetime: Option<u32>,
        config: Registration,
        bootstrap: Option<crate::bootstrap::Policy>,
    ) -> Self {
        let authority = test_authority();
        let policy = crate::credentials::RemoteAuthPolicy {
            game_ids,
            length,
            version,
            _legacy_lifetime_seconds: legacy_lifetime,
            server_data_hex: "00".repeat(128),
        };
        let parsed = policy.parse().unwrap();
        let service = Service::with_registry(
            3000,
            3000,
            Registry::new(Some((authority.authority().verifier().clone(), parsed)))
                .with_bootstrap(bootstrap),
        );
        let (endpoint, peer, title) = service.register_title(config).await;
        let responder = tokio::spawn(respond(peer.connection.clone()));
        Self {
            authority,
            service,
            _endpoint: endpoint,
            peer,
            title,
            responder,
        }
    }

    async fn ps3_login(&self, game_id: i64, source: SocketAddr) -> (String, String) {
        let fields = format!(
            "<version>1</version><gameid>{game_id}</gameid><partnercode>0</partnercode><namespaceid>0</namespaceid><npticket><Value>synthetic-ticket</Value></npticket>"
        );
        let login = auth_http(&self.service, &self.authority, "LoginPs3Cert", &fields, source).await;
        assert_eq!(find_element(&login, "responseCode"), Some("0"));
        (
            find_element(&login, "authToken").unwrap().to_owned(),
            find_element(&login, "partnerChallenge").unwrap().to_owned(),
        )
    }

    async fn remote_auth(&self, token: &str, challenge: &str, source: SocketAddr) -> String {
        let fields = format!(
            "<version>1</version><partnercode>0</partnercode><namespaceid>0</namespaceid><authtoken>{token}</authtoken><challenge>{challenge}</challenge>"
        );
        auth_http(&self.service, &self.authority, "LoginRemoteAuth", &fields, source).await
    }

    async fn remote_auth_raw(&self, token: &str, challenge: &str, source: SocketAddr) -> Vec<u8> {
        let fields = format!(
            "<version>1</version><partnercode>0</partnercode><namespaceid>0</namespaceid><authtoken>{token}</authtoken><challenge>{challenge}</challenge>"
        );
        auth_http_raw(&self.service, &self.authority, "LoginRemoteAuth", &fields, source).await
    }

    async fn full_remote_auth(
        &self,
        game_id: i64,
        source: SocketAddr,
    ) -> (String, String, Vec<u8>) {
        let (token, challenge) = self.ps3_login(game_id, source).await;
        let issued = self.remote_auth(&token, &challenge, source).await;
        assert_eq!(find_element(&issued, "responseCode"), Some("0"));
        let comp_body = competition_verify_body(
            game_id,
            find_element(&issued, "certificate").unwrap(),
            find_element(&issued, "peerkeyprivate").unwrap(),
        );
        (token, challenge, comp_body)
    }

    fn gp_socket(&self) -> (gamespy_runtime::gp::SessionSocket<Title>, SocketAddr) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let title = self.title.clone();
        let socket = gamespy_runtime::gp::SessionSocket::scoped_dynamic(
            move || {
                vec![gamespy_runtime::gp::Route {
                    config: gamespy_runtime::gp::Config {
                        game_name: title.config.game_name.clone(),
                        game_id: title.config.game_id,
                    },
                    scope: Some(title.scope()),
                    backend: title.clone(),
                }]
            },
            listener,
        )
        .unwrap();
        (socket, addr)
    }

    async fn verify(&self, body: Vec<u8>, source: SocketAddr) -> verify_credential_response::Result {
        self.peer
            .call(VerifyCredentialRequest {
                request_body: body,
                content_type: Some("text/xml".into()),
                peer: Some(source.into()),
            })
            .await
            .unwrap()
            .result
            .unwrap()
    }

    async fn is_active(&self, credential_id: &[u8]) -> bool {
        self.peer
            .call(CredentialActiveRequest {
                credential_id: credential_id.to_vec(),
            })
            .await
            .unwrap()
            .outcome
            .unwrap()
            .is_accepted()
    }

    async fn finish(self) {
        self.service.finish().await;
        self.responder.await.unwrap();
    }
}

#[tokio::test]
async fn stock_client_bootstrap_stages_fixture_then_normal_and_resets_after_gp_end() {
    use gamespy_runtime::gp::{ActiveTicket as _, Ticket as _};
    let fixture = b"<bootstrap-fixture/>\xE0\x80\x80";
    let fx = RemoteAuthFixture::alpha_with_bootstrap(&["alpha"], fixture).await;
    let source: SocketAddr = "127.0.0.1:23457".parse().unwrap();

    // Refused LoginRemoteAuth (bad challenge / wrong IP) returns normal SOAP
    // refusal and does not serve bootstrap or advance staging.
    let (token1, challenge1) = fx.ps3_login(1, source).await;
    let wrong_challenge = fx.remote_auth(&token1, "wrong-challenge", source).await;
    assert_ne!(find_element(&wrong_challenge, "responseCode"), Some("0"));
    let wrong_ip = fx
        .remote_auth(&token1, &challenge1, "127.0.0.2:23457".parse().unwrap())
        .await;
    assert_ne!(find_element(&wrong_ip, "responseCode"), Some("0"));
    assert_eq!(fx.title.credentials.as_ref().unwrap().retained_len(), 0);

    // First valid LoginRemoteAuth over real TCP HTTP returns exact raw non-UTF-8
    // fixture bytes without retaining a phantom credential.
    let http = HttpServer::new(&fx.authority, &fx.service.registry);
    let remote_body = format!(
        "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><LoginRemoteAuth xmlns=\"http://gamespy.net/AuthService/\"><version>1</version><partnercode>0</partnercode><namespaceid>0</namespaceid><authtoken>{token1}</authtoken><challenge>{challenge1}</challenge></LoginRemoteAuth></s:Body></s:Envelope>"
    );
    let remote_raw = format!(
        "POST /AuthService/AuthService.asmx HTTP/1.1\r\nHost: alpha-auth.invalid\r\nX-Real-IP: 127.0.0.1\r\nContent-Type: text/xml\r\nContent-Length: {}\r\n\r\n{remote_body}",
        remote_body.len()
    );
    let (res, wire_reply) = http.send(remote_raw.as_bytes()).await;
    res.unwrap();
    let expected_head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/xml; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        fixture.len()
    );
    assert!(wire_reply.starts_with(expected_head.as_bytes()));
    assert_eq!(&wire_reply[expected_head.len()..], fixture);
    assert_eq!(fx.title.credentials.as_ref().unwrap().retained_len(), 0);

    // Replaying the consumed bootstrap token is refused and does not advance staging.
    let replay = fx.remote_auth(&token1, &challenge1, source).await;
    assert_ne!(find_element(&replay, "responseCode"), Some("0"));

    let (token2, challenge2) = fx.ps3_login(1, source).await;
    let second = fx.remote_auth(&token2, &challenge2, source).await;
    assert_eq!(find_element(&second, "responseCode"), Some("0"));
    assert!(find_element(&second, "certificate").is_some());
    assert_eq!(fx.title.credentials.as_ref().unwrap().retained_len(), 1);

    let record = fx.title.tokens.resolve(&token2, 1).unwrap();
    let ticket = gamespy_runtime::gp::Backend::issue_login_ticket_for_preauth(
        &*fx.title,
        record,
        source.ip(),
        &token2,
    )
    .unwrap();
    let active = ticket.deliver();

    let (token3, challenge3) = fx.ps3_login(1, source).await;
    let third = fx.remote_auth(&token3, &challenge3, source).await;
    assert_eq!(find_element(&third, "responseCode"), Some("0"));

    // Superseding an active GP session must not reset the replacement session back to fixture,
    // even if the older ticket finishes with a non-Superseded reason after the replacement delivered.
    let record3 = fx.title.tokens.resolve(&token3, 1).unwrap();
    let ticket3 = gamespy_runtime::gp::Backend::issue_login_ticket_for_preauth(
        &*fx.title,
        record3,
        source.ip(),
        &token3,
    )
    .unwrap();
    let active3 = ticket3.deliver();
    active.finish(gamespy_runtime::gp::SessionEndReason::PeerClosed);

    let (token3b, challenge3b) = fx.ps3_login(1, source).await;
    let after_supersede = fx.remote_auth(&token3b, &challenge3b, source).await;
    assert_eq!(find_element(&after_supersede, "responseCode"), Some("0"));

    active3.finish(gamespy_runtime::gp::SessionEndReason::Logout);

    let (token4, challenge4) = fx.ps3_login(1, source).await;
    let fourth = fx.remote_auth_raw(&token4, &challenge4, source).await;
    assert_eq!(fourth, fixture);

    let (token5, challenge5) = fx.ps3_login(1, source).await;
    let fifth = fx.remote_auth(&token5, &challenge5, source).await;
    assert_eq!(find_element(&fifth, "responseCode"), Some("0"));

    fx.finish().await;
}

#[tokio::test]
async fn stock_client_bootstrap_isolates_cohosted_unlisted_and_non_remote_auth_titles() {
    let fixture = b"<bootstrap-fixture/>\xE0\x80\x80";
    let source: SocketAddr = "127.0.0.1:23458".parse().unwrap();

    // Shared registry: "alpha" (game 1, RemoteAuth + bootstrap), "beta" (game 2,
    // RemoteAuth only, NOT in bootstrap title_ids), "gamma" (game 3, listed in
    // bootstrap title_ids but NOT in remote_auth.game_ids).
    let mut alpha_cfg = registration("alpha", 1);
    alpha_cfg.http_hosts.push("alpha-auth.invalid".into());
    let bootstrap = crate::bootstrap::Policy::for_test(&["alpha", "gamma"], fixture);
    let fx =
        RemoteAuthFixture::with_config(vec![1, 2], 123, 7, Some(300), alpha_cfg, Some(bootstrap))
            .await;

    let mut beta_cfg = registration("beta", 2);
    beta_cfg.http_hosts.push("beta-auth.invalid".into());
    let (_beta_ep, beta_peer, beta_title) = fx.service.register_title(beta_cfg).await;
    let beta_responder = tokio::spawn(respond(beta_peer.connection.clone()));
    assert!(beta_title.bootstrap.is_none());

    let gamma_cfg = registration("gamma", 3);
    let (_gamma_ep, _gamma_peer, gamma_title) = fx.service.register_title(gamma_cfg).await;
    assert!(gamma_title.credentials.is_none());
    assert!(gamma_title.bootstrap.is_none());

    // Advance "alpha" through bootstrap -> normal -> recovery without GP login.
    let (a1, ac1) = fx.ps3_login(1, source).await;
    assert_eq!(fx.remote_auth_raw(&a1, &ac1, source).await, fixture);

    // Co-hosted unlisted title "beta" on the same Registry gets normal signed
    // issuance on its very first login and is unaffected by "alpha".
    let beta_login_fields = "<version>1</version><gameid>2</gameid><partnercode>0</partnercode><namespaceid>0</namespaceid><npticket><Value>synthetic-ticket</Value></npticket>";
    let beta_login = String::from_utf8(
        auth_http_for_host_raw(
            &fx.service,
            &fx.authority,
            "beta-auth.invalid",
            "LoginPs3Cert",
            beta_login_fields,
            source,
        )
        .await,
    )
    .unwrap();
    assert_eq!(find_element(&beta_login, "responseCode"), Some("0"));
    let beta_token = find_element(&beta_login, "authToken").unwrap();
    let beta_challenge = find_element(&beta_login, "partnerChallenge").unwrap();
    let beta_remote_fields = format!(
        "<version>1</version><partnercode>0</partnercode><namespaceid>0</namespaceid><authtoken>{beta_token}</authtoken><challenge>{beta_challenge}</challenge>"
    );
    let beta_issued = String::from_utf8(
        auth_http_for_host_raw(
            &fx.service,
            &fx.authority,
            "beta-auth.invalid",
            "LoginRemoteAuth",
            &beta_remote_fields,
            source,
        )
        .await,
    )
    .unwrap();
    assert_eq!(find_element(&beta_issued, "responseCode"), Some("0"));
    assert!(find_element(&beta_issued, "certificate").is_some());

    // Continue "alpha" normal -> recovery without GP login.
    let (a2, ac2) = fx.ps3_login(1, source).await;
    let normal = fx.remote_auth(&a2, &ac2, source).await;
    assert_eq!(find_element(&normal, "responseCode"), Some("0"));
    let (a3, ac3) = fx.ps3_login(1, source).await;
    assert_eq!(fx.remote_auth_raw(&a3, &ac3, source).await, fixture);

    fx.finish().await;
    beta_responder.await.unwrap();
}

#[tokio::test]
async fn daemon_remote_auth_and_typed_verification_are_bound_to_registration() {
    let fx = RemoteAuthFixture::alpha(vec![1, 2]).await;
    let source: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let (token, challenge) = fx.ps3_login(1, source).await;
    let fields = format!(
        "<version>1</version><partnercode>0</partnercode><namespaceid>0</namespaceid><authtoken>{token}</authtoken><challenge>{challenge}</challenge>"
    );
    for (text, ip) in [
        (fields.replace(&challenge, "wrong"), source),
        (fields.clone(), "127.0.0.2:12345".parse().unwrap()),
        (fields.replace("<namespaceid>0", "<namespaceid>1"), source),
    ] {
        let refusal = auth_http(&fx.service, &fx.authority, "LoginRemoteAuth", &text, ip).await;
        assert_ne!(find_element(&refusal, "responseCode"), Some("0"));
        assert!(find_element(&refusal, "certificate").is_none());
    }
    let issued = fx.remote_auth(&token, &challenge, source).await;
    assert_eq!(find_element(&issued, "responseCode"), Some("0"));
    // RemoteAuth consumes only its pending marker: GP preauthentication remains usable.
    assert!(fx.title.tokens.resolve(&token, 1).is_ok());
    assert_ne!(
        find_element(&fx.remote_auth(&token, &challenge, source).await, "responseCode"),
        Some("0")
    );
    let body = String::from_utf8(competition_verify_body(
        1,
        find_element(&issued, "certificate").unwrap(),
        find_element(&issued, "peerkeyprivate").unwrap(),
    ))
    .unwrap();
    let proof = find_element(&body, "proof").unwrap().to_owned();
    let query = |body: String, source: SocketAddr| VerifyCredentialRequest {
        request_body: body.into_bytes(),
        content_type: Some("text/xml".into()),
        peer: Some(source.into()),
    };
    assert!(matches!(
        fx.verify(body.as_bytes().to_vec(), source).await,
        verify_credential_response::Result::Refused(_)
    ));
    let record = fx.title.tokens.resolve(&token, 1).unwrap();
    let ticket = gamespy_runtime::gp::Backend::issue_login_ticket_for_preauth(
        &*fx.title,
        record,
        source.ip(),
        &token,
    )
    .unwrap();
    let verify_credential_response::Result::Principal(principal) =
        fx.verify(body.as_bytes().to_vec(), source).await
    else {
        panic!("expected verified principal")
    };
    assert!(principal.valid());
    assert_eq!(principal.account, Some(account()));
    assert_eq!(principal.game_id, 1);
    assert!(fx.is_active(&principal.credential_id).await);
    let dime = dime_record(
        0x0e,
        0x20,
        &[],
        b"http://schemas.xmlsoap.org/soap/envelope/",
        body.as_bytes(),
    );
    let dime_result = fx
        .peer
        .call(VerifyCredentialRequest {
            request_body: dime,
            content_type: Some("application/dime".into()),
            peer: Some(source.into()),
        })
        .await
        .unwrap();
    assert_eq!(
        dime_result.result,
        Some(verify_credential_response::Result::Principal(
            principal.clone()
        ))
    );
    for (text, ip) in [
        (body.replace("<gameid>1", "<gameid>2"), source),
        (body.replace(&proof, &"00".repeat(16)), source),
        (body.clone(), "127.0.0.2:12345".parse().unwrap()),
    ] {
        assert!(matches!(
            fx.verify(text.into_bytes(), ip).await,
            verify_credential_response::Result::Refused(_)
        ));
    }
    let (_beta, beta, _) = fx.service.title("beta", 2).await;
    assert!(
        !beta
            .call(CredentialActiveRequest {
                credential_id: principal.credential_id.clone(),
            })
            .await
            .unwrap()
            .outcome
            .unwrap()
            .is_accepted()
    );
    assert!(matches!(
        beta.call(query(body.clone(), source)).await.unwrap().result,
        Some(verify_credential_response::Result::Refused(_))
    ));
    drop(ticket);
    assert!(!fx.is_active(&principal.credential_id).await);
    assert!(matches!(
        fx.verify(body.as_bytes().to_vec(), source).await,
        verify_credential_response::Result::Refused(_)
    ));
    fx.peer.invoke(DeregisterRequest {}).await.unwrap();
    removed(&fx.service, 1).await;
    let (_replacement, peer, _) = fx.service.title("alpha", 1).await;
    assert!(matches!(
        peer.call(query(body, source)).await.unwrap().result,
        Some(verify_credential_response::Result::Refused(_))
    ));
    fx.finish().await;
}

#[test]
fn tls_loading_and_relative_configuration_fail_closed() {
    let certs = Certificates::new();
    assert!(certs.config().server_config().is_ok());
    let mut malformed_chain = std::fs::read(certs.dir.path().join("cert.pem")).unwrap();
    malformed_chain
        .extend_from_slice(b"-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n");
    std::fs::write(certs.dir.path().join("bad-chain.pem"), malformed_chain).unwrap();
    let mut bad_chain = certs.config();
    bad_chain.tls.certificate_chain_pem = certs.dir.path().join("bad-chain.pem");
    assert!(bad_chain.server_config().is_err());
    let mut config = certs.config();
    config.tls.certificate_chain_pem = certs.dir.path().join("missing.pem");
    assert!(config.server_config().is_err());
    let other = Certificates::new();
    config = certs.config();
    config.tls.private_key_pem = other.config().tls.private_key_pem;
    assert!(config.server_config().is_err());
    std::fs::write(certs.dir.path().join("bad.pem"), b"not a PEM").unwrap();
    config = certs.config();
    config.tls.private_key_pem = certs.dir.path().join("bad.pem");
    assert!(config.server_config().is_err());
    config = certs.config();
    config.tls.certificate_chain_pem = certs.dir.path().join("bad.pem");
    assert!(config.server_config().is_err());
    let text = include_str!("../../server.example.toml");
    let path = certs.dir.path().join("server.toml");
    std::fs::write(&path, text).unwrap();
    let loaded = crate::daemon::Config::load(&path).unwrap();
    assert_eq!(loaded.http.bind, "127.0.0.1:8080".parse().unwrap());
    assert_eq!(
        loaded.frontend_service.tls.certificate_chain_pem,
        certs.dir.path().join("frontend-service-cert.pem")
    );
    assert_eq!(
        loaded.frontend_service.tls.private_key_pem,
        certs.dir.path().join("frontend-service-key.pem")
    );
}

#[tokio::test]
async fn unified_http_dispatches_auth_and_frontend_with_forwarded_client_ip() {
    let fx = RemoteAuthFixture::alpha(vec![1]).await;
    let http = HttpServer::new(&fx.authority, &fx.service.registry);

    // 1. General HTTP request forwarded to frontend over the unified port.
    let content = b"GET /content HTTP/1.1\r\nHost: alpha.invalid\r\nX-Real-IP: 203.0.113.5\r\n\r\n";
    let (res, reply) = http.send(content).await;
    res.unwrap();
    assert_eq!(reply, content);

    // 2. AuthService LoginPs3Cert over the same port binds to the forwarded IP, not 127.0.0.1.
    let login_body = "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><LoginPs3Cert xmlns=\"http://gamespy.net/AuthService/\"><version>1</version><gameid>1</gameid><partnercode>0</partnercode><namespaceid>0</namespaceid><npticket><Value>synthetic-ticket</Value></npticket></LoginPs3Cert></s:Body></s:Envelope>";
    let login_raw = format!(
        "POST /AuthService/AuthService.asmx HTTP/1.1\r\nHost: alpha-auth.invalid\r\nX-Real-IP: 203.0.113.5\r\nContent-Type: text/xml\r\nContent-Length: {}\r\n\r\n{login_body}",
        login_body.len()
    );
    let (res, reply) = http.send(login_raw.as_bytes()).await;
    res.unwrap();
    let reply_text = String::from_utf8(reply).unwrap();
    assert!(reply_text.starts_with("HTTP/1.1 200 OK"), "{reply_text}");
    assert_eq!(find_element(&reply_text, "responseCode"), Some("0"));
    let token = find_element(&reply_text, "authToken").unwrap().to_owned();
    let challenge = find_element(&reply_text, "partnerChallenge")
        .unwrap()
        .to_owned();

    // 3. RemoteAuth from a different forwarded IP is refused (proving 127.0.0.1 was not used).
    let remote_body = format!(
        "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><LoginRemoteAuth xmlns=\"http://gamespy.net/AuthService/\"><version>1</version><partnercode>0</partnercode><namespaceid>0</namespaceid><authtoken>{token}</authtoken><challenge>{challenge}</challenge></LoginRemoteAuth></s:Body></s:Envelope>"
    );
    let wrong_ip = format!(
        "POST /AuthService/AuthService.asmx HTTP/1.1\r\nHost: alpha-auth.invalid\r\nX-Real-IP: 203.0.113.9\r\nContent-Type: text/xml\r\nContent-Length: {}\r\n\r\n{remote_body}",
        remote_body.len()
    );
    let (res, reply) = http.send(wrong_ip.as_bytes()).await;
    assert!(res.is_err());
    let wrong_text = String::from_utf8(reply).unwrap();
    assert_ne!(find_element(&wrong_text, "responseCode"), Some("0"));
    assert!(find_element(&wrong_text, "certificate").is_none());

    // 4. RemoteAuth from the matching forwarded IP succeeds.
    let matching_ip = format!(
        "POST /AuthService/AuthService.asmx HTTP/1.1\r\nHost: alpha-auth.invalid\r\nX-Forwarded-For: 203.0.113.5\r\nContent-Type: text/xml\r\nContent-Length: {}\r\n\r\n{remote_body}",
        remote_body.len()
    );
    let (res, reply) = http.send(matching_ip.as_bytes()).await;
    res.unwrap();
    let ok_text = String::from_utf8(reply).unwrap();
    assert_eq!(find_element(&ok_text, "responseCode"), Some("0"));
    assert!(find_element(&ok_text, "certificate").is_some());

    fx.finish().await;
}

#[tokio::test]
async fn trust_identity_and_alpn_are_required() {
    let service = Service::new(1000);
    for (trust, name, alpn) in [
        (false, "localhost", ALPN),
        (true, "wrong.invalid", ALPN),
        (true, "localhost", b"wrong/1".as_slice()),
    ] {
        let client = service.certs.client(trust, alpn);
        assert!(
            tokio::time::timeout(
                Duration::from_secs(3),
                client
                    .connect(service.endpoint.local_addr().unwrap(), name)
                    .unwrap()
            )
            .await
            .unwrap()
            .is_err()
        );
        client.close(0u32.into(), b"test");
    }
    let (_endpoint, peer) = service.peer().await;
    authenticate(&peer, "").await;
    peer.connection.close(0u32.into(), b"test");
    service.finish().await;
}

#[tokio::test]
async fn handshake_validation_duplicates_and_reconnect_generations() {
    let service = Service::new(1000);
    let (_endpoint, peer) = service.peer().await;
    let config = registration("alpha", 9_007_199_254_740_993);
    assert_eq!(
        refusal(
            peer.call(RegisterRequest {
                registration: Some(config.clone())
            })
            .await
            .unwrap()
            .outcome
            .unwrap()
        ),
        RefusalCode::InvalidState
    );
    authenticate(&peer, "any value accepted").await;
    for invalid in [
        Registration {
            query_port: 65536,
            ..config.clone()
        },
        Registration {
            capabilities: vec![999],
            ..config.clone()
        },
        Registration {
            title_id: "../bad".into(),
            ..config.clone()
        },
    ] {
        assert_eq!(
            refusal(
                peer.call(RegisterRequest {
                    registration: Some(invalid)
                })
                .await
                .unwrap()
                .outcome
                .unwrap()
            ),
            RefusalCode::InvalidRegistration
        );
    }
    register(&peer, config.clone()).await;
    let old = service.registry.by_game(config.game_id).unwrap();
    let (_other_endpoint, other) = service.peer().await;
    authenticate(&other, "").await;
    assert_eq!(
        refusal(
            other
                .call(RegisterRequest {
                    registration: Some(config.clone())
                })
                .await
                .unwrap()
                .outcome
                .unwrap()
        ),
        RefusalCode::Conflict
    );
    let (_beta_endpoint, beta, beta_title) = service.title("beta", 2).await;
    peer.connection.close(0u32.into(), b"disconnect");
    removed(&service, config.game_id).await;
    register(&other, config.clone()).await;
    let replacement = service.registry.by_game(config.game_id).unwrap();
    assert_ne!(old.scope().id(), replacement.scope().id());
    service.registry.remove(&old);
    assert!(replacement.active());
    assert!(beta_title.active());
    assert!(beta.call(ActiveAccountsRequest {}).await.is_ok());
    assert!(
        other
            .call(DeregisterRequest {})
            .await
            .unwrap()
            .outcome
            .unwrap()
            .is_accepted()
    );
    removed(&service, config.game_id).await;
    service.finish().await;
}

#[tokio::test]
async fn concurrent_bidirectional_calls_binary_payloads_and_typed_refusals() {
    let service = Service::new(3000);
    let (_endpoint, peer, title) = service.title("alpha", 1).await;
    let responder = tokio::spawn(respond(peer.connection.clone()));
    assert!(title.login("reject".into()).await.unwrap().is_none());
    assert!(title.active());
    let mut calls = tokio::task::JoinSet::new();
    for _ in 0..16 {
        let peer = peer.clone();
        let title = title.clone();
        calls.spawn(async move {
            let (accounts, login) = tokio::join!(
                peer.call(ActiveAccountsRequest {}),
                title.login("ticket".into())
            );
            assert!(matches!(
                accounts.unwrap().result,
                Some(active_accounts_response::Result::Accounts(_))
            ));
            assert_eq!(login.unwrap().unwrap(), account());
        });
    }
    while let Some(result) = calls.join_next().await {
        result.unwrap();
    }
    let raw = vec![0, 255, 128, 13, 10, 0];
    assert_eq!(
        title
            .http(raw.clone(), "[::1]:65535".parse().unwrap())
            .await
            .unwrap(),
        Some(raw)
    );
    assert!(title.active());
    service.finish().await;
    responder.await.unwrap();
}

#[tokio::test]
async fn teardown_invalidates_tokens_tickets_active_hosts_and_scoped_work_only_for_owner() {
    let service = Service::new(1000);
    let (_endpoint, peer, title) = service.title("alpha", 1).await;
    let (_beta_endpoint, beta, other) = service.title("beta", 2).await;
    let token = title.tokens.issue(Player(account()), 1, 0).unwrap();
    let ticket = title
        .tokens
        .issue_login_ticket_for_peer(
            title.tokens.resolve(&token.auth_token, 1).unwrap(),
            "127.0.0.1".parse().unwrap(),
        )
        .unwrap();
    let other_token = other.tokens.issue(Player(account()), 2, 0).unwrap();
    let host: SocketAddr = "127.0.0.1:7777".parse().unwrap();
    let session_id = SessionId::new(host, [1, 2, 3, 4]);
    let baseline = gamespy_proto::qr2::BaselineKeys {
        hostname: Some(gamespy_proto::qr2::FieldValue::parse("Arena")),
        hostport: Some(7777),
        ..Default::default()
    };
    let mut custom = std::collections::HashMap::new();
    custom.insert(
        std::sync::Arc::<str>::from("s11"),
        gamespy_proto::qr2::FieldValue::Int(1),
    );
    let session_data = SessionData {
        preferences: (),
        source: host,
        advertised_port: 7777,
        local_port: None,
        natneg: true,
        baseline,
        custom,
    };
    title.heartbeat(session_id, session_data.clone(), std::time::Instant::now());
    let active_hosts = peer.call(ActiveHostsRequest {}).await.unwrap();
    let active_hosts_response::Result::Hosts(hosts) = active_hosts.result.unwrap() else {
        panic!()
    };
    assert_eq!(hosts.hosts[0].instance, [1, 2, 3, 4]);
    assert_eq!(hosts.hosts[0].keys.len(), 3);
    assert!(hosts.hosts[0].keys.iter().any(|k| k.name == "hostname" && k.value == "Arena"));
    assert!(hosts.hosts[0].keys.iter().any(|k| k.name == "hostport" && k.value == "7777"));
    assert!(hosts.hosts[0].keys.iter().any(|k| k.name == "s11" && k.value == "1"));
    // Exiting removes the host from ActiveHosts immediately (no retained history in daemon).
    assert!(title.exit(&session_id));
    assert!(peer.invoke(ActiveHostsRequest {}).await.unwrap().is_empty());
    title.heartbeat(session_id, session_data, std::time::Instant::now());
    assert_eq!(peer.invoke(ActiveHostsRequest {}).await.unwrap().len(), 1);
    let response = peer
        .call(TicketRequest {
            ticket: ticket.value().into(),
            peer: None,
        })
        .await
        .unwrap();
    assert!(matches!(
        response.result,
        Some(ticket_response::Result::Account(_))
    ));
    let response = beta
        .call(TicketRequest {
            ticket: ticket.value().into(),
            peer: None,
        })
        .await
        .unwrap();
    assert!(matches!(
        response.result,
        Some(ticket_response::Result::Refused(_))
    ));
    let scoped = title.scope();
    let inflight = tokio::spawn(async move { scoped.run(std::future::pending::<()>()).await });
    assert!(
        peer.call(DeregisterRequest {})
            .await
            .unwrap()
            .outcome
            .unwrap()
            .is_accepted()
    );
    assert!(!title.active());
    assert!(title.tokens.resolve(&token.auth_token, 1).is_err());
    assert!(
        title
            .tokens
            .resolve_login_ticket(ticket.value(), 1)
            .is_err()
    );
    assert!(title.listable(std::time::Instant::now()).is_empty());
    assert!(
        tokio::time::timeout(Duration::from_secs(1), inflight)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
    assert!(other.tokens.resolve(&other_token.auth_token, 2).is_ok());
    drop(ticket);
    tokio::time::timeout(Duration::from_secs(1), title.wait_closed())
        .await
        .unwrap();
    service.finish().await;
}

#[tokio::test]
async fn title_select_and_registered_keys_filter_typed_baseline_and_custom_fields() {
    let service = Service::new(1000);
    let (_endpoint, peer) = service.peer().await;
    authenticate(&peer, "").await;
    let mut reg = registration("custom-keys-title", 42);
    reg.boolean_fields = vec!["s11".into()];
    reg.registered_keys = vec!["PROPERTY_OPTION_1".into()];
    register(&peer, reg).await;
    let title = service.registry.by_game(42).unwrap();

    assert!(title.is_registered_key("s11"));
    assert!(title.is_registered_key("PROPERTY_OPTION_1"));
    assert!(!title.is_registered_key("hostname"));
    assert!(!title.is_registered_key("unregistered_junk"));
    let k1 = title.registered_key("s11").unwrap();
    let k2 = title.registered_key("s11").unwrap();
    assert!(std::sync::Arc::ptr_eq(&k1, &k2));

    let host: SocketAddr = "127.0.0.1:7777".parse().unwrap();
    let id = SessionId::new(host, [5, 6, 7, 8]);
    let baseline = gamespy_proto::qr2::BaselineKeys {
        hostname: Some(gamespy_proto::qr2::FieldValue::parse("Lobby")),
        numplayers: Some(2),
        maxplayers: Some(8),
        ..Default::default()
    };
    let mut custom = std::collections::HashMap::new();
    custom.insert(k1, gamespy_proto::qr2::FieldValue::Int(1));
    custom.insert(
        title.registered_key("PROPERTY_OPTION_1").unwrap(),
        gamespy_proto::qr2::FieldValue::parse("arena"),
    );
    let data = SessionData {
        preferences: (),
        source: host,
        advertised_port: 7777,
        local_port: None,
        natneg: true,
        baseline,
        custom,
    };
    let now = std::time::Instant::now();
    title.heartbeat(id, data, now);
    let live = title.listable(now);
    assert_eq!(
        title
            .select(
                "numplayers < maxplayers and s11 = 1 and PROPERTY_OPTION_1 = 'arena'",
                live.clone()
            )
            .len(),
        1
    );
    assert!(
        title
            .select("s11 = 0 or PROPERTY_OPTION_1 = 'other'", live)
            .is_empty()
    );
    service.finish().await;
}

#[tokio::test]
async fn timeout_cancels_pending_calls_and_preserves_other_title() {
    let service = Service::new(80);
    let (_endpoint, _peer, title) = service.title("alpha", 1).await;
    let (_beta_endpoint, beta, other) = service.title("beta", 2).await;
    let (a, b) = tokio::join!(title.login("one".into()), title.login("two".into()));
    assert!(a.is_err() && b.is_err());
    removed(&service, 1).await;
    assert!(!title.active());
    assert!(other.active());
    assert!(beta.call(ActiveAccountsRequest {}).await.is_ok());
    service.finish().await;
}

#[tokio::test]
async fn malformed_unknown_oversized_and_stalled_requests_close_registration() {
    #[derive(Clone, Copy)]
    enum MalformedCase {
        UnknownMethod,
        InvalidProtobuf,
        OversizedBody,
        StalledPrefix,
        WrongDirectionMethod,
    }
    let service = Service::new(200);
    for case in [
        MalformedCase::UnknownMethod,
        MalformedCase::InvalidProtobuf,
        MalformedCase::OversizedBody,
        MalformedCase::StalledPrefix,
        MalformedCase::WrongDirectionMethod,
    ] {
        let (_endpoint, peer, title) = service.title("alpha", 1).await;
        let (mut send, _recv) = peer.connection.open_bi().await.unwrap();
        match case {
            MalformedCase::UnknownMethod => {
                send.write_all(&999u32.to_be_bytes()).await.unwrap();
                send.finish().unwrap();
            }
            MalformedCase::InvalidProtobuf => {
                send.write_all(&(Method::ActiveAccounts as i32).to_be_bytes())
                    .await
                    .unwrap();
                send.write_all(&[0xff]).await.unwrap();
                send.finish().unwrap();
            }
            MalformedCase::OversizedBody => {
                send.write_all(&(Method::ActiveAccounts as i32).to_be_bytes())
                    .await
                    .unwrap();
                let _ = send.write_all(&vec![0; MAX_MESSAGE_BYTES + 1]).await;
                let _ = send.finish();
            }
            MalformedCase::StalledPrefix => {
                send.write_all(&[0]).await.unwrap();
            }
            MalformedCase::WrongDirectionMethod => {
                send.write_all(&(Method::Login as i32).to_be_bytes())
                    .await
                    .unwrap();
                send.finish().unwrap();
            }
        }
        tokio::time::timeout(Duration::from_secs(3), peer.connection.closed())
            .await
            .unwrap();
        removed(&service, 1).await;
        assert!(!title.active());
    }
    service.finish().await;
}

#[tokio::test]
async fn message_size_failures_are_distinct_from_protocol_failures() {
    let service = Service::new(10000);
    let (_endpoint, peer, title) = service.title("alpha", 1).await;
    // Local rejection happens before opening a stream and keeps the peer usable.
    assert_eq!(
        peer.call(AuthenticateRequest {
            access_key: "x".repeat(MAX_MESSAGE_BYTES),
        })
        .await,
        Err(Failure::MessageTooLarge)
    );
    assert!(peer.call(ActiveAccountsRequest {}).await.is_ok());
    let connection = peer.connection.clone();
    let responder = tokio::spawn(async move {
        let (mut send, mut recv) = connection.accept_bi().await.unwrap();
        let (method, _) = rpc::read_request(&mut recv).await.unwrap();
        let oversized = vec![0; MAX_MESSAGE_BYTES + 1];
        assert_eq!(
            rpc::reply(&mut send, method, &oversized).await,
            Err(Failure::MessageTooLarge)
        );
        // Bypass the sender guard to exercise the receiver's Quinn size limit.
        let _ = send.write_all(&oversized).await;
        let _ = send.finish();
    });
    let report = title
        .login("SECRET_LOGIN_TICKET".into())
        .await
        .expect_err("oversized response must fail with MessageTooLarge");
    assert_eq!(*report.current_context(), Failure::MessageTooLarge);
    let flat = crate::report::flatten(&report).to_string();
    assert!(!flat.contains('\n'), "report was not flattened: {flat}");
    assert!(flat.contains("message_too_large"), "{flat}");
    assert!(flat.contains("direction=response"), "{flat}");
    assert!(flat.contains("method=Login"), "{flat}");
    assert!(
        flat.contains(&format!("limit_bytes={MAX_MESSAGE_BYTES}")),
        "{flat}"
    );
    assert!(
        !flat.contains("SECRET_LOGIN_TICKET"),
        "report disclosed ticket: {flat}"
    );
    responder.await.unwrap();
    removed(&service, 1).await;
    service.finish().await;
}

#[tokio::test]
async fn oversized_request_closes_with_message_size_reason() {
    let service = Service::new(10000);
    let (_endpoint, peer, _title) = service.title("alpha", 1).await;
    let (mut send, _recv) = peer.connection.open_bi().await.unwrap();
    send.write_all(&(Method::ActiveAccounts as i32).to_be_bytes())
        .await
        .unwrap();
    let _ = send.write_all(&vec![0; MAX_MESSAGE_BYTES + 1]).await;
    let _ = send.finish();
    let reason = tokio::time::timeout(Duration::from_secs(10), peer.connection.closed())
        .await
        .unwrap();
    let quinn::ConnectionError::ApplicationClosed(close) = reason else {
        panic!("expected application close, got {reason:?}");
    };
    assert_eq!(close.reason.as_ref(), b"message_too_large");
    assert_eq!(
        Failure::from_close_reason(close.error_code.into_inner(), close.reason.as_ref()),
        Some(Failure::MessageTooLarge)
    );
    removed(&service, 1).await;
    service.finish().await;
}

#[tokio::test]
async fn malformed_business_response_is_protocol_failure() {
    let service = Service::new(1000);
    let (_endpoint, peer, title) = service.title("alpha", 1).await;
    let connection = peer.connection.clone();
    let responder = tokio::spawn(async move {
        let (mut send, mut recv) = connection.accept_bi().await.unwrap();
        rpc::read_request(&mut recv).await.unwrap();
        rpc::reply(
            &mut send,
            Method::Login,
            &LoginResponse { result: None }.encode_to_vec(),
        )
        .await
        .unwrap();
    });
    let report = title
        .login("SECRET_LOGIN_TICKET".into())
        .await
        .expect_err("empty LoginResponse must fail with Protocol");
    assert_eq!(*report.current_context(), Failure::Protocol);
    let flat = crate::report::flatten(&report).to_string();
    assert!(!flat.contains('\n'), "report was not flattened: {flat}");
    assert!(flat.contains("missing response result"), "{flat}");
    assert!(flat.contains("title=alpha"), "{flat}");
    assert!(
        !flat.contains("SECRET_LOGIN_TICKET"),
        "report disclosed ticket: {flat}"
    );
    responder.await.unwrap();
    removed(&service, 1).await;
    service.finish().await;
}

#[tokio::test]
async fn registration_deadline_covers_unauthenticated_and_authenticated_connections() {
    let service = Service::timeouts(3000, 200);
    for authenticated in [false, true] {
        let (_endpoint, peer) = service.peer().await;
        if authenticated {
            authenticate(&peer, "").await;
        } else {
            assert_eq!(
                refusal(
                    peer.call(DeregisterRequest {})
                        .await
                        .unwrap()
                        .outcome
                        .unwrap()
                ),
                RefusalCode::InvalidState
            );
        }
        tokio::time::timeout(Duration::from_secs(2), peer.connection.closed())
            .await
            .unwrap();
        assert!(service.registry.snapshot().is_empty());
    }
    service.finish().await;
}

#[tokio::test]
async fn quic_rpc_concurrency_exceeds_legacy_16_without_capacity_errors() {
    const CONCURRENT: usize = 32;
    let service = Service::new(5000);
    let (_endpoint, peer, title) = service.title("alpha", 1).await;

    // Outgoing daemon -> frontend calls: 32 simultaneous calls (> legacy MAX_CONCURRENT_CALLS = 16).
    let mut calls = tokio::task::JoinSet::new();
    for _ in 0..CONCURRENT {
        let title = title.clone();
        calls.spawn(async move { title.login("ticket".into()).await });
    }
    let mut replies = Vec::with_capacity(CONCURRENT);
    for _ in 0..CONCURRENT {
        let (send, mut recv) = peer.connection.accept_bi().await.unwrap();
        assert_eq!(rpc::read_request(&mut recv).await.unwrap().0, Method::Login);
        replies.push(send);
    }
    assert!(title.active());
    for mut send in replies {
        rpc::reply(
            &mut send,
            Method::Login,
            &LoginResponse {
                result: Some(login_response::Result::Account(account())),
            }
            .encode_to_vec(),
        )
        .await
        .unwrap();
    }
    while let Some(result) = calls.join_next().await {
        assert!(result.unwrap().unwrap().is_some());
    }

    // Incoming frontend -> daemon calls: 32 simultaneous queries also succeed without capacity errors.
    let mut incoming = tokio::task::JoinSet::new();
    for _ in 0..CONCURRENT {
        let peer = peer.clone();
        incoming.spawn(async move { peer.invoke(ActiveAccountsRequest {}).await });
    }
    while let Some(result) = incoming.join_next().await {
        assert!(result.unwrap().unwrap().is_empty());
    }
    assert!(title.active());
    service.finish().await;
}

#[tokio::test]
async fn deregistration_ack_survives_cancellation_of_an_inflight_public_call() {
    let service = Service::new(1000);
    let (_endpoint, peer, title) = service.title("alpha", 1).await;
    let worker_title = title.clone();
    let worker = tokio::spawn(async move {
        worker_title
            .scope()
            .run(worker_title.login("pending".into()))
            .await
    });
    let (_reply, mut request) = peer.connection.accept_bi().await.unwrap();
    assert_eq!(
        rpc::read_request(&mut request).await.unwrap().0,
        Method::Login
    );
    assert!(
        peer.call(DeregisterRequest {})
            .await
            .unwrap()
            .outcome
            .unwrap()
            .is_accepted()
    );
    assert!(worker.await.unwrap().is_err());
    removed(&service, 1).await;
    tokio::time::timeout(Duration::from_secs(1), title.wait_closed())
        .await
        .unwrap();
    service.finish().await;
}

#[tokio::test]
async fn peer_invoke_separates_typed_refusals_from_fatal_wire_failures() {
    use crate::error::{CallError, RefusalReason};

    let service = Service::new(2000);
    let (_endpoint, peer) = service.peer().await;

    // Pre-authentication registration returns a non-fatal typed RefusalReason.
    assert_eq!(
        peer.invoke(RegisterRequest {
            registration: Some(registration("alpha", 1)),
        })
        .await,
        Err(CallError::Refused(RefusalReason::InvalidState))
    );

    // The peer stays live after a valid business refusal.
    peer.invoke(AuthenticateRequest {
        access_key: String::new(),
    })
    .await
    .unwrap();
    peer.invoke(RegisterRequest {
        registration: Some(registration("alpha", 1)),
    })
    .await
    .unwrap();

    // Missing ticket is a typed NotFound refusal; ActiveAccounts succeeds with Vec<Account>.
    assert_eq!(
        peer.invoke(TicketRequest {
            ticket: "absent-ticket".into(),
            peer: None,
        })
        .await,
        Err(CallError::Refused(RefusalReason::NotFound))
    );
    let accounts = peer.invoke(ActiveAccountsRequest {}).await.unwrap();
    assert!(accounts.is_empty());

    // Local pre-send MessageTooLarge surfaces as CallError::Failure without closing the peer.
    assert_eq!(
        peer.invoke(TicketRequest {
            ticket: "x".repeat(MAX_MESSAGE_BYTES),
            peer: None,
        })
        .await,
        Err(CallError::Failure(Failure::MessageTooLarge))
    );
    assert!(peer.invoke(ActiveAccountsRequest {}).await.is_ok());

    peer.invoke(DeregisterRequest {}).await.unwrap();
    removed(&service, 1).await;
    service.finish().await;
}

#[tokio::test]
async fn peer_invoke_closes_connection_on_malformed_response_and_parses_remote_close_reason() {
    use crate::error::CallError;

    // Exercise Peer::invoke against a responder that returns a missing LoginResponse oneof.
    let service = Service::new(2000);
    let (_endpoint, peer, title) = service.title("alpha", 1).await;
    let connection = peer.connection.clone();
    let responder = tokio::spawn(async move {
        let (mut send, mut recv) = connection.accept_bi().await.unwrap();
        rpc::read_request(&mut recv).await.unwrap();
        rpc::reply(
            &mut send,
            Method::Login,
            &LoginResponse { result: None }.encode_to_vec(),
        )
        .await
        .unwrap();
    });
    assert_eq!(
        title
            .peer
            .invoke(LoginRequest {
                ticket: "ticket".into(),
            })
            .await,
        Err(CallError::Failure(Failure::Protocol))
    );
    let closed = tokio::time::timeout(Duration::from_secs(3), peer.connection.closed())
        .await
        .unwrap();
    let quinn::ConnectionError::ApplicationClosed(close) = closed else {
        panic!("expected application close, got {closed:?}");
    };
    assert_eq!(
        Failure::from_close_reason(close.error_code.into_inner(), close.reason.as_ref()),
        Some(Failure::Protocol)
    );
    responder.await.unwrap();
    removed(&service, 1).await;

    // Exercise remote ApplicationClosed reason parsing during an active Peer::call.
    let (_endpoint2, peer2, title2) = service.title("beta", 2).await;
    let closer_peer = peer2.clone();
    let closer = tokio::spawn(async move {
        let (_send, mut recv) = closer_peer.connection.accept_bi().await.unwrap();
        rpc::read_request(&mut recv).await.unwrap();
        closer_peer.close(Failure::MessageTooLarge);
    });
    assert_eq!(
        title2
            .peer
            .call(LoginRequest {
                ticket: "ticket".into(),
            })
            .await,
        Err(Failure::MessageTooLarge)
    );
    closer.await.unwrap();
    removed(&service, 2).await;
    service.finish().await;
}

#[test]
fn title_query_reports_redacted_wire_error_context_on_malformed_requests() {
    let invalid_cred = CredentialActiveRequest {
        credential_id: vec![0xaa; 12],
    }
    .encode_to_vec();
    let cred_report = Title::query(None, Method::CredentialActive, &invalid_cred).unwrap_err();
    assert_eq!(*cred_report.current_context(), Failure::Protocol);
    let cred_flat = crate::report::flatten(&cred_report).to_string();
    assert!(!cred_flat.contains('\n'), "{cred_flat}");
    assert!(
        cred_flat.contains("invalid credential_id length 12"),
        "{cred_flat}"
    );

    let missing_peer = VerifyCredentialRequest {
        request_body: b"SECRET_SOAP_BODY".to_vec(),
        content_type: Some("text/xml".into()),
        peer: None,
    }
    .encode_to_vec();
    let peer_report = Title::query(None, Method::VerifyCredential, &missing_peer).unwrap_err();
    assert_eq!(*peer_report.current_context(), Failure::Protocol);
    let peer_flat = crate::report::flatten(&peer_report).to_string();
    assert!(!peer_flat.contains('\n'), "{peer_flat}");
    assert!(
        peer_flat.contains("invalid socket address payload"),
        "{peer_flat}"
    );
    assert!(
        !peer_flat.contains("SECRET_SOAP_BODY"),
        "report disclosed request body: {peer_flat}"
    );

    let mut malformed = vec![0x0a, 0xff];
    malformed.extend_from_slice(b"SECRET_QUERY_TICKET");
    let decode_report = Title::query(None, Method::Ticket, &malformed).unwrap_err();
    assert_eq!(*decode_report.current_context(), Failure::Protocol);
    let decode_flat = crate::report::flatten(&decode_report).to_string();
    assert!(!decode_flat.contains('\n'), "{decode_flat}");
    assert!(
        decode_flat.contains("malformed protobuf payload"),
        "{decode_flat}"
    );
    assert!(
        !decode_flat.contains("SECRET_QUERY_TICKET"),
        "report disclosed ticket: {decode_flat}"
    );
}

#[tokio::test]
async fn incoming_rpc_failure_emits_single_flattened_warning_with_context() {
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::prelude::*;

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);
    struct Guard(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Guard {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
        type Writer = Guard;
        fn make_writer(&'a self) -> Self::Writer {
            Guard(self.0.clone())
        }
    }

    crate::report::install_hooks();
    let capture = Capture::default();
    let subscriber = tracing_subscriber::registry()
        .with(rootcause_tracing::RootcauseLayer)
        .with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(capture.clone()),
        );
    // Keep two live Dispatch instances so tracing-core disables its single-dispatcher
    // fast path; otherwise a concurrent test thread without a subscriber could register a
    // callsite first and cache Interest::never() process-wide.
    let _multi_dispatch_guard = tracing::Dispatch::new(tracing_subscriber::registry());
    let dispatch = tracing::Dispatch::new(subscriber);
    let _guard = tracing::dispatcher::set_default(&dispatch);

    let service = Service::new(2000);
    let (_endpoint, peer, _title) = service.title("alpha", 1).await;
    let (mut send, _recv) = peer.connection.open_bi().await.unwrap();
    send.write_all(&(Method::Ticket as i32).to_be_bytes())
        .await
        .unwrap();
    let mut bad_body = vec![0x0a, 0xff];
    bad_body.extend_from_slice(b"SECRET_INCOMING_TICKET");
    send.write_all(&bad_body).await.unwrap();
    send.finish().unwrap();

    tokio::time::timeout(Duration::from_secs(3), peer.connection.closed())
        .await
        .unwrap();
    removed(&service, 1).await;
    service.finish().await;

    let logs = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    let failure_lines: Vec<_> = logs
        .lines()
        .filter(|line| line.contains("event=\"failure\""))
        .collect();
    assert_eq!(
        failure_lines.len(),
        1,
        "expected exactly one failure warning log, got:\n{logs}"
    );
    let line = failure_lines[0];
    assert!(line.contains("category=\"protocol\""), "{line}");
    assert!(line.contains("frontend=\"alpha\""), "{line}");
    assert!(line.contains("malformed protobuf payload"), "{line}");
    assert!(
        !logs.contains("SECRET_INCOMING_TICKET"),
        "logs disclosed incoming ticket:\n{logs}"
    );
}

#[tokio::test]
async fn detached_session_survives_gp_disconnect_for_sake_and_competition_and_purges_on_deregister()
{
    use gamespy_runtime::gp::Ticket as _;

    let mut config = registration("mk9vita", 4543);
    config.product_id = 14182;
    config.http_hosts = vec!["alpha-auth.invalid".into()];
    config.detached_session_ttl_seconds = 300;
    let fx = RemoteAuthFixture::with_config(vec![4543], 0, 1, None, config, None).await;
    let source: SocketAddr = "127.0.0.1:23456".parse().unwrap();

    // 1. LoginPs3Cert -> LoginRemoteAuth
    let (token, _, comp_body) = fx.full_remote_auth(4543, source).await;

    // 2. Undelivered GP ticket still revokes immediately on drop (never detaches).
    let record = fx.title.tokens.resolve(&token, 4543).unwrap();
    let undelivered = gamespy_runtime::gp::Backend::issue_login_ticket_for_peer(
        &*fx.title,
        record.clone(),
        source.ip(),
    )
    .unwrap();
    let undelivered_value = undelivered.value().to_owned();
    drop(undelivered);
    assert!(matches!(
        fx.peer
            .call(TicketRequest {
                ticket: undelivered_value,
                peer: Some(source.ip().into()),
            })
            .await
            .unwrap()
            .result,
        Some(ticket_response::Result::Refused(_))
    ));

    // 2b. Dropping a delivered GP ticket without calling finish (e.g. scope
    //     revocation / cancellation) fails closed and revokes immediately even
    //     on a detached-session title.
    let cancelled = gamespy_runtime::gp::Backend::issue_login_ticket_for_preauth(
        &*fx.title,
        record.clone(),
        source.ip(),
        &token,
    )
    .unwrap();
    let cancelled_value = cancelled.value().to_owned();
    let active_cancelled = cancelled.deliver();
    drop(active_cancelled);
    assert!(matches!(
        fx.peer
            .call(TicketRequest {
                ticket: cancelled_value,
                peer: Some(source.ip().into()),
            })
            .await
            .unwrap()
            .result,
        Some(ticket_response::Result::Refused(_))
    ));

    // 3. Delivered GP ticket detaches on explicit \logout\ (simulating MK9's immediate \logout\).
    use gamespy_runtime::gp::ActiveTicket as _;
    let ticket = gamespy_runtime::gp::Backend::issue_login_ticket_for_preauth(
        &*fx.title,
        record,
        source.ip(),
        &token,
    )
    .unwrap();
    let ticket_value = ticket.value().to_owned();
    let active = ticket.deliver();
    active.finish(gamespy_runtime::gp::SessionEndReason::Logout);

    // Both SAKE Ticket and Competition VerifyCredential / CredentialActive stay valid.
    assert!(matches!(
        fx.peer
            .call(TicketRequest {
                ticket: ticket_value.clone(),
                peer: Some(source.ip().into()),
            })
            .await
            .unwrap()
            .result,
        Some(ticket_response::Result::Account(_))
    ));
    let verify_credential_response::Result::Principal(principal) =
        fx.verify(comp_body, source).await
    else {
        panic!("expected detached credential to verify after GP disconnect")
    };
    assert!(fx.is_active(&principal.credential_id).await);

    // 4. Title deregistration immediately purges all detached tickets and bindings.
    fx.peer.invoke(DeregisterRequest {}).await.unwrap();
    removed(&fx.service, 4543).await;
    assert!(
        fx.title
            .tokens
            .resolve_login_ticket(&ticket_value, 4543)
            .is_err()
    );
    fx.finish().await;
}

#[tokio::test]
async fn inlined_motd_routes_multiple_titles_with_frontend_override_and_empty_200_fallback() {
    let authority = test_authority();
    let service = Service::new(3000);

    // Title 1: mk9vita (http_enabled, frontend refuses /motd/motd.asp -> daemon synthesizes empty 200 OK).
    let mut mk9 = registration("mk9vita", 4543);
    mk9.product_id = 14182;
    mk9.http_hosts = vec!["mk9vita.sake.gamespy.com".into()];
    let (_ep1, peer1, _) = service.register_title(mk9).await;
    let responder1 = spawn_http_responder(peer1.connection.clone(), |_| {
        http_response::Result::Refused(Refusal {
            code: RefusalCode::NotFound as i32,
        })
    });

    // Title 2: beta (http_enabled, frontend serves custom MOTD response).
    let mut beta = registration("beta", 2);
    beta.product_id = 200;
    beta.http_hosts = vec!["beta.sake.gamespy.com".into()];
    let (_ep2, peer2, _) = service.register_title(beta).await;
    let responder2 = spawn_http_responder(peer2.connection.clone(), |_| {
        http_response::Result::Raw(gamespy_proto::http::response(
            200,
            "OK",
            "text/plain",
            "custom-motd",
            false,
        ))
    });

    // Title 3: gamma (no Http capability -> daemon synthesizes empty 200 OK without RPC).
    let mut gamma = registration("gamma", 3);
    gamma.product_id = 300;
    gamma.capabilities = vec![Capability::Login as i32, Capability::Profile as i32];
    gamma.http_hosts = vec!["gamma.auth.invalid".into()];
    let (_ep3, _peer3, _) = service.register_title(gamma).await;

    let http = HttpServer::new(&authority, &service.registry);
    let empty_ok = gamespy_proto::http::response(200, "OK", "text/plain", "", false);

    // 1. MK9 Vita ptTrackUsage on shared unclaimed motd.gamespy.com -> empty 200 OK fallback.
    let (res, reply) = http
        .send(b"GET /motd/motd.asp?userid=1&productid=14182&versionuniqueid=1.0&distid=0&uniqueid=abc&gamename=mk9vita HTTP/1.1\r\nHost: motd.gamespy.com\r\n\r\n")
        .await;
    res.unwrap();
    assert_eq!(reply, empty_ok);

    // 2. Beta on shared unclaimed custom MOTD host -> frontend custom MOTD reply.
    let (res, reply) = http
        .send(b"GET /motd/motd.asp?productid=200&gamename=beta HTTP/1.1\r\nHost: motd.custom.invalid\r\n\r\n")
        .await;
    res.unwrap();
    assert!(reply.starts_with(b"HTTP/1.1 200 OK") && reply.ends_with(b"custom-motd"));

    // 3. Gamma resolved by productid alone without Http capability -> empty 200 OK.
    let (res, reply) = http
        .send(b"GET /motd/motd.asp?productid=300 HTTP/1.1\r\nHost: motd.gamespy.com\r\n\r\n")
        .await;
    res.unwrap();
    assert_eq!(reply, empty_ok);

    // 4. Mismatched gamename/productid, host conflict, duplicate param, and unknown title fail closed (404) without disclosing query text.
    for bad in [
        b"GET /motd/motd.asp?productid=99999&gamename=mk9vita HTTP/1.1\r\nHost: motd.gamespy.com\r\n\r\n".as_slice(),
        b"GET /motd/motd.asp?gamename=mk9vita HTTP/1.1\r\nHost: beta.sake.gamespy.com\r\n\r\n".as_slice(),
        b"GET /motd/motd.asp?gamename=SECRET_UNKNOWN_GAME HTTP/1.1\r\nHost: motd.gamespy.com\r\n\r\n".as_slice(),
        b"GET /motd/motd.asp?gamename=mk9vita&gamename=beta HTTP/1.1\r\nHost: motd.gamespy.com\r\n\r\n".as_slice(),
        b"GET /motd/motd.asp HTTP/1.1\r\nHost: motd.gamespy.com\r\n\r\n".as_slice(),
    ] {
        let (res, reply) = http.send(bad).await;
        let err = res.expect_err("invalid motd request must fail");
        assert!(reply.starts_with(b"HTTP/1.1 404 Not Found"));
        let flat = crate::report::flatten(&err).to_string();
        assert!(!flat.contains("SECRET_UNKNOWN_GAME"), "{flat}");
    }

    service.finish().await;
    responder1.await.unwrap();
    responder2.await.unwrap();
}

#[tokio::test]
async fn binary_dime_submit_report_routes_by_game_id_even_without_http_hosts() {
    let authority = test_authority();
    let service = Service::new(3000);
    let mut reg = registration("idonly", 77);
    reg.http_hosts.clear();
    let (_ep1, peer1, _) = service.register_title(reg).await;
    let responder = spawn_http_responder(peer1.connection.clone(), |body| {
        let req: crate::api::HttpRequest = rpc::decode(&body).unwrap();
        assert!(req.raw.contains(&0xff));
        http_response::Result::Raw(gamespy_proto::http::response(
            200, "OK", "text/xml", "<ok/>", false,
        ))
    });

    let soap = format!(
        "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><SubmitReport xmlns=\"{}\"><GameId>77</GameId></SubmitReport></s:Body></s:Envelope>",
        gamespy_proto::competition::NAMESPACE
    );
    let mut dime = dime_record(
        0x0c,
        0x20,
        &[],
        b"http://schemas.xmlsoap.org/soap/envelope/",
        soap.as_bytes(),
    );
    dime.extend_from_slice(&dime_record(
        0x0a,
        0x10,
        b"report",
        b"application/bin",
        &[0x01, 0x00, 0xff, 0xfe],
    ));
    let mut raw = format!(
        "POST /CompetitionService/CompetitionService.asmx HTTP/1.1\r\nHost: unconfigured.invalid\r\nContent-Type: application/dime\r\nContent-Length: {}\r\n\r\n",
        dime.len()
    )
    .into_bytes();
    raw.extend_from_slice(&dime);

    let http = HttpServer::new(&authority, &service.registry);
    let (res, reply) = http.send(&raw).await;
    res.expect("binary DIME SubmitReport should route by GameId");
    assert!(reply.starts_with(b"HTTP/1.1 200 OK") && reply.ends_with(b"<ok/>"));

    service.finish().await;
    responder.await.unwrap();
}

#[tokio::test]
async fn failed_gp_delivery_does_not_wipe_pending_remote_auth_retry() {
    use gamespy_runtime::gp::Ticket as _;

    let fx = RemoteAuthFixture::alpha(vec![1]).await;
    let source: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let (token, _, comp_body) = fx.full_remote_auth(1, source).await;

    // First GP login attempt drops before mark_delivered() (e.g. \lc\2 write failed).
    let record = fx.title.tokens.resolve(&token, 1).unwrap();
    let failed_attempt = gamespy_runtime::gp::Backend::issue_login_ticket_for_preauth(
        &*fx.title,
        record.clone(),
        source.ip(),
        &token,
    )
    .unwrap();
    drop(failed_attempt);

    // Retrying GP login with the same preauth token must still bind and verify.
    let retry_ticket = gamespy_runtime::gp::Backend::issue_login_ticket_for_preauth(
        &*fx.title,
        record,
        source.ip(),
        &token,
    )
    .unwrap();
    let retry_active = retry_ticket.deliver();
    assert!(matches!(
        fx.verify(comp_body, source).await,
        verify_credential_response::Result::Principal(_)
    ));
    drop(retry_active);
    fx.finish().await;
}

#[tokio::test]
async fn concurrent_same_token_gp_logins_do_not_detach_remote_auth_liveness() {
    use gamespy_runtime::gp::Ticket as _;

    let fx = RemoteAuthFixture::alpha(vec![1]).await;
    let source: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let (token, _, comp_body) = fx.full_remote_auth(1, source).await;

    let record = fx.title.tokens.resolve(&token, 1).unwrap();
    let ticket_a = gamespy_runtime::gp::Backend::issue_login_ticket_for_preauth(
        &*fx.title,
        record.clone(),
        source.ip(),
        &token,
    )
    .unwrap();
    let ticket_b = gamespy_runtime::gp::Backend::issue_login_ticket_for_preauth(
        &*fx.title,
        record,
        source.ip(),
        &token,
    )
    .unwrap();

    // Ticket B delivers first, then Ticket A delivers and supersedes Ticket B.
    let active_b = ticket_b.deliver();
    let active_a = ticket_a.deliver();
    drop(active_b);

    // Winning Ticket A remains bound to the retained RemoteAuth credential.
    let verify_credential_response::Result::Principal(principal) =
        fx.verify(comp_body, source).await
    else {
        panic!("expected RemoteAuth verification to stay live under winning GP session");
    };
    assert!(fx.is_active(&principal.credential_id).await);

    drop(active_a);
    assert!(!fx.is_active(&principal.credential_id).await);
    fx.finish().await;
}

#[tokio::test]
async fn clean_deregister_closes_quic_with_zero_error_code() {
    let service = Service::new(3000);
    let (_endpoint, peer, _title) = service.title("alpha", 1).await;
    peer.invoke(DeregisterRequest {}).await.unwrap();
    let closed = tokio::time::timeout(Duration::from_secs(3), peer.connection.closed())
        .await
        .expect("deregister must close the QUIC connection");
    match closed {
        quinn::ConnectionError::ApplicationClosed(close) => {
            assert_eq!(close.error_code, 0u32.into());
            assert_eq!(
                Failure::from_close_reason(close.error_code.into_inner(), &close.reason),
                None,
                "clean deregister must not classify as a fatal Failure"
            );
        }
        other => panic!("expected clean ApplicationClosed(0), got {other:?}"),
    }
    service.finish().await;
}

#[tokio::test]
async fn ipv4_mapped_ipv6_gp_login_matches_ipv4_auth_and_ticket_queries() {
    use gamespy_runtime::gp::Ticket as _;

    let fx = RemoteAuthFixture::alpha(vec![1]).await;
    let ipv4_peer: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let mapped_peer: SocketAddr = "[::ffff:127.0.0.1]:54321".parse().unwrap();
    let (token, challenge) = fx.ps3_login(1, ipv4_peer).await;
    let issued = fx.remote_auth(&token, &challenge, mapped_peer).await;
    assert_eq!(find_element(&issued, "responseCode"), Some("0"));

    // GP connects on dual-stack `[::]` as `::ffff:127.0.0.1`.
    let record = fx.title.tokens.resolve(&token, 1).unwrap();
    let ticket = gamespy_runtime::gp::Backend::issue_login_ticket_for_preauth(
        &*fx.title,
        record,
        mapped_peer.ip(),
        &token,
    )
    .unwrap();
    let ticket_value = ticket.value().to_owned();
    let active = ticket.deliver();

    // Ticket & ProfilePeer queries passing plain IPv4 must match the mapped GP peer.
    let ticket_account = fx
        .peer
        .invoke(TicketRequest {
            ticket: ticket_value,
            peer: Some(ipv4_peer.ip().into()),
        })
        .await
        .unwrap();
    assert_eq!(ticket_account, account());
    let peer_account = fx
        .peer
        .invoke(crate::api::ProfilePeerRequest {
            profile_id: account().profile_id,
            peer: Some(ipv4_peer.ip().into()),
        })
        .await
        .unwrap();
    assert_eq!(peer_account, account());

    drop(active);
    fx.finish().await;
}

async fn gp_read_frame(stream: &mut tokio::net::TcpStream) -> String {
    use tokio::io::AsyncReadExt;
    tokio::time::timeout(Duration::from_secs(3), async {
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\\final\\") {
            bytes.push(stream.read_u8().await.unwrap());
        }
        String::from_utf8(bytes).unwrap()
    })
    .await
    .unwrap()
}

fn gp_field_value<'a>(message: &'a str, key: &str) -> &'a str {
    let fields: Vec<_> = message.split('\\').collect();
    fields
        .windows(2)
        .find_map(|pair| (pair[0] == key).then_some(pair[1]))
        .unwrap()
}

async fn gp_connect_and_login(
    gp_socket: &gamespy_runtime::gp::SessionSocket<crate::state::Title>,
    addr: SocketAddr,
    token: &str,
    challenge: &str,
    game_name: &str,
) -> (tokio::task::JoinHandle<()>, tokio::net::TcpStream, String) {
    use tokio::io::AsyncWriteExt;
    let (accepted, connected) =
        tokio::join!(gp_socket.accept(), tokio::net::TcpStream::connect(addr));
    let mut session = accepted.unwrap();
    let task = tokio::spawn(async move {
        let _ = session.run().await;
        let _ = session.close().await;
    });
    let mut stream = connected.unwrap();
    let offered = gp_read_frame(&mut stream).await;
    let server_challenge = gp_field_value(&offered, "challenge");
    let proof =
        gamespy_proto::gp::expected_client_response(challenge, token, server_challenge, "client");
    stream
        .write_all(
            format!(
                "\\login\\\\challenge\\client\\authtoken\\{token}\\response\\{proof}\\gamename\\{game_name}\\final\\"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let reply = gp_read_frame(&mut stream).await;
    (task, stream, reply)
}

#[tokio::test]
async fn same_auth_token_gp_reconnect_preserves_remote_auth_and_supersedes_old_gp_session() {
    use gamespy_runtime::gp;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let fx = RemoteAuthFixture::alpha(vec![1]).await;
    let source: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let (gp_socket, gp_addr) = fx.gp_socket();
    let (token, challenge, comp_body) = fx.full_remote_auth(1, source).await;

    // GP connection #1 logs in.
    let (gp1_session_res, mut gp1_client, reply1) =
        gp_connect_and_login(&gp_socket, gp_addr, &token, &challenge, "alpha").await;
    assert!(reply1.starts_with("\\lc\\2\\"));
    let verify_credential_response::Result::Principal(principal) =
        fx.verify(comp_body.clone(), source).await
    else {
        panic!("expected verified principal on first GP connection");
    };

    // GP connection #2 reconnects with the SAME auth_token while #1 is still open.
    let (gp2_task, mut gp2_client, reply2) =
        gp_connect_and_login(&gp_socket, gp_addr, &token, &challenge, "alpha").await;
    assert!(reply2.starts_with("\\lc\\2\\"));

    // GP connection #1 must be immediately kicked with fatal error 256.
    let mut kicked = String::new();
    tokio::time::timeout(
        Duration::from_secs(3),
        gp1_client.read_to_string(&mut kicked),
    )
    .await
    .expect("superseded GP connection must close immediately")
    .unwrap();
    assert_eq!(
        kicked,
        gamespy_proto::gp::error_message(
            gp::error_code::GENERAL,
            "Session replaced by newer login"
        )
    );
    gp1_session_res.await.unwrap();

    // RemoteAuth credential MUST stay active & verifiable across the handover!
    assert!(fx.is_active(&principal.credential_id).await);
    assert!(matches!(
        fx.verify(comp_body.clone(), source).await,
        verify_credential_response::Result::Principal(_)
    ));
    assert_eq!(
        fx.peer.invoke(ActiveAccountsRequest {}).await.unwrap().len(),
        1
    );

    // Non-detached \logout\ on GP connection #2 makes the credential inactive while GP is
    // offline, but preserves `auth_token` and the remembered credential so a subsequent
    // same-token GP reconnect re-activates Competition seamlessly.
    gp2_client.write_all(b"\\logout\\\\final\\").await.unwrap();
    gp2_task.await.unwrap();
    assert!(!fx.is_active(&principal.credential_id).await);
    assert!(matches!(
        fx.verify(comp_body.clone(), source).await,
        verify_credential_response::Result::Refused(_)
    ));
    assert!(fx.title.tokens.resolve(&token, 1).is_ok());

    // GP connection #3 reconnects using the preserved auth_token without re-calling LoginPs3Cert.
    let (gp3_task, mut gp3_client, reply3) =
        gp_connect_and_login(&gp_socket, gp_addr, &token, &challenge, "alpha").await;
    assert!(reply3.starts_with("\\lc\\2\\"));
    assert!(fx.is_active(&principal.credential_id).await);
    assert!(matches!(
        fx.verify(comp_body, source).await,
        verify_credential_response::Result::Principal(_)
    ));
    gp3_client.write_all(b"\\logout\\\\final\\").await.unwrap();
    gp3_task.await.unwrap();
    fx.finish().await;
}

#[tokio::test]
async fn full_relogin_supersedes_old_credential_and_rapid_relogins_are_not_throttled() {
    use gamespy_runtime::gp::{self, Ticket as _};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let fx = RemoteAuthFixture::alpha(vec![1]).await;
    let source: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let (gp_socket, gp_addr) = fx.gp_socket();

    // Login #1 (full CertLogin + RemoteAuth + GP).
    let (token1, challenge1, comp_body1) = fx.full_remote_auth(1, source).await;
    let (gp1_task, mut gp1_client, reply1) =
        gp_connect_and_login(&gp_socket, gp_addr, &token1, &challenge1, "alpha").await;
    assert!(reply1.starts_with("\\lc\\2\\"));
    let verify_credential_response::Result::Principal(principal1) =
        fx.verify(comp_body1.clone(), source).await
    else {
        panic!("expected principal1");
    };

    // Login #2 (brand-new CertLogin + RemoteAuth + GP) while GP #1 is still open.
    let (token2, challenge2, comp_body2) = fx.full_remote_auth(1, source).await;
    let (gp2_task, mut gp2_client, reply2) =
        gp_connect_and_login(&gp_socket, gp_addr, &token2, &challenge2, "alpha").await;
    assert!(reply2.starts_with("\\lc\\2\\"));

    // GP #1 is kicked, token1 is revoked, principal1 is purged, principal2 is active.
    let mut kicked = String::new();
    tokio::time::timeout(
        Duration::from_secs(3),
        gp1_client.read_to_string(&mut kicked),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(kicked.contains(&format!("\\err\\{}", gp::error_code::GENERAL)));
    gp1_task.await.unwrap();
    assert!(matches!(
        fx.title.tokens.resolve(&token1, 1),
        Err(gamespy_runtime::session::TokenError::Unknown)
    ));
    assert!(!fx.is_active(&principal1.credential_id).await);
    assert!(matches!(
        fx.verify(comp_body1, source).await,
        verify_credential_response::Result::Refused(_)
    ));
    let verify_credential_response::Result::Principal(principal2) =
        fx.verify(comp_body2.clone(), source).await
    else {
        panic!("expected principal2");
    };
    assert_eq!(
        fx.peer.invoke(ActiveAccountsRequest {}).await.unwrap().len(),
        1
    );

    // After GP #2 logs out, rapid re-logins (>6/min) succeed with zero auth-layer throttling,
    // and delivering a new auth_token purges the previously remembered token2 + principal2.
    gp2_client.write_all(b"\\logout\\\\final\\").await.unwrap();
    gp2_task.await.unwrap();
    assert!(fx.title.tokens.resolve(&token2, 1).is_ok());

    for _round in 3..=10 {
        let (new_token, _) = fx.ps3_login(1, source).await;
        let record = fx.title.tokens.resolve(&new_token, 1).unwrap();
        let ticket = gp::Backend::issue_login_ticket_for_preauth(
            &*fx.title,
            record,
            source.ip(),
            &new_token,
        )
        .expect("rapid GP ticket issuance must not be throttled");
        let active = ticket.deliver();
        drop(active);
    }

    // Token2 and its remembered credential were purged when superseded by a newer token.
    assert!(matches!(
        fx.title.tokens.resolve(&token2, 1),
        Err(gamespy_runtime::session::TokenError::Unknown)
    ));
    assert!(!fx.is_active(&principal2.credential_id).await);
    assert!(matches!(
        fx.verify(comp_body2, source).await,
        verify_credential_response::Result::Refused(_)
    ));
    fx.finish().await;
}
