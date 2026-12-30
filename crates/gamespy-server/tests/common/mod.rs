#![allow(dead_code)]
use gamespy_frontend_proto::*;
use gamespy_server::rpc;
use std::sync::{Arc, OnceLock};

pub fn test_authority_pem() -> &'static [u8] {
    use rsa::pkcs8::{EncodePrivateKey, LineEnding};
    static PEM: OnceLock<Vec<u8>> = OnceLock::new();
    PEM.get_or_init(|| {
        let mut rng = getrandom::SysRng;
        let key = rsa::PrivateKey::new(&mut rng, 1024).unwrap();
        key.to_pkcs8_pem(LineEnding::LF)
            .unwrap()
            .as_bytes()
            .to_vec()
    })
}

pub struct Certificates {
    pub dir: tempfile::TempDir,
    pub der: rustls::pki_types::CertificateDer<'static>,
}
impl Certificates {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut params =
            rcgen::CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
                .unwrap();
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let signing_key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&signing_key).unwrap();
        std::fs::write(dir.path().join("cert.pem"), cert.pem()).unwrap();
        std::fs::write(dir.path().join("key.pem"), signing_key.serialize_pem()).unwrap();
        Self {
            dir,
            der: cert.der().clone(),
        }
    }
    pub fn client(&self, trust: bool, alpn: &[u8]) -> quinn::Endpoint {
        let mut roots = rustls::RootCertStore::empty();
        if trust {
            roots.add(self.der.clone()).unwrap();
        }
        let mut crypto = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        crypto.alpn_protocols = vec![alpn.to_vec()];
        let mut config = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(crypto).unwrap(),
        ));
        config.transport_config(Arc::new(rpc::transport()));
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(config);
        endpoint
    }
}
pub fn registration(title: &str, id: i64) -> Registration {
    Registration {
        title_id: title.into(),
        game_name: title.into(),
        game_id: id,
        product_id: id,
        partner_code: 0,
        namespace_id: 0,
        secret_key: "synthetic".into(),
        query_port: 7777,
        token_ttl_seconds: 300,
        max_tokens: 100,
        max_request_bytes: 1024 * 1024,
        boolean_fields: vec![],
        deferred_fields: vec![],
        http_hosts: vec![format!("{title}.invalid")],
        capabilities: vec![
            Capability::Login as i32,
            Capability::Profile as i32,
            Capability::Http as i32,
        ],
        detached_session_ttl_seconds: 0,
        registered_keys: vec![],
        gp_partner_id: None,
        gp_namespace_id: None,
        auth_dialects: vec![],
    }
}
pub fn account() -> Account {
    Account {
        subject: "synthetic".into(),
        profile_id: 100001,
        user_id: u32::MAX - 1,
        nick: "Synthetic".into(),
        assurance: Assurance::ClaimedUnverified as i32,
    }
}
pub async fn authenticate(peer: &rpc::Peer, access_key: &str) {
    assert!(
        peer.call(AuthenticateRequest {
            access_key: access_key.into()
        })
        .await
        .unwrap()
        .outcome
        .unwrap()
        .is_accepted()
    );
}
pub async fn register(peer: &rpc::Peer, registration: Registration) {
    assert!(
        peer.call(RegisterRequest {
            registration: Some(registration)
        })
        .await
        .unwrap()
        .outcome
        .unwrap()
        .is_accepted()
    );
}
pub async fn respond(connection: quinn::Connection) {
    let mut workers = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            stream = connection.accept_bi() => {
                let Ok((mut send, mut recv)) = stream else { break };
                workers.spawn(async move {
                    let (method, body) = rpc::read_request(&mut recv).await.unwrap();
                    let bytes = match method {
                        Method::Login => {
                            let req = LoginRequest::decode(body.as_slice()).unwrap();
                            let result = if req.ticket == "reject" { login_response::Result::Refused(Refusal { code: RefusalCode::Rejected as i32 }) }
                                else { login_response::Result::Account(account()) };
                            LoginResponse { result: Some(result) }.encode_to_vec()
                        },
                        Method::Profile => ProfileResponse { result: Some(profile_response::Result::Account(account())) }.encode_to_vec(),
                        Method::Http => {
                            let request = HttpRequest::decode(body.as_slice()).unwrap();
                            let _: std::net::SocketAddr = request.peer.unwrap().try_into().unwrap();
                            HttpResponse { result: Some(http_response::Result::Raw(request.raw)) }.encode_to_vec()
                        },
                        _ => panic!("unexpected method"),
                    };
                    let _ = rpc::reply(&mut send, method, &bytes).await;
                });
            },
            _ = workers.join_next(), if !workers.is_empty() => {},
        }
    }
    workers.shutdown().await;
}
