use super::*;

mod dispatch;

fn authority_pem() -> &'static [u8] {
    authority::tests::test_authority_pem()
}

fn login() -> Login {
    Login {
        game_id: 2188,
        identity: authority::Identity {
            partner_code: 33,
            namespace_id: 40,
            user_id: 7,
            profile_id: 8,
            profile_nick: "synthetic".into(),
            unique_nick: "test".into(),
            cdkey_hash: "00".repeat(16),
        },
        policy: authority::CertificatePolicy {
            length: 1,
            version: 1,
            expire_time: 1000,
            server_data: [42; 128],
        },
        peer_key: authority::PeerKey::from_pem(authority::tests::test_peer_pem()).unwrap(),
    }
}

fn request(method: &str, fields: &str) -> http::Request {
    http::Request {
        method: "POST".into(),
        target: "/AuthService/AuthService.asmx".into(),
        host: None,
        soap_action: None,
        keep_alive: true,
        body: format!(
            "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><{method} xmlns=\"{}\"><version>1</version><partnercode>33</partnercode><namespaceid>40</namespaceid>{fields}</{method}></s:Body></s:Envelope>",
            authservice::SOAP_NAMESPACE
        ),
    }
}

fn remote() -> http::Request {
    request(
        "LoginRemoteAuth",
        "<authtoken>secret-token</authtoken><challenge>secret-challenge</challenge>",
    )
}
