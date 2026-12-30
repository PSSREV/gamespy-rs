use gamespy_frontend_proto::*;

#[test]
fn stable_method_numbers_and_full_width_binary_roundtrip() {
    assert_eq!(
        [
            Method::Authenticate as u32,
            Method::Register as u32,
            Method::Deregister as u32,
            Method::Ticket as u32,
            Method::ActiveAccounts as u32,
            Method::ProfilePeer as u32,
            Method::ActiveHosts as u32,
            Method::Login as u32,
            Method::Profile as u32,
            Method::Http as u32,
            Method::RemoteAuth as u32,
            Method::AuthEvent as u32,
        ],
        [1, 2, 3, 4, 5, 6, 7, 101, 102, 103, 104, 105]
    );
    let registration = Registration {
        game_id: i64::MAX,
        partner_code: i64::MIN,
        token_ttl_seconds: u64::MAX,
        max_tokens: u32::MAX,
        registered_keys: vec!["s11".into(), "PROPERTY_OPTION_1".into()],
        gp_partner_id: Some(33),
        gp_namespace_id: Some(40),
        auth_dialects: vec![AuthDialect::WithGameId as i32],
        ..Default::default()
    };
    assert_eq!(
        Registration::decode(registration.encode_to_vec().as_slice()).unwrap(),
        registration
    );
    let address: std::net::SocketAddr = "[fe80::1%17]:65535".parse().unwrap();
    let http = HttpRequest {
        raw: vec![0, 255, 128, 0],
        peer: Some(address.into()),
    };
    assert_eq!(
        HttpRequest::decode(http.encode_to_vec().as_slice()).unwrap(),
        http
    );
    assert_eq!(
        std::net::SocketAddr::try_from(http.peer.unwrap()).unwrap(),
        address
    );
    assert!(
        std::net::IpAddr::try_from(IpAddress {
            address: Some(ip_address::Address::V4(vec![1]))
        })
        .is_err()
    );
    let mut socket: SocketAddress = "127.0.0.1:1"
        .parse::<std::net::SocketAddr>()
        .unwrap()
        .into();
    socket.port = 65536;
    assert!(std::net::SocketAddr::try_from(socket).is_err());
}

#[test]
fn assurance_is_explicit_and_unknown_values_are_not_upgraded() {
    let mut account = Account {
        subject: "test".into(),
        profile_id: u32::MAX,
        user_id: u32::MAX,
        nick: "Test".into(),
        assurance: Assurance::ClaimedUnverified as i32,
    };
    assert!(account.valid());
    account.nick = "a".repeat(MAX_ACCOUNT_NICK_BYTES);
    assert!(account.valid());
    for invalid_nick in [
        String::new(),
        "a".repeat(MAX_ACCOUNT_NICK_BYTES + 1),
        "bad nick".into(),
        "bad\\nick".into(),
        "bad\nnick".into(),
        "nonascii-\u{00e9}".into(),
        "final".into(),
        "FINAL".into(),
    ] {
        account.nick = invalid_nick;
        assert!(!account.valid(), "nick {:?} must be rejected", account.nick);
    }
    account.nick = "Test".into();
    account.assurance = 0;
    assert!(!account.valid());
    account.assurance = 77;
    assert!(
        !Account::decode(account.encode_to_vec().as_slice())
            .unwrap()
            .valid()
    );
}

#[test]
fn failure_wire_close_reason_roundtrips_fatal_categories_and_rejects_capacity() {
    for failure in [
        Failure::Timeout,
        Failure::Protocol,
        Failure::MessageTooLarge,
        Failure::Transport,
    ] {
        assert_eq!(failure.to_string(), failure.category());
        assert_eq!(Failure::from_category(failure.category()), Some(failure));
        assert_eq!(
            Failure::from_close_reason(u64::from(CLOSE_ERROR_CODE), failure.category().as_bytes()),
            Some(failure)
        );
        assert_eq!(
            Failure::from_close_reason(0, failure.category().as_bytes()),
            None
        );
    }
    assert_eq!(Failure::from_category("capacity"), Some(Failure::Capacity));
    assert_eq!(
        Failure::from_close_reason(u64::from(CLOSE_ERROR_CODE), b"capacity"),
        None
    );
    assert_eq!(
        Failure::from_close_reason(u64::from(CLOSE_ERROR_CODE), b"daemon stopped"),
        None
    );
    assert_eq!(
        Failure::from_close_reason(u64::from(CLOSE_ERROR_CODE), &[0xff, 0xfe]),
        None
    );
}

#[test]
fn method_prefix_rejects_unspecified_and_unknown_ids() {
    for method in [
        Method::Authenticate,
        Method::Register,
        Method::Deregister,
        Method::Ticket,
        Method::ActiveAccounts,
        Method::ProfilePeer,
        Method::ActiveHosts,
        Method::VerifyCredential,
        Method::CredentialActive,
        Method::Login,
        Method::Profile,
        Method::Http,
        Method::RemoteAuth,
        Method::AuthEvent,
    ] {
        assert_eq!(
            parse_method_prefix(encode_method_prefix(method)),
            Ok(method)
        );
    }
    assert_eq!(
        parse_method_prefix(0i32.to_be_bytes()),
        Err(WireError::InvalidMethod(0))
    );
    assert_eq!(
        parse_method_prefix(999i32.to_be_bytes()),
        Err(WireError::InvalidMethod(999))
    );
}

#[test]
fn response_parse_separates_valid_refusals_from_wire_violations() {
    let valid_account = Account {
        subject: "player".into(),
        profile_id: 10,
        user_id: 20,
        nick: "Player".into(),
        assurance: Assurance::ClaimedUnverified as i32,
    };

    assert_eq!(
        AuthenticateResponse {
            outcome: Some(Outcome::accepted()),
        }
        .parse(),
        Ok(Ok(()))
    );
    assert_eq!(
        RegisterResponse {
            outcome: Some(Outcome::refused_reason(RefusalReason::Conflict)),
        }
        .parse(),
        Ok(Err(RefusalReason::Conflict))
    );
    assert_eq!(
        RegisterResponse { outcome: None }.parse(),
        Err(WireError::MissingOutcome)
    );
    assert_eq!(
        RegisterResponse {
            outcome: Some(Outcome { result: None }),
        }
        .parse(),
        Err(WireError::MissingOutcome)
    );
    assert_eq!(
        RegisterResponse {
            outcome: Some(Outcome::refused(RefusalCode::Unspecified)),
        }
        .parse(),
        Err(WireError::InvalidRefusalCode(0))
    );
    assert_eq!(
        RegisterResponse {
            outcome: Some(Outcome {
                result: Some(outcome::Result::Refused(Refusal { code: 99 })),
            }),
        }
        .parse(),
        Err(WireError::InvalidRefusalCode(99))
    );

    assert_eq!(
        LoginResponse {
            result: Some(login_response::Result::Account(valid_account.clone())),
        }
        .parse(),
        Ok(Ok(valid_account.clone()))
    );
    assert_eq!(
        LoginResponse {
            result: Some(login_response::Result::Refused(
                RefusalReason::Rejected.into(),
            )),
        }
        .parse(),
        Ok(Err(RefusalReason::Rejected))
    );
    assert_eq!(
        LoginResponse { result: None }.parse(),
        Err(WireError::MissingResult)
    );
    let mut bad_account = valid_account.clone();
    bad_account.assurance = Assurance::Unspecified as i32;
    assert_eq!(
        LoginResponse {
            result: Some(login_response::Result::Account(bad_account.clone())),
        }
        .parse(),
        Err(WireError::InvalidAccount)
    );
    assert_eq!(
        ActiveAccountsResponse {
            result: Some(active_accounts_response::Result::Accounts(Accounts {
                accounts: vec![valid_account.clone(), bad_account],
            })),
        }
        .parse(),
        Err(WireError::InvalidAccount)
    );

    let peer: std::net::SocketAddr = "127.0.0.1:7777".parse().unwrap();
    let host = Host {
        peer: Some(peer.into()),
        instance: vec![1, 2, 3, 4],
        keys: vec![],
    };
    assert_eq!(
        ActiveHostsResponse {
            result: Some(active_hosts_response::Result::Hosts(Hosts {
                hosts: vec![host.clone()],
            })),
        }
        .parse(),
        Ok(Ok(vec![host.clone()]))
    );
    let mut bad_host = host;
    bad_host.instance = vec![1, 2, 3];
    assert_eq!(
        ActiveHostsResponse {
            result: Some(active_hosts_response::Result::Hosts(Hosts {
                hosts: vec![bad_host],
            })),
        }
        .parse(),
        Err(WireError::InvalidHostInstanceLength { actual: 3 })
    );

    let principal = CredentialPrincipal {
        account: Some(valid_account),
        game_id: 1,
        partner_code: 0,
        namespace_id: 0,
        expires_unix_seconds: 1234,
        credential_id: vec![1; 32],
        issuer_fingerprint: vec![2; 32],
        peer_key_fingerprint: vec![3; 32],
        registration_id: vec![4; 16],
    };
    assert_eq!(
        VerifyCredentialResponse {
            result: Some(verify_credential_response::Result::Principal(
                principal.clone(),
            )),
        }
        .parse(),
        Ok(Ok(principal.clone()))
    );
    let mut bad_principal = principal;
    bad_principal.credential_id = vec![1; 31];
    assert_eq!(
        VerifyCredentialResponse {
            result: Some(verify_credential_response::Result::Principal(bad_principal)),
        }
        .parse(),
        Err(WireError::InvalidCredentialPrincipal)
    );

    assert_eq!(
        HttpResponse {
            result: Some(http_response::Result::Raw(
                b"HTTP/1.1 200 OK\r\n\r\n".to_vec()
            )),
        }
        .parse(),
        Ok(Ok(b"HTTP/1.1 200 OK\r\n\r\n".to_vec()))
    );

    assert_eq!(
        RemoteAuthResponse::issue_normal().parse(),
        Ok(Ok(RemoteAuthDecision::IssueNormal))
    );
    assert_eq!(
        RemoteAuthResponse::raw_xml(b"<xml/>".to_vec()).parse(),
        Ok(Ok(RemoteAuthDecision::RawXml(b"<xml/>".to_vec())))
    );
    assert_eq!(
        RemoteAuthResponse::refused_reason(RefusalReason::Rejected).parse(),
        Ok(Err(RefusalReason::Rejected))
    );
    assert_eq!(
        RemoteAuthResponse { result: None }.parse(),
        Err(WireError::MissingResult)
    );
    assert_eq!(
        RemoteAuthResponse::raw_xml(Vec::new()).parse(),
        Err(WireError::InvalidRemoteAuthRawBytes {
            actual: 0,
            max: MAX_REMOTE_AUTH_RAW_BYTES,
        })
    );
    assert_eq!(
        RemoteAuthResponse::raw_xml(vec![b'x'; MAX_REMOTE_AUTH_RAW_BYTES + 1]).parse(),
        Err(WireError::InvalidRemoteAuthRawBytes {
            actual: MAX_REMOTE_AUTH_RAW_BYTES + 1,
            max: MAX_REMOTE_AUTH_RAW_BYTES,
        })
    );
    assert_eq!(AuthEventResponse::accepted().parse(), Ok(Ok(())));
    assert_eq!(
        AuthEventResponse::refused(RefusalCode::Rejected).parse(),
        Ok(Err(RefusalReason::Rejected))
    );
}

#[test]
fn call_error_and_wire_error_support_branching_and_redacted_logging() {
    let refused = CallError::from(RefusalReason::NotFound);
    assert_eq!(refused.refusal(), Some(RefusalReason::NotFound));
    assert_eq!(refused.failure(), None);
    assert_eq!(refused.category(), "not_found");
    assert_eq!(refused.to_string(), "refused: not_found");
    assert!(std::error::Error::source(&refused).is_some());

    let failed = CallError::from(Failure::MessageTooLarge);
    assert_eq!(failed.refusal(), None);
    assert_eq!(failed.failure(), Some(Failure::MessageTooLarge));
    assert_eq!(failed.category(), "message_too_large");
    assert_eq!(failed.to_string(), "message_too_large");
    assert!(std::error::Error::source(&failed).is_some());

    // Malformed protobuf bytes containing a secret string must not leak into WireError Display.
    let mut malformed = vec![0x0a, 0xff];
    malformed.extend_from_slice(b"SECRET_TICKET_VALUE");
    let decode_err = LoginRequest::decode(malformed.as_slice()).unwrap_err();
    let wire_err = WireError::from(decode_err);
    let display = wire_err.to_string();
    assert!(!display.contains("SECRET_TICKET_VALUE"), "{display}");
    assert!(std::error::Error::source(&wire_err).is_some());
}
