use super::*;

#[test]
fn construction_requires_valid_key() {
    assert!(Runtime::from_private_key_pem(b"").is_err());
    assert!(Runtime::from_private_key_pem(b"broken").is_err());
    let runtime = Runtime::from_private_key_pem(authority_pem()).unwrap();
    assert_eq!(format!("{runtime:?}"), "Runtime([redacted])");
}

#[test]
fn authentication_and_retention_precede_success() {
    let runtime = Runtime::from_private_key_pem(authority_pem()).unwrap();
    let mut binding = None;
    let handled = runtime.handle_request(
        &remote(),
        |_| panic!("wrong method"),
        |request| {
            assert_eq!(request.auth_token.as_deref(), Some("secret-token"));
            assert_eq!(request.challenge.as_deref(), Some("secret-challenge"));
            Ok(login())
        },
        |issued| {
            binding = Some(issued.clone());
            Ok(())
        },
    );
    assert!(binding.is_some());
    let Outcome::Reply { body, keep_alive } = handled.outcome else {
        panic!("reply required")
    };
    assert!(keep_alive);
    assert!(body.contains("<responseCode>0</responseCode>"));
    let certificate = authservice::parse_certificate(&body).unwrap();
    runtime.authority().verifier().verify(&certificate).unwrap();
    assert_eq!(certificate.namespace_id, 40);
    assert!(!handled.summary.contains("secret"));
}

#[test]
fn auth_scope_and_storage_failures_never_return_success_credentials() {
    let runtime = Runtime::from_private_key_pem(authority_pem()).unwrap();
    for failure in 0..5 {
        let mut retained = false;
        let answer = runtime.handle_request(
            &remote(),
            |_| panic!("wrong method"),
            |_| {
                if failure == 0 {
                    return Err(Refusal::Authentication);
                }
                let mut input = login();
                if failure == 1 {
                    input.identity.namespace_id = 41;
                }
                if failure == 2 {
                    input.identity.partner_code = 34;
                }
                if failure == 3 {
                    input.identity.profile_nick = "x".repeat(31);
                }
                Ok(input)
            },
            |_| {
                retained = true;
                Err(Refusal::Persistence)
            },
        );
        assert_eq!(retained, failure == 4);
        let Outcome::Reply { body, .. } = answer.outcome else {
            panic!("refusal required")
        };
        assert!(body.contains("<responseCode>1</responseCode>"));
        assert!(!body.contains("certificate"));
        assert!(!body.contains("peerkeyprivate"));
    }
}

#[test]
fn malformed_requests_never_call_application_and_cert_login_remains_typed() {
    let runtime = Runtime::from_private_key_pem(authority_pem()).unwrap();
    let mut malformed = remote();
    malformed.body = malformed.body.replace(
        "</namespaceid>",
        "</namespaceid><namespaceid>41</namespaceid>",
    );
    let handled = runtime.handle_request(
        &malformed,
        |_| panic!("must not call"),
        |_| panic!("must not call"),
        |_| panic!("must not call"),
    );
    assert!(matches!(handled.outcome, Outcome::Drop));
    assert!(!handled.summary.contains("secret-token"));
    let request = request(
        "LoginPs3Cert",
        "<gameid>2188</gameid><npticket><Value>opaque</Value></npticket>",
    );
    for accepted in [false, true] {
        let handled = runtime.handle_request(
            &request,
            |_| {
                if accepted {
                    Ok(CertLoginResponse {
                        auth_token: "opaque-token".into(),
                        partner_challenge: "challenge".into(),
                    })
                } else {
                    Err(Refusal::Authentication)
                }
            },
            |_| panic!("wrong method"),
            |_| panic!("must not retain"),
        );
        let Outcome::Reply { body, .. } = handled.outcome else {
            panic!("reply")
        };
        assert_eq!(body.contains("<responseCode>0</responseCode>"), accepted);
        assert_eq!(body.contains("authToken"), accepted);
    }
}

#[test]
fn with_game_id_dispatch_uses_dialect_roots_emits_timestamp_and_checks_game_id() {
    let runtime = Runtime::from_private_key_pem(authority_pem()).unwrap();

    // CertLogin WithGameId: success and refusal both use LoginPs3CertWithGameIdResult.
    let cert_req = request(
        "LoginPs3CertWithGameId",
        "<gameid>2188</gameid><npticket><Value>opaque</Value></npticket>",
    );
    for accepted in [true, false] {
        let handled = runtime.handle_request(
            &cert_req,
            |parsed| {
                assert_eq!(parsed.dialect, authservice::AuthDialect::WithGameId);
                if accepted {
                    Ok(CertLoginResponse {
                        auth_token: "opaque-token".into(),
                        partner_challenge: "challenge".into(),
                    })
                } else {
                    Err(Refusal::Authentication)
                }
            },
            |_| panic!("wrong method"),
            |_| panic!("must not retain"),
        );
        let Outcome::Reply { body, .. } = handled.outcome else {
            panic!("reply required")
        };
        assert!(body.contains("<LoginPs3CertWithGameIdResult"));
        assert!(body.contains("</LoginPs3CertWithGameIdResult>"));
        assert_eq!(body.contains("<responseCode>0</responseCode>"), accepted);
    }

    // RemoteAuth WithGameId: success uses LoginRemoteAuthWithGameIdResult + unsigned <timestamp>0</timestamp>.
    let remote_req = request(
        "LoginRemoteAuthWithGameId",
        "<gameid>2188</gameid><authtoken>secret-token</authtoken><challenge>secret-challenge</challenge>",
    );
    let mut binding = None;
    let handled = runtime.handle_request(
        &remote_req,
        |_| panic!("wrong method"),
        |parsed| {
            assert_eq!(parsed.dialect, authservice::AuthDialect::WithGameId);
            assert_eq!(parsed.game_id, Some(2188));
            Ok(login())
        },
        |issued| {
            binding = Some(issued.clone());
            Ok(())
        },
    );
    let binding = binding.expect("binding retained");
    let Outcome::Reply { body, .. } = handled.outcome else {
        panic!("reply required")
    };
    assert!(body.contains("<LoginRemoteAuthWithGameIdResult"));
    assert!(body.contains("<timestamp>0</timestamp>"));
    let parsed_cert = authservice::parse_certificate(&body).unwrap();
    assert_eq!(parsed_cert.timestamp.as_deref(), Some("0"));
    let verified = runtime.authority().verifier().verify(&parsed_cert).unwrap();
    assert_eq!(verified.id(), binding.id());

    // RemoteAuth WithGameId: game_id mismatch is refused before retention with WithGameIdResult root.
    let mismatch_req = request(
        "LoginRemoteAuthWithGameId",
        "<gameid>5692</gameid><authtoken>secret-token</authtoken><challenge>secret-challenge</challenge>",
    );
    let mut retained = false;
    let refused = runtime.handle_request(
        &mismatch_req,
        |_| panic!("wrong method"),
        |_| Ok(login()),
        |_| {
            retained = true;
            Ok(())
        },
    );
    assert!(!retained);
    let Outcome::Reply { body, .. } = refused.outcome else {
        panic!("refusal reply required")
    };
    assert!(body.contains("<LoginRemoteAuthWithGameIdResult"));
    assert!(body.contains("<responseCode>1</responseCode>"));
    assert!(!body.contains("<certificate>"));
}
