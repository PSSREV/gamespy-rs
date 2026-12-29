use super::*;

fn remote(fields: &str) -> String {
    format!(
        "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><LoginRemoteAuth xmlns=\"{SOAP_NAMESPACE}\"><version>1</version><partnercode>33</partnercode><namespaceid>40</namespaceid>{fields}</LoginRemoteAuth></s:Body></s:Envelope>"
    )
}

#[test]
fn strict_requests_decode_entities_and_reject_ambiguity() {
    let xml = remote("<challenge>x&amp;y</challenge><authtoken>a&lt;b</authtoken>");
    let AuthRequest::RemoteAuth(parsed) = parse_request_strict(&xml).unwrap() else {
        panic!("remote")
    };
    assert_eq!(parsed.dialect, AuthDialect::Standard);
    assert_eq!(parsed.game_id, None);
    assert_eq!(parsed.auth_token.as_deref(), Some("a<b"));
    assert_eq!(parsed.challenge.as_deref(), Some("x&y"));
    for bad in [
        xml.replace(
            "</namespaceid>",
            "</namespaceid><namespaceid>40</namespaceid>",
        ),
        xml.replace(
            "<namespaceid>40</namespaceid>",
            "<namespaceid>4294967296</namespaceid>",
        ),
        xml.replace(
            "<namespaceid>40</namespaceid>",
            "<namespaceid>-1</namespaceid>",
        ),
        xml.replace("<namespaceid>40</namespaceid>", ""),
        xml.replace(SOAP_NAMESPACE, "foreign"),
        remote("<authtoken/><challenge>x</challenge>"),
        remote("<authtoken><x/>a</authtoken><challenge>x</challenge>"),
        remote("<authtoken><!--comment-->a</authtoken><challenge>x</challenge>"),
        remote("<authtoken>a</authtoken><challenge>x</challenge><extra/>"),
        remote("<gameid>5692</gameid><authtoken>a</authtoken><challenge>x</challenge>"),
        xml.replace("</s:Body>", "<LoginRemoteAuth/></s:Body>"),
        remote(&format!(
            "<authtoken>{}</authtoken><challenge>x</challenge>",
            "x".repeat(256)
        )),
    ] {
        assert!(parse_request_strict(&bad).is_err());
    }
    assert_eq!(
        parse_request_strict(&remote(
            "<gameid>5692</gameid><authtoken>a</authtoken><challenge>x</challenge>"
        )),
        Err(AuthError::InvalidField("request"))
    );
    assert_eq!(
        parse_request_strict(&"x".repeat(65537)),
        Err(AuthError::TooLarge)
    );
    assert!(!format!("{parsed:?}").contains("a<b"));
}

#[test]
fn strict_with_game_id_requests_parse_default_and_prefixed_envelopes_and_require_game_id() {
    let default_cert = format!(
        "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body>\
         <LoginPs3CertWithGameId xmlns=\"{SOAP_NAMESPACE}\">\
         <version>1</version><gameid>5692</gameid><partnercode>0</partnercode><namespaceid>0</namespaceid>\
         <npticket><Value>AAECAwQ=</Value></npticket>\
         </LoginPs3CertWithGameId></s:Body></s:Envelope>"
    );
    let prefixed_cert = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <SOAP-ENV:Envelope xmlns:SOAP-ENV=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         xmlns:SOAP-ENC=\"http://schemas.xmlsoap.org/soap/encoding/\" \
         xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" \
         xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\" \
         xmlns:ns1=\"{SOAP_NAMESPACE}\"><SOAP-ENV:Body>\
         <ns1:LoginPs3CertWithGameId>\
         <ns1:version>1</ns1:version><ns1:gameid>5692</ns1:gameid>\
         <ns1:partnercode>0</ns1:partnercode><ns1:namespaceid>0</ns1:namespaceid>\
         <ns1:npticket><ns1:Value>AAECAwQ=</ns1:Value></ns1:npticket>\
         </ns1:LoginPs3CertWithGameId></SOAP-ENV:Body></SOAP-ENV:Envelope>"
    );
    for xml in [&default_cert, &prefixed_cert] {
        let req = parse_request_strict(xml).unwrap();
        assert_eq!(req.dialect(), AuthDialect::WithGameId);
        let AuthRequest::CertLogin(parsed) = req else {
            panic!("expected cert login");
        };
        assert_eq!(parsed.dialect, AuthDialect::WithGameId);
        assert_eq!(parsed.version, Some(1));
        assert_eq!(parsed.game_id, Some(5692));
        assert_eq!(parsed.partner_code, Some(0));
        assert_eq!(parsed.namespace_id, Some(0));
        assert_eq!(parsed.account_ticket_base64.as_deref(), Some("AAECAwQ="));
    }

    let default_remote = format!(
        "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body>\
         <LoginRemoteAuthWithGameId xmlns=\"{SOAP_NAMESPACE}\">\
         <version>1</version><gameid>5692</gameid><partnercode>0</partnercode><namespaceid>0</namespaceid>\
         <authtoken>tok</authtoken><challenge>chal</challenge>\
         </LoginRemoteAuthWithGameId></s:Body></s:Envelope>"
    );
    let prefixed_remote = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <SOAP-ENV:Envelope xmlns:SOAP-ENV=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         xmlns:ns1=\"{SOAP_NAMESPACE}\"><SOAP-ENV:Body>\
         <ns1:LoginRemoteAuthWithGameId>\
         <ns1:version>1</ns1:version><ns1:gameid>5692</ns1:gameid>\
         <ns1:partnercode>0</ns1:partnercode><ns1:namespaceid>0</ns1:namespaceid>\
         <ns1:authtoken>tok</ns1:authtoken><ns1:challenge>chal</ns1:challenge>\
         </ns1:LoginRemoteAuthWithGameId></SOAP-ENV:Body></SOAP-ENV:Envelope>"
    );
    for xml in [&default_remote, &prefixed_remote] {
        let req = parse_request_strict(xml).unwrap();
        assert_eq!(req.dialect(), AuthDialect::WithGameId);
        let AuthRequest::RemoteAuth(parsed) = req else {
            panic!("expected remote auth");
        };
        assert_eq!(parsed.dialect, AuthDialect::WithGameId);
        assert_eq!(parsed.game_id, Some(5692));
        assert_eq!(parsed.partner_code, Some(0));
        assert_eq!(parsed.namespace_id, Some(0));
        assert_eq!(parsed.auth_token.as_deref(), Some("tok"));
        assert_eq!(parsed.challenge.as_deref(), Some("chal"));
    }

    assert_eq!(
        parse_request_strict(&default_remote.replace("<gameid>5692</gameid>", "")),
        Err(AuthError::MissingField("gameid"))
    );
    assert_eq!(
        parse_request_strict(
            &default_remote.replace("<gameid>5692</gameid>", "<gameid>-1</gameid>")
        ),
        Err(AuthError::InvalidInteger("gameid"))
    );
    assert_eq!(
        parse_request_strict(
            &default_remote.replace("</gameid>", "</gameid><gameid>5692</gameid>")
        ),
        Err(AuthError::InvalidField("request"))
    );
    assert_eq!(
        parse_request_strict(
            &default_remote.replace("LoginRemoteAuthWithGameId", "LoginUnknownWithGameId")
        ),
        Err(AuthError::UnknownMethod)
    );
    assert_eq!(
        parse_request_strict(&default_cert.replace("<Value>AAECAwQ=</Value>", "")),
        Err(AuthError::MissingField("Value"))
    );
    for bad_ticket in [
        default_cert.replace("<Value>AAECAwQ=</Value>", "<Other>AAECAwQ=</Other>"),
        default_cert.replace(
            "<Value>AAECAwQ=</Value>",
            "<Value>AAECAwQ=</Value><Value>AAECAwQ=</Value>",
        ),
        default_cert.replace(
            "<Value>AAECAwQ=</Value>",
            "<Value xmlns=\"urn:other\">AAECAwQ=</Value>",
        ),
        default_cert.replace("<Value>AAECAwQ=</Value>", "<Value>AAECAwQ=</Value><Extra/>"),
    ] {
        assert_eq!(
            parse_request_strict(&bad_ticket),
            Err(AuthError::InvalidField("npticket")),
            "{bad_ticket}"
        );
    }
}
