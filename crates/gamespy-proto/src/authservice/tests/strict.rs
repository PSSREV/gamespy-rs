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
        xml.replace("</s:Body>", "<LoginRemoteAuth/></s:Body>"),
        remote(&format!(
            "<authtoken>{}</authtoken><challenge>x</challenge>",
            "x".repeat(256)
        )),
    ] {
        assert!(parse_request_strict(&bad).is_err());
    }
    assert_eq!(
        parse_request_strict(&"x".repeat(65537)),
        Err(AuthError::TooLarge)
    );
    assert!(!format!("{parsed:?}").contains("a<b"));
}
