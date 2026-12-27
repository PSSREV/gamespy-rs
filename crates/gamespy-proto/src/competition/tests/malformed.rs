use crate::competition::*;

fn envelope(fields: &str) -> String {
    format!(
        "<s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/'><s:Body><CreateSession xmlns='{NAMESPACE}'>{fields}</CreateSession></s:Body></s:Envelope>"
    )
}

#[test]
fn duplicate_aliases_malformed_scalars_and_foreign_fields_are_refused() {
    for fields in [
        "<gameid>1</gameid><GameId>2</GameId>",
        "<proof/><Proof/>",
        "<platformid/>",
        "<platformid>-1</platformid>",
        "<gameid>bad</gameid>",
        "<authoritative>2</authoritative>",
        "<gameid><nested>1</nested></gameid>",
        "<ccid><!--comment-->ignored</ccid>",
        "<gameid><!--comment-->1</gameid>",
        "<gameid xmlns='urn:foreign'>1</gameid>",
        "<gameid nil='true'>1</gameid>",
        "<certificate/><certificate/>",
        "<unknown/>",
        "text",
    ] {
        assert!(
            parse_request(None, envelope(fields).as_bytes()).is_err(),
            "{fields}"
        );
    }
    let xml = envelope("<gameid>42</gameid>");
    assert_eq!(
        parse_request(None, xml.as_bytes()).unwrap().platform_id,
        None
    );
    for invalid in [
        xml.replace(NAMESPACE, "urn:foreign"),
        xml.replace("</s:Body>", "<CreateSession/></s:Body>"),
        xml.replace("</s:Body>", "</s:Body><s:Body/>"),
        xml.replace("<s:Body>", "<s:Header><certificate/></s:Header><s:Body>"),
    ] {
        assert!(parse_request(None, invalid.as_bytes()).is_err());
    }
    // Foreign-namespace or signed profileid inside certificate is ignored.
    let foreign_pid =
        envelope("<certificate><profileid xmlns='urn:evil'>7</profileid></certificate>");
    assert_eq!(
        parse_request(None, foreign_pid.as_bytes())
            .unwrap()
            .certificate_profile_id,
        None
    );
    let plus_pid = envelope("<certificate><profileid>+7</profileid></certificate>");
    assert_eq!(
        parse_request(None, plus_pid.as_bytes())
            .unwrap()
            .certificate_profile_id,
        None
    );
}
