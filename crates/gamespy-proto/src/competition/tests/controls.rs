use crate::competition::*;

#[test]
fn control_responses_place_fields_inside_native_result_nodes() {
    for operation in [Operation::CreateSession, Operation::CreateMatchlessSession] {
        let xml = build_create_response(operation, 0, "session<&", "connection").unwrap();
        let document = roxmltree::Document::parse(&xml).unwrap();
        let result_name = format!("{}Result", operation.name());
        let result = document
            .descendants()
            .find(|n| n.has_tag_name((NAMESPACE, result_name.as_str())))
            .unwrap();
        assert_eq!(child(result, "result").unwrap().text(), Some("0"));
        assert_eq!(child(result, "csid").unwrap().text(), Some("session<&"));
        assert_eq!(child(result, "ccid").unwrap().text(), Some("connection"));
    }
    assert_eq!(
        build_create_response(Operation::SubmitReport, 0, "", ""),
        Err(Error::UnsupportedOperation)
    );
    let xml = build_intention_response(7, "connection");
    assert!(xml.contains("<SetReportIntentionResult><result>7</result><ccid>connection</ccid>"));
    // 7 is specifically outside the native 0..=6 success interval.
    assert!(build_submit_response(7).contains("<SubmitReportResult><result>7</result>"));
    let xml = build_ban_response(0, 100001, u64::MAX, false);
    let document = roxmltree::Document::parse(&xml).unwrap();
    let config = document
        .descendants()
        .find(|n| n.has_tag_name((NAMESPACE, "UserConfig")))
        .unwrap();
    assert_eq!(
        child(config, "PlatformID").unwrap().text(),
        Some("18446744073709551615")
    );
    assert_eq!(child(config, "IsBanned").unwrap().text(), Some("false"));
}

#[test]
fn proof_is_fixed_sixteen_byte_hex_and_certificate_remains_unverified() {
    let xml = br#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><CreateSession><gameid>2569</gameid><certificate><profileid>100013</profileid></certificate><proof>00112233445566778899AABBCCDDEEFF</proof></CreateSession></s:Body></s:Envelope>"#;
    let request = parse_request(Some("text/xml"), xml).unwrap();
    assert_eq!(
        request.proof,
        Some([
            0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
            0xff
        ])
    );
    assert_eq!(
        request.certificate_xml,
        Some("<certificate><profileid>100013</profileid></certificate>")
    );
    let xml = std::str::from_utf8(xml)
        .unwrap()
        .replace("00112233445566778899AABBCCDDEEFF", "not-a-proof");
    assert_eq!(
        parse_request(Some("text/xml"), xml.as_bytes()),
        Err(Error::InvalidProof)
    );
}

#[test]
fn atlas_native_case_and_host_target_fields_are_distinct_from_certificate_claim() {
    let xml = br#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><CheckProfileOnBanList><GameId>2569</GameId><HostProfileId>100013</HostProfileId><HostPlatformId>1</HostPlatformId><Proof>00112233445566778899aabbccddeeff</Proof><certificate><profileid>100014</profileid></certificate></CheckProfileOnBanList></s:Body></s:Envelope>"#;
    let request = parse_request(Some("text/xml"), xml).unwrap();
    assert_eq!(request.operation, Operation::CheckProfileOnBanList);
    assert_eq!(request.game_id, Some(2569));
    assert_eq!(request.target_profile_id, Some(100013));
    assert_eq!(request.target_platform_id, Some(1));
    assert_eq!(request.certificate_profile_id, Some(100014));
    assert_eq!(request.proof.unwrap()[15], 0xff);
}

#[test]
fn control_request_is_not_confused_with_a_report_or_ticket_verification() {
    let xml = br#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><SetReportIntention><gameid>2569</gameid><csid>session</csid><ccid>connection</ccid><authoritative>1</authoritative><certificate><profileid>100013</profileid></certificate></SetReportIntention></s:Body></s:Envelope>"#;
    let request = parse_request(Some("text/xml; charset=utf-8"), xml).unwrap();
    assert_eq!(request.operation, Operation::SetReportIntention);
    assert_eq!(request.game_id, Some(2569));
    assert_eq!(request.certificate_profile_id, Some(100013));
    assert_eq!(request.authoritative, Some(true));
    assert!(request.report.is_none());
    let xml = std::str::from_utf8(xml)
        .unwrap()
        .replace("SetReportIntention", "SubmitReport");
    assert_eq!(
        parse_request(Some("text/xml"), xml.as_bytes()),
        Err(Error::MissingReport)
    );
}
