use crate::sake::*;

/// The console's own request, trimmed to three fields so the test reads.
/// Element names, prefixes and the `&#x20;` in `sort` are as captured on
/// 2026-10-31; see `docs/TRAFFIC.md` §7.
pub(super) const CAPTURED: &str = concat!(
    r#"<?xml version="1.0" encoding="UTF-8"?><SOAP-ENV:Envelope"#,
    r#" xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/""#,
    r#" xmlns:ns1="http://gamespy.net/sake"><SOAP-ENV:Body>"#,
    r#"<ns1:SearchForRecords><ns1:gameid>2569</ns1:gameid>"#,
    r#"<ns1:secretKey>ABC123</ns1:secretKey>"#,
    r#"<ns1:loginTicket></ns1:loginTicket>"#,
    r#"<ns1:tableid>PlayerStats_v5</ns1:tableid>"#,
    r#"<ns1:filter></ns1:filter>"#,
    r#"<ns1:sort>Ranked_Kills&#x20;desc</ns1:sort>"#,
    r#"<ns1:offset>0</ns1:offset><ns1:max>1</ns1:max>"#,
    r#"<ns1:surrounding>0</ns1:surrounding>"#,
    r#"<ns1:ownerids><ns1:int>100010</ns1:int></ns1:ownerids>"#,
    r#"<ns1:cacheFlag>0</ns1:cacheFlag><ns1:fields>"#,
    r#"<ns1:string>Ranked_Kills</ns1:string>"#,
    r#"<ns1:string>Ranked_Deaths</ns1:string>"#,
    r#"<ns1:string>Ranked_Level</ns1:string>"#,
    r#"</ns1:fields></ns1:SearchForRecords>"#,
    r#"</SOAP-ENV:Body></SOAP-ENV:Envelope>"#,
);

#[test]
fn the_captured_request_parses_field_for_field() {
    let request = parse_search(CAPTURED).unwrap();
    assert_eq!(request.game_id, Some(2569));
    assert_eq!(request.secret_key, Some("ABC123"));
    assert_eq!(
        request.login_ticket,
        Some(""),
        "present and empty: the client has no GP ticket to send"
    );
    assert_eq!(request.table_id, Some("PlayerStats_v5"));
    assert_eq!(request.owner_ids, vec![100_010]);
    assert_eq!(
        request.fields,
        vec!["Ranked_Kills", "Ranked_Deaths", "Ranked_Level"]
    );
    assert_eq!(request.max, Some(1));
    assert_eq!(request.offset, Some(0));
}

#[test]
fn a_news_request_carries_no_owner() {
    let body = concat!(
        "<ns1:SearchForRecords><ns1:tableid>NewsStats_v5</ns1:tableid>",
        "<ns1:ownerids></ns1:ownerids><ns1:fields>",
        "<ns1:string>recordid</ns1:string></ns1:fields>",
        "</ns1:SearchForRecords>",
    );
    let request = parse_search(body).unwrap();
    assert_eq!(request.table_id, Some("NewsStats_v5"));
    assert!(request.owner_ids.is_empty());
    assert_eq!(request.fields, vec!["recordid"]);
}

#[test]
fn another_operation_is_not_mistaken_for_a_search() {
    assert!(parse_search("<ns1:UpdateRecord></ns1:UpdateRecord>").is_none());
}
