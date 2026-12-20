use super::queries::request;
use crate::sake::*;

#[test]
fn count_dispatch_and_operation_specific_fields() {
    let xml = request(
        "GetRecordCount",
        "<filter>score &gt; 0</filter><cacheFlag>0</cacheFlag>",
    );
    assert!(matches!(parse_read(&xml), Ok(ReadRequest::Count(_))));
    let parsed = parse_count(&xml).unwrap();
    assert_eq!(parsed.common.filter.as_deref(), Some("score > 0"));
    assert_eq!(parsed.common.cache_flag, Some(false));
    assert!(matches!(
        parse_search_strict(&xml),
        Err(QueryError::UnsupportedOperation)
    ));
    assert!(parse_count(&request("GetRecordCount", "<max>1</max>")).is_err());
    assert!(parse_count(&request("GetRecordCount", "<filter/><filter/>")).is_err());
}

#[test]
fn count_response_has_its_own_envelope_and_checked_integer() {
    for count in [0, i32::MAX as u32] {
        let xml = build_count_response(count).unwrap();
        let doc = roxmltree::Document::parse(&xml).unwrap();
        let response = doc
            .descendants()
            .find(|n| n.has_tag_name((NAMESPACE, "GetRecordCountResponse")))
            .unwrap();
        let children: Vec<_> = response
            .children()
            .filter(|n| n.is_element())
            .map(|n| (n.tag_name().name(), n.text().unwrap()))
            .collect();
        assert_eq!(
            children,
            vec![
                ("GetRecordCountResult", "Success"),
                ("count", count.to_string().as_str())
            ]
        );
    }
    assert!(build_count_response(i32::MAX as u32 + 1).is_err());
    assert!(build_count_status(RESULT_SUCCESS).is_err());
    let refusal = build_count_status(RESULT_TABLE_NOT_FOUND).unwrap();
    assert!(refusal.contains("<GetRecordCountResult>TableNotFound</GetRecordCountResult>"));
    assert!(!refusal.contains("<count>"));
}
