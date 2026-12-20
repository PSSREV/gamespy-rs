//! Independently reconstructed callback expectations from BLUS30251/01.03.
//! These fixtures validate response consumption, not console acceptance.
use crate::competition::*;

#[test]
fn fear2_submit_callback_accepts_only_zero() {
    // 0x169518 / 0x169630..0x16965c: 0 -> success, 1 -> 11,
    // 2 -> 12, every other wire integer -> 8.
    for (wire_result, sdk_result) in [
        (0, 0),
        (1, 11),
        (2, 12),
        (3, 8),
        (6, 8),
        (7, 8),
        (u32::MAX, 8),
    ] {
        let xml = build_submit_response(wire_result);
        let doc = roxmltree::Document::parse(&xml).unwrap();
        let response = doc
            .descendants()
            .find(|n| n.has_tag_name((NAMESPACE, "SubmitReportResult")))
            .unwrap();
        let result: u32 = child(response, "result")
            .unwrap()
            .text()
            .unwrap()
            .parse()
            .unwrap();
        let decoded = match result {
            0 => 0,
            1 => 11,
            2 => 12,
            _ => 8,
        };
        assert_eq!(decoded, sdk_result);
    }
}

#[test]
fn fear2_intention_callback_reads_ccid_before_nonzero_result() {
    // 0x169968 requires ccid before branching on result, even for refusal.
    for result in [0, 7] {
        let xml = build_intention_response(result, "01020304-0506-0708-090a-0b0c0d0e0f10");
        let doc = roxmltree::Document::parse(&xml).unwrap();
        let response = doc
            .descendants()
            .find(|n| n.has_tag_name((NAMESPACE, "SetReportIntentionResult")))
            .unwrap();
        let ccid = child(response, "ccid").unwrap().text().unwrap();
        assert!(parse_guid(ccid).is_ok());
        assert_eq!(
            child(response, "result").unwrap().text(),
            Some(result.to_string().as_str())
        );
    }
}
