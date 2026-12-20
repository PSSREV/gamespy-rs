use crate::competition::*;

#[test]
fn dime_header_vector_preserves_binary_data_and_rejects_invalid_flags() {
    // v1+MB+ME=0x0e, media-type=0x10, IDlen1, typelen3, datalen3.
    let wire = [
        0x0e, 0x10, 0, 0, 0, 1, 0, 3, 0, 0, 0, 3, b'r', 0, 0, 0, b'b', b'i', b'n', 0, 0xff, 0,
        0xfe, 0,
    ];
    let parsed = parse_dime(&wire).unwrap();
    assert_eq!(parsed[0].id, b"r");
    assert_eq!(parsed[0].data, &[0xff, 0, 0xfe]);
    let mut bad = wire;
    bad[0] |= 1;
    assert_eq!(parse_dime(&bad), Err(Error::UnsupportedDimeChunk));
    let mut bad = wire;
    bad[0] &= !4;
    assert_eq!(parse_dime(&bad), Err(Error::MalformedDime));
    assert!(parse_dime(&wire[..23]).is_err());
}

#[test]
fn native_layout_dime_fixture_exposes_binary_report_without_utf8_conversion() {
    // This is a documented static-layout fixture, not a console capture.
    let wire = include_bytes!("../../../tests/fixtures/competition-report.dime");
    let request = parse_request(Some("application/dime"), wire).unwrap();
    assert_eq!(request.operation, Operation::SubmitReport);
    assert_eq!(request.game_id, Some(2569));
    assert_eq!(
        request.session_id.as_deref(),
        Some("11111111-2222-3333-4455-66778899aabb")
    );
    assert_eq!(request.certificate_profile_id, Some(100001));
    let bytes = request.report.unwrap();
    assert_eq!(bytes.len(), 126);
    assert!(std::str::from_utf8(bytes).is_err());
    let report = parse_report(bytes).unwrap();
    assert_eq!(
        report.players[0].values[1],
        KeyValue {
            key: 11,
            value: ReportValue::Int(980)
        }
    );
}
