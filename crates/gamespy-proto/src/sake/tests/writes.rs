use crate::sake::*;

#[test]
fn duplicate_preserving_parser_retains_order_without_weakening_the_default() {
    let body = write(concat!(
        "<RecordField><name>Ranked_Kills_Date</name><value><int64Value><value>7301444403200000000</value></int64Value></value></RecordField>",
        "<RecordField><name>Ranked_Kills_Date</name><value><byteValue><value>12</value></byteValue></value></RecordField>"
    ));
    let strict = parse_write(&body).unwrap();
    assert_eq!(strict.fields.len(), 1);
    assert_eq!(strict.unreadable, 1);
    let complete = parse_write_with_duplicates(&body).unwrap();
    assert_eq!(complete.fields.len(), 2);
    assert_eq!(complete.unreadable, 0);
    assert_eq!(complete.fields[0].encoding, "int64Value");
    assert_eq!(complete.fields[1].encoding, "byteValue");
}

#[test]
fn duplicate_preserving_parser_still_counts_bad_fields_and_refuses_bad_xml() {
    let body = write(concat!(
        "<RecordField><name>Ranked_Kills</name><value><byteValue><value>12</value></byteValue></value></RecordField>",
        "<RecordField><name>Ranked_Kills</name><value><bogusValue>13</bogusValue></value></RecordField>",
        "<RecordField><name>Ranked_Kills</name><value><byteValue><value>14</value></byteValue></value></RecordField>"
    ));
    let complete = parse_write_with_duplicates(&body).unwrap();
    assert_eq!(complete.fields.len(), 2);
    assert_eq!(complete.unreadable, 1);
    assert_eq!(complete.fields[0].text, "12");
    assert_eq!(complete.fields[1].text, "14");
    assert!(parse_write_with_duplicates("<CreateRecord><values>").is_none());
    assert!(
        parse_write_with_duplicates(
            "<!DOCTYPE x [<!ENTITY a '1'>]><CreateRecord><values>&a;</values></CreateRecord>"
        )
        .is_none()
    );
    let duplicate_envelope = "<CreateRecord><values></values><values></values></CreateRecord>";
    assert!(
        parse_write_with_duplicates(duplicate_envelope)
            .unwrap()
            .unreadable
            > 0
    );
}

fn write(fields: &str) -> String {
    format!(
        "<UpdateRecord><gameid>2569</gameid><secretKey>ABC123</secretKey><loginTicket>ticket</loginTicket><tableid>PlayerStats_v5</tableid><recordid>100001</recordid><values>{fields}</values></UpdateRecord>"
    )
}

#[test]
fn writes_accept_both_candidate_value_nestings_and_decode_entities() {
    for value in [
        "<value><intValue>12</intValue></value>",
        "<intValue><value>12</value></intValue>",
        "<value><intValue><value>12</value></intValue></value>",
    ] {
        let parsed = parse_write(&write(&format!(
            "<RecordField><name>Ranked_Kil&#108;s</name>{value}</RecordField>"
        )))
        .unwrap();
        assert_eq!(parsed.unreadable, 0);
        assert_eq!(parsed.fields[0].name, "Ranked_Kills");
        assert_eq!(parsed.fields[0].as_int(), Some(12));
    }
}

#[test]
fn malformed_or_partial_writes_never_look_complete() {
    let good = "<RecordField><name>Ranked_Kills</name><intValue><value>12</value></intValue></RecordField>";
    assert!(parse_write(&write(good).replace("</RecordField>", "")).is_none());
    for bad in [
        "<RecordField/>",
        "<Unexpected/>",
        "<RecordField>unexpected text<name>Ranked_Deaths</name><intValue>1</intValue></RecordField>",
        "<RecordField><name>Ranked_Deaths</name><intValue nil='true'><value>1</value></intValue></RecordField>",
        "<RecordField><name>Ranked_Deaths</name><intValue>1</intValue><floatValue>2</floatValue></RecordField>",
        good,
    ] {
        let parsed = parse_write(&write(&format!("{good}{bad}"))).unwrap();
        assert_eq!(parsed.unreadable, 1, "{bad}");
        assert_eq!(parsed.fields.len(), 1);
    }
    let parsed = parse_write(&write(good).replace(
        "<gameid>2569</gameid>",
        "<gameid>2569</gameid><gameid>1</gameid>",
    ))
    .unwrap();
    assert_eq!(parsed.game_id, None);
    assert_eq!(parsed.unreadable, 1);
}

#[test]
fn integer_encodings_do_not_silently_overflow() {
    for (encoding, text, expected) in [
        ("byteValue", "256", None),
        ("shortValue", "32768", None),
        ("int64Value", "2147483648", None),
        ("intValue", "-3", Some(-3)),
        ("floatValue", "12", None),
    ] {
        assert_eq!(
            WriteField {
                name: "Ranked_Kills".into(),
                encoding: encoding.into(),
                text: text.into()
            }
            .as_int(),
            expected
        );
    }
}

#[test]
fn write_responses_are_well_formed_xml_with_the_required_record_id() {
    let response = build_create_response(100001);
    let document = roxmltree::Document::parse(&response).unwrap();
    assert_eq!(
        document
            .descendants()
            .find(|n| n.has_tag_name("recordid"))
            .unwrap()
            .text(),
        Some("100001")
    );
    roxmltree::Document::parse(&build_update_response()).unwrap();
    roxmltree::Document::parse(&build_write_status(
        WriteOperation::Update,
        RESULT_NO_PERMISSION,
    ))
    .unwrap();
}

#[test]
fn boolean_write_fields_convert_via_as_value() {
    let body = write(concat!(
        "<RecordField><name>OptIn</name><value><booleanValue><value>true</value></booleanValue></value></RecordField>",
        "<RecordField><name>Muted</name><value><booleanValue><value>false</value></booleanValue></value></RecordField>",
        "<RecordField><name>BadBool</name><value><booleanValue><value>1</value></booleanValue></value></RecordField>"
    ));
    let parsed = parse_write(&body).unwrap();
    assert_eq!(parsed.unreadable, 0);
    assert_eq!(parsed.fields[0].as_value(), Some(Value::Boolean(true)));
    assert_eq!(parsed.fields[1].as_value(), Some(Value::Boolean(false)));
    assert_eq!(parsed.fields[2].as_value(), None);
}

#[test]
fn write_parser_enforces_size_envelope_namespaces_and_top_level_scalar_validity() {
    let oversized = format!(
        "<CreateRecord><tableid>{}</tableid><values/></CreateRecord>",
        "a".repeat(crate::http::MAX_BODY_BYTES)
    );
    assert!(parse_write(&oversized).is_none());

    let valid_soap = format!(
        "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><UpdateRecord xmlns=\"{NAMESPACE}\"><gameid>2569</gameid><secretKey>ABC</secretKey><loginTicket>t</loginTicket><tableid>T</tableid><recordid>1</recordid><values/></UpdateRecord></s:Body></s:Envelope>"
    );
    assert_eq!(parse_write(&valid_soap).unwrap().unreadable, 0);

    for bad_envelope in [
        format!(
            "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Header/><s:Body><CreateRecord xmlns=\"{NAMESPACE}\"><values/></CreateRecord></s:Body></s:Envelope>"
        ),
        "<s:Envelope xmlns:s=\"http://evil.invalid/\"><s:Body><CreateRecord><values/></CreateRecord></s:Body></s:Envelope>".to_owned(),
        "<CreateRecord xmlns=\"http://evil.invalid/\"><values/></CreateRecord>".to_owned(),
    ] {
        assert!(parse_write(&bad_envelope).is_none(), "{bad_envelope}");
    }

    for malformed_scalar in [
        "<UpdateRecord><gameid>notanumber</gameid><values/></UpdateRecord>",
        "<UpdateRecord><recordid>99999999999</recordid><values/></UpdateRecord>",
        "<UpdateRecord><secretKey nil=\"true\"/><values/></UpdateRecord>",
        "<UpdateRecord><loginTicket><nested/></loginTicket><values/></UpdateRecord>",
        "<UpdateRecord><gameid>25<!--x-->69</gameid><values/></UpdateRecord>",
    ] {
        let parsed = parse_write(malformed_scalar).unwrap();
        assert_eq!(parsed.unreadable, 1, "{malformed_scalar}");
    }

    // Foreign namespace or xmlns="" reset must not leak into top-level or field values.
    let foreign_game = format!(
        "<UpdateRecord xmlns=\"{NAMESPACE}\"><gameid xmlns=\"urn:evil\">2569</gameid><values/></UpdateRecord>"
    );
    let parsed = parse_write(&foreign_game).unwrap();
    assert_eq!(parsed.game_id, None);
    assert_eq!(parsed.unreadable, 1);

    let reset_ns_field = format!(
        "<UpdateRecord xmlns=\"{NAMESPACE}\"><gameid>2569</gameid><values><RecordField xmlns=\"\"><name>K</name><intValue>1</intValue></RecordField></values></UpdateRecord>"
    );
    let parsed = parse_write(&reset_ns_field).unwrap();
    assert!(parsed.fields.is_empty());
    assert_eq!(parsed.unreadable, 1);

    assert!(is_storage_post(
        b"POST /SakeStorageServer/StorageServer.asmx HTTP/1.1\r\n\r\n"
    ));
    assert!(!is_storage_post(
        b"POST /SakeStorageServer/StorageServer.asmx\r\n\r\n"
    ));
    assert!(!is_storage_post(
        b"POST /SakeStorageServer/StorageServer.asmx HTTP/2\r\n\r\n"
    ));
}

#[test]
fn binary_data_write_fields_validate_base64_and_convert_via_as_value() {
    let body = write(concat!(
        "<RecordField><name>profile</name><value><binaryDataValue><value>AQI\r\nDBA==</value></binaryDataValue></value></RecordField>",
        "<RecordField><name>empty</name><binaryDataValue><value/></binaryDataValue></RecordField>",
        "<RecordField><name>pad1_ok</name><binaryDataValue><value>AQI=</value></binaryDataValue></RecordField>",
        "<RecordField><name>pad2_ok</name><binaryDataValue><value>/w==</value></binaryDataValue></RecordField>",
        "<RecordField><name>bad_len</name><binaryDataValue><value>ABC</value></binaryDataValue></RecordField>",
        "<RecordField><name>bad_char</name><binaryDataValue><value>AB!D</value></binaryDataValue></RecordField>",
        "<RecordField><name>bad_pad</name><binaryDataValue><value>A===</value></binaryDataValue></RecordField>",
        "<RecordField><name>inner_pad</name><binaryDataValue><value>AA=A</value></binaryDataValue></RecordField>",
        "<RecordField><name>noncanon_pad1</name><binaryDataValue><value>AAB=</value></binaryDataValue></RecordField>",
        "<RecordField><name>noncanon_pad2</name><binaryDataValue><value>AB==</value></binaryDataValue></RecordField>"
    ));
    let parsed = parse_write(&body).unwrap();
    assert_eq!(parsed.unreadable, 0);
    assert_eq!(
        parsed.fields[0].as_value(),
        Some(Value::Binary("AQIDBA==".into()))
    );
    assert_eq!(
        parsed.fields[1].as_value(),
        Some(Value::Binary(String::new()))
    );
    assert_eq!(
        parsed.fields[2].as_value(),
        Some(Value::Binary("AQI=".into()))
    );
    assert_eq!(
        parsed.fields[3].as_value(),
        Some(Value::Binary("/w==".into()))
    );
    for bad in &parsed.fields[4..] {
        assert_eq!(bad.as_value(), None, "{}", bad.name);
    }
}
