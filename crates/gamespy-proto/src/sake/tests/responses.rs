use super::legacy_search::CAPTURED;
use crate::{http, sake::*};

#[test]
fn a_record_is_one_record_value_per_requested_field_in_order() {
    let answer =
        build_search_response(3, &[vec![Value::Int(7), Value::Int(3), Value::Int(12)]]).unwrap();

    assert!(answer.contains(&format!(
        "<SearchForRecordsResult>{RESULT_SUCCESS}</SearchForRecordsResult>"
    )));
    assert_eq!(
        answer.matches("<ArrayOfRecordValue>").count(),
        1,
        "one ArrayOfRecordValue per record"
    );
    assert_eq!(
        answer.matches("<RecordValue>").count(),
        3,
        "one RecordValue per requested field"
    );
    // Order is the contract: the nth value is the nth requested field.
    let kills = answer.find("<value>7</value>").unwrap();
    let deaths = answer.find("<value>3</value>").unwrap();
    let level = answer.find("<value>12</value>").unwrap();
    assert!(kills < deaths && deaths < level);
}

/// The client counts `RecordValue` children and fails the whole parse if
/// the count differs from its own field list (`0x00acd88c`), so a reply
/// that cannot be read is refused here instead.
#[test]
fn a_record_that_does_not_match_the_field_count_is_refused() {
    assert!(build_search_response(3, &[vec![Value::Int(1)]]).is_none());
    assert!(
        build_search_response(
            1,
            &[vec![Value::Int(1)], vec![Value::Int(1), Value::Int(2)]]
        )
        .is_none(),
        "every record is checked, not just the first"
    );
}

#[test]
fn no_record_is_a_status_the_client_already_understands() {
    let answer = build_search_status(RESULT_RECORD_NOT_FOUND);
    assert!(answer.contains("<SearchForRecordsResult>RecordNotFound</SearchForRecordsResult>"));
    assert!(
        !answer.contains("<values>"),
        "a status answer carries no values"
    );
}

#[test]
fn every_value_encoding_names_the_element_the_client_dispatches_on() {
    let answer = build_search_response(
        3,
        &[vec![
            Value::Int(-5),
            Value::Ascii("a&b".to_owned()),
            Value::Boolean(true),
        ]],
    )
    .unwrap();
    assert!(answer.contains("<intValue><value>-5</value></intValue>"));
    assert!(
        answer.contains("<asciiStringValue><value>a&amp;b</value></asciiStringValue>"),
        "text is escaped: {answer}"
    );
    assert!(answer.contains("<booleanValue><value>true</value></booleanValue>"));
}

#[test]
fn the_answer_is_wrapped_the_way_the_client_reads_it() {
    let answer = build_search_status(RESULT_SUCCESS);
    assert!(answer.contains("<soap:Envelope"));
    assert!(answer.contains("<soap:Body>"));
    assert!(answer.contains(&format!("<SearchForRecordsResponse xmlns=\"{NAMESPACE}\">")));
}

/// Round-trip: a reply built here is read back by the same rules the
/// client applies — enter `values`, count `ArrayOfRecordValue`, then one
/// `RecordValue` per field.
#[test]
fn a_built_reply_decodes_under_the_clients_own_rules() {
    let request = parse_search(CAPTURED).unwrap();
    let answer = build_search_response(
        request.fields.len(),
        &[vec![Value::Int(1), Value::Int(2), Value::Int(3)]],
    )
    .unwrap();

    let values = http::find_element(&answer, "values").expect("values element");
    let records = http::find_all_elements(values, "ArrayOfRecordValue");
    assert_eq!(records.len(), 1);
    let fields = http::find_all_elements(records[0], "RecordValue");
    assert_eq!(
        fields.len(),
        request.fields.len(),
        "the count the client compares"
    );
    for (index, field) in fields.iter().enumerate() {
        let typed = http::find_element(field, "intValue").expect("typed element");
        assert_eq!(
            http::find_element(typed, "value"),
            Some((index as i32 + 1).to_string().as_str())
        );
    }
}

#[test]
fn my_records_response_carries_binary_data_and_empty_values() {
    let empty = build_my_records_response(2, &[]).unwrap();
    assert!(empty.contains("<GetMyRecordsResponse xmlns=\"http://gamespy.net/sake\">"));
    assert!(empty.contains("<GetMyRecordsResult>Success</GetMyRecordsResult>"));
    assert!(empty.contains("<values></values>"));

    let populated =
        build_my_records_response(2, &[vec![Value::Int(1), Value::Binary("AQIDBA==".into())]])
            .unwrap();
    assert!(populated.contains("<intValue><value>1</value></intValue>"));
    assert!(populated.contains("<binaryDataValue><value>AQIDBA==</value></binaryDataValue>"));
    assert!(build_my_records_response(2, &[vec![Value::Int(1)]]).is_none());

    let refused = build_my_records_status(RESULT_LOGIN_TICKET_INVALID);
    assert!(refused.contains("<GetMyRecordsResult>LoginTicketInvalid</GetMyRecordsResult>"));
    assert!(!refused.contains("<values>"));
}

#[test]
fn random_delete_rate_and_float_responses_match_wire_contract() {
    let float_val = Value::float(4.5).unwrap();
    assert_eq!(float_val.as_f32(), Some(4.5));
    assert!(Value::float(f32::NAN).is_none());
    assert!(Value::float(f32::INFINITY).is_none());

    let random = build_random_records_response(2, &[vec![Value::Int(7), float_val]]).unwrap();
    assert!(random.contains("<GetRandomRecordsResponse xmlns=\"http://gamespy.net/sake\">"));
    assert!(random.contains("<GetRandomRecordsResult>Success</GetRandomRecordsResult>"));
    assert!(random.contains("<intValue><value>7</value></intValue>"));
    assert!(random.contains("<floatValue><value>4.5</value></floatValue>"));
    assert!(
        build_random_records_response(1, &[vec![Value::FloatBits(f32::NAN.to_bits())]]).is_none()
    );
    assert!(
        build_random_records_status(RESULT_FILTER_INVALID)
            .contains("<GetRandomRecordsResult>FilterInvalid</GetRandomRecordsResult>")
    );

    let deleted = build_delete_response();
    assert!(deleted.contains("<DeleteRecordResult>Success</DeleteRecordResult>"));
    assert!(
        build_delete_status(RESULT_NOT_OWNED)
            .contains("<DeleteRecordResult>NotOwned</DeleteRecordResult>")
    );

    let rated = build_rate_response(3, 4.25).unwrap();
    assert!(rated.contains("<RateRecordResult>Success</RateRecordResult>"));
    assert!(rated.contains("<numRatings>3</numRatings>"));
    assert!(rated.contains("<averageRating>4.25</averageRating>"));
    assert!(build_rate_response(i32::MAX as u32 + 1, 1.0).is_err());
    assert!(build_rate_response(1, f32::NAN).is_err());
    assert!(build_rate_response(1, f32::INFINITY).is_err());

    let rate_err = build_rate_status(RESULT_ALREADY_RATED).unwrap();
    assert!(rate_err.contains("<RateRecordResult>AlreadyRated</RateRecordResult>"));
    assert!(build_rate_status(RESULT_SUCCESS).is_err());
    assert!(build_rate_status("").is_err());

    let field = WriteField {
        name: "avg".into(),
        encoding: "floatValue".into(),
        text: "3.5".into(),
    };
    assert_eq!(field.as_value(), Value::float(3.5));
    let nan_field = WriteField {
        name: "avg".into(),
        encoding: "floatValue".into(),
        text: "NaN".into(),
    };
    assert_eq!(nan_field.as_value(), None);
}
