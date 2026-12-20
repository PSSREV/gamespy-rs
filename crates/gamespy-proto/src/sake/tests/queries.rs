use crate::sake::*;

pub(super) fn request(operation: &str, controls: &str) -> String {
    format!(
        "<s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/'><s:Body><{operation} xmlns='{NAMESPACE}'><loginTicket>synthetic-ticket</loginTicket><tableid>scores</tableid><secretKey>synthetic-secret</secretKey><gameid>42</gameid>{controls}</{operation}></s:Body></s:Envelope>"
    )
}

#[test]
fn decoded_controls_preserve_intent_and_order() {
    let parsed = parse_search_strict(&request("SearchForRecords", "<filter>score &gt; 0 &amp; label = &quot;a&quot;</filter><sort>score&#32;desc</sort><targetfilter>ownerid = 7</targetfilter><surrounding>2</surrounding><offset>0</offset><max>5</max><cacheFlag>1</cacheFlag><ownerids/><fields><string>score</string><string>ownerid</string></fields>")).unwrap();
    assert_eq!(parsed.common.game_id, 42);
    assert_eq!(
        parsed.common.filter.as_deref(),
        Some("score > 0 & label = \"a\"")
    );
    assert_eq!(parsed.sort.as_deref(), Some("score desc"));
    assert_eq!(parsed.target_filter.as_deref(), Some("ownerid = 7"));
    assert_eq!(parsed.surrounding, Some(2));
    assert_eq!(parsed.offset, Some(0));
    assert_eq!(parsed.max, Some(5));
    assert_eq!(parsed.common.cache_flag, Some(true));
    assert_eq!(parsed.owner_ids, Some(vec![]));
    assert_eq!(parsed.fields, Some(vec!["score".into(), "ownerid".into()]));
}

#[test]
fn missing_and_empty_are_distinct() {
    let missing = parse_search_strict(&request("SearchForRecords", "")).unwrap();
    let empty = parse_search_strict(&request(
        "SearchForRecords",
        "<filter/><sort/><targetfilter/><ownerids/><fields/>",
    ))
    .unwrap();
    assert_eq!(missing.common.filter, None);
    assert_eq!(missing.sort, None);
    assert_eq!(missing.target_filter, None);
    assert_eq!(missing.owner_ids, None);
    assert_eq!(missing.fields, None);
    assert_eq!(empty.common.filter.as_deref(), Some(""));
    assert_eq!(empty.sort.as_deref(), Some(""));
    assert_eq!(empty.target_filter.as_deref(), Some(""));
    assert_eq!(empty.owner_ids, Some(vec![]));
    assert_eq!(empty.fields, Some(vec![]));
    assert!(
        parse_search_strict(&request("SearchForRecords", "").replace("synthetic-ticket", ""))
            .is_ok()
    );
}

#[test]
fn rejects_missing_credentials_and_invalid_numbers() {
    for (field, value) in [
        ("gameid", "42"),
        ("secretKey", "synthetic-secret"),
        ("loginTicket", "synthetic-ticket"),
        ("tableid", "scores"),
    ] {
        let xml =
            request("SearchForRecords", "").replace(&format!("<{field}>{value}</{field}>"), "");
        assert!(
            matches!(parse_search_strict(&xml), Err(QueryError::MissingField(name)) if name == field)
        );
    }
    for field in ["offset", "max", "surrounding"] {
        for value in ["", "oops", "-1", "2147483648", "4294967296"] {
            assert!(matches!(
                parse_search_strict(&request(
                    "SearchForRecords",
                    &format!("<{field}>{value}</{field}>")
                )),
                Err(QueryError::InvalidField(_))
            ));
        }
    }
    for value in ["oops", "-1", "2147483648"] {
        assert!(
            parse_search_strict(&request(
                "SearchForRecords",
                &format!("<ownerids><int>1</int><int>{value}</int></ownerids>")
            ))
            .is_err()
        );
    }
    for value in ["", "true", "-1", "2"] {
        assert!(
            parse_search_strict(&request(
                "SearchForRecords",
                &format!("<cacheFlag>{value}</cacheFlag>")
            ))
            .is_err()
        );
    }
    assert!(
        parse_search_strict(&request(
            "SearchForRecords",
            "<offset>2147483647</offset><max>0</max><cacheFlag>0</cacheFlag>"
        ))
        .is_ok()
    );
}

#[test]
fn rejects_ambiguous_or_foreign_xml() {
    for controls in [
        "<filter/><filter/>",
        "<gameid>3</gameid>",
        "<filter><nested/></filter>",
        "<filter nil='true'/>",
        "<filter xmlns='urn:wrong'/>",
        "<unknown/>",
        "<ownerids><string>3</string></ownerids>",
        "<fields><string>x</string><string>x</string></fields>",
        "text",
    ] {
        assert!(
            parse_search_strict(&request("SearchForRecords", controls)).is_err(),
            "{controls}"
        );
    }
    for xml in [
        request("SearchForRecords", "").replace(
            "</s:Body>",
            "<GetRecordCount xmlns='http://gamespy.net/sake'/></s:Body>",
        ),
        request("SearchForRecords", "").replace(NAMESPACE, "urn:wrong"),
        request("SearchForRecords", "").replace("</gameid>", ""),
        format!(
            "<!DOCTYPE x [<!ENTITY e 'secret'>]>{}",
            request("SearchForRecords", "<filter>&e;</filter>")
        ),
    ] {
        assert!(parse_search_strict(&xml).is_err());
    }
}

#[test]
fn bounds_request_strings_and_lists() {
    assert!(matches!(
        parse_read(&" ".repeat(MAX_QUERY_BYTES + 1)),
        Err(QueryError::TooLarge)
    ));
    assert!(matches!(
        parse_search_strict(&request(
            "SearchForRecords",
            &format!(
                "<filter>{}</filter>",
                "x".repeat(MAX_QUERY_STRING_BYTES + 1)
            )
        )),
        Err(QueryError::StringTooLong)
    ));
    let items = (0..=MAX_QUERY_LIST_ITEMS)
        .map(|n| format!("<int>{n}</int>"))
        .collect::<String>();
    assert!(matches!(
        parse_search_strict(&request(
            "SearchForRecords",
            &format!("<ownerids>{items}</ownerids>")
        )),
        Err(QueryError::TooManyItems)
    ));
    assert!(matches!(
        parse_search_strict(&request(
            "SearchForRecords",
            "<ownerids><int>1</int><int>01</int></ownerids>"
        )),
        Err(QueryError::DuplicateItem)
    ));
    assert!(matches!(
        parse_search_strict(&request(
            "SearchForRecords",
            "<ownerids><int>+1</int></ownerids>"
        )),
        Err(QueryError::InvalidField("ownerids"))
    ));
}
