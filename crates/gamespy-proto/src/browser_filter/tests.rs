use super::*;

#[test]
fn numeric_field_operands_preserve_comparisons_and_precedence() {
    let keys = [
        ("players".into(), "2".into()),
        ("capacity".into(), "16".into()),
    ];
    for (op, expected) in [
        ("=", false),
        ("!=", true),
        ("<>", true),
        ("<", true),
        (">", false),
        ("<=", true),
        (">=", false),
    ] {
        let filter = Filter::parse(&format!("players{op}capacity")).unwrap();
        assert_eq!(filter.matches(&keys), expected, "{op}");
        assert!(filter.references_field("players"));
        assert!(filter.references_field("capacity"));
        assert!(!filter.references_field("other"));
    }
    assert!(
        Filter::parse("players=capacity OR players<capacity AND capacity=16")
            .unwrap()
            .matches(&keys)
    );
    assert!(
        !Filter::parse("(players=capacity OR players<capacity) AND capacity=2")
            .unwrap()
            .matches(&keys)
    );
    let exact = [
        ("a".into(), "9007199254740993".into()),
        ("b".into(), "9007199254740992".into()),
    ];
    assert!(Filter::parse("a>b").unwrap().matches(&exact));
    assert!(
        Filter::parse("a<b")
            .unwrap()
            .matches(&[("a".into(), "0.5".into()), ("b".into(), "0.75".into())])
    );
}

#[test]
fn field_inequality_fails_closed_for_unusable_operands() {
    let filter = Filter::parse("a!=b").unwrap();
    for keys in [
        vec![],
        vec![("a", "1")],
        vec![("b", "2")],
        vec![("a", "1"), ("b", "broken")],
        vec![("a", "NaN"), ("b", "2")],
        vec![("a", "1"), ("b", "2"), ("b", "2")],
        vec![("a", "1"), ("a", "1"), ("b", "2")],
        vec![("a", "2"), ("b", "2")],
    ] {
        assert!(
            !filter.matches(
                &keys
                    .into_iter()
                    .map(|(k, v)| (k.into(), v.into()))
                    .collect::<Vec<_>>()
            )
        );
    }
    for text in [
        "a=NaN",
        "a=inf",
        "a=Infinity",
        "a=",
        "a=b+1",
        "a<'b'",
        "a=b()",
        "a=1e3",
        "a=AND",
        "a=b garbage",
    ] {
        assert!(Filter::parse(text).is_err(), "{text}");
    }
}
#[test]
fn boolean_dictionary_is_application_supplied() {
    assert!(
        Filter::parse("custom=2")
            .unwrap()
            .matches(&[("custom".into(), "2".into())])
    );
    assert!(Filter::parse_with_preferences("custom=2", |key| key == "custom").is_err());
    let filter = Filter::parse_with_preferences("custom!=0", |key| key == "custom").unwrap();
    assert!(filter.matches(&[("custom".into(), "1".into())]));
    assert!(!filter.matches(&[("custom".into(), "2".into())]));
    assert!(!filter.matches(&[("custom".into(), "1".into()), ("custom".into(), "1".into())]));
    assert!(!filter.matches(&[]));
}

#[test]
fn lowercase_keywords_and_named_search_preserve_numeric_constraints() {
    let filter = Filter::parse("name like '%Arena%' and ranked = 0").unwrap();
    let keys = vec![
        ("name".into(), "Arena East".into()),
        ("ranked".into(), "0".into()),
    ];
    assert!(filter.matches(&keys));
    assert!(filter.references_field("name"));
    assert!(filter.references_field("ranked"));
    assert!(!filter.matches(&[
        ("name".into(), "Arena East".into()),
        ("ranked".into(), "1".into())
    ]));
    assert!(!filter.matches(&[("ranked".into(), "0".into())]));
    assert!(
        Filter::parse("ranked=1 Or ranked=0 aNd name LiKe '%East'")
            .unwrap()
            .matches(&keys)
    );
    assert!(Filter::parse("ranked=0 ANDname=1").is_err());
    assert!(Filter::parse("name LIKEly '%x%'").is_err());
}

#[test]
fn like_matching_is_bounded_literal_and_non_recursive() {
    for (pattern, value, expected) in [
        ("%", "", true),
        ("", "", true),
        ("", "x", false),
        ("_", "é", true),
        ("_", "ab", false),
        ("a%b%c", "axybzc", true),
        ("a%b%c", "axybzd", false),
        ("%%%%x", "x", true),
        ("x", "X", false),
        ("a.*", "a.*", true),
        ("a.*", "abcd", false),
        ("O''Brien", "O'Brien", true),
    ] {
        let filter = Filter::parse(&format!("name LIKE '{pattern}'")).unwrap();
        assert_eq!(
            filter.matches(&[("name".into(), value.into())]),
            expected,
            "{pattern:?} {value:?}"
        );
    }
    let filter = Filter::parse("name like '%'").unwrap();
    assert!(!filter.matches(&[("name".into(), "x".repeat(MAX_LIKE_BYTES + 1))]));
    assert!(!filter.matches(&[("name".into(), "a".into()), ("name".into(), "b".into())]));
    assert!(Filter::parse(&format!("name like '{}'", "x".repeat(MAX_LIKE_BYTES + 1))).is_err());
    for invalid in [
        "name like abc",
        "name like 'abc",
        "name like 'a' escape 'x'",
        "name like 'a\\%'",
        "name like '\n'",
        "name not like 'x'",
        "name like 'x';",
        "name like 'O'Brien'",
    ] {
        assert!(Filter::parse(invalid).is_err(), "{invalid:?}");
    }
}

#[test]
fn quoted_string_equality_matches_exact_values_and_fails_closed() {
    let automatch = Filter::parse(
        "(CONTEXT_JOINABLE = 0 and gamemode = 1 and gametype = 2 and maxplayers > 0 \
         and numplayers > 0 and numplayers < maxplayers and PROPERTY_OPTION_1 = '0' \
         and PROPERTY_OPTION_2 = '5' and PROPERTY_OPTION_3 = '1')",
    )
    .unwrap();
    for field in [
        "CONTEXT_JOINABLE",
        "gamemode",
        "gametype",
        "maxplayers",
        "numplayers",
        "PROPERTY_OPTION_1",
        "PROPERTY_OPTION_2",
        "PROPERTY_OPTION_3",
    ] {
        assert!(automatch.references_field(field), "{field}");
    }
    let host = vec![
        ("CONTEXT_JOINABLE".into(), "0".into()),
        ("gamemode".into(), "1".into()),
        ("gametype".into(), "2".into()),
        ("maxplayers".into(), "8".into()),
        ("numplayers".into(), "2".into()),
        ("PROPERTY_OPTION_1".into(), "0".into()),
        ("PROPERTY_OPTION_2".into(), "5".into()),
        ("PROPERTY_OPTION_3".into(), "1".into()),
    ];
    assert!(automatch.matches(&host));
    let mut wrong_option = host.clone();
    wrong_option[5].1 = "1".into();
    assert!(!automatch.matches(&wrong_option));

    let search = Filter::parse(
        "(CONTEXT_JOINABLE = 0 and gamemode = 1 and gametype = 2 \
         and PROPERTY_OPTION_1 = 'ranked' and PROPERTY_OPTION_2 = 'arena')",
    )
    .unwrap();
    assert!(search.matches(&[
        ("CONTEXT_JOINABLE".into(), "0".into()),
        ("gamemode".into(), "1".into()),
        ("gametype".into(), "2".into()),
        ("PROPERTY_OPTION_1".into(), "ranked".into()),
        ("PROPERTY_OPTION_2".into(), "arena".into()),
    ]));

    let host_lookup = Filter::parse("hostname = 'O''Brien'").unwrap();
    assert!(host_lookup.references_field("hostname"));
    assert!(host_lookup.matches(&[("hostname".into(), "O'Brien".into())]));
    assert!(!host_lookup.matches(&[("hostname".into(), "o'brien".into())]));
    assert!(!host_lookup.matches(&[]));
    assert!(!host_lookup.matches(&[
        ("hostname".into(), "O'Brien".into()),
        ("hostname".into(), "O'Brien".into()),
    ]));

    assert!(
        Filter::parse("hostname = ''")
            .unwrap()
            .matches(&[("hostname".into(), "".into())])
    );
    assert!(
        !Filter::parse("hostname = ''")
            .unwrap()
            .matches(&[("hostname".into(), "x".into())])
    );
    assert!(
        Filter::parse("hostname = ''''")
            .unwrap()
            .matches(&[("hostname".into(), "'".into())])
    );

    for op in ["!=", "<>"] {
        let neq = Filter::parse(&format!("hostname {op} 'Bot'")).unwrap();
        assert!(neq.matches(&[("hostname".into(), "Player".into())]));
        assert!(neq.matches(&[("hostname".into(), "x".repeat(MAX_LIKE_BYTES + 1))]));
        assert!(!neq.matches(&[("hostname".into(), "Bot".into())]));
        assert!(!neq.matches(&[]));
        assert!(!neq.matches(&[
            ("hostname".into(), "Player".into()),
            ("hostname".into(), "Other".into()),
        ]));
    }

    assert!(Filter::parse_with_preferences("custom = '1'", |key| key == "custom").is_err());
    assert!(Filter::parse_with_preferences("custom != '0'", |key| key == "custom").is_err());
    for bad_bool in [
        "custom LIKE '1'",
        "custom > 0",
        "custom <= 1",
        "custom = other",
    ] {
        assert!(
            Filter::parse_with_preferences(bad_bool, |key| key == "custom").is_err(),
            "{bad_bool}"
        );
    }
    // Exact i128 vs f64 comparison beyond 2^53.
    let large = [("a".into(), "9007199254740993".into())];
    assert!(
        !Filter::parse("a = 9007199254740992.0")
            .unwrap()
            .matches(&large)
    );
    assert!(
        Filter::parse("a > 9007199254740992.0")
            .unwrap()
            .matches(&large)
    );
    assert!(Filter::parse(&format!("a = '{}'", "x".repeat(MAX_LIKE_BYTES + 1))).is_err());
    for invalid in [
        "a < 'b'",
        "a <= 'b'",
        "a > 'b'",
        "a >= 'b'",
        "a = 'unterminated",
        "a = 'a\\b'",
        "a = '\n'",
        "a = 'O'Brien'",
        "a = 'x' garbage",
    ] {
        assert!(Filter::parse(invalid).is_err(), "{invalid:?}");
    }
}

#[test]
fn ordered_comparisons_accept_quoted_numeric_literals_used_by_mcla() {
    let filter = Filter::parse(
        "k0=2 and k1=1 and k3<k4 and (k8=0 or k9=0) and s0='0' and s6='1' \
         and s0='0' and s7='11111' and s1='0' and s11='104' and s22<='0' \
         and s21<='0' and s20<='1' and s19<='1' and s18<='1' and s17<='1' \
         and s16<='1' and s15<='1'",
    )
    .unwrap();
    let keys: Vec<(String, String)> = [
        ("k0", "2"),
        ("k1", "1"),
        ("k3", "1"),
        ("k4", "2"),
        ("k8", "0"),
        ("s0", "0"),
        ("s6", "1"),
        ("s7", "11111"),
        ("s1", "0"),
        ("s11", "104"),
        ("s22", "0"),
        ("s21", "0"),
        ("s20", "1"),
        ("s19", "1"),
        ("s18", "1"),
        ("s17", "1"),
        ("s16", "1"),
        ("s15", "1"),
    ]
    .into_iter()
    .map(|(key, value)| (key.into(), value.into()))
    .collect();
    assert!(filter.matches(&keys));
    for (field, value) in [("s22", "1"), ("s20", "2"), ("k3", "5")] {
        let mut changed = keys.clone();
        changed.iter_mut().find(|(key, _)| key == field).unwrap().1 = value.into();
        assert!(!filter.matches(&changed), "{field}={value}");
    }
    for invalid in ["s22 <= 'many'", "s22 > '0x1'", "s22 >= ''"] {
        assert!(Filter::parse(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn typed_baseline_lookup_matches_numeric_boolean_string_and_like_predicates() {
    let mut baseline = BaselineKeys::default();
    baseline.set("hostname", "O'Brien Arena");
    baseline.set("gamemode", "1");
    baseline.set("gametype", "2");
    baseline.set("numplayers", "3");
    baseline.set("maxplayers", "8");
    baseline.set("password", "0");
    baseline.set("natneg", "1");

    let filter = Filter::parse_with_preferences(
        "gamemode = 1 and gametype = 2 and numplayers < maxplayers \
         and password = 0 and natneg = 1 and hostname like '%Arena'",
        |field| matches!(field, "password" | "natneg"),
    )
    .unwrap();
    assert!(filter.matches_lookup(&baseline));

    let exact_name = Filter::parse("hostname = 'O''Brien Arena'").unwrap();
    assert!(exact_name.matches_lookup(&baseline));
    assert!(
        !Filter::parse("hostname = 'Other'")
            .unwrap()
            .matches_lookup(&baseline)
    );
    assert!(
        !Filter::parse("numplayers >= maxplayers")
            .unwrap()
            .matches_lookup(&baseline)
    );

    baseline.hostname = Some(FieldValue::Empty);
    assert!(
        Filter::parse("hostname = ''")
            .unwrap()
            .matches_lookup(&baseline)
    );
}
