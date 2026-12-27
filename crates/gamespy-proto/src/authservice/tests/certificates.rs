use super::*;

fn certificate() -> LoginCertificate {
    LoginCertificate {
        length: 0x01020304,
        version: 1,
        partner_code: 33,
        namespace_id: 40,
        user_id: u32::MAX,
        profile_id: 0x80000000,
        expire_time: 1000,
        profile_nick: "Profile<&>\"'".into(),
        unique_nick: "Unique".into(),
        cdkey_hash: "00".repeat(16),
        peer_key_modulus: "00010203".into(),
        peer_key_exponent: "0000010001".into(),
        server_data: "ab".repeat(128),
        signature: "00".repeat(128),
        timestamp: None,
    }
}

#[test]
fn transcript_uses_seven_le_integers_minimal_be_and_raw_bytes() {
    let cert = certificate();
    let bytes = cert.transcript().unwrap();
    assert_eq!(
        &bytes[..28],
        &[
            4, 3, 2, 1, 1, 0, 0, 0, 33, 0, 0, 0, 40, 0, 0, 0, 255, 255, 255, 255, 0, 0, 0, 128,
            232, 3, 0, 0
        ]
    );
    let strings = format!(
        "{}{}{}",
        cert.profile_nick, cert.unique_nick, cert.cdkey_hash
    );
    assert_eq!(&bytes[28..28 + strings.len()], strings.as_bytes());
    assert_eq!(
        &bytes[28 + strings.len()..34 + strings.len()],
        &[1, 2, 3, 1, 0, 1]
    );
    assert_eq!(&bytes[34 + strings.len()..], &[0xab; 128]);
    let mut canonical = cert.clone();
    canonical.peer_key_modulus = "010203".into();
    canonical.peer_key_exponent = "010001".into();
    assert_eq!(canonical.transcript().unwrap(), bytes);
}

#[test]
fn namespace_and_escaped_strings_survive_xml_serialization() {
    let cert = certificate();
    let xml = build_remote_auth_response(&cert, "010203");
    assert!(xml.contains("<namespaceid>40</namespaceid>"));
    assert!(xml.contains("Profile&lt;&amp;&gt;&quot;&apos;"));
    assert_eq!(parse_certificate(&xml).unwrap(), cert);
    let prefixed = xml
        .replace(
            "<certificate>",
            "<a:certificate xmlns:a=\"http://gamespy.net/AuthService/\">",
        )
        .replace("</certificate>", "</a:certificate>");
    assert_eq!(parse_certificate(&prefixed).unwrap(), cert);
}

#[test]
fn malformed_certificate_fields_and_wrapping_are_rejected() {
    let xml = build_remote_auth_response(&certificate(), "01");
    for bad in [
        xml.replace("<namespaceid>40</namespaceid>", ""),
        xml.replace(
            "<namespaceid>40</namespaceid>",
            "<namespaceid>40</namespaceid><namespaceid>40</namespaceid>",
        ),
        xml.replace(
            "<namespaceid>40</namespaceid>",
            "<namespaceid>-1</namespaceid>",
        ),
        xml.replace(
            "<namespaceid>40</namespaceid>",
            "<namespaceid>4294967296</namespaceid>",
        ),
        xml.replace(
            "<namespaceid>40</namespaceid>",
            "<namespaceid><x/>40</namespaceid>",
        ),
        xml.replace(
            "<namespaceid>40</namespaceid>",
            "<namespaceid xmlns=\"foreign\">40</namespaceid>",
        ),
        xml.replace("<certificate>", "<certificate attr=\"x\">"),
        xml.replace("<certificate>", "<certificate><unknown/>"),
        xml.replace(
            "<peerkeymodulus>00010203</peerkeymodulus>",
            "<peerkeymodulus>0g</peerkeymodulus>",
        ),
        xml.replace(
            "<peerkeymodulus>00010203</peerkeymodulus>",
            "<peerkeymodulus>0000</peerkeymodulus>",
        ),
        xml.replace("</Body>", "<certificate/></Body>"),
        xml.replace("</certificate>", ""),
    ] {
        assert!(parse_certificate(&bad).is_err());
    }
    let mut cert = certificate();
    for value in ["f", "zz", "00", &"ff".repeat(129)] {
        cert.signature = value.into();
        assert!(parse_certificate(&build_remote_auth_response(&cert, "01")).is_err());
    }
}

#[test]
fn strings_and_binary_fields_are_bounded_without_truncation() {
    for (max, field) in [(30, 0), (20, 1), (32, 2)] {
        for len in [0, max, max + 1] {
            let mut cert = certificate();
            let dest = match field {
                0 => &mut cert.profile_nick,
                1 => &mut cert.unique_nick,
                _ => &mut cert.cdkey_hash,
            };
            *dest = "x".repeat(len);
            assert_eq!(cert.transcript().is_ok(), len <= max);
        }
    }
    for value in ["é", "a\n", "\0"] {
        let mut cert = certificate();
        cert.profile_nick = value.into();
        assert!(cert.transcript().is_err());
    }
    for len in [0, 127, 129] {
        let mut cert = certificate();
        cert.server_data = "ff".repeat(len);
        assert!(cert.transcript().is_err());
    }
}

#[test]
fn with_game_id_timestamp_roundtrips_without_changing_transcript() {
    let cert = certificate();
    let standard_xml = build_remote_auth_response(&cert, "010203");
    assert!(standard_xml.contains("<LoginRemoteAuthResult"));
    assert!(!standard_xml.contains("<timestamp>"));

    let with_game_id_xml = build_remote_auth_response_for(AuthDialect::WithGameId, &cert, "010203");
    assert!(with_game_id_xml.contains("<LoginRemoteAuthWithGameIdResult"));
    assert!(with_game_id_xml.contains("</signature><timestamp>0</timestamp></certificate>"));
    let parsed = parse_certificate(&with_game_id_xml).unwrap();
    assert_eq!(parsed.timestamp.as_deref(), Some("0"));
    assert_eq!(parsed.transcript().unwrap(), cert.transcript().unwrap());

    let mut custom = cert.clone();
    custom.timestamp = Some("2026-12-22<&>".into());
    let custom_xml = build_remote_auth_response_for(AuthDialect::WithGameId, &custom, "010203");
    assert!(custom_xml.contains("<timestamp>2026-12-22&lt;&amp;&gt;</timestamp>"));
    let parsed_custom = parse_certificate(&custom_xml).unwrap();
    assert_eq!(parsed_custom, custom);
    assert_eq!(
        parsed_custom.transcript().unwrap(),
        cert.transcript().unwrap()
    );

    // Empty and exact-limit timestamps match OpenSDK `gsXmlReadChildAsUnicodeStringNT`.
    let max_ts = "a".repeat(MAX_TIMESTAMP_LEN);
    let max_tag = format!("<timestamp>{max_ts}</timestamp>");
    for (tag, expected_ts) in [
        ("<timestamp></timestamp>", ""),
        ("<timestamp/>", ""),
        (max_tag.as_str(), max_ts.as_str()),
    ] {
        let variant = with_game_id_xml.replace("<timestamp>0</timestamp>", tag);
        let parsed_variant = parse_certificate(&variant).unwrap();
        assert_eq!(parsed_variant.timestamp.as_deref(), Some(expected_ts));
        assert_eq!(
            parsed_variant.transcript().unwrap(),
            cert.transcript().unwrap()
        );
    }

    // Invalid timestamp forms are rejected cleanly.
    let too_long_tag = format!(
        "<timestamp>{}</timestamp>",
        "a".repeat(MAX_TIMESTAMP_LEN + 1)
    );
    for (bad_tag, expected) in [
        (
            too_long_tag.as_str(),
            CertificateError::InvalidField("timestamp"),
        ),
        (
            "<timestamp>a\nb</timestamp>",
            CertificateError::InvalidField("timestamp"),
        ),
        (
            "<timestamp>é</timestamp>",
            CertificateError::InvalidField("timestamp"),
        ),
        (
            "<timestamp attr=\"1\">0</timestamp>",
            CertificateError::InvalidField("timestamp"),
        ),
        (
            "<timestamp>0</timestamp><timestamp>1</timestamp>",
            CertificateError::DuplicateField,
        ),
        (
            "<timestamp xmlns=\"foreign\">0</timestamp>",
            CertificateError::InvalidNamespace,
        ),
    ] {
        let bad = with_game_id_xml.replace("<timestamp>0</timestamp>", bad_tag);
        assert_eq!(parse_certificate(&bad), Err(expected), "{bad_tag}");
    }
}
