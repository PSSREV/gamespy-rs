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
