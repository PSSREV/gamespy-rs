use super::*;

/// The host's own give-up rule, pinned so a service cannot be written
/// against a silent master by accident.
#[test]
fn a_master_has_four_heartbeats_and_ten_seconds_each_to_answer() {
    assert_eq!(HEARTBEAT_RETRY_MS, 10_000, "0x2710 at 0x00ae7c00");
    assert_eq!(MAX_UNANSWERED_HEARTBEATS, 4, "compared at 0x00ae7bf0");
    // Roughly how long a host keeps trying before the console shows "No
    // challenge value was received from the master server."
    assert_eq!(
        HEARTBEAT_RETRY_MS * MAX_UNANSWERED_HEARTBEATS,
        40_000,
        "the budget a master has to say anything at all"
    );
}

/// A retry is distinguishable from an exit, which matters because both
/// carry a `statechanged` value and only one means "remove me".
#[test]
fn the_retry_state_is_not_the_exit_state() {
    assert_ne!(STATE_RETRY, STATE_EXITING);
    let mut packet = vec![packet_type::HEARTBEAT, 1, 2, 3, 4];
    packet.extend_from_slice(b"statechanged\0");
    packet.extend_from_slice(STATE_RETRY.as_bytes());
    packet.extend_from_slice(b"\0\0");
    let HostPacket::Heartbeat { keys, .. } = parse_host_packet(&packet).unwrap() else {
        panic!()
    };
    assert_eq!(keys.get("statechanged"), Some(STATE_RETRY));
    assert!(
        !keys.is_exiting(),
        "a re-send after our silence must never be read as the host leaving"
    );
}

#[test]
fn field_value_parses_typed_variants_and_roundtrips_losslessly() {
    assert_eq!(FieldValue::parse(""), FieldValue::Empty);
    assert_eq!(FieldValue::parse("0"), FieldValue::Int(0));
    assert_eq!(FieldValue::parse("7777"), FieldValue::Int(7777));
    assert_eq!(FieldValue::parse("-42"), FieldValue::Int(-42));
    assert_eq!(
        FieldValue::parse("10.0.0.220"),
        FieldValue::Ipv4(Ipv4Addr::new(10, 0, 0, 220))
    );
    assert_eq!(FieldValue::from(true), FieldValue::Int(1));
    assert_eq!(FieldValue::from(false), FieldValue::Int(0));
    assert_eq!(FieldValue::from(true).as_bool(), Some(true));
    assert_eq!(FieldValue::from(false).as_bool(), Some(false));
    assert_eq!(FieldValue::Int(2).as_bool(), None);

    // Non-canonical numbers stay text so wire formatting is 100% lossless.
    for raw in ["00", "01", "-0", "+1", "0.5", "01.2.3.4", "Lobby"] {
        let parsed = FieldValue::parse(raw);
        assert!(
            matches!(parsed, FieldValue::Text(_)),
            "{raw:?} => {parsed:?}"
        );
        assert!(parsed.eq_wire_str(raw));
        assert_eq!(parsed.to_wire_string(), raw);
        assert_eq!(parsed.wire_len(), raw.len());
    }

    for raw in [
        "",
        "0",
        "1",
        "-9223372036854775808",
        "9223372036854775807",
        "255.255.255.255",
        "openplaying",
        "a very long server hostname exceeding 22 bytes",
    ] {
        let value = FieldValue::parse(raw);
        let mut wire = Vec::new();
        value.write_wire(&mut wire);
        assert_eq!(wire, raw.as_bytes());
        assert_eq!(value.wire_len(), raw.len());
        assert!(value.eq_wire_str(raw));
    }
}

#[test]
fn baseline_keys_store_typed_fields_with_first_wins_and_reject_unknown_names() {
    let mut baseline = BaselineKeys::default();
    assert!(baseline.is_empty());
    assert!(baseline.set_if_absent("gamename", "alpha"));
    assert!(baseline.set_if_absent("gamename", ""));
    assert!(baseline.set_if_absent("hostname", "Arena"));
    assert!(baseline.set_if_absent("hostport", "7777"));
    assert!(baseline.set_if_absent("numplayers", "4"));
    assert!(baseline.set_if_absent("maxplayers", "16"));
    assert!(baseline.set_if_absent("numteams", "2"));
    assert!(baseline.set_if_absent("natneg", "1"));
    assert!(baseline.set_if_absent("password", "0"));
    assert!(baseline.set_if_absent("fraglimit", "-1"));
    assert!(baseline.set_if_absent("localip0", "10.0.0.220"));
    assert!(baseline.set_if_absent("localport", "6500"));
    // Unparseable typed baseline field still counts as baseline (not custom).
    assert!(baseline.set_if_absent("dedicated", "notabool"));
    // Non-baseline key returns false.
    assert!(!baseline.set_if_absent("s11", "1"));

    assert_eq!(baseline.gamename, Some(FieldValue::parse("alpha")));
    assert_eq!(baseline.hostname, Some(FieldValue::parse("Arena")));
    assert_eq!(baseline.hostport, Some(7777));
    assert_eq!(baseline.numplayers, Some(4));
    assert_eq!(baseline.maxplayers, Some(16));
    assert_eq!(baseline.numteams, Some(2));
    assert_eq!(baseline.natneg, Some(true));
    assert_eq!(baseline.password, Some(false));
    assert_eq!(baseline.fraglimit, Some(-1));
    assert_eq!(baseline.localip0, Some(Ipv4Addr::new(10, 0, 0, 220)));
    assert_eq!(baseline.localport, Some(6500));
    assert_eq!(baseline.dedicated, None);
    assert_eq!(baseline.len(), 11);

    let mut visited = Vec::new();
    baseline.for_each_present(|k, v| visited.push((k, v.to_wire_string())));
    assert_eq!(visited.len(), 11);
    assert!(visited.contains(&("hostport", "7777".into())));
    assert!(visited.contains(&("natneg", "1".into())));
    assert!(visited.contains(&("localip0", "10.0.0.220".into())));
}
