use super::*;

#[test]
fn profile_info_correlates_the_operation_and_preserves_present_empty_sig() {
    let request =
        parse_get_profile("\\getprofile\\\\sesskey\\12\\profileid\\100001\\id\\7\\final\\")
            .unwrap();
    assert_eq!(
        request,
        GetProfileRequest {
            profile_id: 100001,
            session_key: 12,
            operation_id: 7
        }
    );
    let response =
        profile_info_response(request.profile_id, request.operation_id, "Operator_7").unwrap();
    let parsed = parse_fields(&response).unwrap();
    assert_eq!(parsed.command, "pi");
    assert_eq!(value(&parsed, "profileid"), Some("100001"));
    assert_eq!(value(&parsed, "uniquenick"), Some("Operator_7"));
    assert_eq!(value(&parsed, "sig"), Some(""));
    assert_eq!(value(&parsed, "id"), Some("7"));
    assert!(profile_info_response(100001, 7, "name\\id\\99").is_err());
    assert!(
        parse_get_profile(
            "\\getprofile\\\\sesskey\\12\\profileid\\100001\\profileid\\2\\id\\7\\final\\"
        )
        .is_err()
    );
    let error = profile_info_error(7, "Unknown profile");
    assert_eq!(value(&parse_fields(&error).unwrap(), "id"), Some("7"));
}

const LOGIN: &str = "\\login\\\\challenge\\abcdefgh\\authtoken\\TOKEN123\\partnerid\\33\\\
response\\0123456789abcdef0123456789abcdef\\port\\0\\productid\\11777\\\
gamename\\samplegamex\\namespaceid\\40\\sdkrevision\\11\\quiet\\0\\id\\1\\final\\";

#[test]
fn parses_the_preauthenticated_login() {
    let parsed = parse_login(LOGIN).unwrap();
    assert_eq!(parsed.user_challenge, "abcdefgh");
    assert_eq!(parsed.auth_token, "TOKEN123");
    assert_eq!(parsed.partner_id, Some(33));
    assert_eq!(parsed.product_id, Some(11777));
    assert_eq!(parsed.namespace_id, Some(40));
    assert_eq!(parsed.game_name, Some("samplegamex"));
    assert_eq!(parsed.port, Some(0));
}

#[test]
fn rejects_other_commands_and_malformed_framing() {
    assert_eq!(
        parse_login("\\ka\\\\final\\"),
        Err(GpError::UnexpectedCommand)
    );
    assert_eq!(parse_login("login\\\\final\\"), Err(GpError::NotDelimited));
    assert_eq!(
        parse_login("\\login\\\\challenge\\final\\"),
        Err(GpError::OddFieldCount)
    );
}

#[test]
fn rejects_missing_and_overlong_required_fields() {
    assert_eq!(
        parse_login("\\login\\\\authtoken\\T\\final\\"),
        Err(GpError::MissingField("challenge"))
    );
    let long = "a".repeat(MAX_AUTH_TOKEN_BYTES + 1);
    assert_eq!(
        parse_login(&format!(
            "\\login\\\\challenge\\c\\authtoken\\{long}\\final\\"
        )),
        Err(GpError::FieldTooLong("authtoken"))
    );
}

#[test]
fn command_word_is_available_without_a_full_parse() {
    assert_eq!(command_of("\\ka\\\\final\\"), Ok("ka"));
    assert_eq!(
        command_of("\\status\\1\\statstring\\x\\final\\"),
        Ok("status")
    );
}

#[test]
fn command_dispatch_still_validates_the_whole_message() {
    for (message, error) in [
        ("\\status\\1\\orphan\\final\\", GpError::OddFieldCount),
        (
            "\\status\\1\\key\\bad\0value\\final\\",
            GpError::NotDelimited,
        ),
        ("\\sta\ntus\\1\\final\\", GpError::NotDelimited),
        ("\\status\\bad\r\\final\\", GpError::NotDelimited),
    ] {
        assert_eq!(command_of(message), Err(error));
    }
    let oversized = format!(
        "\\status\\1\\key\\{}\\final\\",
        "x".repeat(MAX_MESSAGE_BYTES)
    );
    assert_eq!(command_of(&oversized), Err(GpError::MessageTooLong));
}

/// The field SAKE sends back as `<loginTicket>`. The client copies it
/// into a 25-byte buffer (`0x00abf4bc`), so 24 characters is the limit
/// and a longer one must be refused rather than silently truncated
/// inside the client.
#[test]
fn the_login_ticket_is_emitted_only_when_present_and_bounded_at_the_clients_buffer() {
    let base = LoginSuccess {
        sess_key: 1,
        user_id: 2,
        profile_id: 3,
        unique_nick: "Operator_7",
        login_ticket: "",
        proof: "0123456789abcdef0123456789abcdef",
    };

    // Absent: no key at all, which is what the client reads as empty and
    // logs in with anyway.
    let without = login_response(&base).unwrap();
    assert!(!without.contains("\\lt\\"), "{without}");

    let with = login_response(&LoginSuccess {
        login_ticket: "0000100010abcdef1234567",
        ..base.clone()
    })
    .unwrap();
    assert!(
        with.contains("\\lt\\0000100010abcdef1234567\\proof\\"),
        "the ticket precedes the proof, as the SDK's own response does: {with}"
    );

    // One character over the client's buffer.
    let too_long = "x".repeat(MAX_LOGIN_TICKET_BYTES + 1);
    assert_eq!(
        login_response(&LoginSuccess {
            login_ticket: &too_long,
            ..base.clone()
        }),
        Err(GpError::FieldTooLong("lt"))
    );

    // A backslash would end the field early and desynchronise the frame.
    assert_eq!(
        login_response(&LoginSuccess {
            login_ticket: "has\\backslash",
            ..base.clone()
        }),
        Err(GpError::InvalidField("lt"))
    );
}

#[test]
fn challenge_message_is_operation_one() {
    assert_eq!(
        challenge_message("SRVCHAL").unwrap(),
        "\\lc\\1\\challenge\\SRVCHAL\\id\\1\\final\\"
    );
    assert_eq!(
        challenge_message(""),
        Err(GpError::MissingField("challenge"))
    );
}

#[test]
fn login_response_requires_plausible_identity_values() {
    let success = LoginSuccess {
        sess_key: 1,
        user_id: 2,
        profile_id: 3,
        unique_nick: "player",
        login_ticket: "",
        proof: "0123456789abcdef0123456789abcdef",
    };
    let message = login_response(&success).unwrap();
    assert!(message.starts_with("\\lc\\2\\sesskey\\1\\userid\\2\\profileid\\3\\"));
    assert!(message.ends_with("\\id\\1\\final\\"));

    let bad = LoginSuccess {
        profile_id: 0,
        ..success.clone()
    };
    assert_eq!(
        login_response(&bad),
        Err(GpError::InvalidField("profileid"))
    );
    let bad = LoginSuccess {
        proof: "short",
        ..success.clone()
    };
    assert_eq!(login_response(&bad), Err(GpError::InvalidField("proof")));
}

#[test]
fn proof_and_client_response_differ_only_in_challenge_order() {
    let server_proof = proof("PCHAL", "TOKEN", "SRV", "USR");
    let client_response = expected_client_response("PCHAL", "TOKEN", "SRV", "USR");
    assert_ne!(server_proof, client_response);
    assert_eq!(server_proof, proof("PCHAL", "TOKEN", "SRV", "USR"));
    assert_eq!(server_proof.len(), 32);
    // The two constructions mirror each other.
    assert_eq!(client_response, proof("PCHAL", "TOKEN", "USR", "SRV"));
}

#[test]
fn proof_matches_the_documented_construction() {
    let password_hash = md5_hex(b"PCHAL");
    let expected = md5_hex(
        format!(
            "{password_hash}{}TOKENSRVUSR{password_hash}",
            " ".repeat(48)
        )
        .as_bytes(),
    );
    assert_eq!(proof("PCHAL", "TOKEN", "SRV", "USR"), expected);
}

#[test]
fn error_message_cannot_break_framing() {
    let message = error_message(256, "bad \\thing\r\nhere");
    assert_eq!(
        message,
        "\\error\\\\err\\256\\fatal\\\\errmsg\\bad  thing  here\\final\\"
    );
}

/// `gpiCheckForError` reports `GP_FATAL` only when it finds `\fatal\`, and
/// `GP_NON_FATAL` otherwise — while the connection ends either way. An error
/// that really does end the connection has to say so, and one that does not
/// has to leave the key out.
#[test]
fn a_connection_ending_error_says_fatal_and_a_survivable_one_does_not() {
    assert!(
        error_message(256, "login refused").contains("\\fatal\\"),
        "the default is a connection-ending error"
    );
    let survivable = error_message_non_fatal(256, "no such profile");
    assert!(!survivable.contains("\\fatal\\"));
    assert!(survivable.starts_with("\\error\\\\err\\256\\errmsg\\"));

    // A per-operation failure answers one request; it must not be reported
    // as the end of the presence connection.
    let scoped = profile_info_error(7, "no such profile");
    assert!(!scoped.contains("\\fatal\\"), "{scoped}");
    assert!(scoped.ends_with("\\id\\7\\final\\"), "{scoped}");
}

/// `GP_UNIQUENICK_LEN` is 21 and `GP_NICK_LEN` is 31, so a uniquenick the
/// client can hold is twenty bytes, not thirty. A longer one is truncated
/// inside the client where this service cannot observe it.
#[test]
fn a_uniquenick_is_bounded_by_its_own_field_not_by_the_nick_field() {
    assert_eq!(MAX_UNIQUE_NICK_BYTES, 20);
    assert_eq!(MAX_NICK_BYTES, 30);

    let success = |nick: &str| {
        login_response(&LoginSuccess {
            sess_key: 1,
            user_id: 2,
            profile_id: 3,
            unique_nick: nick,
            login_ticket: "",
            proof: &"a".repeat(32),
        })
    };
    assert!(success(&"n".repeat(20)).is_ok());
    assert_eq!(
        success(&"n".repeat(21)),
        Err(GpError::FieldTooLong("uniquenick"))
    );
    assert_eq!(
        profile_info_response(1, 1, &"n".repeat(21)),
        Err(GpError::InvalidField("nick")),
        "the same value is sent as uniquenick too, so it takes the smaller bound"
    );
}

#[test]
fn error_messages_replace_nuls_before_the_client_reads_them() {
    for message in [
        error_message(256, "bad\0value"),
        profile_info_error(7, "bad\0value"),
    ] {
        let fields = parse_fields(&message).expect("error remains a valid GP message");
        assert_eq!(value(&fields, "errmsg"), Some("bad value"));
        assert!(message.ends_with("\\final\\"));
    }
}

#[test]
fn message_end_is_found_after_the_terminator() {
    assert_eq!(find_message_end(b"\\ka\\\\final\\rest"), Some(11));
    assert_eq!(find_message_end(b"\\ka\\\\fin"), None);
}

#[test]
fn duplicate_title_selectors_do_not_silently_choose_the_first() {
    let base = "\\login\\\\challenge\\CLIENT\\authtoken\\token\\response\\01234567890123456789012345678901";
    for (key, value) in [
        ("gamename", "alpha"),
        ("authtoken", "token"),
        ("productid", "1"),
        ("namespaceid", "1"),
        ("partnerid", "1"),
    ] {
        let fields = if key == "authtoken" {
            format!("\\{key}\\{value}")
        } else {
            format!("\\{key}\\{value}\\{key}\\{value}")
        };
        let message = format!("{base}{fields}\\final\\");
        assert_eq!(parse_login(&message), Err(GpError::InvalidField(key)));
    }
    // Unterminated, trailing-garbage, or coalesced frames are refused.
    assert_eq!(command_of("\\ka\\"), Err(GpError::NotDelimited));
    assert_eq!(
        command_of("\\ka\\\\final\\extra\\1"),
        Err(GpError::NotDelimited)
    );
    assert_eq!(
        parse_login("\\login\\\\challenge\\a\\authtoken\\t\\final\\\\gamename\\evil\\final\\"),
        Err(GpError::NotDelimited)
    );
    // Missing getprofile field reports MissingField; leading '+' is refused.
    assert_eq!(
        parse_get_profile("\\getprofile\\\\sesskey\\12\\id\\7\\final\\"),
        Err(GpError::MissingField("profileid"))
    );
    assert_eq!(
        parse_get_profile("\\getprofile\\\\sesskey\\12\\profileid\\+1\\id\\7\\final\\"),
        Err(GpError::InvalidField("profileid"))
    );
    // Multi-byte UTF-8 error messages stay within 128 bytes.
    let err = error_message(256, &"é".repeat(128));
    let parsed = parse_fields(&err).unwrap();
    assert!(value(&parsed, "errmsg").unwrap().len() <= 128);
}

#[test]
fn frame_decoder_transitions_to_final_only_after_slash_boundary() {
    // `"final"` inside field values (or command value) must never trigger Final;
    // only `\final\` immediately following a pair-closing `Slash` ends the frame.
    let with_final_values =
        b"\\pi\\\\profileid\\1\\nick\\final\\uniquenick\\final\\sig\\\\id\\1\\final\\NEXT";
    let expected_end = with_final_values.len() - b"NEXT".len();

    // Feed in every chunk size from 1 byte up to the full buffer.
    for chunk_size in [1, 2, 3, 5, 7, 13, with_final_values.len()] {
        let mut decoder = FrameDecoder::new();
        let mut total = 0;
        let mut completed = None;
        for chunk in with_final_values.chunks(chunk_size) {
            match decoder.feed(chunk).unwrap() {
                FrameStep::Incomplete => total += chunk.len(),
                FrameStep::Complete(consumed) => {
                    completed = Some(total + consumed);
                    break;
                }
            }
        }
        assert_eq!(completed, Some(expected_end), "chunk_size={chunk_size}");
        assert!(decoder.is_final());
        assert_eq!(decoder.bytes_read(), expected_end);
        // Stepping past Final fails instead of accepting trailing bytes.
        assert_eq!(decoder.step(b'\\'), Err(GpError::NotDelimited));
    }

    assert_eq!(find_message_end(with_final_values), Some(expected_end));
    let parsed =
        parse_fields(std::str::from_utf8(&with_final_values[..expected_end]).unwrap()).unwrap();
    assert_eq!(parsed.command, "pi");
    assert_eq!(value(&parsed, "nick"), Some("final"));
    assert_eq!(value(&parsed, "uniquenick"), Some("final"));
    assert_eq!(value(&parsed, "id"), Some("1"));

    // Keys sharing prefixes of `"final"` (`f`, `fi`, `fin`, `fina`, `finalscore`)
    // and values equal to `"final"` parse intact.
    let prefix_keys = "\\status\\final\\f\\1\\fi\\2\\fin\\3\\fina\\4\\finalscore\\5\\final\\";
    let parsed = parse_fields(prefix_keys).unwrap();
    assert_eq!(parsed.command, "status");
    assert_eq!(value(&parsed, "f"), Some("1"));
    assert_eq!(value(&parsed, "fi"), Some("2"));
    assert_eq!(value(&parsed, "fin"), Some("3"));
    assert_eq!(value(&parsed, "fina"), Some("4"));
    assert_eq!(value(&parsed, "finalscore"), Some("5"));

    // `\final\` in command or value position does not complete a frame.
    assert_eq!(find_message_end(b"\\final\\"), None);
    assert_eq!(find_message_end(b"\\login\\final\\"), None);
    assert_eq!(find_message_end(b"\\login\\\\challenge\\final\\"), None);
    assert_eq!(command_of("\\login\\final\\"), Err(GpError::OddFieldCount));
    assert_eq!(command_of("\\\\final\\"), Err(GpError::OddFieldCount));
}

#[test]
fn frame_decoder_fails_fast_and_latches_errors_until_reset() {
    // Missing leading slash fails on byte 0.
    let mut decoder = FrameDecoder::new();
    assert_eq!(decoder.step(b'x'), Err(GpError::NotDelimited));
    // Error stays latched even on valid bytes until reset().
    assert_eq!(decoder.feed(b"\\ka\\\\final\\"), Err(GpError::NotDelimited));
    decoder.reset();
    assert_eq!(
        decoder.feed(b"\\ka\\\\final\\"),
        Ok(FrameStep::Complete(11))
    );

    // Empty key (`\\` in Slash state) fails immediately.
    let mut decoder = FrameDecoder::new();
    assert_eq!(
        decoder.feed(b"\\ka\\\\\\final\\"),
        Err(GpError::NotDelimited)
    );

    // Oversized frame fails on the exact MAX_MESSAGE_BYTES + 1 byte.
    let mut decoder = FrameDecoder::new();
    let mut prefix = vec![b'a'; MAX_MESSAGE_BYTES - 5];
    let mut frame = Vec::with_capacity(MAX_MESSAGE_BYTES + 1);
    frame.extend_from_slice(b"\\k\\\\a\\");
    frame.append(&mut prefix);
    assert_eq!(frame.len(), MAX_MESSAGE_BYTES + 1);
    assert_eq!(decoder.feed(&frame), Err(GpError::MessageTooLong));
}

#[test]
fn outbound_builders_cannot_emit_literal_final_field_values() {
    for bad in ["final", "FINAL", "Final"] {
        assert_eq!(
            profile_info_response(1, 1, bad),
            Err(GpError::InvalidField("nick"))
        );
        assert_eq!(
            challenge_message(bad),
            Err(GpError::InvalidField("challenge"))
        );
        let base = LoginSuccess {
            sess_key: 1,
            user_id: 2,
            profile_id: 3,
            unique_nick: bad,
            login_ticket: "",
            proof: "0123456789abcdef0123456789abcdef",
        };
        assert_eq!(
            login_response(&base),
            Err(GpError::InvalidField("uniquenick"))
        );
        assert_eq!(
            login_response(&LoginSuccess {
                unique_nick: "ok",
                login_ticket: bad,
                ..base
            }),
            Err(GpError::InvalidField("lt"))
        );

        let err = error_message(256, bad);
        assert_eq!(find_message_end(err.as_bytes()), Some(err.len()));
        assert!(!err[..err.len() - MESSAGE_END.len()].contains("\\final\\"));
        assert!(command_of(&err).is_ok());

        let scoped = profile_info_error(7, bad);
        assert_eq!(find_message_end(scoped.as_bytes()), Some(scoped.len()));
        assert!(!scoped[..scoped.len() - MESSAGE_END.len()].contains("\\final\\"));
        assert!(command_of(&scoped).is_ok());
    }
}

#[test]
fn parses_post_login_updatepro_status_and_updateui_commands() {
    let update = parse_update_profile(
        "\\updatepro\\\\sesskey\\42\\publicmask\\0\\partnerid\\33\\countrycode\\US\\final\\",
    )
    .unwrap();
    assert_eq!(
        update,
        UpdateProfileRequest {
            session_key: 42,
            public_mask: Some(0),
            partner_id: Some(33),
        }
    );
    assert_eq!(
        parse_update_profile("\\updatepro\\\\sesskey\\0\\final\\"),
        Err(GpError::InvalidField("sesskey"))
    );
    assert_eq!(
        parse_update_profile("\\updatepro\\\\publicmask\\0\\final\\"),
        Err(GpError::MissingField("sesskey"))
    );
    assert_eq!(
        parse_update_profile("\\updatepro\\\\sesskey\\42\\publicmask\\bad\\final\\"),
        Err(GpError::InvalidField("publicmask"))
    );
    // OpenSDK `gpiSendLocalInfo` batches multiple `gpSetInfoMask` calls into
    // one `\updatepro\` frame without deduplicating; last valid mask wins.
    let batched = parse_update_profile(
        "\\updatepro\\\\sesskey\\42\\publicmask\\0\\nick\\Tester\\publicmask\\-1\\partnerid\\33\\final\\",
    )
    .unwrap();
    assert_eq!(
        batched,
        UpdateProfileRequest {
            session_key: 42,
            public_mask: Some(-1),
            partner_id: Some(33),
        }
    );
    assert_eq!(
        parse_update_profile("\\updatepro\\\\sesskey\\42\\publicmask\\bad\\publicmask\\0\\final\\",),
        Err(GpError::InvalidField("publicmask"))
    );
    assert_eq!(
        parse_update_profile("\\updatepro\\\\sesskey\\42\\sesskey\\42\\final\\"),
        Err(GpError::InvalidField("sesskey"))
    );
    assert_eq!(
        parse_update_profile("\\updatepro\\\\sesskey\\42\\partnerid\\33\\partnerid\\33\\final\\"),
        Err(GpError::InvalidField("partnerid"))
    );

    let status =
        parse_status("\\status\\2\\sesskey\\42\\statstring\\Playing\\locstring\\fxtrt\\final\\")
            .unwrap();
    assert_eq!(
        status,
        StatusUpdate {
            status: 2,
            session_key: Some(42),
            status_string: Some("Playing"),
            location_string: Some("fxtrt"),
        }
    );
    let no_sesskey = parse_status("\\status\\1\\statstring\\Online\\final\\").unwrap();
    assert_eq!(
        no_sesskey,
        StatusUpdate {
            status: 1,
            session_key: None,
            status_string: Some("Online"),
            location_string: None,
        }
    );
    assert_eq!(
        parse_status("\\status\\1\\sesskey\\0\\final\\"),
        Err(GpError::InvalidField("sesskey"))
    );
    assert_eq!(
        parse_status("\\status\\1\\sesskey\\\\final\\"),
        Err(GpError::InvalidField("sesskey"))
    );
    assert_eq!(
        parse_status("\\status\\1\\sesskey\\42\\sesskey\\42\\final\\"),
        Err(GpError::InvalidField("sesskey"))
    );
    assert_eq!(
        parse_status(&format!(
            "\\status\\1\\sesskey\\42\\locstring\\{}\\final\\",
            "l".repeat(MAX_STATUS_STRING_BYTES + 1)
        )),
        Err(GpError::FieldTooLong("locstring"))
    );
    let empty_status_strings =
        parse_status("\\status\\0\\sesskey\\42\\statstring\\\\locstring\\\\final\\").unwrap();
    assert_eq!(empty_status_strings.status_string, Some(""));
    assert_eq!(empty_status_strings.location_string, Some(""));
    assert_eq!(
        parse_status("\\status\\\\sesskey\\42\\final\\"),
        Err(GpError::InvalidField("status"))
    );
    assert_eq!(
        parse_status("\\status\\+1\\sesskey\\42\\final\\"),
        Err(GpError::InvalidField("status"))
    );
    assert_eq!(
        parse_status(&format!(
            "\\status\\1\\sesskey\\42\\statstring\\{}\\final\\",
            "s".repeat(MAX_STATUS_STRING_BYTES + 1)
        )),
        Err(GpError::FieldTooLong("statstring"))
    );

    assert_eq!(
        parse_update_ui("\\updateui\\\\sesskey\\42\\nick\\Tester\\final\\"),
        Ok(UpdateUserInfoRequest { session_key: 42 })
    );
    assert_eq!(
        parse_update_ui("\\updateui\\\\nick\\Tester\\final\\"),
        Err(GpError::MissingField("sesskey"))
    );
}

#[test]
fn gp_char_serializer_rejects_frame_delimiters() {
    #[derive(Serialize)]
    struct CharField {
        nick: char,
    }
    assert_eq!(
        to_gp_string("pi", "", &CharField { nick: 'A' }),
        Ok("\\pi\\\\nick\\A\\final\\".to_owned())
    );
    for bad in ['\\', '\r', '\n', '\0'] {
        assert_eq!(
            to_gp_string("pi", "", &CharField { nick: bad }),
            Err(GpError::InvalidField("nick")),
            "{bad:?}"
        );
    }
}
