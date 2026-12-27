use super::*;

#[test]
fn public_verifiers_and_response_xml_roundtrip() {
    let authority = Authority::from_pem(test_authority_pem()).unwrap();
    let issued = authority.issue(login()).unwrap();
    assert_eq!(*issued.binding.proof, proof());
    let parsed = authservice::parse_certificate(&issued.response_xml()).unwrap();
    assert_eq!(&parsed, issued.certificate());
    authority.verifier().verify(&parsed).unwrap();

    for public_pem in [authority_public_spki_pem(), authority_public_pkcs1_pem()] {
        let verifier = Verifier::from_public_pem(public_pem).unwrap();
        assert_eq!(verifier.fingerprint, authority.verifier().fingerprint);
        verifier.verify(&parsed).unwrap();
    }

    // Standard response omits <timestamp>; WithGameId adds unsigned <timestamp>0</timestamp>
    // while keeping transcript, signature, CredentialId, and authenticate() unchanged.
    assert_eq!(
        *issued.response_xml(),
        *issued.response_xml_for(authservice::AuthDialect::Standard)
    );
    assert!(!issued.response_xml().contains("<timestamp>"));
    let with_game_id_xml = issued.response_xml_for(authservice::AuthDialect::WithGameId);
    assert!(with_game_id_xml.contains("<LoginRemoteAuthWithGameIdResult"));
    assert!(with_game_id_xml.contains("<timestamp>0</timestamp>"));
    let parsed_with_ts = authservice::parse_certificate(&with_game_id_xml).unwrap();
    assert_eq!(parsed_with_ts.timestamp.as_deref(), Some("0"));
    assert_eq!(
        parsed_with_ts.transcript().unwrap(),
        issued.certificate().transcript().unwrap()
    );
    let authenticated = authority
        .verifier()
        .authenticate(&parsed_with_ts, &proof(), issued.binding(), context())
        .unwrap();
    assert_eq!(authenticated.id(), issued.binding().id());
}

#[test]
fn every_signed_field_mutation_and_wrong_authority_fail() {
    let authority = Authority::from_pem(test_authority_pem()).unwrap();
    let issued = authority.issue(login()).unwrap();
    let cert = issued.certificate().clone();
    for i in 0..13 {
        let mut changed = cert.clone();
        match i {
            0 => changed.length ^= 1,
            1 => changed.version ^= 1,
            2 => changed.partner_code ^= 1,
            3 => changed.namespace_id ^= 1,
            4 => changed.user_id ^= 1,
            5 => changed.profile_id ^= 1,
            6 => changed.expire_time ^= 1,
            7 => changed.profile_nick.replace_range(..1, "Q"),
            8 => changed.unique_nick.replace_range(..1, "T"),
            9 => changed.cdkey_hash.replace_range(..1, "1"),
            10 => {
                let b = u8::from_str_radix(&changed.peer_key_modulus[..2], 16).unwrap() ^ 1;
                changed
                    .peer_key_modulus
                    .replace_range(..2, &format!("{b:02x}"));
            }
            11 => {
                assert_eq!(changed.peer_key_exponent, "010001");
                changed.peer_key_exponent = "010003".into();
            }
            12 => changed.server_data.replace_range(..2, "01"),
            _ => unreachable!(),
        }
        assert_eq!(
            authority.verifier().verify(&changed).unwrap_err(),
            Error::InvalidSignature,
            "field {i}"
        );
    }
    assert_eq!(
        Authority::from_pem(test_peer_pem())
            .unwrap()
            .verifier()
            .verify(&cert)
            .unwrap_err(),
        Error::InvalidSignature
    );
    let mut changed = cert.clone();
    changed.signature.pop();
    assert!(authority.verifier().verify(&changed).is_err());
    let mut wrong_endian = cert.transcript().unwrap();
    for word in wrong_endian[..28].as_chunks_mut::<4>().0 {
        word.reverse();
    }
    let sig = authority
        .key
        .sign(md5_padding(), &md5::compute(wrong_endian).0)
        .unwrap();
    changed.signature = hex(&sig);
    assert!(authority.verifier().verify(&changed).is_err());
    let mut wrong_order = cert.transcript().unwrap();
    wrong_order[..8].rotate_left(4);
    changed.signature = hex(&authority
        .key
        .sign(md5_padding(), &md5::compute(wrong_order).0)
        .unwrap());
    assert!(authority.verifier().verify(&changed).is_err());
}
