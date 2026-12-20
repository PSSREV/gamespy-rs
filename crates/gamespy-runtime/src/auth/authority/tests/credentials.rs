use super::*;

#[test]
fn signature_is_not_identity_without_bound_proof_scope_and_lifetime() {
    let authority = Authority::from_pem(test_authority_pem()).unwrap();
    let issued = authority.issue(login()).unwrap();
    let verifier = authority.verifier();
    let cert = issued.certificate();
    let binding = issued.binding();
    let trusted = verifier
        .authenticate(cert, &proof(), binding, context())
        .unwrap();
    assert_eq!(trusted.certificate().profile_id, 0x80000000);
    assert_eq!(trusted.game_id(), 2188);
    assert_eq!(trusted.id(), binding.id());
    let mut wrong_proof = proof();
    wrong_proof[0] ^= 1;
    assert_eq!(
        verifier
            .authenticate(cert, &wrong_proof, binding, context())
            .unwrap_err(),
        Error::CredentialMismatch
    );
    for ctx in [
        VerificationContext {
            game_id: 2189,
            ..context()
        },
        VerificationContext {
            partner_code: 1,
            ..context()
        },
        VerificationContext {
            namespace_id: 1,
            ..context()
        },
    ] {
        assert_eq!(
            verifier
                .authenticate(cert, &proof(), binding, ctx)
                .unwrap_err(),
            Error::CredentialMismatch
        );
    }
    for now in [cert.expire_time, u32::MAX] {
        assert_eq!(
            verifier
                .authenticate(
                    cert,
                    &proof(),
                    binding,
                    VerificationContext { now, ..context() }
                )
                .unwrap_err(),
            Error::Expired
        );
    }
    let mut second = login();
    second.identity.profile_id += 1;
    let second = authority.issue(second).unwrap();
    assert_eq!(
        verifier
            .authenticate(second.certificate(), &proof(), binding, context())
            .unwrap_err(),
        Error::CredentialMismatch
    );
    let rotated = Authority::from_pem(test_peer_pem()).unwrap();
    assert_eq!(
        rotated
            .verifier()
            .authenticate(cert, &proof(), binding, context())
            .unwrap_err(),
        Error::InvalidSignature
    );
}

#[test]
fn malformed_identity_cannot_reach_signing() {
    let authority = Authority::from_pem(test_authority_pem()).unwrap();
    for i in 0..4 {
        let mut input = login();
        match i {
            0 => input.identity.profile_nick.push('a'),
            1 => input.identity.unique_nick.push('a'),
            2 => input.identity.cdkey_hash.push('a'),
            _ => input.identity.profile_nick = "nonascii-\u{00e9}".into(),
        }
        assert!(matches!(authority.issue(input), Err(Error::Certificate(_))));
    }
}

#[test]
fn legacy_transcript_ambiguity_does_not_reuse_issued_binding() {
    let authority = Authority::from_pem(test_authority_pem()).unwrap();
    let mut input = login();
    input.identity.profile_nick = "abc".into();
    input.identity.unique_nick = "def".into();
    let issued = authority.issue(input).unwrap();
    let mut alternate = issued.certificate().clone();
    alternate.profile_nick = "ab".into();
    alternate.unique_nick = "cdef".into();
    authority.verifier().verify(&alternate).unwrap();
    assert_eq!(
        authority
            .verifier()
            .authenticate(&alternate, &proof(), issued.binding(), context())
            .unwrap_err(),
        Error::CredentialMismatch
    );
}
