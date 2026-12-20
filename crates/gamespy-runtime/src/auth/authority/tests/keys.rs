use super::*;
use rsa::pkcs1::der::{Encode, EncodePem};

#[test]
fn key_formats_limits_and_no_fallback() {
    let authority_pem = test_authority_pem();
    let pkcs1_pem = authority_pkcs1_pem();
    let a = Authority::from_pem(authority_pem).unwrap();
    let b = Authority::from_pem(pkcs1_pem).unwrap();
    assert_eq!(a.verifier().fingerprint, b.verifier().fingerprint);
    assert_eq!(
        Authority::from_reader(authority_pem)
            .unwrap()
            .verifier()
            .fingerprint,
        a.verifier().fingerprint
    );
    assert_eq!(
        Authority::from_pem(b"").unwrap_err(),
        Error::UnsupportedKeyFormat
    );
    assert_eq!(
        Authority::from_pem(b"-----BEGIN ENCRYPTED PRIVATE KEY-----").unwrap_err(),
        Error::EncryptedKeyUnsupported
    );
    assert_eq!(
        Authority::from_pem(b"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED")
            .unwrap_err(),
        Error::EncryptedKeyUnsupported
    );

    let (_, doc) = SecretDocument::from_pem(std::str::from_utf8(pkcs1_pem).unwrap()).unwrap();
    let mut oversized_fields = rsa::pkcs1::RsaPrivateKeyRef::from_der(doc.as_bytes()).unwrap();
    let oversized_modulus = [0x80; 256];
    oversized_fields.modulus = rsa::pkcs1::UintRef::new(&oversized_modulus).unwrap();
    let oversized_pem = oversized_fields.to_pem(rsa::pkcs8::LineEnding::LF).unwrap();
    assert_eq!(
        Authority::from_pem(oversized_pem.as_bytes()).unwrap_err(),
        Error::WrongModulusSize
    );

    let mut exp3_fields = rsa::pkcs1::RsaPrivateKeyRef::from_der(doc.as_bytes()).unwrap();
    exp3_fields.public_exponent = rsa::pkcs1::UintRef::new(&[3]).unwrap();
    let exp3_pem = exp3_fields.to_pem(rsa::pkcs8::LineEnding::LF).unwrap();
    assert_eq!(
        Authority::from_pem(exp3_pem.as_bytes()).unwrap_err(),
        Error::WrongExponent
    );

    assert_eq!(
        Authority::from_reader(std::io::repeat(0)).unwrap_err(),
        Error::KeyTooLarge
    );
    assert!(Authority::from_pem(&authority_pem[..authority_pem.len() / 2]).is_err());
    let double = [authority_pem, authority_pem].concat();
    assert_eq!(
        Authority::from_pem(&double).unwrap_err(),
        Error::UnsupportedKeyFormat
    );
    struct Broken;
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("PRIVATE path and key"))
        }
    }
    assert_eq!(Authority::from_reader(Broken).unwrap_err(), Error::KeyRead);
}

#[test]
fn rejects_inconsistent_private_and_crt_components() {
    let (_, doc) =
        SecretDocument::from_pem(std::str::from_utf8(authority_pkcs1_pem()).unwrap()).unwrap();
    for which in 0..4 {
        let mut fields = rsa::pkcs1::RsaPrivateKeyRef::from_der(doc.as_bytes()).unwrap();
        let replacement = rsa::pkcs1::UintRef::new(&[3]).unwrap();
        match which {
            0 => fields.private_exponent = replacement,
            1 => fields.exponent1 = replacement,
            2 => fields.exponent2 = replacement,
            3 => fields.coefficient = replacement,
            _ => unreachable!(),
        }
        let pem = fields.to_pem(rsa::pkcs8::LineEnding::LF).unwrap();
        assert_eq!(
            Authority::from_pem(pem.as_bytes()).unwrap_err(),
            Error::InvalidKey
        );
        assert!(!fields.to_der().unwrap().is_empty());
    }
}

#[test]
fn peer_key_consistency_and_separation() {
    let authority = Authority::from_pem(test_authority_pem()).unwrap();
    let mut input = login();
    input.peer_key = PeerKey::from_pem(test_authority_pem()).unwrap();
    assert_eq!(
        authority.issue(input).unwrap_err(),
        Error::AuthorityUsedAsPeer
    );
    let mut rng = rsa::sha2::digest::common::getrandom::SysRng;
    let peer = PeerKey::generate(&mut rng).unwrap();
    peer.key.validate().unwrap();
    assert_eq!(peer.key.n().bit_width(), 1024);
    assert_ne!(peer.key.n(), authority.key.n());
    let message = md5::compute(b"synthetic peer key consistency");
    let sig = peer.key.sign(md5_padding(), &message.0).unwrap();
    peer.key
        .as_public_key()
        .verify(md5_padding(), &message.0, &sig)
        .unwrap();
}

#[test]
fn debug_and_errors_are_redacted() {
    let authority = Authority::from_pem(test_authority_pem()).unwrap();
    let issued = authority.issue(login()).unwrap();
    for value in [
        format!("{authority:?}"),
        format!("{:?}", authority.verifier()),
        format!("{issued:?}"),
        format!("{:?}", issued.binding()),
        format!("{:?}", login()),
        format!("{:?}", issued.certificate()),
    ] {
        assert!(value.contains("[redacted]"));
        assert!(!value.contains("Profile"));
        assert!(!value.contains(&issued.peer_private_hex[..16]));
    }
}
