use super::*;
use rsa::{
    pkcs1::{EncodeRsaPrivateKey, EncodeRsaPublicKey},
    pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding},
};
use std::sync::OnceLock;

mod credentials;
mod keys;
mod reference;

struct SyntheticKeys {
    authority_pkcs8: Vec<u8>,
    authority_pkcs1: Vec<u8>,
    authority_public_spki: Vec<u8>,
    authority_public_pkcs1: Vec<u8>,
    peer_pkcs8: Vec<u8>,
    peer_proof: [u8; 16],
}

fn synthetic_keys() -> &'static SyntheticKeys {
    static KEYS: OnceLock<SyntheticKeys> = OnceLock::new();
    KEYS.get_or_init(|| {
        let mut rng = rsa::sha2::digest::common::getrandom::SysRng;
        let authority = PrivateKey::new(&mut rng, 1024).unwrap();
        let peer = loop {
            let candidate = PrivateKey::new(&mut rng, 1024).unwrap();
            if candidate.n() != authority.n() {
                break candidate;
            }
        };
        let peer_d = peer.d().to_be_bytes();
        let peer_proof = md5::compute(minimal(&peer_d)).0;
        SyntheticKeys {
            authority_pkcs8: authority
                .to_pkcs8_pem(LineEnding::LF)
                .unwrap()
                .as_bytes()
                .to_vec(),
            authority_pkcs1: authority
                .to_pkcs1_pem(LineEnding::LF)
                .unwrap()
                .as_bytes()
                .to_vec(),
            authority_public_spki: authority
                .as_public_key()
                .to_public_key_pem(LineEnding::LF)
                .unwrap()
                .into_bytes(),
            authority_public_pkcs1: authority
                .as_public_key()
                .to_pkcs1_pem(LineEnding::LF)
                .unwrap()
                .into_bytes(),
            peer_pkcs8: peer
                .to_pkcs8_pem(LineEnding::LF)
                .unwrap()
                .as_bytes()
                .to_vec(),
            peer_proof,
        }
    })
}

pub(crate) fn test_authority_pem() -> &'static [u8] {
    &synthetic_keys().authority_pkcs8
}

pub(crate) fn test_peer_pem() -> &'static [u8] {
    &synthetic_keys().peer_pkcs8
}

fn authority_pkcs1_pem() -> &'static [u8] {
    &synthetic_keys().authority_pkcs1
}

fn authority_public_spki_pem() -> &'static [u8] {
    &synthetic_keys().authority_public_spki
}

fn authority_public_pkcs1_pem() -> &'static [u8] {
    &synthetic_keys().authority_public_pkcs1
}

fn login() -> Login {
    Login {
        game_id: 2188,
        identity: Identity {
            partner_code: 33,
            namespace_id: 40,
            user_id: u32::MAX,
            profile_id: 0x8000_0000,
            profile_nick: "Profile<&>\"'!!!!!!!!!!!!!!!!!!".into(),
            unique_nick: "Unique??????????????".into(),
            cdkey_hash: "0123456789abcdef0123456789abcdef".into(),
        },
        policy: CertificatePolicy {
            length: 0x0102_0304,
            version: 1,
            expire_time: 0xf0e0_d0c0,
            server_data: std::array::from_fn(|i| i as u8),
        },
        peer_key: PeerKey::from_pem(test_peer_pem()).unwrap(),
    }
}

fn proof() -> [u8; 16] {
    synthetic_keys().peer_proof
}

fn context() -> VerificationContext {
    VerificationContext {
        game_id: 2188,
        partner_code: 33,
        namespace_id: 40,
        now: 100,
    }
}
