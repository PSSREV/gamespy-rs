//! Real RSA verification with synthetic keys and an in-memory application store.
use super::{
    super::*,
    support::{self, SESSION},
};
use crate::auth::authority::{
    Authority, CertificatePolicy, CredentialBinding, CredentialId, Identity, Login, PeerKey,
    VerificationContext, VerifiedCredential, Verifier,
};
use std::sync::{
    Mutex,
    atomic::{AtomicBool, AtomicU32, Ordering},
};

pub fn authority_pem() -> &'static [u8] {
    crate::auth::authority::tests::test_authority_pem()
}

pub fn peer_pem() -> &'static [u8] {
    crate::auth::authority::tests::test_peer_pem()
}

pub struct SignedStore {
    pub verifier: Verifier,
    binding: CredentialBinding,
    pub now: AtomicU32,
    pub revoked: AtomicBool,
    owner: Mutex<Option<CredentialId>>,
    pub state: Mutex<support::State>,
    proof: [u8; 16],
}

pub struct Client {
    certificate: String,
    pub proof: [u8; 16],
}

pub fn setup() -> (SignedStore, Client) {
    let authority = Authority::from_pem(authority_pem()).unwrap();
    let issued = authority
        .issue(Login {
            game_id: 42,
            identity: Identity {
                partner_code: 1,
                namespace_id: 2,
                user_id: 6,
                profile_id: 7,
                profile_nick: "Synthetic".into(),
                unique_nick: "Synthetic".into(),
                cdkey_hash: "".into(),
            },
            // Fixture policy only; these are not inferred client defaults.
            policy: CertificatePolicy {
                length: 303,
                version: 1,
                expire_time: 1000,
                server_data: [3; 128],
            },
            peer_key: PeerKey::from_pem(peer_pem()).unwrap(),
        })
        .unwrap();
    let response = issued.response_xml();
    let certificate = format!(
        "<certificate>{}</certificate>",
        http::find_element(&response, "certificate").unwrap()
    );
    // Reconstruct the client's proof from the synthetic login response, not
    // from a server-side proof getter. Decode the minimal unsigned BE integer.
    let private = http::find_element(&response, "peerkeyprivate").unwrap();
    let bytes: Vec<_> = private
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect();
    let start = bytes.iter().position(|&byte| byte != 0).unwrap();
    let proof = md5::compute(&bytes[start..]).0;
    (
        SignedStore {
            verifier: authority.verifier().clone(),
            binding: issued.binding().clone(),
            now: AtomicU32::new(10),
            revoked: AtomicBool::new(false),
            owner: Mutex::new(None),
            state: Mutex::new(support::State::default()),
            proof,
        },
        Client { certificate, proof },
    )
}

impl Client {
    pub fn xml(&self, operation: &str) -> String {
        let proof: String = self.proof.iter().map(|b| format!("{b:02x}")).collect();
        support::xml(operation)
            .replace("<certificate><profileid>7</profileid><issuer>9</issuer><key>11</key></certificate>", &self.certificate)
            .replace(&format!("<proof>{}</proof>", "11".repeat(16)), &format!("<proof>{proof}</proof>"))
    }
    pub fn report(&self) -> Vec<u8> {
        let mut raw = support::report();
        raw[88..104].copy_from_slice(&self.proof);
        support::checksum(&mut raw);
        raw
    }
}

impl SignedStore {
    fn member(&self, principal: &VerifiedCredential, session: Session) -> Result<(), Refusal> {
        if session != SESSION || *self.owner.lock().unwrap() != Some(principal.id()) {
            return Err(Refusal::Session);
        }
        Ok(())
    }
}

impl Backend for SignedStore {
    type Principal = VerifiedCredential;

    async fn authenticate(&self, credentials: Credentials<'_>) -> Result<Self::Principal, Refusal> {
        if self.revoked.load(Ordering::Relaxed) {
            return Err(Refusal::Authentication);
        }
        self.verifier
            .authenticate_competition(
                &credentials,
                &self.binding,
                VerificationContext {
                    game_id: 42,
                    partner_code: 1,
                    namespace_id: 2,
                    now: self.now.load(Ordering::Relaxed),
                },
            )
            .map_err(|_| Refusal::Authentication)
    }
    async fn create(
        &self,
        principal: &Self::Principal,
        _: wire::Operation,
        _: Option<u32>,
    ) -> Result<Session, Refusal> {
        assert_eq!(principal.game_id(), 42);
        assert_eq!(principal.certificate().profile_id, 7);
        *self.owner.lock().unwrap() = Some(principal.id());
        self.state.lock().unwrap().live = true;
        Ok(SESSION)
    }
    async fn intend(
        &self,
        principal: &Self::Principal,
        session: Session,
        authoritative: bool,
    ) -> Result<[u8; 16], Refusal> {
        self.member(principal, session)?;
        let mut state = self.state.lock().unwrap();
        if !state.live || !authoritative {
            return Err(Refusal::Session);
        }
        state.intended = true;
        Ok(session.connection_id)
    }
    fn supports_report(&self, _: &Self::Principal, report: &wire::Report) -> bool {
        report.developer_version == 3
    }
    async fn submit(
        &self,
        principal: &Self::Principal,
        session: Session,
        _: Option<bool>,
        report: &wire::Report,
        raw: &[u8],
    ) -> Result<Submission, Refusal> {
        self.member(principal, session)?;
        let mut state = self.state.lock().unwrap();
        if !state.live
            || !state.intended
            || report.players.len() != 1
            || report.players[0].connection_id != session.connection_id
            || report.players[0].auth_hash != self.proof
        {
            return Err(Refusal::Session);
        }
        if !report.global_values.is_empty() || !report.players[0].values.is_empty() {
            return Err(Refusal::Unsupported);
        }
        if state.reports.iter().any(|prior| prior == raw) {
            return Ok(Submission::Duplicate);
        }
        state.reports.push(raw.to_vec());
        Ok(Submission::Committed)
    }
}

pub async fn dispatch(store: &SignedStore, body: &[u8], dime: bool) -> Reply {
    let request = http::RawRequest {
        method: "POST",
        target: wire::PATH,
        host: None,
        soap_action: None,
        keep_alive: false,
        content_type: Some(if dime { "application/dime" } else { "text/xml" }),
        body,
    };
    handle_request(&request, "127.0.0.1:1234".parse().unwrap(), store)
        .await
        .unwrap()
}
