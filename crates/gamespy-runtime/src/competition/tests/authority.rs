//! AuthService issuance -> real verifier -> Competition application lifecycle.
use super::{super::Refusal, signed_support::*, support::dime};
use crate::auth::authority::Authority;
use std::sync::atomic::Ordering;

#[tokio::test]
async fn signed_credential_drives_create_intention_and_dime_report_with_replay() {
    let (store, client) = setup();
    for operation in ["CreateSession", "SetReportIntention"] {
        // A prefix declared only on the envelope must survive verification.
        let xml = client
            .xml(operation)
            .replace(
                "<s:Envelope ",
                "<s:Envelope xmlns:c='http://gamespy.net/competition/' ",
            )
            .replace("<certificate>", "<c:certificate>")
            .replace("</certificate>", "</c:certificate>");
        assert_eq!(dispatch(&store, xml.as_bytes(), false).await.refusal, None);
    }
    let body = dime(&client.xml("SubmitReport"), &client.report());
    for _ in 0..2 {
        assert_eq!(dispatch(&store, &body, true).await.refusal, None);
        assert_eq!(store.state.lock().unwrap().reports.len(), 1);
    }
}

#[tokio::test]
async fn real_verifier_refuses_wrong_game_profile_proof_namespace_and_peer_key() {
    let (store, client) = setup();
    let xml = client.xml("CreateSession");
    let proof: String = client.proof.iter().map(|b| format!("{b:02x}")).collect();
    for bad in [
        xml.replace("<gameid>42", "<gameid>43"),
        xml.replace("<profileid>7", "<profileid>8"),
        xml.replace("<namespaceid>2", "<namespaceid>3"),
        xml.replace("<peerkeyexponent>010001", "<peerkeyexponent>010003"),
        xml.replace(&proof, &"00".repeat(16)),
    ] {
        assert_ne!(bad, xml, "mutation must change its intended field");
        assert_eq!(
            dispatch(&store, bad.as_bytes(), false).await.refusal,
            Some(Refusal::Authentication)
        );
        assert!(!store.state.lock().unwrap().live);
    }
}

#[tokio::test]
async fn expiry_revocation_and_wrong_authority_refuse_signed_credentials() {
    let (mut store, client) = setup();
    let xml = client.xml("CreateSession");
    store.now.store(1000, Ordering::Relaxed);
    assert_eq!(
        dispatch(&store, xml.as_bytes(), false).await.refusal,
        Some(Refusal::Authentication)
    );
    store.now.store(10, Ordering::Relaxed);
    store.revoked.store(true, Ordering::Relaxed);
    assert_eq!(
        dispatch(&store, xml.as_bytes(), false).await.refusal,
        Some(Refusal::Authentication)
    );
    store.revoked.store(false, Ordering::Relaxed);
    store.verifier = Authority::from_pem(peer_pem()).unwrap().verifier().clone();
    assert_eq!(
        dispatch(&store, xml.as_bytes(), false).await.refusal,
        Some(Refusal::Authentication)
    );
    assert!(!store.state.lock().unwrap().live);
}
