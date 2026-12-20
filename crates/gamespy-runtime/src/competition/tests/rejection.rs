use super::{super::*, support::*};
use std::sync::atomic::Ordering;

#[tokio::test]
async fn wrong_game_profile_issuer_key_or_proof_never_creates_a_session() {
    for (from, to) in [
        ("<gameid>42", "<gameid>43"),
        ("<profileid>7", "<profileid>8"),
        ("<issuer>9", "<issuer>10"),
        ("<key>11", "<key>12"),
        (
            "11111111111111111111111111111111",
            "22222222222222222222222222222222",
        ),
    ] {
        let store = Store::default();
        let body = xml("CreateSession").replace(from, to);
        let reply = dispatch(&store, body.as_bytes(), false).await.unwrap();
        assert_eq!(reply.refusal, Some(Refusal::Authentication));
        assert!(!store.state.lock().unwrap().live);
    }
}

#[tokio::test]
async fn missing_and_expired_sessions_return_intention_error_with_ccid() {
    let store = Store::default();
    for expired in [false, true] {
        if expired {
            ready(&store).await;
            store.state.lock().unwrap().live = false;
        }
        let reply = dispatch(&store, xml("SetReportIntention").as_bytes(), false)
            .await
            .unwrap();
        assert_eq!(reply.refusal, Some(Refusal::Session));
        assert!(reply.body.contains(&format!(
            "<result>7</result><ccid>{}</ccid>",
            wire::format_guid(&SESSION.connection_id)
        )));
    }
}

#[tokio::test]
async fn tampered_attachment_and_wrong_roster_are_refused() {
    let store = Store::default();
    ready(&store).await;
    let mut bytes = report();
    bytes[68] ^= 1;
    assert!(matches!(
        dispatch(&store, &dime(&xml("SubmitReport"), &bytes), true).await,
        Err(Error::Codec(wire::Error::InvalidChecksum))
    ));
    checksum(&mut bytes);
    assert_eq!(
        dispatch(&store, &dime(&xml("SubmitReport"), &bytes), true)
            .await
            .unwrap()
            .refusal,
        Some(Refusal::Session)
    );
    assert!(store.state.lock().unwrap().reports.is_empty());
}

#[tokio::test]
async fn unsupported_reports_and_persistence_failure_never_return_success() {
    let store = Store::default();
    ready(&store).await;
    let body = dime(&xml("SubmitReport"), &report());
    store.allow_reports.store(false, Ordering::Relaxed);
    assert_eq!(
        dispatch(&store, &body, true).await.unwrap().refusal,
        Some(Refusal::Unsupported)
    );
    store.allow_reports.store(true, Ordering::Relaxed);
    store.fail.store(true, Ordering::Relaxed);
    for (body, dime) in [
        (xml("CreateSession").into_bytes(), false),
        (xml("SetReportIntention").into_bytes(), false),
        (body, true),
    ] {
        let reply = dispatch(&store, &body, dime).await.unwrap();
        assert_eq!(reply.refusal, Some(Refusal::Persistence));
        assert!(reply.body.contains("<result>7</result>"));
    }
    assert!(store.state.lock().unwrap().reports.is_empty());
}

#[tokio::test]
async fn malformed_credentials_and_invalid_connection_fail_before_effects() {
    let store = Store::default();
    let missing = xml("CreateSession").replace(&format!("<proof>{}</proof>", "11".repeat(16)), "");
    assert!(matches!(
        dispatch(&store, missing.as_bytes(), false).await,
        Err(Error::MissingField("proof"))
    ));
    ready(&store).await;
    let wrong = xml("SetReportIntention").replace(
        &wire::format_guid(&SESSION.connection_id),
        &wire::format_guid(&[3; 16]),
    );
    assert_eq!(
        dispatch(&store, wrong.as_bytes(), false)
            .await
            .unwrap()
            .refusal,
        Some(Refusal::Session)
    );
    let malformed = wrong.replace(&wire::format_guid(&[3; 16]), "bad-guid");
    assert!(matches!(
        dispatch(&store, malformed.as_bytes(), false).await,
        Err(Error::Codec(wire::Error::InvalidGuid))
    ));

    let zero_guid = wire::format_guid(&[0; 16]);
    let zero_csid =
        xml("SetReportIntention").replace(&wire::format_guid(&SESSION.session_id), &zero_guid);
    assert_eq!(
        dispatch(&store, zero_csid.as_bytes(), false).await.err(),
        Some(Error::InvalidField("csid"))
    );
    let zero_ccid =
        xml("SetReportIntention").replace(&wire::format_guid(&SESSION.connection_id), &zero_guid);
    assert_eq!(
        dispatch(&store, zero_ccid.as_bytes(), false).await.err(),
        Some(Error::InvalidField("ccid"))
    );
}

#[tokio::test]
async fn create_session_rejects_zero_allocated_guids() {
    struct ZeroBackend(Session);
    impl Backend for ZeroBackend {
        type Principal = ();
        async fn authenticate(&self, _: Credentials<'_>) -> Result<(), Refusal> {
            Ok(())
        }
        async fn create(
            &self,
            _: &(),
            _: wire::Operation,
            _: Option<u32>,
        ) -> Result<Session, Refusal> {
            Ok(self.0)
        }
        async fn intend(&self, _: &(), _: Session, _: bool) -> Result<[u8; 16], Refusal> {
            Err(Refusal::Session)
        }
        async fn submit(
            &self,
            _: &(),
            _: Session,
            _: Option<bool>,
            _: &wire::Report,
            _: &[u8],
        ) -> Result<Submission, Refusal> {
            Err(Refusal::Session)
        }
    }

    let create_xml = xml("CreateSession");
    for invalid in [
        Session {
            session_id: [0; 16],
            connection_id: [2; 16],
        },
        Session {
            session_id: [1; 16],
            connection_id: [0; 16],
        },
    ] {
        let request = http::RawRequest {
            method: "POST",
            target: wire::PATH,
            host: None,
            soap_action: None,
            keep_alive: false,
            content_type: Some("text/xml"),
            body: create_xml.as_bytes(),
        };
        let reply = handle_request(
            &request,
            "127.0.0.1:1234".parse().unwrap(),
            &ZeroBackend(invalid),
        )
        .await
        .unwrap();
        assert_eq!(reply.refusal, Some(Refusal::Session));
    }
}
