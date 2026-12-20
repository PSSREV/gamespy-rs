use super::{super::*, support::*};

#[tokio::test]
async fn create_intend_commit_then_retry_without_duplicate_effects() {
    let store = Store::default();
    ready(&store).await;
    let body = dime(&xml("SubmitReport"), &report());
    for _ in 0..2 {
        let reply = dispatch(&store, &body, true).await.unwrap();
        assert_eq!(reply.refusal, None);
        assert!(
            reply
                .body
                .contains("<SubmitReportResult><result>0</result>")
        );
        assert_eq!(store.state.lock().unwrap().reports.len(), 1);
    }
}

#[tokio::test]
async fn both_create_operations_return_matching_envelopes_without_platform_id() {
    for operation in ["CreateSession", "CreateMatchlessSession"] {
        let store = Store::default();
        let reply = dispatch(&store, xml(operation).as_bytes(), false)
            .await
            .unwrap();
        assert!(
            reply
                .body
                .contains(&format!("<{operation}Result><result>0</result>"))
        );
        assert!(
            reply
                .body
                .contains(&wire::format_guid(&SESSION.connection_id))
        );
        assert!(store.state.lock().unwrap().live);
    }
}

#[tokio::test]
async fn initial_empty_connection_intention_is_authenticated_and_returns_assigned_id() {
    let store = Store::default();
    dispatch(&store, xml("CreateSession").as_bytes(), false)
        .await
        .unwrap();
    let initial = xml("SetReportIntention").replace(&wire::format_guid(&SESSION.connection_id), "");
    for _ in 0..2 {
        let reply = dispatch(&store, initial.as_bytes(), false).await.unwrap();
        assert_eq!(reply.refusal, None);
        assert!(reply.body.contains(&format!(
            "<result>0</result><ccid>{}</ccid>",
            wire::format_guid(&SESSION.connection_id)
        )));
    }
    assert!(store.state.lock().unwrap().intended);
    let unauthenticated = initial.replace("<profileid>7", "<profileid>8");
    let refused = dispatch(&store, unauthenticated.as_bytes(), false)
        .await
        .unwrap();
    assert_eq!(refused.refusal, Some(Refusal::Authentication));
    assert!(refused.body.contains(&format!(
        "<result>7</result><ccid>{}</ccid>",
        wire::format_guid(&[0; 16])
    )));
    let missing = initial.replace("<ccid></ccid>", "");
    assert!(matches!(
        dispatch(&store, missing.as_bytes(), false).await,
        Err(Error::MissingField("ccid"))
    ));
    let report_xml = xml("SubmitReport").replace(&wire::format_guid(&SESSION.connection_id), "");
    assert!(matches!(
        dispatch(&store, &dime(&report_xml, &report()), true).await,
        Err(Error::Codec(_))
    ));
    assert!(store.state.lock().unwrap().reports.is_empty());
}
