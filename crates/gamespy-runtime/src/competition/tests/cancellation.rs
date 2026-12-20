use super::support::*;
use std::{future::Future, sync::atomic::Ordering, task::Poll};

#[tokio::test]
async fn cancellation_before_commit_has_no_effect_and_retry_can_commit() {
    let store = Store::default();
    ready(&store).await;
    store.pause.store(true, Ordering::Relaxed);
    let body = dime(&xml("SubmitReport"), &report());
    let mut pending = Box::pin(dispatch(&store, &body, true));
    // Poll exactly to the backend's suspension point, then cancel. No sleep.
    std::future::poll_fn(|cx| {
        assert!(pending.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    drop(pending);
    assert!(store.state.lock().unwrap().reports.is_empty());
    store.pause.store(false, Ordering::Relaxed);
    assert!(
        dispatch(&store, &body, true)
            .await
            .unwrap()
            .refusal
            .is_none()
    );
    assert_eq!(store.state.lock().unwrap().reports.len(), 1);
}
