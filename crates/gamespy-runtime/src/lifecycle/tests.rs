use super::*;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

struct Finished(Arc<AtomicUsize>);
impl Drop for Finished {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn cancellation_and_completion_wakers_can_reenter_admission() {
    struct Reenter(ScopeHandle);
    impl std::task::Wake for Reenter {
        fn wake(self: Arc<Self>) {
            assert!(self.0.admit().is_err());
        }
    }
    let (done, observed) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        let owner = ScopeOwner::new();
        let handle = owner.handle();
        let lease = handle.admit().unwrap();
        let waiter = owner.waiter();
        let waker = std::task::Waker::from(Arc::new(Reenter(handle.clone())));
        let mut context = Context::from_waker(&waker);
        let mut cancellation = Box::pin(handle.cancelled());
        let mut completion = Box::pin(waiter.wait());
        assert!(cancellation.as_mut().poll(&mut context).is_pending());
        assert!(completion.as_mut().poll(&mut context).is_pending());
        owner.revoke();
        drop(lease);
        assert!(waiter.is_complete());
        done.send(()).unwrap();
    });
    observed
        .recv_timeout(Duration::from_secs(5))
        .expect("reentrant waker deadlocked");
    worker.join().unwrap();
}

#[tokio::test]
async fn unpolled_work_keeps_close_pending_until_caller_disposes_it() {
    let owner = ScopeOwner::new();
    let waiter = owner.waiter();
    let dropped = Arc::new(AtomicUsize::new(0));
    let resource = Finished(dropped.clone());
    let future = owner.handle().run(async move {
        let _resource = resource;
        std::future::pending::<()>().await;
    });
    let mut close = Box::pin(owner.close());
    assert!(
        tokio::time::timeout(Duration::from_millis(10), &mut close)
            .await
            .is_err()
    );
    assert_eq!(waiter.remaining(), 1);
    assert_eq!(dropped.load(Ordering::SeqCst), 0);
    drop(future);
    close.await;
    assert!(waiter.is_complete());
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
}

#[test]
fn drop_without_runtime_revokes_but_never_destroys_caller_work() {
    let owner = ScopeOwner::new();
    let handle = owner.handle();
    let waiter = owner.waiter();
    let dropped = Arc::new(AtomicUsize::new(0));
    let resource = Finished(dropped.clone());
    let work = handle.run_cooperative(async move {
        drop(resource);
    });
    drop(owner);
    assert!(!handle.is_active());
    assert!(handle.admit().is_err());
    assert_eq!(waiter.remaining(), 1);
    assert_eq!(dropped.load(Ordering::SeqCst), 0);
    drop(work);
    assert!(waiter.is_complete());
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
    let replacement = ScopeOwner::new();
    assert_ne!(replacement.handle().id(), handle.id());
}

#[tokio::test]
async fn close_awaits_cooperative_cleanup_without_spawning() {
    let owner = ScopeOwner::new();
    let handle = owner.handle();
    let cleaned = std::cell::Cell::new(false);
    let work = handle.run_cooperative(async {
        handle.cancelled().await;
        tokio::task::yield_now().await;
        cleaned.set(true);
    });
    let (result, ()) = tokio::join!(work, owner.close());
    assert_eq!(result, Ok(()));
    assert!(cleaned.get());
}

#[tokio::test]
async fn cancelling_close_does_not_abort_cooperative_cleanup() {
    let owner = ScopeOwner::new();
    let handle = owner.handle();
    let waiter = owner.waiter();
    let (release, released) = tokio::sync::oneshot::channel();
    let cleaned = Arc::new(AtomicUsize::new(0));
    let result = cleaned.clone();
    let work = handle.clone().run_cooperative(async move {
        handle.cancelled().await;
        released.await.unwrap();
        result.fetch_add(1, Ordering::SeqCst);
    });
    let task = tokio::spawn(work);
    assert!(
        tokio::time::timeout(Duration::from_millis(10), owner.close())
            .await
            .is_err()
    );
    assert!(!task.is_finished());
    assert!(!waiter.is_complete());
    release.send(()).unwrap();
    assert_eq!(task.await.unwrap(), Ok(()));
    waiter.wait().await;
    assert_eq!(cleaned.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn caller_controls_forced_task_abortion_and_observes_destruction() {
    let owner = ScopeOwner::new();
    let waiter = owner.waiter();
    let dropped = Arc::new(AtomicUsize::new(0));
    let resource = Finished(dropped.clone());
    let work = owner.handle().run_cooperative(async move {
        let _resource = resource;
        std::future::pending::<()>().await;
    });
    let task = tokio::spawn(work);
    let mut close = Box::pin(owner.close());
    assert!(
        tokio::time::timeout(Duration::from_millis(10), &mut close)
            .await
            .is_err()
    );
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    close.await;
    assert!(waiter.is_complete());
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn cancelling_work_skips_its_async_cleanup_and_is_the_callers_decision() {
    let owner = ScopeOwner::new();
    let cleaned = std::cell::Cell::new(false);
    let mut work = Box::pin(owner.handle().run_cooperative(async {
        std::future::pending::<()>().await;
        cleaned.set(true);
    }));
    assert!(
        tokio::time::timeout(Duration::from_millis(10), &mut work)
            .await
            .is_err()
    );
    drop(work);
    owner.close().await;
    assert!(!cleaned.get());
}

#[tokio::test]
async fn rejected_work_is_destroyed_immediately_and_never_executed() {
    let owner = ScopeOwner::new();
    let handle = owner.handle();
    owner.close().await;
    let dropped = Arc::new(AtomicUsize::new(0));
    let resource = Finished(dropped.clone());
    let future = handle.run_cooperative(async move {
        drop(resource);
        panic!("revoked work ran");
    });
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
    assert_eq!(future.await, Err(Revoked));
}

#[tokio::test]
async fn cancellable_work_observes_revocation_only_when_caller_polls_it() {
    let owner = ScopeOwner::new();
    let work = owner.handle().run(std::future::pending::<()>());
    let (result, ()) = tokio::join!(work, owner.close());
    assert_eq!(result, Err(Revoked));
}

#[tokio::test]
async fn caller_observes_panics_and_scope_waits_for_resource_destruction() {
    let owner = ScopeOwner::new();
    let dropped = Arc::new(AtomicUsize::new(0));
    let resource = Finished(dropped.clone());
    let work = owner.handle().run_cooperative(async move {
        let _resource = resource;
        panic!("caller-owned panic");
    });
    assert!(tokio::spawn(work).await.unwrap_err().is_panic());
    owner.close().await;
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
}

#[test]
fn concurrent_admit_and_revoke_never_lose_completion_or_reorder_cancellation() {
    for _ in 0..256 {
        let owner = ScopeOwner::new();
        let handle = owner.handle();
        let waiter = owner.waiter();
        let barrier = Arc::new(std::sync::Barrier::new(3));

        let b1 = barrier.clone();
        let h1 = handle.clone();
        let t1 = std::thread::spawn(move || {
            b1.wait();
            if let Ok(lease) = h1.admit() {
                let _ = h1.is_active();
                drop(lease);
            }
        });

        let b2 = barrier.clone();
        let h2 = handle.clone();
        let t2 = std::thread::spawn(move || {
            b2.wait();
            if let Ok(lease) = h2.admit() {
                drop(lease);
            }
        });

        barrier.wait();
        owner.revoke();
        t1.join().unwrap();
        t2.join().unwrap();

        assert!(!handle.is_active());
        assert!(handle.admit().is_err());
        assert_eq!(waiter.remaining(), 0);
        assert!(waiter.is_complete());
        assert!(handle.shared.cancellation.is_stopped());
    }
}
