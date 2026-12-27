//! Transport-independent registration ownership.
//!
//! An owner revokes admission synchronously; handles and leases never extend
//! permission. Completion is a separate observation, including destruction of
//! caller-owned futures. No runtime is required to create or drop an owner.
//! Application stores must additionally close their mutation state on revocation.
//!
//! Callers are responsible for awaiting explicit close to completion. Cleanup
//! futures are not cancellation-safe: dropping or aborting them may leave partial
//! application/server state. Drop only revokes permission; it never aborts caller-owned work.

use crate::listener::StopSignal;
use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
};

/// Process-unique registration identity, independent of protocol title names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ScopeId(u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Revoked;

struct Shared {
    id: ScopeId,
    revoked: AtomicBool,
    leases: AtomicUsize,
    cancellation: StopSignal,
    completion: StopSignal,
}

impl Shared {
    fn release_lease(&self) {
        let prev = self.leases.fetch_sub(1, Ordering::SeqCst);
        debug_assert!(prev > 0, "scope lease count underflow");
        if prev == 1 && self.revoked.load(Ordering::SeqCst) {
            // Ensure cancellation is always visible before completion fires.
            self.cancellation.stop();
            self.completion.stop();
        }
    }
}

/// Unique owner. Await [`Self::close`] for explicit cleanup. Drop revokes and
/// signals cancellation only; it neither waits nor completes async cleanup.
#[must_use = "await close to finish cleanup before discarding the owner"]
pub struct ScopeOwner {
    handle: ScopeHandle,
}

impl Default for ScopeOwner {
    fn default() -> Self {
        Self::new()
    }
}

impl ScopeOwner {
    pub fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let mut id = NEXT.load(Ordering::Relaxed);
        loop {
            let next = id.checked_add(1).expect("scope identity space exhausted");
            match NEXT.compare_exchange_weak(id, next, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => break,
                Err(observed) => id = observed,
            }
        }
        Self {
            handle: ScopeHandle {
                shared: Arc::new(Shared {
                    id: ScopeId(id),
                    revoked: AtomicBool::new(false),
                    leases: AtomicUsize::new(0),
                    cancellation: StopSignal::default(),
                    completion: StopSignal::default(),
                }),
            },
        }
    }
    pub fn handle(&self) -> ScopeHandle {
        self.handle.clone()
    }
    pub fn waiter(&self) -> ShutdownWaiter {
        ShutdownWaiter {
            shared: self.handle.shared.clone(),
        }
    }

    /// Linearizes with admission via sequentially consistent atomics. Admitted
    /// work must observe cancellation; direct leases represent externally
    /// supervised work.
    pub fn revoke(&self) {
        self.handle.shared.revoked.store(true, Ordering::SeqCst);
        self.handle.shared.cancellation.stop();
        if self.handle.shared.leases.load(Ordering::SeqCst) == 0 {
            self.handle.shared.completion.stop();
        }
    }

    /// Revoke admission and await destruction of every admitted operation.
    /// This never schedules, aborts or joins tasks. The caller must keep driving
    /// cooperative work and its async cleanup, or explicitly dispose of it.
    ///
    /// # Cancellation safety
    /// Not cancellation-safe. Cancelling close leaves permission revoked but
    /// does not finish pending cleanup. A retained waiter can observe completion;
    /// timeouts and recovery are application policy.
    pub async fn close(self) {
        self.revoke();
        self.waiter().wait().await;
    }
}

impl Drop for ScopeOwner {
    fn drop(&mut self) {
        self.revoke();
    }
}

/// Cloneable admission/cancellation reference; never owns active lifetime.
#[derive(Clone)]
pub struct ScopeHandle {
    shared: Arc<Shared>,
}

impl std::fmt::Debug for ScopeHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScopeHandle")
            .field("id", &self.id())
            .field("active", &self.is_active())
            .finish()
    }
}

impl ScopeHandle {
    pub fn id(&self) -> ScopeId {
        self.shared.id
    }
    pub fn is_active(&self) -> bool {
        !self.shared.revoked.load(Ordering::SeqCst)
    }
    pub async fn cancelled(&self) {
        self.shared.cancellation.cancelled().await;
    }
    pub fn admit(&self) -> Result<OperationLease, Revoked> {
        if self.shared.revoked.load(Ordering::SeqCst) {
            return Err(Revoked);
        }
        let prev = self.shared.leases.fetch_add(1, Ordering::SeqCst);
        assert!(prev < usize::MAX, "scope lease count overflow");
        if self.shared.revoked.load(Ordering::SeqCst) {
            self.shared.release_lease();
            return Err(Revoked);
        }
        Ok(OperationLease {
            handle: self.clone(),
        })
    }

    fn admit_guard<F: Future>(&self, future: F) -> Option<SessionGuard<F>> {
        // Admission must happen at construction, not first poll: an unpolled
        // resource-owning future still delays scope completion.
        self.admit()
            .ok()
            .map(|lease| SessionGuard::new(lease, future))
    }

    /// Run selected work within cancellation. The future is destroyed before
    /// its completion lease, including on unwind or cancellation before polling.
    ///
    /// # Cancellation safety
    ///
    /// Not cancellation-safe for application state. Revocation or caller
    /// cancellation drops the future and skips its remaining async cleanup.
    /// Use cooperative execution for work that requires an awaited cleanup phase.
    pub fn run<F: Future>(
        &self,
        future: F,
    ) -> impl Future<Output = Result<F::Output, Revoked>> + use<F> {
        let session = self.admit_guard(future);
        async move {
            match session {
                Some(session) => session.run().await,
                None => Err(Revoked),
            }
        }
    }

    /// Track caller-driven work without dropping it on revocation. The work
    /// must observe `cancelled()` and await its own async cleanup before returning.
    /// Admission occurs now, including for a future that has not been polled.
    /// No executor, `Send` or `'static` requirement is imposed.
    ///
    /// # Cancellation safety
    /// Not cancellation-safe: dropping the returned future skips any unfinished
    /// async cleanup. Owner drop only signals cancellation and never aborts it.
    pub fn run_cooperative<F: Future>(
        &self,
        future: F,
    ) -> impl Future<Output = Result<F::Output, Revoked>> + use<F> {
        let session = self.admit_guard(future);
        async move {
            match session {
                Some(session) => Ok(session.run_cooperative().await),
                None => Err(Revoked),
            }
        }
    }
}

pub(crate) fn is_active_opt(scope: Option<&ScopeHandle>) -> bool {
    scope.is_none_or(ScopeHandle::is_active)
}

pub(crate) fn admit_opt(scope: Option<&ScopeHandle>) -> Result<Option<OperationLease>, Revoked> {
    scope.map(ScopeHandle::admit).transpose()
}

pub(crate) async fn run_opt<F: Future>(
    scope: Option<&ScopeHandle>,
    future: F,
) -> Result<F::Output, Revoked> {
    match scope {
        Some(scope) => scope.run(future).await,
        None => Ok(future.await),
    }
}

/// An admitted operation. Holding it after revocation tracks unfinished cleanup,
/// but does not authorize more work. It releases only this generation.
pub struct OperationLease {
    handle: ScopeHandle,
}
impl OperationLease {
    pub fn handle(&self) -> &ScopeHandle {
        &self.handle
    }
    pub fn id(&self) -> ScopeId {
        self.handle.id()
    }
}
impl Drop for OperationLease {
    fn drop(&mut self) {
        self.handle.shared.release_lease();
    }
}

/// Own resources before creating a future. Field order guarantees that
/// resources are destroyed before their completion lease, even before first poll.
pub struct SessionGuard<R> {
    resources: R,
    lease: OperationLease,
}
impl<R> SessionGuard<R> {
    pub fn new(lease: OperationLease, resources: R) -> Self {
        Self { resources, lease }
    }
    pub fn resources(&self) -> &R {
        &self.resources
    }
}
impl<F: Future> SessionGuard<F> {
    fn into_tracked(self) -> TrackedFuture<F, OperationLease> {
        TrackedFuture {
            future: Some(Box::pin(self.resources)),
            guard: Some(self.lease),
        }
    }

    /// Await work and its cleanup without cancelling it on revocation. The
    /// caller owns polling and cancellation; dropping this future is not safe
    /// for application state whose async cleanup has not finished.
    pub async fn run_cooperative(self) -> F::Output {
        self.into_tracked().await
    }

    /// Execute until completion or revocation, releasing local resources on exit.
    ///
    /// # Cancellation safety
    ///
    /// Not cancellation-safe for application state: revocation or dropping this
    /// future skips any unexecuted async cleanup. Synchronous guards still drop.
    pub async fn run(self) -> Result<F::Output, Revoked> {
        let cancellation = self.lease.handle.shared.cancellation.clone();
        // Keep the field-order guarantee through both ready and unwind paths.
        let tracked = self.into_tracked();
        tokio::select! {
            biased;
            () = cancellation.cancelled() => Err(Revoked),
            result = tracked => Ok(result),
        }
    }
}

/// Completion observation confers no admission permission.
#[derive(Clone)]
pub struct ShutdownWaiter {
    shared: Arc<Shared>,
}
impl ShutdownWaiter {
    pub async fn wait(&self) {
        self.shared.completion.cancelled().await;
    }
    pub fn is_complete(&self) -> bool {
        self.shared.completion.is_stopped()
    }
    /// Outstanding operations, including accepted but unpolled work.
    pub fn remaining(&self) -> usize {
        self.shared.leases.load(Ordering::SeqCst)
    }
}

// Pinning the box leaves this wrapper movable without moving the inner future.
// Rust drops fields in declaration order on task abortion or unwind.
struct TrackedFuture<F: Future, G> {
    future: Option<Pin<Box<F>>>,
    guard: Option<G>,
}
impl<F: Future, G: Unpin> Future for TrackedFuture<F, G> {
    type Output = F::Output;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        match this
            .future
            .as_mut()
            .expect("polled after completion")
            .as_mut()
            .poll(cx)
        {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                this.future.take();
                this.guard.take();
                Poll::Ready(result)
            }
        }
    }
}

#[cfg(test)]
mod tests;
