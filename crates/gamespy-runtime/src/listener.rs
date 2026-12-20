//! Explicit cancellation for caller-owned service futures.

/// A clonable, one-way stop signal independent of any connection or runtime.
#[derive(Clone, Debug)]
pub struct StopSignal {
    state: tokio::sync::watch::Sender<bool>,
}
impl Default for StopSignal {
    fn default() -> Self {
        Self {
            state: tokio::sync::watch::channel(false).0,
        }
    }
}
impl StopSignal {
    pub fn stop(&self) {
        self.state
            .send_if_modified(|stopped| !std::mem::replace(stopped, true));
    }
    pub fn is_stopped(&self) -> bool {
        *self.state.borrow()
    }
    /// Resolves immediately if already stopped; wakes all concurrent waiters.
    pub async fn cancelled(&self) {
        let mut receiver = self.state.subscribe();
        let _ = receiver.wait_for(|stopped| *stopped).await;
    }
}
