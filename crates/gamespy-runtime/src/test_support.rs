//! Executor ownership for synchronous wire tests, kept outside the public API.
use crate::{availability, listener::StopSignal, natneg, observe::Observer};
use std::{future::Future, thread};

pub trait Service: Send + 'static {
    fn stop_signal(&self) -> StopSignal;
    fn run(self) -> impl Future<Output = Result<(), String>>;
}
impl Service for availability::Server {
    fn stop_signal(&self) -> StopSignal {
        self.stop_signal()
    }
    async fn run(mut self) -> Result<(), String> {
        let result = Self::run(&mut self).await;
        drop(self);
        result
    }
}
impl<O: Observer> Service for natneg::Server<O> {
    fn stop_signal(&self) -> StopSignal {
        self.stop_signal()
    }
    async fn run(mut self) -> Result<(), String> {
        let result = Self::run(&mut self).await;
        drop(self);
        result
    }
}

pub struct RunningService {
    stop: StopSignal,
    thread: Option<thread::JoinHandle<()>>,
}
pub fn start(service: Result<impl Service, String>) -> Result<RunningService, String> {
    let service = service?;
    let stop = service.stop_signal();
    let thread = thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(service.run())
            .unwrap();
    });
    Ok(RunningService {
        stop,
        thread: Some(thread),
    })
}
impl RunningService {
    pub fn shutdown(mut self) -> thread::Result<()> {
        self.stop.stop();
        self.thread.take().unwrap().join()
    }
}
impl Drop for RunningService {
    fn drop(&mut self) {
        self.stop.stop();
        if let Some(thread) = self.thread.take() {
            thread.join().unwrap();
        }
    }
}
