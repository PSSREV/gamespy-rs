//! Versioned private frontend RPC contract and QUIC client/framing helpers for `gamespy-server`.
//!
//! Daemon runtime internals, configuration loading, and process startup live in the
//! `gamespy-server` binary rather than the library API.

pub mod api {
    //! Shared generated private protocol. Public GameSpy formats live in gamespy-proto.
    pub use gamespy_frontend_proto::*;
}

pub mod error {
    //! Structured, redacted public errors for frontend RPC operations.
    pub use crate::api::error::{CallError, Failure, RefusalReason, WireError};
}

pub mod rpc;
