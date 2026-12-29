# gamespy-rs

Embeddable Rust libraries and a standalone daemon for GameSpy-compatible services. Compatibility covers the supported protocol layouts only and is not a claim of support for every game or GameSpy SDK version.

## Workspace crates

| Crate | Role |
| --- | --- |
| [`gamespy-proto`](crates/gamespy-proto/README.md) | Pure-Rust wire codecs (Availability, QR2, Browser, GP, NATNeg v3/v4, SAKE file, HTTP/1.1; optional `soap`: AuthService, SAKE storage/filter, Competition). |
| [`gamespy-runtime`](crates/gamespy-runtime/README.md) | Caller-driven async Tokio service runtimes; never spawns tasks or owns executors. |
| [`gamespy-frontend-proto`](crates/gamespy-frontend-proto/README.md) | Checked-in Protobuf v1 contract for the `gamespy-server` QUIC RPC boundary. |
| [`gamespy-server`](crates/gamespy-server/README.md) | Multi-title daemon hosting shared public sockets with QUIC-registered title frontends. |

## Core boundaries

- **DNS**: Callers own DNS and client resolver mappings; see the [endpoint table](crates/gamespy-runtime/src/lib.rs).
- **Execution**: Drive UDP listeners (`availability::Server`, `natneg::Server`) and accepted TCP sessions (`gp::SessionSocket`, `browser::SessionSocket`) explicitly via `run().await`. Dropping a listener leaves accepted sessions alive; callers own concurrency, throttling, cancellation, and deadlines.
- **AuthService & TLS**: `auth::Runtime` requires an explicitly loaded RSA-1024 authority (no auto-generation). Public HTTPS / legacy SSL 3.0 termination is delegated to a reverse proxy.
- **NAT negotiation**: One listener serves v3 and v4 via `gamespy_runtime::natneg::Policy` (v3 and v4 clients do not negotiate cross-version).

## Documentation

- [Runtime lifecycle](docs/runtime-lifecycle.md)
- [AuthService authority & signed credentials](docs/auth-authority.md)
- [SAKE reads & Competition dispatch](docs/sake-competition.md)
- [NAT negotiation v3 & v4](docs/natneg-versions.md)
- [Frontend QUIC/Protobuf contract](docs/frontend-protocol.md) & [ownership boundaries](docs/hf-s8-daemon.md)
- [Reverse proxy deployment](docs/reverse-proxy.md) & [nginx.conf.example](deploy/nginx.conf.example)

## License & disclaimer

Independent project, not affiliated with or endorsed by GameSpy or any game publisher. Third-party names and trademarks belong to their respective owners and are used solely to identify compatibility.

Licensed under the [MIT License](LICENSE), provided "as is" without warranty.
