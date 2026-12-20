# gamespy-rs

## Scope and purpose

`gamespy-rs` provides embeddable Rust libraries for implementing GameSpy-compatible services. It supports applications that need to interpret GameSpy protocol traffic and serve compatible clients. Compatibility is limited to the supported protocol layouts; it is not a claim of support for every game or GameSpy SDK version.

## Legal disclaimer

This is an independent project, not an official GameSpy product. It is not affiliated with or endorsed by GameSpy or the owners of games that use GameSpy services. Third-party names and trademarks belong to their respective owners and are used only to identify compatibility.

The source is distributed under the [MIT License](LICENSE), with the original copyright notice preserved. The software is provided "as is", without warranty, subject to the license's disclaimer of liability. This license does not grant rights to third-party games, assets, services, or trademarks.

## Public interfaces and DNS

The public service interfaces are closely tied to the DNS records and service hostnames used by clients. Correct integration requires those names to resolve to the intended service endpoints. DNS configuration remains the caller's responsibility; the libraries do not manage DNS records or client resolver settings.

Before using the public APIs, callers should read the [DNS overrides and service endpoints specification](crates/gamespy-runtime/src/lib.rs) and the relevant API documentation. These describe hostname mappings, transports, ports, endpoint relationships, and caller responsibilities. DNS resolution alone does not configure service ports, HTTP host handling, or TLS requirements.

SAKE strict read codecs and the optional Competition dispatcher are described in
[SAKE reads and Competition dispatch](docs/sake-competition.md), including API
migration, application responsibilities, compatibility limits and the focused
test-module map.

AuthService requires an explicitly loaded RSA authority when constructing its
runtime. [Authority loading and signed credentials](docs/auth-authority.md)
documents the public API, key formats, credential binding and breaking API
migration. There is no TOML loader or automatically generated authority key.

## Runtime execution

Dedicated UDP services use `availability::Server` and `natneg::Server` with an
explicit `run().await`. TCP services use `gp::SessionSocket` and
`browser::SessionSocket`: call `accept().await`, then drive the owned session's
`run(&mut self)` future. Dropping a listener leaves accepted sessions alive;
each owner releases its own resources. TCP `close()` optionally requests
write-side shutdown. Browser relay retries require caller-driven `run()` and
live until their last owner drops. Applications own throttling, concurrency,
cancellation and deadlines; the library never spawns or aborts tasks or manages
executors and threads. See the [runtime lifecycle guide](docs/runtime-lifecycle.md).

## Standalone daemon

The [`gamespy-server`](crates/gamespy-server/README.md) workspace
member hosts shared listeners with connection-owned title registration over
private QUIC/Protobuf. The [frontend contract](docs/frontend-protocol.md) is
validated with synthetic peers; HF/S8/Prejudice migration and four-process
testing are a later phase. [Ownership boundaries](docs/hf-s8-daemon.md) remain
in force. Embedded library entry points remain available; public HTTPS / legacy
SSL 3.0 termination is delegated to a reverse proxy fronting the daemon's
unified `[http]` listener (see [reverse proxy deployment](docs/reverse-proxy.md)
and [deploy/nginx.conf.example](deploy/nginx.conf.example)).

## NAT negotiation protocol versions

The NAT negotiation service serves protocol versions 3 and 4 on one listener,
from one codec and one negotiation engine. Which versions a deployment accepts,
and the server behaviours that are not derived from the version, are configured
through `gamespy_runtime::natneg::Policy`.

[NAT negotiation: protocol versions 3 and 4](docs/natneg-versions.md) records
the compatibility matrix, the SDK evidence behind each entry, which differences
are wire-level and which are server policy, and a migration note for an
existing version 3 consumer. Serving both versions on one listener is not a
claim that a version 3 client and a version 4 client can negotiate with each
other.
