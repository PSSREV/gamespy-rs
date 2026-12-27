# GameSpy daemon

`gamespy-server` owns shared public GameSpy sockets and transient protocol state.
A frontend connects to the private UDP/QUIC endpoint, authenticates, and registers
one title. Both processes can initiate typed calls on that existing connection.
The shared [Protobuf contract](https://github.com/fakeshadow/gamespy-rs/blob/main/docs/frontend-protocol.md) is defined in
`gamespy-frontend-proto` (with pre-generated Prost types checked in).

Build with `cargo build -p gamespy-server --locked` (no `protoc` or
OpenSSL installation is required; private QUIC uses `rustls`/`ring` and AuthService
uses pure-Rust RSA).
Public HTTPS / legacy SSL 3.0 termination is delegated to a reverse proxy
rather than handled inside `gamespy-server`; see
[the reverse proxy deployment guide](https://github.com/fakeshadow/gamespy-rs/blob/main/docs/reverse-proxy.md) and
[nginx.conf.example](https://github.com/fakeshadow/gamespy-rs/blob/main/deploy/nginx.conf.example).

Copy [server.example.toml](https://github.com/fakeshadow/gamespy-rs/blob/main/crates/gamespy-server/server.example.toml) to private storage and run
`gamespy-server --config <private-server.toml>`. Certificate, private-key,
authority, optional bootstrap-response and readiness paths resolve relative to
that configuration file.
All sockets and the private QUIC TLS configuration must initialize before
readiness. The top-level `bind` selects the IPv4 or IPv6 address for direct
public GameSpy listeners: Availability/QR2 uses UDP 27900, NAT negotiation uses
UDP 27901 by default (or explicit multi-socket addresses configured under
`[natneg] binds`, with optional `max_negotiations` and `partner_wait_ms`), GP
uses TCP 29900, and browser uses TCP 28910. `[http]` `bind`
configures the dedicated plain-HTTP `ip:port` listener that serves both
AuthService (`POST /AuthService/AuthService.asmx`) and general HTTP (SAKE,
Competition, custom frontend routes) behind the reverse proxy. Readiness
reports `frontend_service` with `address`, `transport: udp/quic`,
`alpn: gamespy-frontend/1`, and `authentication: noop-unimplemented`, as well
as `http`, `gp`, `browser`, `availability`, `natneg`, `natneg_binds` bound
addresses and PID.

The frontend certificate chain and private key are mandatory. Missing, invalid,
or mismatched inputs fail startup. Self-signed certificates are supported:
frontends must explicitly trust the server certificate or issuing CA and validate
the intended server name/IP against its certificate. Never disable verification.
Changing certificates requires a restart. The private certificate is separate
from both the reverse proxy's HTTPS certificate and the explicitly supplied
AuthService RSA-1024 signing authority; see [the authority guide](https://github.com/fakeshadow/gamespy-rs/blob/main/docs/auth-authority.md).

`Authenticate` is mandatory, but access-key verification is **UNIMPLEMENTED**.
The NoOp verifier accepts every value, including an empty string. There is no
access-key config or persistent key store. Startup logs and readiness identify
this placeholder. Connection ownership still limits queries and deregistration
to that connection's own title.

RemoteAuth is opt-in through an explicit `[remote_auth]` policy with `game_ids`
(nonempty unique positive u32 allowlist), `length`, `version` (u32 issuer metadata),
and `server_data_hex` (exactly 128 opaque signed
bytes encoded as 256 hex digits). There are no guessed title-specific defaults.
An omitted policy keeps RemoteAuth disabled. The supplied authority remains in
the daemon; matching client trust is a separate prerequisite.

An optional `[stock_client_bootstrap]` table — or repeated
`[[stock_client_bootstrap]]` tables when multiple titles need distinct
payloads (`title_ids` allowlist plus `response_file`, requiring `[remote_auth]`;
overlapping `title_ids` across entries are rejected) — enables title-gated
stock-client bootstrap staging: for a matching title (which must also have its
`game_id` enabled in `[remote_auth]`), the first authenticated
`LoginRemoteAuth` for an account after a registration/daemon reset returns the
operator-supplied, title-specific bootstrap response body (opaque bytes, at
most 64 KiB, not required to be UTF-8) instead of generating/retaining a normal
signed credential. After the client retries from `LoginPs3Cert`, the next
`LoginRemoteAuth` receives normal operator-signed issuance.
A normal issuance not followed by GP login is treated as a restarted/unpatched
client and receives the bootstrap body again on the next attempt. Once GP login
confirms the account accepted a normal certificate, GP logouts and disconnects
do not reset it: subsequent logins try normal signed issuance first (so
in-process relogins such as post-match reconnects or main-menu re-entry incur no
spurious bootstrap error), while a restarted unpatched client self-heals on
retry if no GP login follows (intended for GP-connected titles). State is
per-account, registration-scoped, in-memory and bounded (reset on title
re-registration or daemon restart); bodies are never logged.
Each bootstrap entry shares its `response_file` across its own `title_ids`; the
bootstrap file is operator-supplied and title/build-specific, and this generic
daemon feature does not make one title's bootstrap payload valid for another
title.

An optional `[stock_client_fixture_sequence]` table — or repeated
`[[stock_client_fixture_sequence]]` tables for distinct sequences per title
group (`title_ids` allowlist plus an ordered `response_files` list) — enables
title-gated multi-fixture staging through the same `auth_hooks` layer. For a
listed title (which must also have its `game_id` enabled in `[remote_auth]`),
successive authenticated `LoginRemoteAuth` claims for an account receive the
configured opaque bodies in order — one fixture per claim, each at most 64 KiB,
1..=64 files per entry — instead of normal issuance, purging the pending
RemoteAuth claim exactly like a bootstrap fixture (while leaving the GP
`auth_token` intact if a terminal fixture proceeds to GP login). Once the last
fixture has been served, the
next `LoginRemoteAuth` receives normal operator-signed issuance. Stage
transitions mirror `[stock_client_bootstrap]`: a normal issuance not followed
by GP login is treated as a restarted/unpatched client and restarts the
sequence from the first fixture on the next attempt, while GP login
confirmation settles the account so subsequent logins try normal issuance
first (a followed normal issuance without GP login restarts the sequence).
Progress also restarts after 24 hours of inactivity or on title re-registration
/ daemon restart, is per-account and
bounded, and bodies are never logged. `title_ids` across sequence entries must
be disjoint and must not overlap `[stock_client_bootstrap]` (both own the same
pre-issuance hook slot); fixture files are operator-supplied and
title/build-specific.

An optional `[stock_client_with_game_id]` table (`title_ids` allowlist) enables
the `WithGameId` AuthService dialect (`LoginPs3CertWithGameId` /
`LoginRemoteAuthWithGameId`, `…WithGameIdResult` response roots, and the
unsigned `<timestamp>` certificate element) for listed titles through the same
per-title AuthService lifecycle hook layer (`auth_hooks`) used by
`[stock_client_bootstrap]`. When omitted (or for unlisted titles), `WithGameId`
requests are dropped as unsupported and standard `LoginPs3Cert` /
`LoginRemoteAuth` titles remain byte-for-byte unchanged.

An optional `[stock_client_gp_login]` table — or repeated
`[[stock_client_gp_login]]` tables (`title_ids` allowlist plus optional
`partner_id` and/or `namespace_id` overrides in `0..=i32::MAX`, at least one
required per entry; overlapping `title_ids` across entries are rejected) —
overrides the expected GP `\login\` `partnerid` and/or `namespaceid` for listed
titles whose clients send different identifiers to GP than to AuthService. It
does not require `[remote_auth]` and leaves AuthService validation, signed
RemoteAuth certificates, Competition verification, and unlisted titles
unchanged.

Ps3Cert returns the frontend's account and an `auth_token` / `partnerChallenge`
pair stored in an unbounded in-memory table with a **24-hour sliding inactivity
window** (passively pruned on access). RemoteAuth routes by the pending token
bound to the same source IP, checks the challenge and registered
partner/namespace, consumes its one-use marker, creates a fresh peer key, and
retains the authority binding aligned to the same 24-hour sliding window before
returning success. GP uses a two-phase passive socket liveness model: **60 s**
absolute Phase 1 login timeout (unextended by pre-login `\ka\\final\`) and
**360 s** Phase 2 sliding idle timeout reset by any valid parsed GP frame, with
zero server-initiated `\ka\\final\` probes. `auth_token` and retained RemoteAuth
certificates survive GP `\logout\` and socket timeout for up to 24 hours of
inactivity so titles that disconnect GP between operations (or reconnect later
with their cached `auth_token`) can seamlessly re-login to GP and re-activate
their remembered certificate without re-calling `LoginPs3Cert` /
`LoginRemoteAuth`. Superseding a profile with a *different* `auth_token` or
deregistering the title immediately purges the old token and its retained
credentials.

The signed wire timestamp uses the maximum signed 32-bit Unix time supported by
legacy clients. Server verification requires an active GP login made with the
same token: by default (`detached_session_ttl_seconds = 0`), Competition refuses
verification while GP is offline and re-activates once GP reconnects with the
same `auth_token`; titles whose clients disconnect GP immediately after login
may configure a nonzero `detached_session_ttl_seconds` (up to `86400`) on
`Registration` to keep delivered GP tickets and retained RemoteAuth bindings
active for a sliding post-disconnect idle window (refreshed on authenticated
`Ticket` and `VerifyCredential` calls, capped at 24 hours total, and immediately
purged on title deregistration). The legacy `token_ttl_seconds`, `max_tokens`,
and issuer `lifetime_seconds` fields remain accepted and ignored for wire/config
compatibility. Method 8 verifies Competition SOAP/DIME and method 9 checks a
host credential's GP liveness; the account's `ClaimedUnverified` assurance
remains unchanged. Raw credentials are never logged.

Public traffic admission uses a single hardcoded global rate limit of **200
requests/second per canonical remote client IP** shared across HTTP (keyed on
the forwarded client IP, returning `429 Too Many Requests`), GP, Browser,
Availability/QR2, and NATNeg. All internal HTTP concurrency, per-profile relogin
rate limits, token capacity caps, and QUIC connection/RPC concurrency caps have
been removed.

TODO: Implement persistent, named access keys managed by an admin API supporting
CRUD. Persist only hashes and metadata locally. Return newly generated raw keys
only at creation; never persist or log them. Replace the NoOp verifier with
verification against the persistent store.

## Breaking migration

The `/private/v1` TCP/HTTP listener and JSON contract are removed, as is the old
frontend bootstrap helper. `management`, `management_key` and `registry_file`
configuration fields are no longer accepted. Existing registry files are neither
read nor rewritten. Restart begins with no registrations; peers reconnect and
register afresh. The old frontend address and bearer credential fields are absent
from registration. No automatic request replay or recovery protocol is provided.

Deregistration, disconnect, request timeout or protocol failure revokes the
registration, cancels its calls, closes its associated game connections, invalidates
tokens/tickets/RemoteAuth bindings, and clears live QR2 host and negotiation state. Runtime
scopes give each registration a distinct identity; late cleanup cannot erase a
replacement. Business refusals such as rejected login keep the registration alive.
Durable player records remain frontend-owned.

The unified `[http]` listener dispatches `POST /AuthService/AuthService.asmx`
to the daemon's AuthService handler and rejects other methods or query variants
on that path without forwarding them to frontends. `GET /motd/motd.asp` is
routed inline by claimed `Host` or (on unclaimed shared hosts such as
`motd.gamespy.com`) strictly by `gamename` / `productid` query parameters;
matched requests are offered to the title's `Method::Http` frontend if enabled
and otherwise answered directly with an empty `200 OK` (`Content-Length: 0`).
All other HTTP routes retain routing by SOAP game ID, file-query game ID or
registered host. Conflicting known selectors fail. Explicit `http_hosts` restrict acceptable hosts; an empty
list allows ID-based routing. Both AuthService and frontend-forwarded HTTP
resolve the client address from the first usable address in `Forwarded`,
`X-Forwarded-For`, `X-Real-IP`, `X-Client-IP`, `True-Client-IP` or
`CF-Connecting-IP`, falling back to the TCP peer when no header supplies an
address.

### Frontend QUIC trust boundary (intentional design)

The `[frontend_service]` UDP/QUIC listener is strictly an **internal RPC
transport for trusted, operator-controlled frontend servers** on loopback or a
private network, never an untrusted public endpoint. Network isolation of the
QUIC bind address is owned by the deployment. By design, `gamespy-server` does
not treat connected frontend peers as adversarial and deliberately omits
public-facing QUIC DoS limits (connection count caps, pre-auth stream/byte
budgets, per-RPC concurrency limits, and blocking-pool semaphores on frontend
calls).

### Reverse-proxy trust boundary (intentional design)

`gamespy-server` operates as an internal service inside a microservice
deployment behind a mandatory reverse proxy. Edge TLS termination, header
sanitization (stripping client-supplied forwarding headers and supplying the
real client IP), and blocking `/AuthService/` on plaintext port 80 are owned by
the reverse proxy; see
[the reverse proxy deployment guide](https://github.com/fakeshadow/gamespy-rs/blob/main/docs/reverse-proxy.md).
By design, `gamespy-server` unconditionally trusts the client IP forwarded by
the reverse proxy and deliberately does not implement redundant proxy
allowlists (`trusted_proxies`), bind-address enforcement, or secondary
header-trust validation inside the daemon.

Raw HTTP request/response bytes, binary content and public protocol integer
widths are preserved.

## Validation and scope

Run `cargo test -p gamespy-frontend-proto` and `cargo test -p gamespy-server`.
Synthetic QUIC peers use temporary certificates/stores and loopback ephemeral
ports for `[http]` and `[frontend_service]`. Public TLS termination is external
to `gamespy-server`, and `gamespy-server` has no OpenSSL build dependency. Run
the runtime suite with default and all features for public protocol regressions.
No tests use production stores or change DNS, proxies, firewall or client settings.

This release covers the daemon contract and synthetic-peer validation. Title
frontend integration and real access-key rejection tests await external frontend
migrations and a persistent access-key verifier.
