# gamespy-server

Standalone multi-title GameSpy daemon owning shared public sockets and transient protocol state. Title frontends connect over an internal UDP/QUIC RPC boundary (`gamespy-frontend-proto`), authenticate, and register one title; durable player data stays frontend-owned.

## Build & Run

```sh
cargo build -p gamespy-server --locked
gamespy-server --config <private-server.toml>
```

No `protoc` or OpenSSL installation is required (`rustls`/`ring` for QUIC, pure-Rust RSA for AuthService). Start from [server.example.toml](https://github.com/fakeshadow/gamespy-rs/blob/main/crates/gamespy-server/server.example.toml) in private storage. All relative paths (`authority_pem`, frontend TLS cert/key, `ready_file`, and hook `response_file` / `response_files`) resolve against the config file.

| Listener | Transport & Port | Role |
| --- | --- | --- |
| Availability / QR2 | UDP `<bind>:27900` | Availability probes and QR2 host registration/keepalives |
| NAT Negotiation | UDP `<bind>:27901` (or `[natneg].binds`) | NATNeg v3/v4 (single or multi-socket ERT/NATify) |
| GP Presence | TCP `<bind>:29900` | Presence login, profile lookup, status/info updates |
| Server Browsing | TCP `<bind>:28910` | Encrypted server lists and QR2 client-message relay |
| Unified HTTP | TCP `[http].bind` | AuthService, inline `/motd/motd.asp`, SAKE, Competition, custom routes |
| Frontend RPC | UDP/QUIC `[frontend_service].bind` | Internal Protobuf RPC (`alpn: gamespy-frontend/1`) |

All listeners and TLS inputs must initialize before `ready_file` is written. Readiness JSON reports `pid`, `frontend_service` (`address`, `transport`, `alpn`, `authentication: noop-unimplemented`), all listener addresses, and `natneg_binds` when multiple NATNeg sockets are bound.

## Optional Configuration Tables

All tables below are disabled when omitted (see [server.example.toml](https://github.com/fakeshadow/gamespy-rs/blob/main/crates/gamespy-server/server.example.toml) for examples).

| Table | Repeatable? | Requires `[remote_auth]`? | Keys | Purpose |
| --- | --- | --- | --- | --- |
| `[natneg]` | No | No | `binds`, `max_negotiations` (`4096`), `partner_wait_ms` (`30000`, `0` disables) | Multi-socket NATNeg binds and negotiation limits |
| `[remote_auth]` | No | — | `game_ids` (1–256 unique positive `u32`), `length`, `version`, `server_data_hex` (256 hex chars / 128 bytes) | Opt-in `LoginRemoteAuth` certificate issuance |
| `[stock_client_bootstrap]` | Yes (`[[…]]`) | Yes | `title_ids`, `response_file` (1 B–64 KiB) | Serve one title-specific bootstrap fixture before normal RemoteAuth issuance |
| `[stock_client_fixture_sequence]` | Yes (`[[…]]`) | Yes | `title_ids`, `response_files` (1–64 files, each 1 B–64 KiB) | Serve an ordered sequence of fixtures (one per RemoteAuth claim) before normal issuance |
| `[stock_client_with_game_id]` | No | No | `title_ids` | Admit `WithGameId` AuthService methods/results and unsigned `<timestamp>` |
| `[stock_client_gp_login]` | Yes (`[[…]]`) | No | `title_ids`, `partner_id` and/or `namespace_id` (`0..=i32::MAX`, at least one required) | Override expected GP `\login\` IDs when they differ from AuthService IDs |

Shared rules for optional hooks:

- **Disjoint `title_ids`**: `title_ids` cannot repeat across entries of a repeatable table, and `[stock_client_bootstrap]` cannot overlap `[stock_client_fixture_sequence]` (both own the pre-issuance slot). Unlisted titles stay unchanged.
- **Fixture staging lifecycle**: Configured fixture bytes are operator-supplied, opaque (not required to be UTF-8), and never logged. Each served fixture replaces normal RemoteAuth issuance and consumes the pending RemoteAuth claim while leaving the GP `auth_token` intact. Once fixtures complete, the next claim receives normal signed issuance; after GP login confirms acceptance, later logins start with normal issuance. If a normal issuance is not followed by GP login (restarted/unpatched client), staging resets on the next attempt. State is per-account, in-memory, bounded, and resets after 24 h idle, re-registration, or restart.
- **Legacy compatibility**: `Registration.token_ttl_seconds`, `Registration.max_tokens`, and `[remote_auth].lifetime_seconds` are accepted and ignored.

## Sessions, HTTP Routing & Rate Limiting

- **Auth & GP lifecycle**: `LoginPs3Cert` stores `auth_token` / `partnerChallenge` with a **24 h sliding inactivity window** shared with retained RemoteAuth bindings; both survive GP `\logout\` and socket timeout for seamless reconnect, and are purged immediately when superseded by a new token or on title deregistration. GP enforces a **60 s** Phase 1 login timeout and **360 s** Phase 2 sliding idle timeout with no server `\ka\` probes.
- **Credential verification**: Wire certificate expiry uses `i32::MAX`. `VerifyCredential` (Method 8) and `CredentialActive` (Method 9) require live GP presence by default (`detached_session_ttl_seconds = 0`), or a sliding post-disconnect window up to `86400` s via `Registration.detached_session_ttl_seconds`. Account assurance remains `ClaimedUnverified`; raw credentials are never logged.
- **HTTP routing**: `POST /AuthService/AuthService.asmx` is handled inline (other methods/queries rejected). `GET /motd/motd.asp` routes by claimed `Host` or `gamename`/`productid` query params (offered to `Method::Http` if enabled, otherwise answered with empty `200 OK`). All other routes match by SOAP/file `gameid` or `http_hosts` (conflicting selectors fail). Raw HTTP bytes and binary payloads are preserved.
- **Rate limit & registrations**: One global **200 RPS per canonical client IP** limit applies across all public listeners (`429 Too Many Requests` on HTTP). Registrations are ephemeral (restart starts empty); deregistration, disconnect, timeout, or protocol error revokes the registration and clears its transient state, while business refusals keep it alive.

## Security & Trust Boundaries

- **Frontend QUIC (`[frontend_service]`)**: Internal RPC transport for trusted frontends only — keep on loopback or an isolated private network (deliberately omits public QUIC DoS/concurrency caps). Frontend TLS cert/key are mandatory (self-signed OK; clients must verify cert/CA; changes require restart). `Authenticate` is required, **but access-key verification is currently unimplemented (NoOp accepts any key, including empty)**.
  - *TODO*: Replace the NoOp verifier with persistent hashed access keys and admin CRUD.
- **Reverse proxy (`[http]`)**: Public HTTPS / legacy SSL 3.0 termination, stripping client-supplied forwarding headers, and blocking plaintext `/AuthService/` belong to the reverse proxy ([guide](https://github.com/fakeshadow/gamespy-rs/blob/main/docs/reverse-proxy.md), [nginx.conf.example](https://github.com/fakeshadow/gamespy-rs/blob/main/deploy/nginx.conf.example)). The daemon trusts the first usable IP in `Forwarded`, `X-Forwarded-For`, `X-Real-IP`, `X-Client-IP`, `True-Client-IP`, or `CF-Connecting-IP`, falling back to the TCP peer.
- **AuthService authority**: Separate operator-owned RSA-1024 key (`authority_pem`; see [authority guide](https://github.com/fakeshadow/gamespy-rs/blob/main/docs/auth-authority.md)); matching client trust is a separate prerequisite.

## Validation

```sh
cargo test -p gamespy-frontend-proto
cargo test -p gamespy-server
```

Tests use synthetic QUIC peers, temporary certificates, and loopback ephemeral ports (no OpenSSL, DNS, proxy, or production store changes). See also the [Protobuf contract](https://github.com/fakeshadow/gamespy-rs/blob/main/docs/frontend-protocol.md).

## License

Licensed under the [MIT License](LICENSE). Independent project, not affiliated with or endorsed by GameSpy or any game publisher.
