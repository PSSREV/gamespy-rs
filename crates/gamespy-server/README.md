# gamespy-server

Standalone multi-title GameSpy daemon owning shared public sockets and transient protocol state. Title frontends connect over an internal UDP/QUIC RPC boundary (`gamespy-frontend-proto`), authenticate, and register one title; durable player data stays frontend-owned.

## Build & Run

```sh
cargo build -p gamespy-server --locked
gamespy-server --config <private-server.toml>
```

No `protoc` or OpenSSL installation is required (`rustls`/`ring` for QUIC, pure-Rust RSA for AuthService). Start from [server.example.toml](https://github.com/fakeshadow/gamespy-rs/blob/main/crates/gamespy-server/server.example.toml) in private storage. All relative paths (`authority_pem`, frontend TLS cert/key, `ready_file`) resolve against the config file.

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

| Table | Keys | Purpose |
| --- | --- | --- |
| `[natneg]` | `binds`, `max_negotiations` (`4096`), `partner_wait_ms` (`30000`, `0` disables) | Multi-socket NATNeg binds and negotiation limits |
| `[remote_auth]` | `game_ids` (1–256 unique positive `u32`), `length`, `version`, `server_data_hex` (256 hex chars / 128 bytes) | Opt-in `LoginRemoteAuth` certificate issuance |

Title-specific AuthService / GP options are declared by each frontend during `Register` rather than in daemon TOML:
- `Registration.gp_partner_id` / `Registration.gp_namespace_id`: override expected GP `\login\` IDs when distinct from AuthService `partner_code` / `namespace_id`.
- `Registration.auth_dialects`: opt into non-standard AuthService dialects such as `AuthDialect::WithGameId` (`Standard` is always admitted).
- `Capability::RemoteAuth`: opt into daemon-to-frontend `Method::RemoteAuth` (pre-issuance decision: `IssueNormal`, opaque `RawXml` up to 64 KiB, or `Refused`) and `Method::AuthEvent` (`RemoteAuthIssued`, `GpLoginConfirmed`) RPC lifecycle calls.
- Legacy compatibility: `Registration.token_ttl_seconds`, `Registration.max_tokens`, and `[remote_auth].lifetime_seconds` are accepted and ignored.

## Sessions, HTTP Routing & Rate Limiting

- **Auth & GP lifecycle**: `LoginPs3Cert` stores `auth_token` / `partnerChallenge` with a **24 h sliding inactivity window** shared with retained RemoteAuth bindings; both survive GP `\logout\` and socket timeout for seamless reconnect, and are purged immediately when superseded by a new token or on title deregistration. GP enforces a **60 s** Phase 1 login timeout and **360 s** Phase 2 sliding idle timeout with no server `\ka\` probes.
- **Credential verification**: Wire certificate expiry uses `i32::MAX`. `VerifyCredential` (Method 8) and `CredentialActive` (Method 9) require live GP presence by default (`detached_session_ttl_seconds = 0`), or a sliding post-disconnect window up to `86400` s via `Registration.detached_session_ttl_seconds`. Account assurance remains `ClaimedUnverified`; raw credentials are never logged.
- **HTTP routing**: `POST /AuthService/AuthService.asmx` is handled inline (other methods/queries rejected). `GET /motd/motd.asp` routes by claimed `Host` or `gamename`/`productid` query params (offered to `Method::Http` if enabled, otherwise answered with empty `200 OK`). All other routes match by SOAP/file `gameid` or `http_hosts` (conflicting selectors fail). Raw HTTP bytes and binary payloads are preserved.
- **Rate limit & registrations**: One global **200 RPS per canonical client IP** limit applies across all public listeners (`429 Too Many Requests` on HTTP). Registrations are ephemeral (restart starts empty); deregistration, disconnect, timeout, or protocol error revokes the registration and clears its transient state, while business refusals keep it alive.

## Security & Trust Boundaries

- **Frontend QUIC (`[frontend_service]`)**: Internal RPC transport for trusted frontends only — keep on loopback or an isolated private network (deliberately omits public QUIC DoS/concurrency caps). Frontend TLS cert/key are mandatory (self-signed OK; clients must verify cert/CA; changes require restart). `Authenticate` is required, **but access-key verification is currently unimplemented (NoOp accepts any key, including empty)**.
  - *TODO*: Replace the NoOp verifier with persistent hashed access keys and admin CRUD.
- **Reverse proxy (`[http]`)**: Public HTTPS / legacy SSL 3.0 termination, stripping client-supplied forwarding headers, and blocking plaintext `/AuthService/` belong to the reverse proxy ([guide](https://github.com/fakeshadow/gamespy-rs/blob/main/docs/reverse-proxy.md), [nginx.conf.example](https://github.com/fakeshadow/gamespy-rs/blob/main/deploy/nginx.conf.example)). The daemon resolves the client IP from the first usable address in `Forwarded`, `X-Forwarded-For`, `X-Real-IP`, `X-Client-IP`, `True-Client-IP`, or `CF-Connecting-IP` (canonicalizing `::ffff:a.b.c.d` to IPv4), falling back to the TCP peer. **Both the HTTPS port 443 proxy (AuthService) and the plain-HTTP port 80 proxy (CompetitionService / SAKE / custom HTTP) must strip all six headers and forward the same real client IP** (`X-Forwarded-For` / `X-Real-IP`, overwritten rather than appended) matching the direct GP TCP 29900 peer; if one port proxies without forwarding the client IP (falling back to the proxy's loopback/LAN address) or lets an unsanitized client/ISP header through, `Method::VerifyCredential` rejects the request on IP mismatch (`retained_peer != peer.ip()`). Keep `[http].bind` on loopback or a firewall-isolated private interface rather than sharing it with direct public port 80 traffic, since forwarding headers are trusted unconditionally.
- **AuthService authority**: Separate operator-owned RSA-1024 key (`authority_pem`; see [authority guide](https://github.com/fakeshadow/gamespy-rs/blob/main/docs/auth-authority.md)); matching client trust is a separate prerequisite.

## Validation

```sh
cargo test -p gamespy-frontend-proto
cargo test -p gamespy-server
```

Tests use synthetic QUIC peers, temporary certificates, and loopback ephemeral ports (no OpenSSL, DNS, proxy, or production store changes). See also the [Protobuf contract](https://github.com/fakeshadow/gamespy-rs/blob/main/docs/frontend-protocol.md).

## License

Licensed under the [MIT License](LICENSE). Independent project, not affiliated with or endorsed by GameSpy or any game publisher.
