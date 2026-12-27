## 0.2.0

- Publish all four workspace crates (`gamespy-proto`, `gamespy-runtime`,
  `gamespy-frontend-proto`, `gamespy-server`) at `0.2.0` with MSRV `1.89`.
- Introduce `gamespy-frontend-proto` (generated Protobuf v1 contract with
  typed `CallError` / `WireError` / `RefusalReason` / `Failure` parsing and
  `Account` validation aligned to GP/AuthService nickname bounds) and
  `gamespy-server` (standalone multi-title GameSpy daemon with connection-owned
  QUIC/Protobuf frontend RPC using `quinn`/`rustls`, no OpenSSL dependency,
  explicitly trusted private TLS certificates, generation-scoped cleanup, and
  a documented placeholder no-op access-key verifier). The `gamespy-server`
  library surface is intentionally restricted to the frontend RPC contract and
  client/framing helpers (`api`, `error`, `rpc`), keeping daemon startup and
  configuration internal to the binary. See
  [the frontend contract](docs/frontend-protocol.md) and
  [reverse proxy deployment](docs/reverse-proxy.md).
- Inline multi-title `GET /motd/motd.asp` routing (`gamename` / `productid`
  query resolution with frontend override and empty `200 OK` fallback) directly
  into `gamespy-server`, and delegate public HTTPS / legacy SSL 3.0 termination
  to a reverse proxy fronting the unified `[http]` listener.
- Add NATify (`NN_ADDRESS_CHECK`, `NN_ADDRESS_REPLY`, `NN_NATIFY_REQUEST`,
  `NN_ERTTEST`, `NN_ERTACK`) and multi-socket symmetric NAT port prediction
  to `gamespy-proto::natneg` (breaking: adds `Packet::AddressCheck` and
  `Packet::NatifyRequest` variants) and `gamespy-runtime::natneg` (plus
  `[natneg]` multi-bind / capacity / partner-wait configuration in
  `gamespy-server`).
- Add NAT traversal entry metadata (`EntryNat`, `ENTRY_HAS_PRIVATE_IP`,
  `ENTRY_CONNECT_NEGOTIATE`, `ENTRY_HAS_PRIVATE_PORT`,
  `list_payload_with_nat`, `server_info_message_with_nat`) to
  `gamespy-proto::browser_response`.
- Add strict SAKE read codecs (`parse_search_strict`, `parse_count`,
  `parse_read`, `parse_my_records`, `SearchQuery`, `MyRecordsQuery`,
  `build_count_response`, `build_count_status`, `build_my_records_response`,
  `build_my_records_status`, and canonical RFC 4648 `Value::Binary` /
  `<binaryDataValue>` support) under `gamespy-proto::sake` and the
  `gamespy-runtime::competition` SOAP/DIME dispatcher (`soap` feature). See
  [SAKE reads and Competition dispatch](docs/sake-competition.md).
- Add AuthService `WithGameId` dialect support (`AuthDialect`, `AuthMethodKind`,
  `LoginPs3CertWithGameId` / `LoginRemoteAuthWithGameId`, `build_*_for`,
  optional unsigned `LoginCertificate.timestamp`, and
  `IssuedCredential::response_xml_for`) plus `gamespy-server`'s unified
  per-title `auth_hooks` layer (`[[stock_client_bootstrap]]` multi-rule staging
  with persistent `Patched` state across GP disconnects,
  `[[stock_client_fixture_sequence]]`, `[stock_client_with_game_id]`, and
  `[[stock_client_gp_login]]`).
- Add post-login GP `\updatepro\` (supporting SDK-batched repeated
  `\publicmask\`), `\status\`, and `\updateui\` codecs and runtime handlers,
  allow single internal spaces in custom QR2 `registered_keys`, fix
  `NO_SERVER_LIST` `PUSH_SERVER_INFO` `ENTRY_HAS_KEYS` emission and partial
  browser session declared-key filtering, and add same-source QR2 session
  replacement and `Reverse(last_seen)` `locate_ref` tie-breaking.
- Add opt-in sliding post-disconnect session TTL (`DetachedPolicy` and
  `LoginTicket::detach_on_drop` in `gamespy-runtime`, `gp::Ticket::mark_delivered`,
  and `Registration.detached_session_ttl_seconds` in `gamespy-frontend-proto` /
  `gamespy-server`) so titles that disconnect GP immediately after login retain
  SAKE tickets and RemoteAuth credentials for a bounded idle window.
- Add registration lifecycle scopes (`gamespy-runtime::lifecycle`: `ScopeOwner`,
  `ScopeHandle`, `OperationLease`, `ShutdownWaiter`) and `scoped_dynamic`
  constructors across availability/QR2, NAT negotiation, GP, and browser
  services; `TokenAuthority` now requires account types to be `Send + Sync`.
- Add single-quoted string equality (`=`, `!=`, `<>`) to `gamespy-proto::browser_filter`,
  keeping ordered operators and declared boolean preferences numeric
  (breaking: `Filter::parse_with_preferences` now accepts `impl Fn(&str) -> bool`
  instead of `fn(&str) -> bool`).
- Add SC v2 team-section decoding (`TeamReport` and `Report::teams`) to
  `gamespy-proto::competition::parse_report` and remove `Error::UnsupportedTeams`.
- Make listener and session cleanup follow Rust ownership. Dropping TCP listeners
  leaves accepted sessions alive; UDP servers and shared relays release resources
  through owner drop. Remove listener semaphores, QR2 throttling, relay queue caps
  and the GP pre-login keepalive count cap. NAT capacity is now explicit opt-in.
  Applications own task execution, admission, cancellation and shutdown deadlines.
- Replace service `spawn_*` callbacks and thread handles with caller-owned
  `availability::Server` / `natneg::Server` (`run`) and
  `browser::SessionSocket` / `gp::SessionSocket` (`accept`, then session `run`).
  Remove private service runtimes, listener threads, and TCP `ShutdownConfig`.
  See [execution and migration notes](docs/runtime-lifecycle.md).
- Require an explicitly loaded RSA authority to construct the AuthService
  runtime; replace arbitrary success XML callbacks with typed issuance and
  credential retention. No TOML loader or fallback key generation.
- Add namespace-aware certificate parsing, namespace ID and checked u32 wire
  fields, SDK transcript signing/verification and bound
  Competition credential verification (breaking: `authservice::AuthError` adds
  `TooLarge`, `MalformedXml`, `InvalidEnvelope`, `InvalidField`, and
  `MissingField`). See [migration notes](docs/auth-authority.md).
- Harden HTTP framing (including duplicate `Host`/`Content-Type`/`SOAPAction`
  rejection and RFC 9110 `Connection` token parsing), browser follow-up stream
  framing (`browser::parse_follow_up` now returns
  `Result<Option<(FollowUp, usize)>, FollowUpError>` and `gamespy-runtime`
  closes the connection on invalid/oversized frame lengths) and `advertised_port`
  emission, NatNeg abandoned-cookie preinit handling and multi-title report
  disambiguation, Competition zero-GUID rejection, SAKE write envelope/scalar
  validation, GP multi-title rejection propagation, XML scalar parsing,
  SAKE `ownerids` duplicate rejection (`QueryError::DuplicateItem`), credential
  debug redaction, GP login rejection/invalid-profile handling and session trace
  redaction, and narrow non-dev `tokio` feature sets.

## 0.1.3

- bug fix

## 0.1.2

- bug fix

## 0.1.1

- bug fix

## 0.1.0

- initial release
