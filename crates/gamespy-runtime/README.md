# gamespy-runtime

Embeddable, caller-driven async GameSpy service runtime built on `gamespy-proto` and Tokio.

## Services

- **Default**: Availability/QR2 (`availability::Server`, `qr2`), NAT Negotiation v3/v4 (`natneg::Server`), Server Browsing (`browser::SessionSocket`, `browser::Relay`), GP presence (`gp::SessionSocket`), SAKE file downloads (`sake_file`), session token/ticket authority (`session::TokenAuthority`), scoped lifecycle revocation (`lifecycle`), and strict HTTP framing (`http`).
- **`soap`**: Adds AuthService (`auth::Runtime`, `auth::authority` with explicit RSA-1024 signing/verification), Competition (`competition`), and SAKE storage (`sake`).

The runtime never spawns background tasks or owns executors; callers drive listeners, accepted sessions, admission limits, and shutdown deadlines.

## Documentation & License

See the [gamespy-rs repository](https://github.com/fakeshadow/gamespy-rs) for the [runtime lifecycle guide](https://github.com/fakeshadow/gamespy-rs/blob/main/docs/runtime-lifecycle.md), [AuthService authority guide](https://github.com/fakeshadow/gamespy-rs/blob/main/docs/auth-authority.md), and [SAKE/Competition notes](https://github.com/fakeshadow/gamespy-rs/blob/main/docs/sake-competition.md).

Licensed under the [MIT License](LICENSE). Independent project, not affiliated with or endorsed by GameSpy or any game publisher.
