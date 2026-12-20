# gamespy-proto

Pure-Rust GameSpy wire codecs for embedded game servers and service runtimes.

## Features

- **Default (no optional dependencies)**: Availability, QR2, Server Browsing (request parsing, filter evaluation, stream cipher, response framing), GP presence, NAT Negotiation (v3 and v4), SAKE file URL queries, and strict HTTP/1.1 framing.
- **`soap`**: Enables XML/SOAP and DIME codecs via `roxmltree` for AuthService (strict request parsing and certificate transcripts), SAKE storage reads/writes, and Competition SOAP/DIME reports.

## Documentation & License

See the [gamespy-rs repository](https://github.com/fakeshadow/gamespy-rs) for protocol guides and migration notes.

Licensed under the [MIT License](LICENSE). Independent project, not affiliated with or endorsed by GameSpy or any game publisher.
