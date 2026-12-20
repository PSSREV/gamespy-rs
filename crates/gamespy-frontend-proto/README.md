# gamespy-frontend-proto

Generated Protobuf v1 contract for the private QUIC RPC boundary between `gamespy-server` and title frontends.

## Schema & Codegen

Pre-generated Prost types from `proto/frontend.proto` are checked into `src/generated/gamespy.frontend.v1.rs`, so building this crate (and `gamespy-server`) does not require `protoc` to be installed.

## Documentation & License

See the [frontend protocol specification](https://github.com/fakeshadow/gamespy-rs/blob/main/docs/frontend-protocol.md) in the [gamespy-rs repository](https://github.com/fakeshadow/gamespy-rs).

Licensed under the [MIT License](LICENSE). Independent project, not affiliated with or endorsed by GameSpy or any game publisher.
