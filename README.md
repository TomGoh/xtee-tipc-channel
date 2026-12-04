# XTEE TIPC Channel

An encrypted, ordered byte stream for the XTEE TIPC bridge. The caller
selects the named service and supplies a connected `Read + Write` stream.
The client supplies its server-key verification policy. The channel
handles the key exchange, TLS and fragmentation, so applications can
choose their own message format.

[Channel integration guide](https://github.com/TomGoh/xtee-tipc-channel/blob/main/docs/channel.md)

## Get started

Add the Git dependency to your Cargo manifest. Set `rev` to a tested commit
when building a release.

```toml
[dependencies]
xtee-tipc-channel = { git = "https://github.com/TomGoh/xtee-tipc-channel.git" }
```

### Client

The application opens the service and sets read and write deadlines before
calling `connect`. In this example the caller provides the expected server
public key from its trusted configuration. Both endpoints use the same
ALPN names.

```rust
use std::io::{self, Read, Write};
use xtee_tipc_channel::{ChannelConfig, FragmentMode, Secure, connect};

fn open_verified<S: Read + Write>(
    connected: S,
    expected_key: &[u8],
) -> io::Result<Secure<S>> {
    let config = ChannelConfig {
        mode: FragmentMode::Legacy,
        legacy_alpn: "example-relay/1",
        large_alpn: "example-relay/2",
    };
    connect(
        connected,
        |presented_key| {
            if presented_key == expected_key {
                Ok(())
            } else {
                Err(io::ErrorKind::PermissionDenied.into())
            }
        },
        config,
    )
}
```

### Server

Generate a server key context with `make_server_key` and reuse that context
across connections covered by the same trust policy. Pass each accepted
stream to `accept` in its owning worker.

```rust
use std::io::{self, Read, Write};
use xtee_tipc_channel::{ChannelConfig, FragmentMode, ServerKey, accept};

fn echo_one<S: Read + Write>(connected: S, key: &ServerKey) -> io::Result<()> {
    let config = ChannelConfig {
        mode: FragmentMode::Legacy,
        legacy_alpn: "example-relay/1",
        large_alpn: "example-relay/2",
    };
    let mut channel = accept(connected, key, config)?;
    let mut message = [0; 4];
    channel.read_exact(&mut message)?;
    channel.write_all(&message)
}
```

The channel provides `Read` and `Write` as well as vectored writes for
borrowed buffers. The application's framing and delivery rules determine
how a reply is read and how an interrupted operation is reconciled.

## Build and test

CI uses Rust 1.95.0 on Ubuntu 24.04. The native TLS dependency is compiled
with a C toolchain and CMake and uses libclang to generate bindings.
On Ubuntu 24.04, these development packages provide the CI toolchain.

```sh
sudo apt-get install build-essential cmake pkg-config clang-18 libclang-18-dev
export CLANG_PATH=/usr/bin/clang-18
export LIBCLANG_PATH=/usr/lib/llvm-18/lib
cargo test --locked
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo doc --locked --no-deps
cargo package --locked
```

Tests exercise both fragment profiles, cipher fallback, peer verification,
corrupted or truncated records, socket interruption, write failure and
concurrent connections over local streams.

[Apache-2.0 license](https://github.com/TomGoh/xtee-tipc-channel/blob/main/LICENSE)
