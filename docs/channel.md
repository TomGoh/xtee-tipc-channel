# Channel integration guide

## Responsibilities

| Layer | Responsibility |
|---|---|
| Host or trusted-side adapter | Open or accept the named TIPC service, configure the bridge, and expose a reliable ordered stream. |
| Deployment | Provision and rotate trusted server keys, control service access, and set admission and resource limits. |
| Channel | Establish the encrypted stream, negotiate fragmentation, and deliver ordered bytes. |
| Application | Supply message encoding, request association, delivery receipts, retry rules and cancellation policy. |

The host adapter completes service selection before starting the key
exchange. The trusted adapter accepts the resulting connection and passes
it to the server side of the channel. Both adapters supply a stream with
finite I/O deadlines. Use `Secure::io_mut` to update controls such as
deadlines on the underlying transport.

## Handshake and trust

1. Each peer supplies `ChannelConfig`. The two ALPN names are distinct,
   contain 1–255 bytes each and exclude NUL. Both peers use the same names
   for the same fragment profiles.
2. `connect` and `accept` exchange length-prefixed `xtee-psk` messages.
   Each prefix is a four-byte unsigned big-endian length. The exchange
   validates the message and signature extents before proceeding to TLS.
3. On the client, `connect` passes the server public key from the key
   exchange to `verify_key`. The callback decides whether the key is
   trusted for the selected service. A rejection ends the connection
   before application bytes can be exchanged. Treat ALPN as a protocol
   selector and use the callback for server identity.
4. The peers establish TLS 1.2 with the per-connection PSK. The channel
   prefers `ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256` and supports
   `ECDHE_PSK_WITH_SM4_128_GCM_SM3` for compatible deployments.
5. Read the negotiated fragment profile with `Secure::fragment_mode`.
   Begin application-level negotiation after TLS succeeds.

The server key context is generated in memory. Reusing the context keeps
that identity across connections. Creating a new context generates a new
key. The deployment owns key enrollment and rotation, and any client
authorization beyond its control of service access.

## Fragment profiles

The underlying bridge uses fixed receive slots. The channel subtracts the
44-byte virtio-vsock header budget before writing ciphertext chunks.

| Profile | Receive slot | Maximum ciphertext chunk | ALPN offer |
|---|---:|---:|---|
| `Legacy` | 8,192 bytes | 8,148 bytes | Legacy name |
| `Large` | 65,536 bytes | 65,492 bytes | Large name, then legacy name |

Choose `Large` when the adapter has configured the matching receive
capacity. A large-capable peer can negotiate the legacy profile with an
older peer. The initial exchange uses the legacy fragment budget until a
profile is selected. TLS records, bridge chunks and application messages
have independent boundaries.

## Data transfer and recovery

- Build and drive each `Secure` within its owning worker. Parallel
  operations can use separate channels under the application's own
  admission policy.
- Use `read_exact` for a known-length field and `write_all` for a complete
  buffer. Use the result of `write_vectored` to advance scatter/gather
  buffers. A short prefix and a borrowed body can share the first TLS
  record, with longer portions sent directly from the caller's buffers.
- An empty read returns immediately. Transient `Interrupted` errors from
  the underlying stream are retried at the I/O boundary.
- A failed transport exchange retires the channel. Open a fresh connection
  and classify delivery using application acknowledgements. A failed write
  can follow transmission of a prefix, so the application owns any replay
  decision.
- Apply finite deadlines to service selection, handshake, request processing
  and idle reads. If a stream is buffered, arrange for its writes to become
  visible to the peer promptly, including during PSK negotiation.

Local socket tests check cipher agreement and fallback, invalid ALPN
configuration and peer rejection, record corruption, exact writes,
interruption and reconnect behavior. Validation on a particular bridge
and host image can use the same channel API with the corresponding
stream adapter.
