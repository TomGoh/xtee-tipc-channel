# xtee-tipc-channel

An encrypted byte channel for the XTEE named TIPC bridge. The caller opens
the named service and supplies a connected `Read + Write` stream with
finite I/O deadlines. The client supplies a peer-key verification
callback. A service name or a successful TLS negotiation alone does not
establish the service identity.

`ChannelConfig` supplies the ALPN names for the legacy and large
fragment profiles. Only advertise large fragments on an endpoint that
supports the corresponding bridge receive slots. The legacy profile
remains available when only one peer can use large fragments.

The channel uses `xtee-psk` and TLS 1.2, preferring ChaCha20-Poly1305
with an SM4-GCM fallback. `Secure` implements `Read` and `Write` and
supports a vectored header/body write without assembling the message
into a contiguous heap buffer. Treat an I/O failure as a broken
channel and use the application protocol to resolve delivery state.
