// SPDX-License-Identifier: Apache-2.0

//! Encrypted channels over XTEE's named TIPC bridge.
//! The caller selects the service, supplies a connected byte stream with
//! finite I/O deadlines and verifies the peer key on the client.

use std::cell::Cell;
use std::io::{self, IoSlice, Read, Write};
use std::rc::Rc;
use std::sync::Arc;

use mbedtls::rng::{CtrDrbg, OsEntropy};
use mbedtls::ssl::config::{Endpoint, NullTerminatedStrList, Preset, Transport};
use mbedtls::ssl::io::Stream;
use mbedtls::ssl::{CipherSuite, Config, Context, Version};
use xtee_psk::{MAX_SIG_LEN, PskError, PskResult, PskTransport, SM2_POINT_LEN};
use zeroize::Zeroizing;

const VSOCK_HEADER: usize = 44;
const TLS_RECORD_PLAINTEXT_MAX: usize = 16 * 1024;
// RFC 7905 suite implemented by the published Mbed TLS backend.
const TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256: i32 = 0xccac;
const RESPONSE_PREFIX: usize = SM2_POINT_LEN + 4;
const RESPONSE_MIN: usize = RESPONSE_PREFIX + SM2_POINT_LEN + 1;
const RESPONSE_MAX: usize = RESPONSE_PREFIX + SM2_POINT_LEN + MAX_SIG_LEN;

pub type ServerKey = xtee_psk::ServerPskContext;

/// Transport capacity advertised by ALPN. The server may offer `Large` only
/// after publishing a port with the corresponding receive slots.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FragmentMode {
    Legacy,
    Large,
}

impl FragmentMode {
    pub const fn slot_size(self) -> usize {
        match self {
            Self::Legacy => 8 * 1024,
            Self::Large => 64 * 1024,
        }
    }

    /// Stay within one virtio-vsock receive buffer, including its packet header.
    pub const fn chunk_max(self) -> usize {
        self.slot_size() - VSOCK_HEADER
    }
}

/// Application protocol names for the XTEE bridge's two fragment profiles.
/// Both peers configure the same names. A legacy-only peer offers only
/// `legacy_alpn` and uses the legacy fragment size.
#[derive(Clone, Copy, Debug)]
pub struct ChannelConfig<'a> {
    pub mode: FragmentMode,
    pub legacy_alpn: &'a str,
    pub large_alpn: &'a str,
}

impl ChannelConfig<'_> {
    fn validate(self) -> io::Result<()> {
        let valid = |name: &str| (1..=255).contains(&name.len()) && !name.as_bytes().contains(&0);
        if !valid(self.legacy_alpn)
            || !valid(self.large_alpn)
            || self.legacy_alpn == self.large_alpn
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid channel ALPN names",
            ));
        }
        Ok(())
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[derive(Clone, Copy)]
enum PskMessage {
    ClientPoint,
    ServerResponse,
}

impl PskMessage {
    fn valid_size(self, size: usize) -> bool {
        match self {
            Self::ClientPoint => size == SM2_POINT_LEN,
            Self::ServerResponse => (RESPONSE_MIN..=RESPONSE_MAX).contains(&size),
        }
    }

    fn validate(self, bytes: &[u8]) -> io::Result<()> {
        if !self.valid_size(bytes.len()) {
            return Err(invalid("invalid TIPC PSK message length"));
        }
        if let Self::ServerResponse = self {
            let length =
                u32::from_be_bytes(bytes[SM2_POINT_LEN..RESPONSE_PREFIX].try_into().unwrap());
            if !(1..=MAX_SIG_LEN as u32).contains(&length)
                || bytes.len() != RESPONSE_PREFIX + SM2_POINT_LEN + length as usize
            {
                return Err(invalid("invalid TIPC PSK signature boundary"));
            }
        }
        Ok(())
    }
}

struct FramedPsk<'a, S> {
    stream: &'a mut S,
    send_kind: PskMessage,
    recv_kind: PskMessage,
    failed: Option<io::Error>,
}

impl<S: Read + Write> FramedPsk<'_, S> {
    fn send(&mut self, data: &[u8]) -> io::Result<()> {
        self.send_kind.validate(data)?;
        self.stream.write_all(&(data.len() as u32).to_be_bytes())?;
        self.stream.write_all(data)
    }

    fn recv(&mut self) -> io::Result<Vec<u8>> {
        let mut size = [0; 4];
        self.stream.read_exact(&mut size)?;
        let size = u32::from_be_bytes(size) as usize;
        if !self.recv_kind.valid_size(size) {
            return Err(invalid("invalid TIPC PSK message length"));
        }
        let mut data = vec![0; size];
        self.stream.read_exact(&mut data)?;
        self.recv_kind.validate(&data)?;
        Ok(data)
    }

    fn map_io<T>(&mut self, result: io::Result<T>) -> PskResult<T> {
        result.map_err(|error| {
            self.failed = Some(error);
            PskError::InvalidInput
        })
    }

    fn negotiation_error(&mut self) -> io::Error {
        self.failed
            .take()
            .unwrap_or_else(|| invalid("TIPC PSK negotiation failed"))
    }
}

impl<S: Read + Write> PskTransport for FramedPsk<'_, S> {
    fn psk_send(&mut self, data: Vec<u8>) -> PskResult<()> {
        let result = self.send(&data);
        self.map_io(result)
    }

    fn psk_recv(&mut self) -> PskResult<Vec<u8>> {
        let result = self.recv();
        self.map_io(result)
    }
}

pub fn make_server_key() -> io::Result<ServerKey> {
    let mut rng = xtee_psk::new_crypto_rng().map_err(|_| io::Error::other("TIPC PSK entropy"))?;
    ServerKey::generate(&mut rng).map_err(|_| io::Error::other("TIPC PSK server key"))
}

pub fn connect<S: Read + Write>(
    mut io: S,
    verify_key: impl FnOnce(&[u8]) -> io::Result<()>,
    config: ChannelConfig<'_>,
) -> io::Result<Secure<S>> {
    config.validate()?;
    let mut rng = xtee_psk::new_crypto_rng().map_err(|_| io::Error::other("TIPC PSK entropy"))?;
    let mut exchange = FramedPsk {
        stream: &mut io,
        send_kind: PskMessage::ClientPoint,
        recv_kind: PskMessage::ServerResponse,
        failed: None,
    };
    let (psk, peer_key, identity) = xtee_psk::client_ecdh_negotiate(&mut exchange, &mut rng)
        .map_err(|_| exchange.negotiation_error())?;
    verify_key(&peer_key)?;
    establish(
        io,
        Endpoint::Client,
        &*psk,
        identity,
        config,
        preferred_ciphersuites(),
    )
}

pub fn accept<S: Read + Write>(
    mut io: S,
    key: &ServerKey,
    config: ChannelConfig<'_>,
) -> io::Result<Secure<S>> {
    config.validate()?;
    let mut rng = xtee_psk::new_crypto_rng().map_err(|_| io::Error::other("TIPC PSK entropy"))?;
    let mut exchange = FramedPsk {
        stream: &mut io,
        send_kind: PskMessage::ServerResponse,
        recv_kind: PskMessage::ClientPoint,
        failed: None,
    };
    let (psk, identity) = key
        .negotiate(&mut exchange, &mut rng)
        .map_err(|_| exchange.negotiation_error())?;
    establish(
        io,
        Endpoint::Server,
        &*psk,
        identity,
        config,
        preferred_ciphersuites(),
    )
}

fn retry_interrupted<T>(mut operation: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    loop {
        match operation() {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

// Recover IO classifications that the library's std::io BIO maps to generic
// send/receive errors. This also survives failed handshakes that drop the BIO.
struct Bio<S> {
    stream: S,
    error: Rc<Cell<Option<io::ErrorKind>>>,
    mode: FragmentMode,
    pending: Vec<u8>,
    grouping: bool,
    carry_partial: bool,
    retired: bool,
}

impl<S: Read + Write> Read for Bio<S> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.flush_pending()
            .and_then(|()| retry_interrupted(|| self.stream.read(buffer)))
            .inspect_err(|e| self.error.set(Some(e.kind())))
    }
}

impl<S: Write> Bio<S> {
    fn begin_send(&mut self, length: usize) -> io::Result<()> {
        self.check_active()?;
        // Only multi-record sends need a staging buffer. The ciphertext of
        // one TLS record can be written directly in pieces up to the cap.
        if length > TLS_RECORD_PLAINTEXT_MAX {
            self.pending
                .try_reserve_exact(self.mode.chunk_max())
                .map_err(|_| io::Error::new(io::ErrorKind::OutOfMemory, "TIPC send allocation"))?;
            self.grouping = true;
        }
        Ok(())
    }

    fn end_send(&mut self) -> io::Result<()> {
        self.grouping = false;
        self.flush()
    }

    fn retire(&mut self) {
        self.retired = true;
        self.pending.clear();
    }

    fn check_active(&self) -> io::Result<()> {
        if self.retired {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        Ok(())
    }

    fn flush_pending(&mut self) -> io::Result<()> {
        self.check_active()?;
        let result = self.stream.write_all(&self.pending);
        // A short stream write may already have delivered a prefix on error.
        // Never retain that group for another operation or TLS close.
        self.pending.clear();
        result
    }

    fn flush_group_prefix(&mut self) -> io::Result<()> {
        let sent = retry_interrupted(|| self.stream.write(&self.pending))?;
        if sent == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        // Let the next TLS record fill the space freed by a partial write.
        // At a frame boundary end_send still flushes every pending byte.
        drop(self.pending.drain(..sent));
        Ok(())
    }

    fn write_ciphertext(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.check_active()?;
        if buffer.is_empty() {
            return Ok(0);
        }
        let cap = self.mode.chunk_max();
        if self.grouping {
            if self.pending.len() == cap {
                if self.carry_partial {
                    self.flush_group_prefix()?;
                } else {
                    self.flush_pending()?;
                }
            }
            if !self.pending.is_empty() || buffer.len() < cap {
                let count = buffer.len().min(cap - self.pending.len());
                self.pending.extend_from_slice(&buffer[..count]);
                return Ok(count);
            }
        }
        let part = &buffer[..buffer.len().min(cap)];
        match retry_interrupted(|| self.stream.write(part))? {
            0 => Err(io::ErrorKind::WriteZero.into()),
            count => Ok(count),
        }
    }
}

impl<S: Write> Write for Bio<S> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.write_ciphertext(buffer)
            .inspect_err(|e| self.error.set(Some(e.kind())))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_pending()?;
        retry_interrupted(|| self.stream.flush())
    }
}

fn preferred_ciphersuites() -> Arc<Vec<i32>> {
    Arc::new(vec![
        TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256,
        CipherSuite::EcdhePskWithSm4128GcmSm3.into(),
        0,
    ])
}

fn establish<S: Read + Write>(
    io: S,
    endpoint: Endpoint,
    psk: &[u8],
    identity: &str,
    channel: ChannelConfig<'_>,
    cipher_suites: Arc<Vec<i32>>,
) -> io::Result<Secure<S>> {
    let cfg_error = |_| io::Error::other("TIPC TLS configuration failed");
    let client = matches!(endpoint, Endpoint::Client);
    let mut config = Config::new(endpoint, Transport::Stream, Preset::Default);
    config.set_min_version(Version::Tls1_2).map_err(cfg_error)?;
    config.set_max_version(Version::Tls1_2).map_err(cfg_error)?;
    config.set_ciphersuites(cipher_suites);
    config.set_rng(Arc::new(
        CtrDrbg::new(Arc::new(OsEntropy::new()), None).map_err(cfg_error)?,
    ));
    config.set_psk(psk, identity).map_err(cfg_error)?;
    let names = [channel.large_alpn, channel.legacy_alpn];
    let offered = match channel.mode {
        FragmentMode::Legacy => &names[1..],
        FragmentMode::Large => &names[..],
    };
    config
        .set_alpn_protocols(Arc::new(
            NullTerminatedStrList::new(offered).map_err(cfg_error)?,
        ))
        .map_err(cfg_error)?;

    let error = Rc::new(Cell::new(None));
    let bio = Bio {
        stream: io,
        error: Rc::clone(&error),
        mode: FragmentMode::Legacy,
        grouping: false,
        carry_partial: false,
        pending: Vec::new(),
        retired: false,
    };
    let mut tls = Context::new(Arc::new(config));
    tls.establish::<Stream>(bio, None).map_err(|_| {
        io::Error::new(
            error.take().unwrap_or(io::ErrorKind::InvalidData),
            "TIPC TLS handshake failed",
        )
    })?;
    let mode = match tls.get_alpn_protocol().map_err(cfg_error)? {
        Some(name) if name == channel.legacy_alpn => FragmentMode::Legacy,
        Some(name) if name == channel.large_alpn && channel.mode == FragmentMode::Large => {
            FragmentMode::Large
        }
        _ => return Err(invalid("TIPC TLS application protocol mismatch")),
    };
    let bio = tls.io_mut().expect("established TIPC BIO");
    bio.mode = mode;
    bio.carry_partial = client && mode == FragmentMode::Large;
    Ok(Secure { tls, error })
}

/// An established, ordered secure byte stream. A transport I/O error retires
/// the stream. Callers should open a new channel and resolve delivery state
/// at the application protocol layer.
pub struct Secure<S: Read + Write> {
    tls: Context<Bio<S>>,
    error: Rc<Cell<Option<io::ErrorKind>>>,
}

impl<S: Read + Write> Secure<S> {
    pub fn fragment_mode(&self) -> FragmentMode {
        self.tls.io().expect("established TIPC BIO").mode
    }

    /// Access transport controls such as timeouts. Use the channel's
    /// `Read` and `Write` implementations for application data.
    pub fn io_mut(&mut self) -> &mut S {
        &mut self.bio_mut().stream
    }

    fn bio_mut(&mut self) -> &mut Bio<S> {
        self.tls.io_mut().expect("established TIPC BIO")
    }

    fn receive<T>(
        &mut self,
        read: impl FnOnce(&mut Context<Bio<S>>) -> io::Result<T>,
    ) -> io::Result<T> {
        self.bio_mut().check_active()?;
        self.error.set(None);
        read(&mut self.tls).map_err(|e| {
            self.bio_mut().retire();
            io::Error::new(
                self.error.take().unwrap_or(e.kind()),
                "TIPC TLS receive failed",
            )
        })
    }

    fn send_records(
        &mut self,
        length: usize,
        write: impl FnOnce(&mut Context<Bio<S>>) -> io::Result<()>,
    ) -> io::Result<()> {
        self.error.set(None);
        self.bio_mut().begin_send(length)?;
        let result = write(&mut self.tls).map_err(|e| {
            io::Error::new(
                self.error.take().unwrap_or(e.kind()),
                "TIPC TLS send failed",
            )
        });
        let result = result.and_then(|()| self.bio_mut().end_send());
        if result.is_err() {
            self.bio_mut().retire();
        }
        result
    }
}

impl<S: Read + Write> Read for Secure<S> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        self.receive(|tls| tls.read(bytes))
    }

    fn read_exact(&mut self, bytes: &mut [u8]) -> io::Result<()> {
        self.receive(|tls| tls.read_exact(bytes))
    }
}

impl<S: Read + Write> Write for Secure<S> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if !bytes.is_empty() {
            self.send_records(bytes.len(), |tls| tls.write_all(bytes))?;
        }
        Ok(bytes.len())
    }

    fn write_vectored(&mut self, buffers: &[IoSlice<'_>]) -> io::Result<usize> {
        let mut buffers = buffers.iter().filter(|buffer| !buffer.is_empty());
        let Some(first) = buffers.next() else {
            return Ok(0);
        };
        let Some(second) = buffers.next() else {
            return self.write(first);
        };
        if first.len() >= TLS_RECORD_PLAINTEXT_MAX {
            return self.write(first);
        }

        // Coalesce a short prefix and borrowed body into the first TLS record.
        // Send the remainder directly, without allocating a contiguous frame.
        let length = first.len().checked_add(second.len()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "channel write length overflow")
        })?;
        let copied = (TLS_RECORD_PLAINTEXT_MAX - first.len()).min(second.len());
        let first_len = first.len() + copied;
        let mut record = Zeroizing::new([0; TLS_RECORD_PLAINTEXT_MAX]);
        record[..first.len()].copy_from_slice(first);
        record[first.len()..first_len].copy_from_slice(&second[..copied]);
        self.send_records(length, |tls| {
            tls.write_all(&record[..first_len])?;
            tls.write_all(&second[copied..])
        })?;
        Ok(length)
    }

    fn flush(&mut self) -> io::Result<()> {
        let result = self.bio_mut().flush();
        if result.is_err() {
            self.bio_mut().retire();
        }
        result
    }
}

#[cfg(test)]
mod short_write_tests;

#[cfg(all(test, unix))]
mod channel_tests;

#[cfg(test)]
fn test_config(mode: FragmentMode) -> ChannelConfig<'static> {
    ChannelConfig {
        mode,
        legacy_alpn: "xtee-test/1",
        large_alpn: "xtee-test/2",
    }
}

#[cfg(test)]
#[test]
fn psk_response_requires_exact_signature_extent() {
    let mut response = vec![0; RESPONSE_PREFIX + SM2_POINT_LEN + 8];
    response[SM2_POINT_LEN..RESPONSE_PREFIX].copy_from_slice(&8u32.to_be_bytes());
    assert!(PskMessage::ServerResponse.validate(&response).is_ok());
    assert!(
        PskMessage::ServerResponse
            .validate(&response[..response.len() - 1])
            .is_err()
    );
    response.push(0);
    assert!(PskMessage::ServerResponse.validate(&response).is_err());
    response[SM2_POINT_LEN..RESPONSE_PREFIX]
        .copy_from_slice(&((MAX_SIG_LEN + 1) as u32).to_be_bytes());
    assert!(PskMessage::ServerResponse.validate(&response).is_err());
}
