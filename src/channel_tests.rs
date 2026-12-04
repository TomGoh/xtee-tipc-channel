use super::*;
use std::os::unix::net::UnixStream;
use std::time::Duration;

fn pair() -> (UnixStream, UnixStream) {
    let (client, server) = UnixStream::pair().unwrap();
    for stream in [&client, &server] {
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
    }
    (client, server)
}

struct TestWire {
    stream: UnixStream,
    corrupt_next_record: bool,
    capture: Option<(Vec<u8>, Vec<usize>)>,
    writes_before_failure: Option<usize>,
    next_read_error: Option<io::ErrorKind>,
    next_write_error: Option<io::ErrorKind>,
}

impl TestWire {
    fn new(stream: UnixStream) -> Self {
        Self {
            stream,
            corrupt_next_record: false,
            capture: None,
            writes_before_failure: None,
            next_read_error: None,
            next_write_error: None,
        }
    }
}

impl Read for TestWire {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if let Some(error) = self.next_read_error.take() {
            return Err(error.into());
        }
        self.stream.read(bytes)
    }
}

impl Write for TestWire {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if let Some(error) = self.next_write_error.take() {
            return Err(error.into());
        }
        if self.writes_before_failure == Some(0) {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        let written = if !bytes.is_empty() && std::mem::take(&mut self.corrupt_next_record) {
            let mut damaged = bytes.to_vec();
            *damaged.last_mut().unwrap() ^= 1;
            self.stream.write_all(&damaged)?;
            damaged.len()
        } else if self.capture.is_some() {
            self.stream.write_all(bytes)?;
            bytes.len()
        } else {
            self.stream.write(bytes)?
        };
        if written > 0 {
            if let Some(remaining) = &mut self.writes_before_failure {
                *remaining -= 1;
            }
            if let Some((ciphertext, writes)) = &mut self.capture {
                ciphertext.extend_from_slice(&bytes[..written]);
                writes.push(written);
            }
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

#[test]
fn default_endpoints_prefer_chacha_and_reject_corrupt_tls_records() {
    let expected = TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256 as u16;
    for corrupt_from_client in [true, false] {
        let (client, server) = pair();
        let key = make_server_key().unwrap();
        std::thread::scope(|scope| {
            let peer = scope.spawn(|| {
                let link = accept(
                    TestWire::new(server),
                    &key,
                    test_config(FragmentMode::Large),
                )
                .unwrap();
                check_integrity(link, expected, !corrupt_from_client);
            });
            let link = connect(
                TestWire::new(client),
                |_| Ok(()),
                test_config(FragmentMode::Large),
            )
            .unwrap();
            check_integrity(link, expected, corrupt_from_client);
            peer.join().unwrap();
        });
    }
}

fn check_integrity(mut link: Secure<TestWire>, expected: u16, corrupt: bool) {
    assert_eq!(link.fragment_mode(), FragmentMode::Large);
    assert_eq!(link.tls.ciphersuite().unwrap(), expected);
    if corrupt {
        link.write_all(b"valid").unwrap();
        link.io_mut().corrupt_next_record = true;
        link.write_all(b"wrong").unwrap();
        assert!(!link.io_mut().corrupt_next_record);
    } else {
        let mut received = [0; 5];
        link.read_exact(&mut received).unwrap();
        assert_eq!(&received, b"valid");
        received.fill(b'x');
        assert!(link.read_exact(&mut received).is_err());
        assert_eq!(&received, b"xxxxx");
        assert!(link.bio_mut().retired);
        assert!(link.read_exact(&mut received).is_err());
    }
}

const TEST_PSK: [u8; 32] = [0x42; 32];
const TEST_IDENTITY: &str = "tipc-ciphersuite-test";

#[test]
fn either_legacy_endpoint_can_negotiate_sm4() {
    let sm4: i32 = CipherSuite::EcdhePskWithSm4128GcmSm3.into();
    let legacy = Arc::new(vec![sm4, 0]);
    for (client_config, server_config) in [
        (preferred_ciphersuites(), Arc::clone(&legacy)),
        (legacy, preferred_ciphersuites()),
    ] {
        let (client, server) = pair();
        std::thread::scope(|scope| {
            let peer = scope.spawn(|| {
                let mut link = establish(
                    server,
                    Endpoint::Server,
                    &TEST_PSK,
                    TEST_IDENTITY,
                    test_config(FragmentMode::Legacy),
                    server_config,
                )
                .unwrap();
                assert_eq!(link.tls.ciphersuite().unwrap(), sm4 as u16);
                link.write_all(b"ready").unwrap();
            });
            let mut link = establish(
                client,
                Endpoint::Client,
                &TEST_PSK,
                TEST_IDENTITY,
                test_config(FragmentMode::Large),
                client_config,
            )
            .unwrap();
            assert_eq!(link.fragment_mode(), FragmentMode::Legacy);
            assert_eq!(link.tls.ciphersuite().unwrap(), sm4 as u16);
            let mut ready = [0; 5];
            link.read_exact(&mut ready).unwrap();
            assert_eq!(&ready, b"ready");
            peer.join().unwrap();
        });
    }
}

#[test]
fn no_common_suite_fails_before_admission() {
    let (client, server) = pair();
    std::thread::scope(|scope| {
        let peer = scope.spawn(|| {
            let sm4 = Arc::new(vec![CipherSuite::EcdhePskWithSm4128GcmSm3.into(), 0]);
            let result = establish(
                server,
                Endpoint::Server,
                &TEST_PSK,
                TEST_IDENTITY,
                test_config(FragmentMode::Large),
                sm4,
            );
            assert_eq!(
                result.err().unwrap().to_string(),
                "TIPC TLS handshake failed"
            );
        });
        let chacha = Arc::new(vec![TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256, 0]);
        let result = establish(
            client,
            Endpoint::Client,
            &TEST_PSK,
            TEST_IDENTITY,
            test_config(FragmentMode::Large),
            chacha,
        );
        assert_eq!(
            result.err().unwrap().to_string(),
            "TIPC TLS handshake failed"
        );
        peer.join().unwrap();
    });
}

fn record_sizes(mut ciphertext: &[u8]) -> Vec<usize> {
    let mut sizes = Vec::new();
    while !ciphertext.is_empty() {
        assert!(ciphertext.len() >= 5);
        let len = usize::from(u16::from_be_bytes([ciphertext[3], ciphertext[4]])) + 5;
        assert!(len <= ciphertext.len());
        sizes.push(len);
        ciphertext = &ciphertext[len..];
    }
    sizes
}

#[test]
fn vectored_writes_keep_record_and_bridge_chunk_boundaries() {
    let payload = vec![0xa7; 240 * 1024];
    let prefix = [0x12; 177];
    let expected = [prefix.as_slice(), payload.as_slice()].concat();
    let suites = [
        TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256,
        CipherSuite::EcdhePskWithSm4128GcmSm3.into(),
    ];
    for mode in [FragmentMode::Legacy, FragmentMode::Large] {
        for suite in suites {
            for send_from_client in [true, false] {
                let capture = |vectored: bool| {
                    let (client, server) = pair();
                    let (sender, receiver, sending_side, receiving_side) = if send_from_client {
                        (client, server, Endpoint::Client, Endpoint::Server)
                    } else {
                        (server, client, Endpoint::Server, Endpoint::Client)
                    };
                    let config = test_config(mode);
                    let suites = Arc::new(vec![suite, 0]);
                    std::thread::scope(|scope| {
                        let receive_suites = Arc::clone(&suites);
                        let expected = &expected;
                        let peer = scope.spawn(move || {
                            let mut link = establish(
                                receiver,
                                receiving_side,
                                &TEST_PSK,
                                TEST_IDENTITY,
                                config,
                                receive_suites,
                            )
                            .unwrap();
                            let mut bytes = vec![0; expected.len()];
                            link.read_exact(&mut bytes).unwrap();
                            assert_eq!(bytes, *expected);
                        });
                        let mut link = establish(
                            TestWire::new(sender),
                            sending_side,
                            &TEST_PSK,
                            TEST_IDENTITY,
                            config,
                            suites,
                        )
                        .unwrap();
                        link.io_mut().capture = Some((Vec::new(), Vec::new()));
                        if vectored {
                            let parts = [IoSlice::new(&prefix), IoSlice::new(&payload)];
                            assert_eq!(link.write_vectored(&parts).unwrap(), expected.len());
                        } else {
                            link.write_all(expected).unwrap();
                        }
                        let (ciphertext, writes) = link.io_mut().capture.take().unwrap();
                        peer.join().unwrap();
                        (record_sizes(&ciphertext), writes)
                    })
                };
                assert_eq!(capture(false), capture(true));
            }
        }
    }
}

#[test]
fn partial_vectored_failure_retires_link_and_fresh_connection_recovers() {
    let key = make_server_key().unwrap();
    let config = test_config(FragmentMode::Large);
    let (client, server) = pair();
    std::thread::scope(|scope| {
        let peer = scope.spawn(|| {
            let mut link = accept(server, &key, config).unwrap();
            let mut frame = vec![0; 128 * 1024 + 5];
            assert!(link.read_exact(&mut frame).is_err());
        });
        let mut link = connect(TestWire::new(client), |_| Ok(()), config).unwrap();
        link.io_mut().writes_before_failure = Some(1);
        let payload = vec![0xde; 128 * 1024];
        let parts = [IoSlice::new(b"begin"), IoSlice::new(&payload)];
        assert_eq!(
            link.write_vectored(&parts).unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert_eq!(
            link.write_vectored(&parts).unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        drop(link);
        peer.join().unwrap();
    });
    let (client, server) = pair();
    std::thread::scope(|scope| {
        let peer = scope.spawn(|| {
            accept(server, &key, config)
                .unwrap()
                .write_all(b"ok")
                .unwrap()
        });
        let mut link = connect(client, |_| Ok(()), config).unwrap();
        let mut response = [0; 2];
        link.read_exact(&mut response).unwrap();
        assert_eq!(&response, b"ok");
        peer.join().unwrap();
    });
}

#[test]
fn verifier_rejection_closes_handshake_before_application_data() {
    let key = make_server_key().unwrap();
    let config = test_config(FragmentMode::Legacy);
    let (client, server) = pair();
    std::thread::scope(|scope| {
        let peer = scope.spawn(|| assert!(accept(server, &key, config).is_err()));
        let result = connect(
            client,
            |key| {
                assert_eq!(key.len(), SM2_POINT_LEN);
                Err(io::ErrorKind::PermissionDenied.into())
            },
            config,
        );
        assert_eq!(
            result.err().unwrap().kind(),
            io::ErrorKind::PermissionDenied
        );
        peer.join().unwrap();
    });
}

#[test]
fn unrelated_alpn_names_cannot_open_a_channel() {
    let key = make_server_key().unwrap();
    let (client, server) = pair();
    let config = test_config(FragmentMode::Large);
    let unrelated = ChannelConfig {
        legacy_alpn: "other/1",
        large_alpn: "other/2",
        ..config
    };
    std::thread::scope(|scope| {
        let peer = scope.spawn(|| assert!(accept(server, &key, unrelated).is_err()));
        assert!(connect(client, |_| Ok(()), config).is_err());
        peer.join().unwrap();
    });
}

#[test]
fn rejects_invalid_alpn_configuration_locally() {
    let config = test_config(FragmentMode::Legacy);
    let too_long = "a".repeat(256);
    for name in ["", "test\0/1", config.large_alpn, &too_long] {
        let invalid = ChannelConfig {
            legacy_alpn: name,
            ..config
        };
        let socket = std::io::Cursor::new(Vec::<u8>::new());
        let error = connect(socket, |_| panic!("invalid configuration"), invalid)
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
}

#[test]
fn eight_independent_channels_exchange_ordered_bytes() {
    let config = test_config(FragmentMode::Large);
    let key = make_server_key().unwrap();
    let gate = std::sync::Barrier::new(8);
    std::thread::scope(|scope| {
        let mut peers = Vec::new();
        for lane in 0u8..8 {
            let (client, server) = pair();
            let gate = &gate;
            let key = &key;
            peers.push(scope.spawn(move || {
                gate.wait();
                let mut channel = connect(client, |_| Ok(()), config).unwrap();
                let message = vec![lane; 256 * 1024];
                channel.write_all(&message).unwrap();
                let mut reply = [0; 1];
                channel.read_exact(&mut reply).unwrap();
                assert_eq!(reply, [lane]);
            }));
            peers.push(scope.spawn(move || {
                let mut channel = accept(server, key, config).unwrap();
                let mut bytes = vec![0; 256 * 1024];
                channel.read_exact(&mut bytes).unwrap();
                assert!(bytes.iter().all(|byte| *byte == lane));
                channel.write_all(&[lane]).unwrap();
            }));
        }
        for peer in peers {
            peer.join().unwrap();
        }
    });
}

#[test]
fn empty_reads_leave_the_underlying_stream_untouched() {
    let key = make_server_key().unwrap();
    let (client, server) = pair();
    let config = test_config(FragmentMode::Legacy);
    std::thread::scope(|scope| {
        let peer = scope.spawn(|| {
            let mut link = accept(server, &key, config).unwrap();
            let mut byte = [0];
            link.read_exact(&mut byte).unwrap();
            assert_eq!(&byte, b"x");
        });
        let mut link = connect(TestWire::new(client), |_| Ok(()), config).unwrap();
        link.io_mut().next_read_error = Some(io::ErrorKind::TimedOut);
        assert_eq!(link.read(&mut []).unwrap(), 0);
        assert_eq!(
            link.io_mut().next_read_error.take(),
            Some(io::ErrorKind::TimedOut)
        );
        link.write_all(b"x").unwrap();
        peer.join().unwrap();
    });
}

#[test]
fn interrupted_reads_and_writes_do_not_rupture_the_stream() {
    let key = make_server_key().unwrap();
    let (client, server) = pair();
    let config = test_config(FragmentMode::Large);
    std::thread::scope(|scope| {
        let peer = scope.spawn(|| {
            let mut link = accept(TestWire::new(server), &key, config).unwrap();
            link.io_mut().next_read_error = Some(io::ErrorKind::Interrupted);
            let mut message = [0; 4];
            link.read_exact(&mut message).unwrap();
            assert_eq!(&message, b"ping");
            link.io_mut().next_write_error = Some(io::ErrorKind::Interrupted);
            link.write_all(b"pong").unwrap();
        });
        let mut link = connect(TestWire::new(client), |_| Ok(()), config).unwrap();
        link.io_mut().next_write_error = Some(io::ErrorKind::Interrupted);
        link.write_all(b"ping").unwrap();
        link.io_mut().next_read_error = Some(io::ErrorKind::Interrupted);
        let mut reply = [0; 4];
        link.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"pong");
        peer.join().unwrap();
    });
}
