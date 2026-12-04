use super::*;

#[derive(Default)]
struct ShortWrite {
    writes: Vec<usize>,
    bytes: Vec<u8>,
    interrupt_first: bool,
    fail_after: Option<usize>,
}

impl Write for ShortWrite {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if std::mem::take(&mut self.interrupt_first) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if self.fail_after == Some(self.writes.len()) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.writes.push(data.len());
        let count = if self.writes.len() == 1 {
            data.len() - 88
        } else {
            data.len()
        };
        self.bytes.extend_from_slice(&data[..count]);
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn sender(carry_partial: bool) -> Bio<ShortWrite> {
    Bio {
        stream: ShortWrite::default(),
        error: Rc::new(Cell::new(None)),
        mode: FragmentMode::Large,
        pending: Vec::new(),
        grouping: true,
        carry_partial,
        retired: false,
    }
}

#[test]
fn short_write_tail_joins_the_next_tls_record_without_reordering() {
    let cap = FragmentMode::Large.chunk_max();
    for carry in [false, true] {
        let mut bio = sender(carry);
        bio.stream.interrupt_first = true;
        let first: Vec<u8> = (0..cap).map(|offset| (offset % 251) as u8).collect();
        bio.pending.extend_from_slice(&first);
        let second = vec![0x53; cap - 88];
        bio.write_all(&second).unwrap();
        bio.end_send().unwrap();
        assert_eq!(
            bio.stream.bytes,
            [first.as_slice(), second.as_slice()].concat()
        );
        if carry {
            assert_eq!(bio.stream.writes, [cap, cap]);
        } else {
            assert_eq!(bio.stream.writes, [cap, 88, cap - 88]);
        }
    }
}

#[test]
fn frame_boundary_flushes_the_tail_and_retirement_prevents_a_replay() {
    let cap = FragmentMode::Large.chunk_max();
    let mut bio = sender(true);
    bio.pending.resize(cap, 0xcc);
    bio.write_all(b"end").unwrap();
    assert_eq!(bio.pending.len(), 91);
    bio.stream.fail_after = Some(1);
    assert_eq!(
        bio.end_send().unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    // Secure retires the channel after a failed BIO operation.
    bio.retire();
    assert!(bio.pending.is_empty());
    assert_eq!(bio.flush().unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    assert_eq!(bio.stream.bytes.len(), cap - 88);
}

#[test]
#[cfg(unix)]
fn only_client_connections_that_negotiate_large_fragments_carry_short_tails() {
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    let key = make_server_key().unwrap();
    for mode in [FragmentMode::Legacy, FragmentMode::Large] {
        let (client, server) = UnixStream::pair().unwrap();
        for socket in [&client, &server] {
            socket
                .set_read_timeout(Some(Duration::from_secs(4)))
                .unwrap();
            socket
                .set_write_timeout(Some(Duration::from_secs(4)))
                .unwrap();
        }
        std::thread::scope(|scope| {
            let peer = scope.spawn(|| {
                let mut peer = accept(server, &key, test_config(mode)).unwrap();
                assert!(!peer.bio_mut().carry_partial);
                peer.write_all(b"ok").unwrap();
            });
            let mut client = connect(client, |_| Ok(()), test_config(FragmentMode::Large)).unwrap();
            assert_eq!(client.fragment_mode(), mode);
            assert_eq!(client.bio_mut().carry_partial, mode == FragmentMode::Large);
            let mut ready = [0; 2];
            client.read_exact(&mut ready).unwrap();
            assert_eq!(&ready, b"ok");
            peer.join().unwrap();
        });
    }
}
