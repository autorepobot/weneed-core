// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A single expected TCP replay per loopback fallback destination.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

#[derive(Clone, Copy)]
pub(crate) enum ProxyHeader {
    None,
    V1,
    V2,
}

fn read_replay(input: impl Read, header: ProxyHeader, size: usize) -> io::Result<Vec<u8>> {
    let mut input = BufReader::new(input);
    match header {
        ProxyHeader::None => {}
        ProxyHeader::V1 => {
            let mut line = Vec::new();
            input.by_ref().take(108).read_until(b'\n', &mut line)?;
            if !line.starts_with(b"PROXY TCP4 127.0.0.1 127.0.0.1 ") || !line.ends_with(b"\r\n") {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid PROXY v1 line",
                ));
            }
        }
        ProxyHeader::V2 => {
            // The signature itself starts with CRLF CRLF. These fixtures
            // expect exactly the TCP/IPv4 address block without any TLVs.
            let mut fixed = [0; 16];
            input.read_exact(&mut fixed)?;
            let length = usize::from(u16::from_be_bytes([fixed[14], fixed[15]]));
            let mut addresses = [0; 12];
            if &fixed[..14] != b"\r\n\r\n\0\r\nQUIT\n\x21\x11" || length != addresses.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid PROXY v2 header",
                ));
            }
            input.read_exact(&mut addresses)?;
            assert_eq!(&addresses[..8], &[127, 0, 0, 1, 127, 0, 0, 1]);
        }
    }

    // Every client sends one known payload and waits for the reply without
    // closing its write half. Neither a short read nor a timeout completes it.
    let mut replay = vec![0; size];
    input.read_exact(&mut replay)?;
    replay.extend_from_slice(input.buffer());
    Ok(replay)
}

pub(crate) struct CaptureTcpServer {
    pub(crate) port: u16,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

impl CaptureTcpServer {
    pub(crate) fn start(header: ProxyHeader, payload: &[u8], reply: &'static [u8]) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = Arc::clone(&stop);
        let expected = payload.to_vec();
        let worker = thread::spawn(move || {
            let mut observed = false;
            loop {
                // Probe the queue once more after observing shutdown.
                let draining = stopping.load(Ordering::Acquire);
                let mut stream = match listener.accept() {
                    Ok((stream, _)) => stream,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        if draining {
                            break;
                        }
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(e) => panic!("fallback {port} accept failed: {e}"),
                };
                assert!(!observed, "unexpected extra connection to fallback {port}");
                stream.set_nonblocking(false).unwrap();
                let timeout = Some(Duration::from_secs(3));
                stream.set_read_timeout(timeout).unwrap();
                stream.set_write_timeout(timeout).unwrap();
                let captured = read_replay(&stream, header, expected.len())
                    .unwrap_or_else(|e| panic!("incomplete fallback replay on {port}: {e}"));
                // Validate and record the whole replay before the client can see a reply.
                assert_eq!(captured, expected, "fallback replay mismatch on {port}");
                observed = true;
                stream.write_all(reply).unwrap();
                stream.flush().unwrap();
            }
            assert!(observed, "no connection to fallback {port}");
        });
        Self {
            port,
            stop,
            worker: Some(worker),
        }
    }

    pub(crate) fn finish(mut self) {
        self.stop.store(true, Ordering::Release);
        self.worker.take().unwrap().join().unwrap();
    }
}

impl Drop for CaptureTcpServer {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            self.stop.store(true, Ordering::Release);
            let _ = worker.join();
        }
    }
}

#[test]
fn fallback_replay_accepts_every_split_and_rejects_truncation() {
    let request = b"GET /App?foo=bar HTTP/1.1\r\nHost: fb.test\r\n\r\n";
    let raw = [0x5a; 56];
    for (header, prefix, body) in [
        (
            ProxyHeader::V2,
            b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c\x7f\0\0\x01\x7f\0\0\x01\x12\x34\x56\x78"
                .as_slice(),
            request.as_slice(),
        ),
        (
            ProxyHeader::V1,
            b"PROXY TCP4 127.0.0.1 127.0.0.1 12345 8080\r\n",
            request,
        ),
        (ProxyHeader::None, b"", raw.as_slice()),
    ] {
        let wire = [prefix, body].concat();
        for split in 0..wire.len() {
            let (head, tail) = wire.split_at(split);
            assert!(
                read_replay(head, header, body.len()).is_err(),
                "accepted {split} bytes"
            );
            assert_eq!(
                read_replay(head.chain(tail), header, body.len()).unwrap(),
                body
            );
        }
    }
}

#[test]
fn fallback_timeout_after_proxy_header_is_not_a_complete_request() {
    struct Stalled;
    impl Read for Stalled {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::TimedOut.into())
        }
    }

    let line = b"PROXY TCP4 127.0.0.1 127.0.0.1 12345 8080\r\n";
    let input = line.as_slice().chain(Stalled);
    let error = read_replay(input, ProxyHeader::V1, b"GET / HTTP/1.1\r\n\r\n".len()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}
