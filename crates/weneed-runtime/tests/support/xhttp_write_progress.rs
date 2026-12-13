// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::sync::{
    Mutex,
    atomic::{AtomicUsize, Ordering},
};
use weneed_protocols::native_socks_transport::{
    NativeSocksRead, NativeSocksWrite, NativeStreamingWrite,
};
use weneed_protocols::socks_raw_async_session::RawUploadReady;
use weneed_protocols::vless_raw_native::RawEndpoint;
use weneed_protocols::vless_raw_state::{RawCounters, RawSessionFacts};
use weneed_protocols::xhttp_tcp_tasks::XhttpTcpTasks;
use weneed_routing_core::{Destination, FirstAddress, Host, Network};
use weneed_runtime::{
    PlatformPolicyError, PlatformSocketDescriptor, PlatformSocketPolicy, PlatformSocketRef,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Outcome {
    Success,
    Cancel,
    NoPost,
    OnePost,
    OneCipherByte,
}

#[derive(Default)]
struct Gate {
    remaining: Mutex<Option<usize>>,
    denied: AtomicUsize,
}
impl PlatformSocketPolicy for Gate {
    fn protect(
        &self,
        _: PlatformSocketDescriptor,
        _: PlatformSocketRef<'_>,
    ) -> Result<(), PlatformPolicyError> {
        let mut gate = self.remaining.lock().unwrap();
        if let Some(count) = gate.as_mut() {
            if *count == 0 {
                self.denied.fetch_add(1, Ordering::AcqRel);
                return Err(PlatformPolicyError::Denied);
            }
            *count -= 1;
        }
        Ok(())
    }
}

// Release the blocking peer even if a reader assertion or transport deadline fails.
struct ReleasePeer(weneed_xhttp::xhttp_h2_legacy::LegacySessionControl);
impl Drop for ReleasePeer {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

struct ExpectedUpload {
    bytes: usize,
    consumed: tokio::sync::oneshot::Sender<()>,
}

struct CountingWire {
    wire: Wire,
    received: Arc<AtomicUsize>,
}
impl Read for CountingWire {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        let n = self.wire.read(data)?;
        self.received.fetch_add(n, Ordering::AcqRel);
        Ok(n)
    }
}
impl Write for CountingWire {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.wire.write(data)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.wire.flush()
    }
}

fn observe(
    mut io: impl Read + Write,
    count: &AtomicUsize,
    expected: Option<ExpectedUpload>,
) -> (Vec<u8>, Option<io::ErrorKind>, usize) {
    weneed_vless_wire::decode_request(&mut io).unwrap();
    let mut first = [0; 3];
    io.read_exact(&mut first).unwrap();
    assert_eq!(&first, b"one");
    let before = count.load(Ordering::Acquire);
    io.write_all(&[0, 0, b'O', b'K']).unwrap();
    io.flush().unwrap();
    let mut app = Vec::new();
    if let Some(expected) = expected {
        app.resize(expected.bytes, 0);
        io.read_exact(&mut app)
            .expect("complete packet-up application payload");
        expected.consumed.send(()).expect("live upload observer");
    }
    // Also read through the terminal condition to reject trailing bytes.
    let terminal = io.read_to_end(&mut app).err().map(|e| e.kind());
    (app, terminal, count.load(Ordering::Acquire) - before)
}

struct PacketFixture {
    crypto: Option<ServerEncryptionRuntime>,
    maximum: usize,
    peer: Arc<weneed_xhttp::XhttpH1PacketServerEndpoint>,
    endpoint: RawEndpoint,
    gate: Arc<Gate>,
    tasks: Arc<XhttpTcpTasks>,
    counters: Arc<RawCounters>,
    limit: usize,
}

fn packet_fixture(encrypted: bool, outcome: Outcome) -> PacketFixture {
    let (crypto, settings) = if encrypted {
        let (crypto, cfg) = encryption();
        (Some(crypto), cfg)
    } else {
        (None, json!({"uuid":UUID}))
    };
    let mut cfg = config((Ipv4Addr::LOCALHOST, 1080).into(), &settings);
    let maximum = if encrypted {
        match outcome {
            Outcome::OnePost => 64,
            Outcome::OneCipherByte => 1,
            _ => 4096,
        }
    } else {
        3
    };
    let xhttp = &mut cfg["outbound"][0]["transport"]["settings"];
    xhttp["packetUp"] = json!({"maxEachPostBytes":maximum,"minPostsIntervalMs":0});
    xhttp["xmux"] = json!({"maxEntries":1,"maxConnectionsPerEntry":2,"maxRequests":20});
    let template = parse_native_config_json(&cfg.to_string()).unwrap();
    let plan = template.outbounds()[0].stream().unwrap().xhttp().unwrap();
    let peer = Arc::new(
        XhttpH1PacketApplicationRouter::spawn_endpoint(
            (Ipv4Addr::LOCALHOST, 0).into(),
            plan,
            H1ServerPolicy::new(
                8,
                1,
                weneed_runtime::H1ServerTimeouts::default(),
                weneed_runtime::H1CodecLimits::default(),
            )
            .unwrap(),
        )
        .unwrap(),
    );
    cfg["outbound"][0]["server"]["port"] = json!(peer.local_address().port());
    let cfg = parse_native_config_json(&cfg.to_string()).unwrap();
    let gate = Arc::<Gate>::default();
    let platform = PlatformNetwork::new(Arc::clone(&gate), PlatformNetworkCoverage::all());
    let tasks = Arc::<XhttpTcpTasks>::default();
    let counters = Arc::<RawCounters>::default();
    let mut endpoint = RawEndpoint::prepare(
        &cfg.outbounds()[0],
        platform,
        None,
        Arc::clone(&counters),
        None,
        Arc::new(FirstAddress),
    )
    .unwrap();
    endpoint.set_xhttp_tcp_registry(&tasks);

    let limit = if encrypted {
        weneed_vless_encryption::MAX_RECORD_PLAINTEXT_LEN
    } else {
        3
    };
    PacketFixture {
        crypto,
        maximum,
        peer,
        endpoint,
        gate,
        tasks,
        counters,
        limit,
    }
}

async fn check_upload(
    ready: &mut weneed_protocols::socks_raw_async_session::VlessRawUploadReady,
    gate: &Gate,
    facts: &RawSessionFacts,
    encrypted: bool,
    outcome: Outcome,
    limit: usize,
    receipt: tokio::sync::oneshot::Receiver<()>,
) -> Vec<u8> {
    assert_eq!(ready.writer.write(b"one").await.unwrap(), 3);
    let mut check = [0; 2];
    let mut got = 0;
    while got < check.len() {
        let n = ready.reader.read(&mut check[got..]).await.unwrap();
        assert_ne!(n, 0);
        got += n;
    }
    assert_eq!(&check, b"OK");
    assert_eq!(facts.snapshot().payload_write_accepted_bytes, 3);

    let offered = vec![0x6d; limit + if encrypted { 17 } else { 3 }];
    match outcome {
        Outcome::Success => {}
        Outcome::Cancel => {
            facts.cancellation.cancel();
        }
        Outcome::NoPost => *gate.remaining.lock().unwrap() = Some(0),
        Outcome::OnePost | Outcome::OneCipherByte => *gate.remaining.lock().unwrap() = Some(1),
    }
    let result = ready.writer.write(&offered).await;
    let observation = facts.snapshot();
    if outcome == Outcome::Success {
        assert_eq!(result.unwrap(), limit);
        assert_eq!(observation.payload_write_accepted_bytes, 3 + limit as u64);
        assert_eq!(observation.payload_write_uncertain_bytes, None);
        let end = ready.writer.finish_upload().await.unwrap();
        assert_eq!(ready.writer.finish_upload().await.unwrap(), end);
    } else {
        assert!(result.is_err(), "{outcome:?} unexpectedly accepted payload");
        assert_eq!(
            observation.payload_write_accepted_bytes, 3,
            "{outcome:?} counted a failed write"
        );
        assert_eq!(
            observation.payload_write_uncertain_bytes,
            matches!(outcome, Outcome::OnePost | Outcome::OneCipherByte).then_some(limit),
            "{outcome:?}"
        );
        let denials = gate.denied.load(Ordering::Acquire);
        assert!(ready.writer.write(&offered).await.is_err());
        assert!(ready.writer.finish_upload().await.is_err());
        assert_eq!(
            gate.denied.load(Ordering::Acquire),
            denials,
            "later write or close retried the failed operation"
        );
    }
    assert!(ready.writer.write(b"late").await.is_err());
    if outcome == Outcome::Success {
        // HTTP POST completion can precede the application read. Dropping the
        // download side closes the packet inbox, including any unread bytes.
        tokio::time::timeout(WAIT, receipt)
            .await
            .unwrap_or_else(|_| panic!("peer did not consume {limit} bytes, encrypted={encrypted}"))
            .expect("packet-up reader exited before confirming the upload");
    }
    offered
}

async fn run(encrypted: bool, outcome: Outcome) {
    let PacketFixture {
        crypto,
        maximum,
        peer,
        endpoint,
        gate,
        tasks,
        counters,
        limit,
    } = packet_fixture(encrypted, outcome);
    let (consumed, receipt) = tokio::sync::oneshot::channel();
    let expected = (outcome == Outcome::Success).then_some(ExpectedUpload {
        bytes: limit,
        consumed,
    });
    let listener = Arc::clone(&peer);
    let (control_tx, control_rx) = tokio::sync::oneshot::channel();
    let server = tokio::task::spawn_blocking(move || {
        let until = Instant::now() + WAIT;
        let app = loop {
            if let Some(app) = listener.take_ready_vless_application().unwrap() {
                break app.into_inner();
            }
            assert!(Instant::now() < until);
            thread::sleep(Duration::from_millis(1));
        };
        let (upload, download, control) = app.into_duplex().into_parts();
        assert!(control_tx.send(control).is_ok());
        let count = Arc::<AtomicUsize>::default();
        let wire = CountingWire {
            wire: Wire {
                upload,
                download: Some(download),
            },
            received: Arc::clone(&count),
        };
        if let Some(crypto) = crypto {
            observe(crypto.handshake(wire).unwrap(), &count, expected)
        } else {
            observe(wire, &count, expected)
        }
    });
    let facts = Arc::new(RawSessionFacts::new());
    let destination = Destination::new(Network::Tcp, Host::Ip(Ipv4Addr::LOCALHOST.into()), 443);
    let setup = if outcome == Outcome::OneCipherByte {
        Duration::from_secs(40)
    } else {
        WAIT
    };
    let ready = endpoint
        .begin(
            &destination,
            Instant::now() + setup,
            &facts.cancellation,
            Arc::clone(&facts),
        )
        .await
        .unwrap();
    let RawUploadReady::Vless(mut ready) = ready else {
        panic!("expected native XHTTP VLESS writer")
    };
    let server_control = control_rx.await.unwrap();
    let peer_guard = ReleasePeer(server_control);
    let offered = check_upload(
        &mut ready, &gate, &facts, encrypted, outcome, limit, receipt,
    )
    .await;
    drop(ready);
    drop(endpoint);
    assert!(tasks.shutdown(WAIT).await);
    let result = tokio::time::timeout(WAIT, server)
        .await
        .expect("packet server did not drain")
        .unwrap();
    drop(peer_guard);
    let (extra, terminal, wire) = result;
    if outcome == Outcome::Success {
        assert_eq!(extra, &offered[..limit]);
    } else {
        assert!(extra.is_empty(), "{outcome:?} exposed unverified bytes");
        if matches!(outcome, Outcome::OnePost | Outcome::OneCipherByte) {
            assert_eq!(wire, maximum);
            assert_eq!(terminal, Some(io::ErrorKind::UnexpectedEof));
        } else {
            assert_eq!(wire, 0);
        }
    }
    assert_eq!(tasks.snapshot().started, tasks.snapshot().joined);
    assert_eq!(counters.io.values().0, 0);
    let stopped = Arc::try_unwrap(peer)
        .unwrap_or_else(|_| panic!("server still owned"))
        .shutdown()
        .unwrap();
    assert_eq!(stopped.live_sessions(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn packet_writes_distinguish_unsubmitted_partial_and_successful_application_bytes() {
    for encrypted in [false, true] {
        for outcome in [
            Outcome::Success,
            Outcome::Cancel,
            Outcome::NoPost,
            Outcome::OnePost,
            Outcome::OneCipherByte,
        ] {
            if !encrypted && matches!(outcome, Outcome::OnePost | Outcome::OneCipherByte) {
                continue;
            }
            eprintln!("native packet write encryption={encrypted} outcome={outcome:?}");
            tokio::time::timeout(Duration::from_secs(50), run(encrypted, outcome))
                .await
                .unwrap();
        }
    }
}
