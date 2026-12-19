// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::cell::Cell;
use std::sync::{
    Mutex,
    atomic::{AtomicUsize, Ordering},
};
use weneed_protocols::native_socks_transport::{
    NativeSocksRead, NativeSocksWrite, NativeStreamingWrite,
};
use weneed_protocols::socks_raw_async_session::RawUploadReady;
use weneed_protocols::vless_raw_native::RawEndpoint;
use weneed_protocols::vless_raw_state::{RawCounters, RawSessionFacts, VlessRawFailureKind};
use weneed_protocols::xhttp_tcp_tasks::XhttpTcpTasks;
use weneed_routing_core::{Destination, FirstAddress, Host, Network};
use weneed_runtime::{
    PlatformNetworkError, PlatformPolicyError, PlatformSocketDescriptor, PlatformSocketPolicy,
    PlatformSocketRef,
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
        let mut gate = self.remaining.lock().expect("socket gate lock");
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

struct CountingWire<'a> {
    wire: Wire,
    received: &'a Cell<Option<usize>>,
    partial: Option<ExpectedUpload>,
}
impl Read for CountingWire<'_> {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        let n = self.wire.read(data)?;
        if let Some(before) = self.received.get() {
            let total = before + n;
            self.received.set(Some(total));
            // A truncated record never yields plaintext. Observe its bytes below decryption.
            if let Some(expected) = self.partial.take_if(|upload| total >= upload.bytes) {
                expected
                    .consumed
                    .send(())
                    .expect("live ciphertext observer");
            }
        }
        Ok(n)
    }
}
impl Write for CountingWire<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.wire.write(data)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.wire.flush()
    }
}

fn observe(
    mut io: impl Read + Write,
    count: &Cell<Option<usize>>,
    expected: Option<ExpectedUpload>,
) -> (Vec<u8>, Option<io::ErrorKind>, usize) {
    weneed_vless_wire::decode_request(&mut io).unwrap();
    let mut first = [0; 3];
    io.read_exact(&mut first).unwrap();
    assert_eq!(&first, b"one");
    // Exclude the handshake and first record. The client waits for OK before writing again.
    count.set(Some(0));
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
    (app, terminal, count.get().expect("upload counter armed"))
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
        weneed_protocols::vless_raw_native::RawEndpointPrepareContext {
            platform,
            download_platform: None,
            client: None,
            counters: Arc::clone(&counters),
            resolution_backend: None,
            selector: Arc::new(FirstAddress),
            ws_domain_mode: weneed_protocols::vless_raw_native::WsDomainResolutionMode::Startup,
            quic_general: weneed_config_adapter::NativeQuicGeneralPlan::default(),
            quic_limits: weneed_config_adapter::GeneralQuicLimits::default(),
            resource_budgets: None,
            runtime: None,
        },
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
    *gate.remaining.lock().expect("socket gate lock") = match outcome {
        Outcome::Success => None,
        Outcome::Cancel | Outcome::NoPost => Some(0),
        Outcome::OnePost | Outcome::OneCipherByte => Some(1),
    };
    if outcome == Outcome::Cancel {
        facts.cancellation.cancel();
    }
    let result = ready.writer.write(&offered).await;
    let observation = facts.snapshot();
    let denials = gate.denied.load(Ordering::Acquire);
    if outcome == Outcome::Success {
        assert_eq!(result.unwrap(), limit);
        assert_eq!(observation.payload_write_accepted_bytes, 3 + limit as u64);
        assert_eq!(observation.payload_write_uncertain_bytes, None);
        let end = ready.writer.finish_upload().await.unwrap();
        assert_eq!(ready.writer.finish_upload().await.unwrap(), end);
    } else {
        let error = result.expect_err("failed upload unexpectedly accepted payload");
        if outcome == Outcome::Cancel {
            assert_eq!(error.kind(), io::ErrorKind::Interrupted);
            assert_eq!(denials, 0, "cancelled upload reached the gate: {error:?}");
        } else {
            assert_eq!(
                denials, 1,
                "{outcome:?} expected one socket denial: {error:?}"
            );
            assert_eq!(
                observation.first_failure.map(|failure| failure.kind),
                Some(VlessRawFailureKind::Platform(
                    PlatformNetworkError::PolicyDenied {
                        reason: PlatformPolicyError::Denied,
                    }
                )),
                "{outcome:?} failed outside the socket gate: {error:?}"
            );
        }
        assert_eq!(
            observation.payload_write_accepted_bytes, 3,
            "{outcome:?} counted a failed write"
        );
        assert_eq!(
            observation.payload_write_uncertain_bytes,
            matches!(outcome, Outcome::OnePost | Outcome::OneCipherByte).then_some(limit),
            "{outcome:?}"
        );
        assert!(ready.writer.write(&offered).await.is_err());
        assert!(ready.writer.finish_upload().await.is_err());
    }
    assert!(ready.writer.write(b"late").await.is_err());
    assert_eq!(
        gate.denied.load(Ordering::Acquire),
        denials,
        "{outcome:?} later write or close retried the failed operation"
    );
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
    let confirm = |bytes| Some(ExpectedUpload { bytes, consumed });
    let (application, partial) = match outcome {
        Outcome::Success => (confirm(limit), None),
        Outcome::OnePost | Outcome::OneCipherByte => (None, confirm(maximum)),
        Outcome::Cancel | Outcome::NoPost => (None, None),
    };
    let receipt = application
        .as_ref()
        .or(partial.as_ref())
        .map(|upload| (upload.bytes, receipt));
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
        let count = Cell::new(None);
        let wire = CountingWire {
            wire: Wire {
                upload,
                download: Some(download),
            },
            received: &count,
            partial,
        };
        if let Some(crypto) = crypto {
            observe(crypto.handshake(wire).unwrap(), &count, application)
        } else {
            observe(wire, &count, application)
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
    let offered = check_upload(&mut ready, &gate, &facts, encrypted, outcome, limit).await;
    if let Some((bytes, receipt)) = receipt {
        // POST admission can precede consumption. Closing the download discards unread bytes.
        let confirmation = tokio::time::timeout(WAIT, receipt).await;
        assert!(
            matches!(confirmation, Ok(Ok(()))),
            "missing receipt for {bytes} bytes: {confirmation:?}, encrypted={encrypted}, \
             outcome={outcome:?}, denials={}, first failure={:?}",
            gate.denied.load(Ordering::Acquire),
            facts.snapshot().first_failure,
        );
    }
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
