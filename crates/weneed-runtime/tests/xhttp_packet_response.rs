// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Run delayed and invalid VLESS responses through a real Tokio SOCKS/XHTTP client.
#![cfg(feature = "transport-xhttp")]

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use base64ct::{Base64UrlUnpadded, Encoding};
use serde_json::{Value, json};
use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::FirstAddress;
use weneed_runtime::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreControl, CoreHostPolicy,
    H1ServerPolicy, PlatformNetwork, PlatformNetworkCoverage, SocksHandshakePolicy,
    SocksListenerPolicy, SocksSessionPolicy, XhttpH1PacketApplicationRouter,
};
use weneed_stream_transport::vless_encryption_handshake::ServerEncryptionRuntime;
use weneed_xhttp::xhttp_h2_legacy::{LegacyDownlinkWriter, XhttpH2LegacyApplicationUpload};

const UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const PAYLOAD: &[u8] = b"duplex-first-payload";
const REPLY: &[u8] = b"duplex-echo";
const WAIT: Duration = Duration::from_secs(8);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Response {
    Valid,
    Eof,
    Malformed,
    Addons,
    Timeout,
    Cancel,
}

struct Wire {
    upload: XhttpH2LegacyApplicationUpload,
    download: Option<LegacyDownlinkWriter>,
}

impl Read for Wire {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.upload.read(buf)
    }
}

impl Write for Wire {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.download
            .as_mut()
            .ok_or(io::ErrorKind::BrokenPipe)?
            .write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.download
            .as_mut()
            .ok_or(io::ErrorKind::BrokenPipe)?
            .flush()
    }
}

fn config(socks: SocketAddr, settings: &Value) -> Value {
    json!({
        "general":{"schema":{"major":1,"minor":0},"trust":{"store":"mozilla"},
            "connectionPolicy":{"connectTimeoutSecs":1,"handshakeTimeoutSecs":1}},
        "inbound":[{"tag":"socks","protocol":"socks","listen":{"address":"127.0.0.1","port":socks.port()},
            "settings":{"versions":["5"],"udpRelay":false}}],
        "outbound":[{"tag":"packet","protocol":"vless","server":{"address":"127.0.0.1","port":1},
            "settings":settings, "security":{"type":"none"},
            "transport":{"type":"xhttp","settings":{"httpVersion":"h1","mode":"packet-up","host":"test.example",
                "path":"/xhttp/","packetUp":{"minPostsIntervalMs":0}}}}],
        "route":{"final":"packet"}
    })
}

fn encryption() -> (ServerEncryptionRuntime, Value) {
    let secret = [0x41; weneed_vless_encryption::X25519_KEY_LEN];
    let public = weneed_vless_encryption::x25519_public_key(&secret).unwrap();
    let padding = json!([{"probability":100,"minBytes":35,"maxBytes":35}]);
    let server = json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"vless","protocol":"vless","listen":{"address":"127.0.0.1","port":443},
            "settings":{"users":[{"uuid":UUID}],"decryption":{"scheme":"mlkem768x25519plus","mode":"random",
                "ticketSecs":{"min":60,"max":60},"padding":padding,"privateKeys":[Base64UrlUnpadded::encode_string(&secret)]}}}],
        "outbound":[{"tag":"direct","protocol":"direct"}],"route":{"final":"direct"}
    });
    let plan = parse_native_config_json(&server.to_string()).unwrap();
    let runtime =
        ServerEncryptionRuntime::from_plan(plan.inbounds()[0].vless().unwrap().decryption())
            .unwrap()
            .unwrap();
    let client = json!({"uuid":UUID,"encryption":{"scheme":"mlkem768x25519plus","mode":"random","rtt":"1rtt",
        "padding":padding,"publicKeys":[Base64UrlUnpadded::encode_string(&public)]}});
    (runtime, client)
}

fn socks_exchange(address: SocketAddr, pipelined: bool, close_upload: bool) -> Vec<u8> {
    let mut socket = TcpStream::connect(address).unwrap();
    socket.set_read_timeout(Some(WAIT)).unwrap();
    socket.set_write_timeout(Some(WAIT)).unwrap();
    let mut request = vec![5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 1, 187];
    if pipelined {
        request.extend_from_slice(PAYLOAD);
    }
    socket.write_all(&request).unwrap();
    let mut accepted = [0; 12];
    socket.read_exact(&mut accepted).unwrap();
    assert_eq!(&accepted[..6], &[5, 0, 5, 0, 0, 1]);
    if !pipelined {
        socket.write_all(PAYLOAD).unwrap();
    }
    if close_upload {
        socket.shutdown(std::net::Shutdown::Write).unwrap();
    }
    let mut response = Vec::new();
    socket.read_to_end(&mut response).unwrap();
    response
}

fn response_bytes(fault: Response) -> Vec<u8> {
    match fault {
        Response::Valid => [vec![0, 0], REPLY.to_vec()].concat(),
        Response::Eof => vec![0],
        Response::Malformed => [vec![1, 0], REPLY.to_vec()].concat(),
        Response::Addons => {
            let mut bytes = Vec::new();
            weneed_vless_wire::encode_response(
                &mut bytes,
                &weneed_vless_wire::HeaderAddons {
                    flow: weneed_vless_wire::VISION_FLOW.to_owned(),
                    seed: Vec::new(),
                },
            )
            .unwrap();
            assert!(bytes[1] > 0);
            bytes.extend_from_slice(REPLY);
            bytes
        }
        Response::Timeout | Response::Cancel => unreachable!("no response is sent for this case"),
    }
}

fn exchange_body<T: Read + Write>(io: &mut T, control: &CoreControl, fault: Response) {
    let header = weneed_vless_wire::decode_request(io).unwrap();
    assert_eq!(header.destination.unwrap().port, 443);
    let mut bytes = vec![0; PAYLOAD.len()];
    io.read_exact(&mut bytes).unwrap();
    assert_eq!(bytes, PAYLOAD);
    match fault {
        Response::Timeout | Response::Cancel => {
            if fault == Response::Cancel {
                assert!(control.cancel_native_raw_session(1));
            }
            // Keep the GET open until the client independently terminates.
            let until = Instant::now() + WAIT;
            while control
                .native_raw_socks_snapshot()
                .unwrap()
                .reports_completed
                == 0
            {
                assert!(
                    Instant::now() < until,
                    "response stalled beyond its deadline"
                );
                thread::sleep(Duration::from_millis(2));
            }
        }
        _ => {
            io.write_all(&response_bytes(fault)).unwrap();
            io.flush().unwrap();
        }
    }
}

fn check_no_trailing(io: &mut impl Read) {
    let mut extra = [0; 1];
    match io.read(&mut extra) {
        Ok(0) => {}
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::UnexpectedEof
            ) => {}
        other => panic!("unexpected trailing application bytes or terminal: {other:?}"),
    }
}

fn host_policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(5);
    // The admission deadline test measures this shared two-second budget.
    let establishment = Duration::from_secs(2);
    let policy = SocksSessionPolicy::new(
        SocksHandshakePolicy::new(establishment, poll).unwrap(),
        establishment,
        poll,
    )
    .unwrap();
    let listener = SocksListenerPolicy::new(4, 4, poll, WAIT, policy).unwrap();
    CoreHostPolicy::new(1, listener, poll, poll, Duration::from_secs(10))
        .and_then(|policy| {
            policy.with_session_record_capacity(CoreHostPolicy::MAX_SESSION_RECORD_CAPACITY)
        })
        .unwrap()
}

fn prepare_core(config: &Value) -> weneed_runtime::PreparedCorePlan {
    ConfiguredCoreInstanceBuilder::new(
        parse_native_config_json(&config.to_string()).unwrap(),
        FirstAddress,
        PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::all(),
        ),
        host_policy(),
    )
    .prepare()
    .unwrap()
}

#[allow(
    clippy::too_many_lines,
    reason = "one case verifies encryption, pipelining, response faults, exact payload ownership, and clean shutdown"
)]
fn run_case(encrypted: bool, pipelined: bool, fault: Response) {
    let reservation = weneed_protocols::test_ports::reserve_v4_tcp().unwrap();
    let socks = reservation.local_addr().unwrap();
    let (crypto, settings) = if encrypted {
        let (crypto, fields) = encryption();
        (Some(crypto), fields)
    } else {
        (None, json!({"uuid":UUID}))
    };
    let mut client = config(socks, &settings);
    let template = parse_native_config_json(&client.to_string()).unwrap();
    let xhttp = template.outbounds()[0].stream().unwrap().xhttp().unwrap();
    let peer = XhttpH1PacketApplicationRouter::spawn_endpoint(
        (Ipv4Addr::LOCALHOST, 0).into(),
        xhttp,
        H1ServerPolicy::default(),
    )
    .unwrap();
    client["outbound"][0]["server"]["port"] = json!(peer.local_address().port());
    let prepared = prepare_core(&client);
    drop(reservation);
    let core = prepared.start().unwrap();
    let control = core.control();
    thread::scope(|scope| {
        let generator = scope.spawn(|| socks_exchange(socks, pipelined, false));
        let until = Instant::now() + WAIT;
        let application = loop {
            if let Some(app) = peer.take_ready_vless_application().unwrap() {
                break app.into_inner();
            }
            assert!(Instant::now() < until, "missing H1 server application");
            thread::sleep(Duration::from_millis(2));
        };
        let (upload, download, lifetime) = application.into_duplex().into_parts();
        let (finished, watch) = std::sync::mpsc::channel::<()>();
        let watchdog = scope.spawn(move || {
            if matches!(
                watch.recv_timeout(WAIT),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            ) {
                lifetime.cancel();
                panic!("server application did not terminate after the client closed");
            }
        });
        let mut wire = Wire {
            upload,
            download: Some(download),
        };
        if let Some(crypto) = crypto {
            let mut body = crypto.handshake(wire).unwrap();
            exchange_body(&mut body, &control, fault);
            drop(body.get_mut().download.take());
            assert_eq!(
                generator.join().unwrap(),
                if fault == Response::Valid { REPLY } else { &[] }
            );
            check_no_trailing(&mut body);
        } else {
            exchange_body(&mut wire, &control, fault);
            drop(wire.download.take());
            assert_eq!(
                generator.join().unwrap(),
                if fault == Response::Valid { REPLY } else { &[] }
            );
            check_no_trailing(&mut wire);
        }
        finished.send(()).unwrap();
        watchdog.join().unwrap();
    });
    let until = Instant::now() + WAIT;
    while control.native_raw_socks_snapshot().unwrap().tasks_joined == 0 {
        assert!(
            Instant::now() < until,
            "native relay retained after its terminal"
        );
        thread::sleep(Duration::from_millis(2));
    }
    let records = control.drain_native_raw_socks_sessions();
    let [entry] = records.as_slice() else {
        panic!("expected one SOCKS session")
    };
    let record = &entry.report;
    assert_eq!(
        record.io.response_validated_at.is_some(),
        fault == Response::Valid
    );
    if fault == Response::Timeout {
        let error = record
            .io
            .first_failure
            .expect("missing absolute response deadline");
        assert_eq!(
            error.phase,
            weneed_protocols::vless_raw_state::VlessRawPhase::ResponseHeader
        );
        assert_eq!(
            error.kind,
            weneed_protocols::vless_raw_state::VlessRawFailureKind::Deadline
        );
    }
    if fault == Response::Addons {
        assert_eq!(
            record.io.first_failure.unwrap().kind,
            weneed_protocols::vless_raw_state::VlessRawFailureKind::UnexpectedAddons
        );
    }
    assert_eq!(record.io.payload_write_accepted_bytes, PAYLOAD.len() as u64);
    assert_eq!(record.counters.uplink.committed_bytes, PAYLOAD.len() as u64);
    assert_eq!(
        record.counters.downlink.committed_bytes,
        if fault == Response::Valid {
            REPLY.len() as u64
        } else {
            0
        }
    );
    assert_eq!(
        record.counters.pipeline_committed,
        if pipelined { PAYLOAD.len() } else { 0 }
    );
    assert_eq!(
        record.connect_reply,
        Some(weneed_socks_wire::SocksReplyCode::Succeeded)
    );
    assert!(peer.take_ready_vless_application().unwrap().is_none());
    let report = core.shutdown().unwrap();
    assert_eq!(report.dispatcher().established(), 1);
    let native = report.native_raw_socks().unwrap();
    assert!(native.resource_cleanup_clean);
    assert_eq!(native.snapshot.active, 0);
    assert_eq!(native.snapshot.raw_io, 0);
    let tasks = native.xhttp_tcp_tasks.unwrap();
    assert_eq!(tasks.started, tasks.joined);
    assert!(!tasks.failed);
    let terminal = peer.shutdown().unwrap();
    assert_eq!(terminal.live_sessions(), 0);
    assert_eq!(terminal.transport().snapshot().live_connections(), 0);
}

fn packet_response_faults(encrypted: bool) {
    for pipelined in [false, true] {
        for fault in [
            Response::Valid,
            Response::Eof,
            Response::Malformed,
            Response::Addons,
            Response::Timeout,
            Response::Cancel,
        ] {
            eprintln!("packet-up encryption={encrypted} pipeline={pipelined} response={fault:?}");
            run_case(encrypted, pipelined, fault);
        }
    }
}

#[test]
fn real_socks_waiting_and_pipelined_clients_upload_before_response() {
    packet_response_faults(false);
}

#[test]
fn encrypted_socks_response_faults_preserve_single_decrypted_payload() {
    packet_response_faults(true);
}

#[path = "support/xhttp_native_duplex.rs"]
mod duplex;

#[path = "support/xhttp_stream_response.rs"]
mod stream_one;

#[path = "support/xhttp_direct_response.rs"]
mod direct;

#[path = "support/xhttp_socks_frontend.rs"]
mod socks_frontend;

#[path = "support/xhttp_write_progress.rs"]
mod write_progress;
