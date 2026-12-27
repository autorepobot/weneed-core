// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Shared HY2 and TUIC loopback checks for per-listener ACLs, IP-SAN selection
//! without an SNI and release of the accepted QUIC connection after peer close.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use crate::test_ports::{reserve_v4_tcp, reserve_v4_udp};
use crate::{
    ConfiguredCoreInstanceBuilder, CoreControl, CoreHostPolicy, CoreInstance, PlatformNetwork,
    SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy, VlessRawFailureKind,
};
use base64ct::{Base64, Encoding};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::FirstAddress;

const BOUND: Duration = Duration::from_secs(30);

fn pem(label: &str, der: &[u8]) -> String {
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        Base64::encode_string(der)
    )
}

fn certificate(ip: &str) -> Value {
    let key = rcgen::generate_simple_self_signed(vec![ip.to_owned()])
        .expect("issue loopback certificate");
    json!({
        "cert": pem("CERTIFICATE", key.cert.der()),
        "key": pem("PRIVATE KEY", &key.signing_key.serialize_der())
    })
}

fn server(
    protocol: &str,
    mut user: Value,
    sockets: [SocketAddr; 2],
    allowed_cert: &Value,
) -> Value {
    user["name"] = json!("alice");
    let mut settings =
        json!({"users": [user], "udpRelay": false, "quic": {"maxIdleTimeoutSecs": 8}});
    if protocol == "tuic" {
        // TUIC requires a nonzero heartbeat to be shorter than the idle window.
        settings["heartbeatSecs"] = json!(4);
    }
    json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "server", "protocol": protocol,
            "listen": [
                {"address": "127.0.0.1", "port": sockets[0].port(), "networks": ["udp"],
                 "accessControl": {"denyIps": ["127.0.0.1/32"]}},
                {"address": "127.0.0.1", "port": sockets[1].port(), "networks": ["udp"],
                 "accessControl": {"allowIps": ["127.0.0.1/32"]}}
            ],
            "security": {"type": "tls", "settings": {
                "rejectUnknownSni": true, "certificates": [certificate("192.0.2.99"), allowed_cert]
            }},
            "settings": settings
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    })
}

fn client(
    protocol: &str,
    mut credentials: Value,
    sockets: [SocketAddr; 2],
    socks: [SocketAddr; 2],
    trust: &Value,
) -> Value {
    credentials["udpRelay"] = json!(false);
    let outbound = |tag: &str, index: usize| {
        let mut out = json!({
            "tag":tag,"protocol":protocol,
            "server":{"address":"127.0.0.1","port":sockets[index].port()},
            "security":{"type":"tls","settings":{
                "disableSni":true,"sessionTickets":false,"trust":{"caCerts":[trust]}
            }},
            "settings":credentials
        });
        if index == 0 {
            out["security"]["handshakeTimeoutSecs"] = json!(1);
        } else {
            out["settings"]["hopping"] = json!({"intervalSecs":5});
        }
        out
    };
    let listener = |tag: &str, index: usize| {
        json!({
            "tag":tag,"protocol":"socks","listen":{"address":"127.0.0.1","port":socks[index].port()},
            "settings":{"versions":["5"],"udpRelay":false}
        })
    };
    json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[listener("socks-denied",0),listener("socks-ok",1)],
        "outbound":[outbound("denied",0),outbound("allowed",1)],
        "route":{
            "rules":[
                {"when":{"inbound":["socks-denied"]},"action":{"type":"route","outbound":"denied"}},
                {"when":{"inbound":["socks-ok"]},"action":{"type":"route","outbound":"allowed"}}
            ],
            "final":"allowed"
        }
    })
}

fn start(config: &Value, reservations: impl Sized, addresses: [SocketAddr; 2]) -> CoreInstance {
    let bound = Duration::from_secs(10);
    let poll = Duration::from_millis(10);
    let handshake = SocksHandshakePolicy::new(bound, poll).expect("handshake policy");
    let session = SocksSessionPolicy::new(handshake, bound, poll).expect("session policy");
    let listener = SocksListenerPolicy::new(8, 8, poll, bound, session).expect("listener policy");
    let policy = CoreHostPolicy::new(4, listener, poll, poll, bound)
        .expect("host policy")
        .with_session_record_capacity(8)
        .expect("bounded session receipts");
    let plan = parse_native_config_json(&config.to_string()).expect("parse QUIC listener fixture");
    let prepared =
        ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, PlatformNetwork::default(), policy)
            .prepare()
            .expect("prepare QUIC listener fixture");
    drop(reservations);
    let core = prepared
        .start()
        .unwrap_or_else(|e| panic!("bind {addresses:?}: {e:?}"));
    for address in addresses {
        assert!(
            core.listener_addrs().contains(&address),
            "missing bound listener {address}, {:?}",
            core.listener_addrs()
        );
    }
    core
}

#[derive(Debug, Default)]
struct ConnectTrace {
    local: Option<SocketAddr>,
    method: [u8; 2],
    reply: [u8; 10],
    elapsed: Option<Duration>,
}

async fn connect(
    address: SocketAddr,
    port: u16,
    trace: &mut ConnectTrace,
) -> io::Result<TcpStream> {
    let started = Instant::now();
    let mut stream = TcpStream::connect(address).await?;
    trace.local = Some(stream.local_addr()?);
    stream.write_all(&[5, 1, 0]).await?;
    stream.read_exact(&mut trace.method).await?;
    if trace.method != [5, 0] {
        return Err(io::Error::other("incorrect SOCKS method reply"));
    }
    let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).await?;
    stream.read_exact(&mut trace.reply).await?;
    trace.elapsed = Some(started.elapsed());
    if trace.reply[0] != 5 || trace.reply[2..4] != [0, 1] {
        return Err(io::Error::other("invalid SOCKS connect response"));
    }
    Ok(stream)
}

async fn transact(
    socks: [SocketAddr; 2],
    payload: &[u8],
    trace: &mut [ConnectTrace; 2],
    server: &CoreControl,
) -> io::Result<()> {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let port = target.local_addr()?.port();
    let rejected = connect(socks[0], port, &mut trace[0]).await?;
    // The listener filters the datagrams, so the bounded QUIC handshake must
    // return an explicit deadline response. Client-side silence is a failure.
    if trace[0].reply[1] != 6 || server.quic_memory_snapshot().peak_used_bytes != 0 {
        return Err(io::Error::other(
            "denied listener did not filter the QUIC attempt",
        ));
    }
    drop(rejected);

    let mut allowed = connect(socks[1], port, &mut trace[1]).await?;
    if trace[1].reply[1] != 0 || server.quic_memory_snapshot().used_bytes == 0 {
        return Err(io::Error::other(
            "allowed listener did not establish a QUIC stream",
        ));
    }
    let (mut peer, _) = target.accept().await?;
    let mut buf = vec![0; payload.len()];
    allowed.write_all(payload).await?;
    peer.read_exact(&mut buf).await?;
    if buf != payload {
        return Err(io::Error::other("unexpected target payload"));
    }
    peer.write_all(&buf).await?;
    allowed.read_exact(&mut buf).await?;
    if buf != payload {
        return Err(io::Error::other("unexpected echoed payload"));
    }
    allowed.shutdown().await?;
    peer.shutdown().await?;
    Ok(())
}

pub(super) fn verify(protocol: &str, credentials: Value, payload: &[u8]) {
    let udp = [reserve_v4_udp(), reserve_v4_udp()];
    let tcp = [
        reserve_v4_tcp().expect("reserve denied SOCKS"),
        reserve_v4_tcp().expect("reserve allowed SOCKS"),
    ];
    let sockets = udp
        .each_ref()
        .map(|s| s.local_addr().expect("UDP listener address"));
    let socks = tcp
        .each_ref()
        .map(|s| s.local_addr().expect("SOCKS listener address"));
    let cert = certificate("127.0.0.1");
    let server_core = start(
        &server(protocol, credentials.clone(), sockets, &cert),
        udp,
        sockets,
    );
    let client_core = start(
        &client(protocol, credentials, sockets, socks, &cert["cert"]),
        tcp,
        socks,
    );
    let server = server_core.control();
    let client = client_core.control();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("loopback runtime");
    let mut traces = std::array::from_fn(|_| ConnectTrace::default());
    let outcome = rt.block_on(async {
        tokio::time::timeout(BOUND, transact(socks, payload, &mut traces, &server)).await
    });
    let live = server.quic_memory_snapshot();
    let client_report = client_core.shutdown().expect("join client core");
    let records = client.drain_native_raw_socks_sessions();
    // A revoked client path may suppress the close datagram. Allow the negotiated
    // eight-second idle expiry and scheduler slack while the server stays live.
    let closed_at = Instant::now();
    let released = rt.block_on(async {
        tokio::time::timeout(BOUND, async {
            while server.quic_memory_snapshot().used_bytes != 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
    });
    let after = server.quic_memory_snapshot();
    let release_wait = closed_at.elapsed();
    let server_report = server_core.shutdown().expect("join server core");
    eprintln!(
        "{protocol} denied={:?} allowed={:?} live_bytes={} after_peer_close_bytes={} wait={release_wait:?}",
        traces[0], traces[1], live.used_bytes, after.used_bytes
    );
    let diagnostic = || {
        format!(
            "{protocol} sockets={sockets:?} socks={socks:?} traces={traces:?} outcome={outcome:?} live={live:?} after_peer_close={after:?} records={records:?} client={client_report:?} server={server_report:?}"
        )
    };
    assert!(matches!(outcome, Ok(Ok(()))), "{}", diagnostic());
    assert_eq!(records.len(), 2, "{}", diagnostic());
    let denied = records
        .iter()
        .find(|r| Some(r.peer_addr) == traces[0].local)
        .unwrap_or_else(|| panic!("{}", diagnostic()));
    let allowed = records
        .iter()
        .find(|r| Some(r.peer_addr) == traces[1].local)
        .unwrap_or_else(|| panic!("{}", diagnostic()));
    assert!(
        denied
            .report
            .io
            .first_failure
            .is_some_and(|failure| failure.kind == VlessRawFailureKind::Deadline
                && failure.phase == crate::VlessRawPhase::Connect
                && failure.protocol == Some(protocol)),
        "{}",
        diagnostic()
    );
    assert!(
        allowed.report.io.first_failure.is_none()
            && allowed.report.counters.uplink.committed_bytes == payload.len() as u64
            && allowed.report.counters.downlink.committed_bytes == payload.len() as u64,
        "{}",
        diagnostic()
    );
    assert!(
        released.is_ok() && after.used_bytes == 0,
        "{}",
        diagnostic()
    );
    assert!(
        client_report.cleanup_failures().is_empty() && server_report.cleanup_failures().is_empty(),
        "{}",
        diagnostic()
    );
}
