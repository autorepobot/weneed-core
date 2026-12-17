// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use base64ct::{Base64, Encoding};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde_json::{Value, json};
use std::io::{Read, Write};

const BOUND: Duration = Duration::from_secs(30);
const NAME: &str = "admission.sni.test";

fn pem(kind: &str, bytes: &[u8]) -> String {
    let data = Base64::encode_string(bytes);
    format!("-----BEGIN {kind}-----\n{data}\n-----END {kind}-----\n")
}

fn connected(protocol: &str, settings: &Value) -> (CoreInstance, ClientConnection, TcpStream) {
    let cert = rcgen::generate_simple_self_signed(vec![NAME.to_owned()]).expect("test identity");
    let mut roots = RootCertStore::empty();
    roots
        .add(cert.cert.der().clone())
        .expect("trusted test leaf");
    let client = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .expect("TLS 1.3")
    .with_root_certificates(roots)
    .with_no_client_auth();
    let client = ClientConnection::new(Arc::new(client), NAME.try_into().expect("server name"))
        .expect("TLS client");

    let listener = crate::test_ports::reserve_v4_tcp().expect("reserve SNI listener");
    let address = listener.local_addr().expect("SNI address");
    let config = json!({
        "general": {"schema": {"major":1,"minor":0}, "lifecycle": {"shutdownDrainSecs":0}},
        "inbound": [
            {"tag":"front","protocol":"sniRouter","listen":{"address":"127.0.0.1","port":address.port()},
             "settings":{"rules":[{"sni":[NAME],"inbound":"target"}]}},
            {"tag":"target","protocol":protocol,"settings":settings,
             "security":{"type":"tls","settings":{"certificates":[{
                 "cert":pem("CERTIFICATE",cert.cert.der()),
                 "key":pem("PRIVATE KEY",&cert.signing_key.serialize_der())
             }]}}}
        ],
        "outbound":[{"tag":"local","protocol":"direct"}],
        "route":{"final":"local"}
    });
    let poll = Duration::from_millis(10);
    let handshake = crate::SocksHandshakePolicy::new(BOUND, poll).expect("handshake policy");
    let session = crate::SocksSessionPolicy::new(handshake, BOUND, poll).expect("session policy");
    let limits =
        crate::SocksListenerPolicy::new(1, 2, poll, BOUND, session).expect("listener limits");
    let prepared = ConfiguredCoreInstanceBuilder::new(
        parse_native_config_json(&config.to_string()).expect("listenerless target"),
        FirstAddress,
        PlatformNetwork::default(),
        CoreHostPolicy::new(2, limits, poll, poll, BOUND).expect("host policy"),
    )
    .prepare()
    .expect("prepare SNI core");
    drop(listener);
    let core = prepared.start().expect("start SNI core");
    let socket = TcpStream::connect_timeout(&address, BOUND).expect("connect SNI listener");
    socket.set_read_timeout(Some(BOUND)).expect("read deadline");
    socket
        .set_write_timeout(Some(BOUND))
        .expect("write deadline");
    (core, client, socket)
}

fn verify_pending(core: CoreInstance) {
    let held = core
        .control()
        .native_raw_socks_snapshot()
        .expect("running frontend");
    let report = core.shutdown().expect("join the pending session");
    assert!(report.is_clean(), "{report:?}");
    let stopped = &report.native_raw_socks().expect("frontend report").snapshot;
    assert_eq!(
        (stopped.handshakes, stopped.active, stopped.tasks_joined),
        (0, 0, 1),
        "{stopped:?}"
    );
    assert_eq!((held.handshakes, held.active), (1, 1), "{held:?}");
}

#[test]
fn sni_target_keeps_admission_through_tls_negotiation() {
    let (core, mut client, mut socket) = connected(
        "vless",
        &json!({
            "users":[{"uuid":"11111111-2222-4333-8444-555555555555"}],
            "udpRelay":false
        }),
    );
    while client.wants_write() {
        assert_ne!(client.write_tls(&mut socket).expect("send ClientHello"), 0);
    }
    // The target has already sent ServerHello. No client Finished has been sent.
    let mut prefix = [0; 6];
    socket.read_exact(&mut prefix).expect("target ServerHello");
    assert_eq!((prefix[0], prefix[5]), (22, 2), "{prefix:?}");
    verify_pending(core);
}

fn sni_socks_greeting() -> (CoreInstance, StreamOwned<ClientConnection, TcpStream>) {
    let (core, client, socket) = connected("socks", &json!({"versions":["5"],"udpRelay":false}));
    let mut tls = StreamOwned::new(client, socket);
    tls.write_all(&[5, 1, 0]).expect("send SOCKS greeting");
    tls.flush().expect("flush SOCKS greeting");
    let mut response = [0; 2];
    tls.read_exact(&mut response).expect("SOCKS method reply");
    assert_eq!(response, [5, 0]);
    (core, tls)
}

#[test]
fn sni_target_keeps_admission_until_socks_request() {
    let (core, _tls) = sni_socks_greeting();
    // TLS is established, but the selected frontend still needs the CONNECT request.
    verify_pending(core);
}

#[test]
fn sni_target_releases_admission_before_the_relay_finishes() {
    let target = crate::test_ports::reserve_v4_tcp().expect("local target");
    let port = target.local_addr().expect("listening target").port();
    let (core, mut tls) = sni_socks_greeting();
    let mut connect = vec![5, 1, 0, 1, 127, 0, 0, 1];
    connect.extend_from_slice(&port.to_be_bytes());
    tls.write_all(&connect).expect("send SOCKS CONNECT");
    tls.flush().expect("flush CONNECT");
    let mut reply = [0; 10];
    tls.read_exact(&mut reply)
        .expect("read complete IPv4 reply");
    assert_eq!(&reply[..4], &[5, 0, 0, 1], "{reply:?}");

    let state = core
        .control()
        .native_raw_socks_snapshot()
        .expect("relay snapshot");
    assert_eq!((state.handshakes, state.active), (0, 1), "{state:?}");
    let report = core.shutdown().expect("join relay");
    assert!(report.is_clean(), "{report:?}");
    let stopped = &report
        .native_raw_socks()
        .expect("stopped frontend")
        .snapshot;
    assert_eq!(
        (stopped.handshakes, stopped.active, stopped.tasks_joined),
        (0, 0, 1),
        "{stopped:?}"
    );
}
