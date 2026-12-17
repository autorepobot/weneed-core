// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use base64ct::{Base64, Encoding};
use bytes::Bytes;
use http::{Method, Request, StatusCode};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use weneed_config_adapter::parse_native_config_json;
use weneed_h3_transport::client::{H3ClientConnection, recv_full_body};
use weneed_h3_transport::endpoint::H3EndpointOwner;
use weneed_h3_transport::task_runtime::{LiveCounts, Snapshot, TrackedRuntime};
use weneed_routing_core::FirstAddress;

use crate::reality_async::RustlsAsyncStream;
use crate::{
    ConfiguredCoreInstanceBuilder, CoreHostPolicy, PlatformNetwork, SocksHandshakePolicy,
    SocksListenerPolicy, SocksSessionPolicy,
};

const NAME: &str = "mixed.invalid";
const ACCOUNT: &str = "00112233-4455-6677-8899-aabbccddeeff";
const BOUND: Duration = Duration::from_secs(10);

#[test]
fn mixed_listener_preserves_packet_up_session_across_tcp_and_quic() {
    std::thread::Builder::new()
        .stack_size(weneed_xhttp::xhttp_h3_server::SERVER_THREAD_STACK_BYTES)
        .spawn(mixed_listener_exchange)
        .unwrap()
        .join()
        .unwrap();
}

fn mixed_listener_exchange() {
    let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let tcp_address = tcp.local_addr().unwrap();
    let udp_address = udp.local_addr().unwrap();
    let materials = rcgen::generate_simple_self_signed(vec![NAME.to_owned()]).unwrap();
    let config = parse_native_config_json(
        &json!({
            "general": {"schema":{"major":1,"minor":0}},
            "inbound":[{"tag":"mixed","protocol":"vless","listen":[
                {"address":"127.0.0.1","port":tcp_address.port(),"networks":["tcp"]},
                {"address":"127.0.0.1","port":udp_address.port(),"networks":["udp"]}
            ],"settings":{"users":[{"uuid":ACCOUNT}],"udpRelay":false},
                "security":{"type":"tls","settings":{"alpn":["http/1.1","h3","h2"],"certificates":[{
                    "cert":pem("CERTIFICATE", materials.cert.der()),
                    "key":pem("PRIVATE KEY", &materials.signing_key.serialize_der())
                }]}},
                "transport":{"type":"xhttp","settings":{
                    "host":NAME,"path":"/mixed","mode":"packet-up","httpVersions":["h3","h2","h1"]
                }}
            }],
            "outbound":[{"tag":"direct","protocol":"direct"}],"route":{"final":"direct"}
        })
        .to_string(),
    )
    .unwrap();
    let poll = Duration::from_millis(10);
    let handshake = SocksHandshakePolicy::new(BOUND, poll).unwrap();
    let session = SocksSessionPolicy::new(handshake, BOUND, poll).unwrap();
    let listener = SocksListenerPolicy::new(8, 8, poll, BOUND, session).unwrap();
    let policy = CoreHostPolicy::new(1, listener, poll, poll, BOUND + BOUND).unwrap();
    let prepared =
        ConfiguredCoreInstanceBuilder::new(config, FirstAddress, PlatformNetwork::default(), policy)
            .prepare()
            .unwrap();
    assert_eq!(prepared.listener_addrs(), [tcp_address, udp_address]);
    drop((tcp, udp));
    let core = prepared.start().unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(materials.cert.der().clone()).unwrap();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let probe = tokio::time::timeout(
                BOUND, tls_probe(tcp_address, roots.clone(), &[b"h2", b"http/1.1"]),
            )
            .await.expect("bounded H1/H2 TLS negotiation");
            assert_eq!(probe, Some(b"http/1.1".to_vec()));
            tokio::time::timeout(BOUND, exchange(tcp_address, udp_address, roots, core.control()))
                .await
                .unwrap();
        });
    core.shutdown().unwrap();
    TcpListener::bind(tcp_address).unwrap();
    UdpSocket::bind(udp_address).unwrap();
}

#[test]
fn xhttp_h1_only_respects_no_alpn_on_the_wire() {
    std::thread::Builder::new()
        .stack_size(weneed_xhttp::xhttp_h3_server::SERVER_THREAD_STACK_BYTES)
        .spawn(|| {
            let socket = crate::test_ports::reserve_v4_tcp().expect("reserve XHTTP listener");
            let address = socket.local_addr().expect("listener address");
            let material = rcgen::generate_simple_self_signed(vec![NAME.to_owned()]).expect("test certificate");
            let doc = json!({
                "general": {"schema":{"major":1,"minor":0}},
                "inbound":[{"tag":"http-one","protocol":"vless",
                    "listen":{"address":"127.0.0.1","port":address.port()},
                    "settings":{"users":[{"uuid":ACCOUNT}]},
                    "security":{"type":"tls","settings":{"alpn":[],"certificates":[{
                        "cert":pem("CERTIFICATE", material.cert.der()),
                        "key":pem("PRIVATE KEY", &material.signing_key.serialize_der())
                    }]}},
                    "transport":{"type":"xhttp","settings":{"httpVersions":["h1"],"path":"/xhttp"}}
                }],
                "outbound":[{"tag":"direct","protocol":"direct"}],
                "route":{"final":"direct"}
            });
            let plan = parse_native_config_json(&doc.to_string()).expect("native configuration");
            let poll = Duration::from_millis(10);
            let handshake = SocksHandshakePolicy::new(BOUND, poll).expect("handshake policy");
            let session = SocksSessionPolicy::new(handshake, BOUND, poll).expect("session policy");
            let listener = SocksListenerPolicy::new(4, 4, poll, BOUND, session).expect("listener policy");
            let policy = CoreHostPolicy::new(1, listener, poll, poll, BOUND + BOUND).expect("host policy");
            let prepared = ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, PlatformNetwork::default(), policy)
                .prepare().expect("prepare XHTTP listener");
            drop(socket);
            let core = prepared.start().expect("start XHTTP listener");
            let mut roots = RootCertStore::empty();
            roots.add(material.cert.der().clone()).expect("trust test certificate");
            tokio::runtime::Builder::new_current_thread().enable_all().build().expect("client runtime")
                .block_on(async {
                    let negotiated = tokio::time::timeout(BOUND, tls_probe(address, roots, &[b"http/1.1"]))
                        .await.expect("bounded TLS negotiation");
                    assert_eq!(negotiated, None, "explicit empty ALPN was overwritten");
                });
            core.shutdown().expect("join XHTTP listener");
        })
        .expect("XHTTP test thread")
        .join()
        .expect("XHTTP handshake regression");
}

#[test]
fn vless_xhttp_targeted_stop_leaves_sibling_inbound_running() {
    std::thread::Builder::new()
        .stack_size(weneed_xhttp::xhttp_h3_server::SERVER_THREAD_STACK_BYTES)
        .spawn(vless_xhttp_h3_targeted_stop_with_live_sessions)
        .expect("VLESS+XHTTP targeted stop thread")
        .join()
        .expect("VLESS+XHTTP targeted stop regression");
}

#[allow(
    clippy::too_many_lines,
    reason = "end-to-end live H3 XHTTP session teardown and sibling SOCKS survival test"
)]
fn vless_xhttp_h3_targeted_stop_with_live_sessions() {
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("reserve XHTTP H3 port");
    let udp_addr = udp.local_addr().expect("XHTTP H3 address");
    let socks_socket = crate::test_ports::reserve_v4_tcp().expect("reserve sibling SOCKS port");
    let socks_addr = socks_socket.local_addr().expect("SOCKS address");
    let materials = rcgen::generate_simple_self_signed(vec![NAME.to_owned()]).expect("test certificate");
    let doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "vless-xhttp-h3",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": udp_addr.port(), "networks": ["udp"]},
                "settings": {"users": [{"uuid": ACCOUNT}], "udpRelay": false},
                "security": {"type": "tls", "settings": {"alpn": ["h3"], "certificates": [{
                    "cert": pem("CERTIFICATE", materials.cert.der()),
                    "key": pem("PRIVATE KEY", &materials.signing_key.serialize_der())
                }]}},
                "transport": {"type": "xhttp", "settings": {
                    "host": NAME, "path": "/mixed", "mode": "packet-up", "httpVersions": ["h3"]
                }}
            },
            {
                "tag": "sibling-socks",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": socks_addr.port()},
                "settings": {"udpRelay": false}
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json(&doc.to_string()).expect("native configuration");
    let poll = Duration::from_millis(10);
    let handshake = SocksHandshakePolicy::new(BOUND, poll).expect("handshake policy");
    let session = SocksSessionPolicy::new(handshake, BOUND, poll).expect("session policy");
    let listener = SocksListenerPolicy::new(8, 8, poll, BOUND, session).expect("listener policy");
    let policy = CoreHostPolicy::new(2, listener, poll, poll, BOUND + BOUND).expect("host policy");
    let prepared = ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, PlatformNetwork::default(), policy)
        .prepare().expect("prepare cohosted XHTTP H3 and SOCKS");
    drop((udp, socks_socket));
    let core = prepared.start().expect("start cohosted Core");
    let control = core.control();
    let mut roots = RootCertStore::empty();
    roots.add(materials.cert.der().clone()).expect("trust test certificate");

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("client runtime")
        .block_on(async {
            let xhttp_target = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await.expect("bind XHTTP target");
            let xhttp_target_port = xhttp_target.local_addr().expect("XHTTP target addr").port();
            let socks_target = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await.expect("bind sibling echo target");
            let socks_target_port = socks_target.local_addr().expect("sibling target addr").port();

            let xhttp_peer = tokio::spawn(async move {
                let (mut conn, _) = xhttp_target.accept().await.expect("accept XHTTP tunnel");
                let mut head = [0u8; 6];
                conn.read_exact(&mut head).await.expect("read XHTTP uplink");
                assert_eq!(&head, b"uplink");
                conn.write_all(b"ready!").await.expect("write XHTTP banner");
                let mut rest = [0u8; 16];
                let _ = conn.read(&mut rest).await;
            });
            let socks_peer = tokio::spawn(async move {
                let (mut conn, _) = socks_target.accept().await.expect("accept sibling SOCKS tunnel");
                let mut buf = [0u8; 5];
                for expected in [b"ping1", b"ping2"] {
                    conn.read_exact(&mut buf).await.expect("read sibling ping");
                    assert_eq!(&buf, expected);
                    conn.write_all(&buf).await.expect("echo sibling ping");
                }
            });

            // Establish live sibling SOCKS5 stream first and verify initial roundtrip.
            let mut sibling = tokio::net::TcpStream::connect(socks_addr)
                .await.expect("connect sibling SOCKS");
            sibling.write_all(&[0x05, 0x01, 0x00]).await.expect("SOCKS greeting");
            let mut greet_reply = [0u8; 2];
            sibling.read_exact(&mut greet_reply).await.expect("SOCKS greeting reply");
            assert_eq!(greet_reply, [0x05, 0x00]);
            let mut connect_req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
            connect_req.extend_from_slice(&socks_target_port.to_be_bytes());
            sibling.write_all(&connect_req).await.expect("SOCKS connect");
            let mut connect_reply = [0u8; 10];
            sibling.read_exact(&mut connect_reply).await.expect("SOCKS connect reply");
            assert_eq!(connect_reply[1], 0x00);
            sibling.write_all(b"ping1").await.expect("sibling ping1");
            let mut pong = [0u8; 5];
            sibling.read_exact(&mut pong).await.expect("sibling pong1");
            assert_eq!(&pong, b"ping1");

            // Establish live VLESS+XHTTP H3 session and confirm data flows before targeted stop.
            let counts = Arc::new(LiveCounts::default());
            let runtime = Arc::new(TrackedRuntime::new(Arc::clone(&counts.tasks)));
            let endpoint = H3EndpointOwner::client(
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                weneed_h3_transport::tls::client_config(roots).expect("H3 client TLS"),
                &counts,
                &runtime,
            )
            .expect("H3 client endpoint");
            let mut h3 = H3ClientConnection::connect(&endpoint, udp_addr, NAME, &counts)
                .await.expect("connect H3 XHTTP");
            let mut h3_sender = h3.send_request_handle();
            let session_id = "00000000-0000-4000-8000-000000000099";
            let mut uplink =
                Vec::from(b"\x00\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\xcc\xdd\xee\xff\x00\x01");
            uplink.extend_from_slice(&xhttp_target_port.to_be_bytes());
            uplink.extend_from_slice(b"\x01\x7f\x00\x00\x01uplink");
            let get = request(Method::GET, session_id).body(()).expect("GET request");
            let post = request(Method::POST, session_id)
                .header("content-length", uplink.len())
                .body(())
                .expect("POST request");
            let mut downlink = h3_sender.send_request(get).await.expect("send H3 downlink");
            downlink.finish().await.expect("finish H3 GET");
            let uploaded = h3.post(post, Bytes::copy_from_slice(&uplink), &counts)
                .await.expect("H3 uplink POST");
            assert_eq!(uploaded.status, StatusCode::OK);
            assert_eq!(downlink.recv_response().await.expect("H3 downlink headers").status(), StatusCode::OK);
            let mut got = Vec::new();
            while got.len() < 8 {
                let mut chunk = tokio::time::timeout(BOUND, downlink.recv_data())
                    .await.expect("timed out reading XHTTP H3 banner")
                    .expect("H3 downlink chunk")
                    .expect("expected banner bytes before EOF");
                while bytes::Buf::has_remaining(&chunk) {
                    let slice = bytes::Buf::chunk(&chunk);
                    got.extend_from_slice(slice);
                    let len = slice.len();
                    bytes::Buf::advance(&mut chunk, len);
                }
            }
            assert_eq!(&got[..8], b"\x00\x00ready!");

            // Trigger targeted stop on VLESS+XHTTP H3 inbound only.
            assert!(control.request_stop_vless_inbound(0), "targeted stop must succeed for VLESS+XHTTP H3");
            tokio::time::timeout(BOUND, xhttp_peer)
                .await.expect("live XHTTP H3 session did not terminate on targeted stop")
                .expect("XHTTP target task panicked");
            assert!(
                !control.status().shutdown_requested(),
                "targeted VLESS+XHTTP H3 stop must not request full Core shutdown"
            );

            // Sibling live SOCKS5 session must remain fully operational.
            sibling.write_all(b"ping2").await.expect("sibling ping2 after targeted stop");
            sibling.read_exact(&mut pong).await.expect("sibling pong2 after targeted stop");
            assert_eq!(&pong, b"ping2");
            tokio::time::timeout(BOUND, socks_peer)
                .await.expect("sibling SOCKS echo did not finish")
                .expect("sibling SOCKS task panicked");
            drop(sibling);
            drop(downlink);
            drop(h3_sender);
            let _ = h3.close().await;
            let _ = endpoint.close_and_drain().await;
        });

    let report = core.shutdown().expect("join cohosted Core");
    assert!(report.is_clean(), "{report:?}");
}

async fn tls_probe(address: SocketAddr, roots: RootCertStore, offers: &[&[u8]]) -> Option<Vec<u8>> {
    let mut config = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions().expect("test TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = offers.iter().map(|offer| offer.to_vec()).collect();
    let conn = ClientConnection::new(Arc::new(config), ServerName::try_from(NAME).expect("test name"))
        .expect("initialize TLS client");
    let tcp = tokio::net::TcpStream::connect(address).await.expect("connect XHTTP listener");
    let mut tls = RustlsAsyncStream::from_client(tcp, conn);
    tls.complete_client_handshake().await.expect("real TLS handshake");
    tls.negotiated_alpn().map(<[u8]>::to_vec)
}

fn pem(label: &str, der: &[u8]) -> String {
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        Base64::encode_string(der)
    )
}

fn request(method: Method, session: &str) -> http::request::Builder {
    let suffix = if method == Method::POST { "/0" } else { "" };
    Request::builder()
        .method(method)
        .uri(format!("https://{NAME}/mixed/{session}{suffix}"))
        .header(
            "referer",
            format!("https://{NAME}/mixed?x_padding={}", "X".repeat(200)),
        )
}

#[allow(
    clippy::too_many_lines,
    reason = "end-to-end mixed H2 and H3 xhttp exchange test helper"
)]
async fn exchange(
    tcp_address: SocketAddr,
    udp_address: SocketAddr,
    roots: RootCertStore,
    core: crate::CoreControl,
) {
    let mut tls = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots.clone())
    .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let state = ClientConnection::new(Arc::new(tls), ServerName::try_from(NAME).unwrap()).unwrap();
    let tcp = tokio::net::TcpStream::connect(tcp_address).await.unwrap();
    let mut tls = RustlsAsyncStream::from_client(tcp, state);
    tls.complete_client_handshake().await.unwrap();
    assert_eq!(tls.negotiated_alpn(), Some(b"h2".as_slice()));
    let (h2, driver) = h2::client::handshake(tls).await.unwrap();
    let driver = tokio::spawn(driver);

    let counts = Arc::new(LiveCounts::default());
    let runtime = Arc::new(TrackedRuntime::new(Arc::clone(&counts.tasks)));
    let endpoint = H3EndpointOwner::client(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        weneed_h3_transport::tls::client_config(roots).unwrap(),
        &counts,
        &runtime,
    )
    .unwrap();
    let mut h3 = H3ClientConnection::connect(&endpoint, udp_address, NAME, &counts)
        .await
        .unwrap();
    let mut h3_sender = h3.send_request_handle();
    let target = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let target_port = target.local_addr().unwrap().port();
    let session = "00000000-0000-4000-8000-000000000091";
    let mut uplink =
        Vec::from(b"\x00\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\xcc\xdd\xee\xff\x00\x01");
    uplink.extend_from_slice(&target_port.to_be_bytes());
    uplink.extend_from_slice(b"\x01\x7f\x00\x00\x01uplink");
    for (quic_upload, session) in [
        (true, session),
        (false, "00000000-0000-4000-8000-000000000092"),
    ] {
        let reply = async {
            let (mut connection, _) = target.accept().await.unwrap();
            let mut bytes = [0_u8; 6];
            connection.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"uplink");
            if !quic_upload {
                // This H3 downlink is already admitted. A fresh QUIC parent and
                // a fresh TCP connection must not be admitted while it drains.
                core.stop_accepting_listeners();
                let late = endpoint.endpoint().connect(udp_address, NAME).expect("late QUIC attempt");
                assert!(!matches!(tokio::time::timeout(Duration::from_secs(1), late).await, Ok(Ok(_))));
                assert!(tokio::net::TcpStream::connect(tcp_address).await.is_err());
            }
            connection.write_all(b"downlink").await.unwrap();
            connection.shutdown().await.unwrap();
        };
        let relay = async {
            let get = request(Method::GET, session).body(()).unwrap();
            let post = request(Method::POST, session)
                .header("content-length", uplink.len())
                .body(())
                .unwrap();
            if quic_upload {
                let (downlink, _) = h2
                    .clone()
                    .ready()
                    .await
                    .unwrap()
                    .send_request(get, true)
                    .unwrap();
                let uploaded = h3
                    .post(post, Bytes::copy_from_slice(&uplink), &counts)
                    .await
                    .unwrap();
                assert_eq!(uploaded.status, StatusCode::OK);
                let response = downlink.await.unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                let mut body = response.into_body();
                let mut bytes = Vec::new();
                while let Some(chunk) = body.data().await {
                    bytes.extend_from_slice(&chunk.unwrap());
                }
                assert_eq!(bytes, b"\x00\x00downlink");
            } else {
                let mut downlink = h3_sender.send_request(get).await.unwrap();
                downlink.finish().await.unwrap();
                let (uploaded, mut body) = h2
                    .clone()
                    .ready()
                    .await
                    .unwrap()
                    .send_request(post, false)
                    .unwrap();
                body.send_data(Bytes::copy_from_slice(&uplink), true)
                    .unwrap();
                assert_eq!(uploaded.await.unwrap().status(), StatusCode::OK);
                assert_eq!(
                    downlink.recv_response().await.unwrap().status(),
                    StatusCode::OK
                );
                assert_eq!(
                    recv_full_body(&mut downlink).await.unwrap(),
                    b"\x00\x00downlink"
                );
            }
        };
        tokio::join!(reply, relay);
    }
    drop(h3_sender);
    h3.close().await.unwrap();
    endpoint.close_and_drain().await.unwrap();
    assert_eq!(counts.snapshot(), Snapshot::ZERO);
    drop(h2);
    driver.abort();
    let _ = driver.await;
}
