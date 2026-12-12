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
        .stack_size(crate::xhttp_h3_server::SERVER_THREAD_STACK_BYTES)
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
                "security":{"type":"tls","settings":{"certificates":[{
                    "cert":pem("CERTIFICATE", materials.cert.der()),
                    "key":pem("PRIVATE KEY", &materials.signing_key.serialize_der())
                }]}},
                "transport":{"type":"xhttp","settings":{
                    "host":NAME,"path":"/mixed","mode":"packet-up","httpVersions":["h3","h2"]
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
            tokio::time::timeout(BOUND, exchange(tcp_address, udp_address, roots))
                .await
                .unwrap();
        });
    core.shutdown().unwrap();
    TcpListener::bind(tcp_address).unwrap();
    UdpSocket::bind(udp_address).unwrap();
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
async fn exchange(tcp_address: SocketAddr, udp_address: SocketAddr, roots: RootCertStore) {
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
