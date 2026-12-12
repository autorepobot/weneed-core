// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use base64ct::{Base64, Encoding};
use quinn::crypto::rustls::{HandshakeData, QuicServerConfig};
use rustls::pki_types::PrivatePkcs8KeyDer;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::FirstAddress;

use crate::vless_quic::client::DOQ_PROTOCOL_ERROR;
use crate::{
    ConfiguredCoreInstanceBuilder, CoreHostPolicy, PlatformNetwork, SocksHandshakePolicy,
    SocksListenerPolicy, SocksSessionPolicy,
};

const DOQ_REQUEST_CANCELLED: u32 = 3;

const SERVER_NAME: &str = "doq.invalid";
const ROOT_BUDGET: Duration = Duration::from_secs(20);

#[derive(Clone, Copy)]
enum Reply {
    Answer,
    Reset,
    NoFin,
    MissingFinLimit,
    NonzeroId,
    ExtraBytes,
    TcpKeepalive,
    ShortFrame,
    UnsolicitedStream,
}

const EXCHANGES: &[(&str, Reply)] = &[
    ("first", Reply::Answer),
    ("second", Reply::Answer),
    ("reset", Reply::Reset),
    ("after-reset", Reply::Answer),
    ("missing-fin", Reply::NoFin),
    ("after-missing-fin", Reply::Answer),
    ("first-late", Reply::NoFin),
    ("second-late", Reply::MissingFinLimit),
    ("after-fin-limit", Reply::Answer),
    ("wrong-id", Reply::NonzeroId),
    ("extra-data", Reply::ExtraBytes),
    ("keepalive", Reply::TcpKeepalive),
    ("short-frame", Reply::ShortFrame),
    ("server-stream", Reply::UnsolicitedStream),
    ("recovered", Reply::Answer),
];

struct TrustFile(PathBuf);

impl Drop for TrustFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[test]
fn native_doq_reuses_healthy_connections_and_retires_wire_violations() {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async { tokio::time::timeout(ROOT_BUDGET, run()).await.unwrap() });
        })
        .unwrap()
        .join()
        .unwrap();
}

async fn run() {
    let material = rcgen::generate_simple_self_signed(vec![SERVER_NAME.into()]).unwrap();
    let root =
        TrustFile(std::env::temp_dir().join(format!("weneed-doq-{}.pem", std::process::id())));
    std::fs::write(
        &root.0,
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            Base64::encode_string(material.cert.der()),
        ),
    )
    .unwrap();
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![material.cert.der().clone()],
        PrivatePkcs8KeyDer::from(material.signing_key.serialize_der()).into(),
    )
    .unwrap();
    tls.alpn_protocols = vec![b"doq".to_vec()];
    let endpoint = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap())),
        (Ipv4Addr::LOCALHOST, 0).into(),
    )
    .unwrap();
    let upstream = endpoint.local_addr().unwrap();
    let reservation = crate::test_ports::reserve_v4_tcp().unwrap();
    let socks = reservation.local_addr().unwrap();
    let mut json = json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"socks","protocol":"socks","settings":{"versions":["5"],"udpRelay":false},
            "listen":{"address":"127.0.0.1","port":socks.port()}}],
        "dns":{"ipStrategy":"ipv4Only","cache":{"enabled":false},"timeoutSecs":5,"final":"doq",
            "resolvers":[{"tag":"doq","type":"quic","server":{"address":"127.0.0.1","port":upstream.port()},
            "tls":{"serverName":SERVER_NAME,"trustAutoReload":false,"trust":{"caCertFiles":[root.0]}}}]},
        "outbound":[{"tag":"direct","protocol":"direct"}],"route":{"final":"direct"}
    });
    json["dns"]["resolvers"][0]["tls"]["alpn"] = json!(["h3"]);
    assert!(
        parse_native_config_json(&json.to_string())
            .unwrap_err()
            .to_string()
            .contains(".tls.alpn")
    );
    json["dns"]["resolvers"][0]["tls"]
        .as_object_mut()
        .unwrap()
        .remove("alpn");
    let config = parse_native_config_json(&json.to_string()).unwrap();
    let budget = Duration::from_secs(6);
    let poll = Duration::from_millis(10);
    let handshake = SocksHandshakePolicy::new(budget, poll).unwrap();
    let session = SocksSessionPolicy::new(handshake, budget, poll).unwrap();
    let listener = SocksListenerPolicy::new(4, 4, poll, budget, session).unwrap();
    let policy = CoreHostPolicy::new(1, listener, poll, poll, budget + budget).unwrap();
    let prepared = ConfiguredCoreInstanceBuilder::new(
        config,
        FirstAddress,
        PlatformNetwork::default(),
        policy,
    )
    .prepare()
    .unwrap();
    drop(reservation);
    let core = prepared.start().unwrap();

    let echo = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let destination = echo.local_addr().unwrap();
    let echo_task = async {
        for _ in EXCHANGES
            .iter()
            .filter(|(_, reply)| matches!(reply, Reply::Answer))
        {
            let (mut peer, _) = echo.accept().await.unwrap();
            let mut bytes = [0; 4];
            peer.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"ping");
            peer.write_all(b"pong").await.unwrap();
        }
    };
    tokio::join!(
        exercise_socks(socks, destination.port()),
        serve(&endpoint),
        echo_task
    );
    tokio::task::spawn_blocking(move || core.shutdown().unwrap())
        .await
        .unwrap();
    endpoint.close(0u32.into(), b"complete");
    endpoint.wait_idle().await;
}

async fn exercise_socks(address: SocketAddr, port: u16) {
    for &(label, reply) in EXCHANGES {
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        stream.write_all(&[5, 1, 0]).await.unwrap();
        let mut greeting = [0; 2];
        stream.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 0]);
        let domain = format!("{label}.invalid");
        let mut request = vec![5, 1, 0, 3, u8::try_from(domain.len()).unwrap()];
        request.extend_from_slice(domain.as_bytes());
        request.extend_from_slice(&port.to_be_bytes());
        stream.write_all(&request).await.unwrap();
        let mut head = [0; 4];
        stream.read_exact(&mut head).await.unwrap();
        assert_eq!(
            head[..3],
            [5, if matches!(reply, Reply::Answer) { 0 } else { 3 }, 0],
            "{label}"
        );
        let mut tail = vec![0; if head[3] == 1 { 6 } else { 18 }];
        stream.read_exact(&mut tail).await.unwrap();
        if matches!(reply, Reply::Answer) {
            stream.write_all(b"ping").await.unwrap();
            let mut data = [0; 4];
            stream.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"pong", "{label}");
        }
    }
}

async fn serve(endpoint: &quinn::Endpoint) {
    let mut connection = None;
    let mut parents = 0;
    for &(label, reply) in EXCHANGES {
        if connection.is_none() {
            let parent = endpoint.accept().await.unwrap().await.unwrap();
            let data = parent
                .handshake_data()
                .unwrap()
                .downcast::<HandshakeData>()
                .unwrap();
            assert_eq!(data.protocol.as_deref(), Some(b"doq".as_slice()));
            connection = Some(parent);
            parents += 1;
        }
        let parent = connection.as_ref().unwrap();
        let (mut send, mut recv) = parent.accept_bi().await.unwrap();
        let frame = recv.read_to_end(512).await.unwrap();
        assert_eq!(
            usize::from(u16::from_be_bytes(frame[..2].try_into().unwrap())),
            frame.len() - 2
        );
        let query = &frame[2..];
        assert_eq!(query[..2], [0, 0]);
        assert_eq!(query[10..12], [0, 1]);
        assert_eq!(query.len() % 128, 0);
        assert_eq!(query[12], u8::try_from(label.len()).unwrap());
        assert_eq!(&query[13..13 + label.len()], label.as_bytes());
        if matches!(reply, Reply::Reset) {
            send.reset(DOQ_REQUEST_CANCELLED.into()).unwrap();
            continue;
        }
        if matches!(reply, Reply::UnsolicitedStream) {
            let mut unsolicited = parent.open_uni().await.unwrap();
            unsolicited
                .write_all(b"invalid unsolicited server stream")
                .await
                .unwrap();
            unsolicited.finish().unwrap();
        } else {
            send_answer(&mut send, query, label, reply).await;
        }
        match reply {
            Reply::Answer => assert_eq!(send.stopped().await.unwrap(), None),
            Reply::NoFin => {
                assert_eq!(
                    send.stopped().await.unwrap(),
                    Some(DOQ_PROTOCOL_ERROR.into())
                );
            }
            Reply::Reset => unreachable!("reset response completed"),
            _ => {
                let quinn::ConnectionError::ApplicationClosed(error) = parent.closed().await else {
                    panic!("expected DOQ_PROTOCOL_ERROR for {label}");
                };
                assert_eq!(error.error_code, DOQ_PROTOCOL_ERROR.into(), "{label}");
                connection = None;
            }
        }
    }
    assert_eq!(parents, 7);
}

async fn send_answer(send: &mut quinn::SendStream, query: &[u8], label: &str, reply: Reply) {
    let question_end = 12 + 1 + label.len() + 1 + 7 + 1 + 4;
    let mut response = vec![0; 12];
    response[2..8].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1]);
    response.extend_from_slice(&query[12..question_end]);
    response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 127, 0, 0, 1]);
    match reply {
        Reply::NonzeroId => response[1] = 1,
        Reply::TcpKeepalive => {
            response[11] = 1;
            response.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 6, 0, 11, 0, 2, 0, 1]);
        }
        _ => {}
    }
    send.write_all(&u16::try_from(response.len()).unwrap().to_be_bytes())
        .await
        .unwrap();
    let body = if matches!(reply, Reply::ShortFrame) {
        &response[..4]
    } else {
        &response
    };
    send.write_all(body).await.unwrap();
    if matches!(reply, Reply::ExtraBytes) {
        send.write_all(&[0xa5]).await.unwrap();
    }
    if !matches!(reply, Reply::NoFin | Reply::MissingFinLimit) {
        send.finish().unwrap();
    }
}
