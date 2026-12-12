// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::io::Write as _;
use std::sync::Arc;
use rustls::client::UnbufferedClientConnection;
use rustls::pki_types::ServerName;
use rustls::unbuffered::{ConnectionState, EncodeError};
use rustls::{ClientConfig, RootCertStore, ServerConfig, SupportedCipherSuite};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

fn test_cert_and_configs(
    suite: SupportedCipherSuite,
    version: &'static rustls::SupportedProtocolVersion,
) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let cert = rcgen::generate_simple_self_signed(vec!["ktls.test".to_owned()]).unwrap();
    let cert_der = cert.cert.der().clone();
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()),
    );
    let provider = Arc::new(rustls::crypto::CryptoProvider {
        cipher_suites: vec![suite],
        ..rustls::crypto::aws_lc_rs::default_provider()
    });
    let mut server_cfg = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .unwrap();
    server_cfg.enable_secret_extraction = true;

    let mut roots = RootCertStore::empty();
    roots.add(cert_der).unwrap();
    let mut client_cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_cfg.enable_secret_extraction = true;
    (Arc::new(client_cfg), Arc::new(server_cfg))
}

fn complete_sync_handshake(client: &mut ClientConnection, server: &mut ServerConnection) {
    let mut buf = Vec::new();
    while client.is_handshaking() || server.is_handshaking() {
        buf.clear();
        client.write_tls(&mut buf).unwrap();
        if !buf.is_empty() {
            let mut r = &buf[..];
            while !r.is_empty() {
                server.read_tls(&mut r).unwrap();
            }
            server.process_new_packets().unwrap();
        }
        buf.clear();
        server.write_tls(&mut buf).unwrap();
        if !buf.is_empty() {
            let mut r = &buf[..];
            while !r.is_empty() {
                client.read_tls(&mut r).unwrap();
            }
            client.process_new_packets().unwrap();
        }
    }
    // Flush any trailing Finished/NST/CCS packets so sendable_tls is empty on both sides.
    buf.clear();
    while client.wants_write() {
        client.write_tls(&mut buf).unwrap();
    }
    if !buf.is_empty() {
        let mut r = &buf[..];
        while !r.is_empty() {
            server.read_tls(&mut r).unwrap();
        }
        server.process_new_packets().unwrap();
    }
    buf.clear();
    while server.wants_write() {
        server.write_tls(&mut buf).unwrap();
    }
    if !buf.is_empty() {
        let mut r = &buf[..];
        while !r.is_empty() {
            client.read_tls(&mut r).unwrap();
        }
        client.process_new_packets().unwrap();
    }
}

async fn verify_suite_roundtrip(
    suite: SupportedCipherSuite,
    version: &'static rustls::SupportedProtocolVersion,
    proto: ProtocolVersion,
) {
    let (cli_cfg, srv_cfg) = test_cert_and_configs(suite, version);
    let mut client =
        ClientConnection::new(cli_cfg, ServerName::try_from("ktls.test").unwrap()).unwrap();
    let mut server = ServerConnection::new(srv_cfg).unwrap();
    complete_sync_handshake(&mut client, &mut server);

    let cli_secrets = client.dangerous_extract_secrets().unwrap();
    let srv_secrets = server.dangerous_extract_secrets().unwrap();

    let (io_a, io_b) = tokio::io::duplex(256 * 1024);
    let mut ktls_client =
        KtlsStream::from_extracted_userspace(io_a, proto, cli_secrets, None).unwrap();
    let mut ktls_server =
        KtlsStream::from_extracted_userspace(io_b, proto, srv_secrets, None).unwrap();

    // Large payload > 32 KiB exercises multi-record encryption & partial-record reads.
    let tx_payload: Vec<u8> = (0..40_000_u32).map(|i| (i % 251) as u8).collect();
    let tx_clone = tx_payload.clone();
    let reply_payload: Vec<u8> = (0..18_500_u32).map(|i| ((i * 7) % 253) as u8).collect();
    let reply_clone = reply_payload.clone();

    let srv_task = tokio::spawn(async move {
        let mut received = vec![0_u8; tx_clone.len()];
        ktls_server.read_exact(&mut received).await.unwrap();
        assert_eq!(received, tx_clone);
        ktls_server.write_all(&reply_clone).await.unwrap();
        ktls_server.shutdown().await.unwrap();
        // Confirm clean peer close_notify EOF.
        let mut tail = [0_u8; 8];
        let n = ktls_server.read(&mut tail).await.unwrap();
        assert_eq!(n, 0);
    });

    ktls_client.write_all(&tx_payload).await.unwrap();
    ktls_client.flush().await.unwrap();
    let mut got_reply = Vec::new();
    ktls_client.read_to_end(&mut got_reply).await.unwrap();
    assert_eq!(got_reply, reply_payload);
    ktls_client.shutdown().await.unwrap();

    srv_task.await.unwrap();
}

#[tokio::test]
async fn tls13_and_tls12_userspace_ktls_roundtrip_and_close_notify() {
    let p = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256;
    verify_suite_roundtrip(p, &rustls::version::TLS13, ProtocolVersion::TLSv1_3).await;

    let p256 = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384;
    verify_suite_roundtrip(p256, &rustls::version::TLS13, ProtocolVersion::TLSv1_3).await;

    let chacha = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256;
    verify_suite_roundtrip(chacha, &rustls::version::TLS13, ProtocolVersion::TLSv1_3).await;

    let t12_aes =
        rustls::crypto::aws_lc_rs::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256;
    verify_suite_roundtrip(t12_aes, &rustls::version::TLS12, ProtocolVersion::TLSv1_2).await;

    let t12_chacha =
        rustls::crypto::aws_lc_rs::cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256;
    verify_suite_roundtrip(t12_chacha, &rustls::version::TLS12, ProtocolVersion::TLSv1_2).await;
}

#[tokio::test]
async fn tls13_ktls_accepts_new_session_ticket_from_rustls_server() {
    let suite = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256;
    let (cli_cfg, srv_cfg) = test_cert_and_configs(suite, &rustls::version::TLS13);

    // Drive an unbuffered client handshake so we get BOTH KernelConnection AND test live
    // interoperability against a real buffered rustls::ServerConnection sending NewSessionTicket.
    let mut unbuf_client =
        UnbufferedClientConnection::new(cli_cfg, ServerName::try_from("ktls.test").unwrap())
            .unwrap();
    let mut server = ServerConnection::new(srv_cfg).unwrap();
    let mut incoming_for_client = Vec::new();
    let mut sent_finished = false;

    let (cli_secrets, kernel_conn) = loop {
        let status = unbuf_client.process_tls_records(&mut incoming_for_client);
        let discard = status.discard;
        match status.state.unwrap() {
            ConnectionState::EncodeTlsData(mut enc) => {
                let mut out = vec![0_u8; 16384];
                let n = match enc.encode(&mut out) {
                    Ok(n) => n,
                    Err(EncodeError::InsufficientSize(req)) => {
                        out.resize(req.required_size, 0);
                        enc.encode(&mut out).unwrap()
                    }
                    Err(err) => panic!("encode failed: {err:?}"),
                };
                let mut r = &out[..n];
                while !r.is_empty() {
                    server.read_tls(&mut r).unwrap();
                }
                server.process_new_packets().unwrap();
            }
            ConnectionState::TransmitTlsData(tx) => {
                tx.done();
                if !unbuf_client.is_handshaking() && !sent_finished {
                    sent_finished = true;
                }
            }
            ConnectionState::BlockedHandshake => {
                while server.wants_write() {
                    server.write_tls(&mut incoming_for_client).unwrap();
                }
                assert!(
                    !incoming_for_client.is_empty() || sent_finished,
                    "stalled handshake without server flight"
                );
            }
            ConnectionState::WriteTraffic(_) => {
                incoming_for_client.drain(..discard);
                break unbuf_client.dangerous_into_kernel_connection().unwrap();
            }
            ConnectionState::ReadTraffic(_)
            | ConnectionState::ReadEarlyData(_)
            | ConnectionState::Closed => panic!("unexpected state"),
            _ => panic!("unexpected future state"),
        }
        incoming_for_client.drain(..discard);
        if server.is_handshaking() || server.wants_write() {
            while server.wants_write() {
                server.write_tls(&mut incoming_for_client).unwrap();
            }
        }
    };

    // Drain any remaining server NST bytes generated when ServerFinished arrived, and feed
    // them directly over the duplex socket so KtlsStream must decrypt & process NST records!
    let mut nst_and_server_flight = Vec::new();
    while server.wants_write() {
        server.write_tls(&mut nst_and_server_flight).unwrap();
    }
    server.writer().write_all(b"after-nst-ok").unwrap();
    while server.wants_write() {
        server.write_tls(&mut nst_and_server_flight).unwrap();
    }
    server.send_close_notify();
    while server.wants_write() {
        server.write_tls(&mut nst_and_server_flight).unwrap();
    }

    let (io_client, mut io_server) = tokio::io::duplex(64 * 1024);
    let mut ktls_client = KtlsStream::from_extracted_userspace(
        io_client,
        ProtocolVersion::TLSv1_3,
        cli_secrets,
        Some(kernel_conn),
    )
    .unwrap();

    tokio::spawn(async move {
        io_server.write_all(&nst_and_server_flight).await.unwrap();
        io_server.shutdown().await.unwrap();
    });

    let mut received = Vec::new();
    ktls_client.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, b"after-nst-ok");
}
