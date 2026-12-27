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

#[cfg(target_os = "linux")]
#[test]
fn kernel_receive_never_supplies_userspace_record_eof_evidence() {
    let active = ActiveKtlsState {
        rx: RxBackend::Kernel {
            version: TlsProtoVersion::Tls13,
            plain_buf: Vec::new(),
            plain_pos: 0,
            scratch: Vec::new(),
            hs_frag_buf: Vec::new(),
            peer_close_notify: false,
        },
        tx: TxBackend::Kernel {
            pending_close_notify: false,
            close_notify_sent: false,
        },
        pending_plaintext: Vec::new(),
        pending_plaintext_pos: 0,
        meta: KtlsSessionMetadata {
            alpn_protocol: None,
            protocol_version: Some(ProtocolVersion::TLSv1_3),
            peer_certificates: None,
            server_name: None,
            reality_verification: None,
            effective_max_plaintext: 16_384,
        },
    };
    assert!(!active.is_at_record_boundary());
    assert_eq!(active.observed_eof_boundary(), None);
}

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

#[test]
fn linux_ktls_direction_selection_covers_tx_only_rx_only_bidirectional_and_reduced_limits() {
    let tx_only = KtlsPlan { tx: true, rx: false };
    let rx_only = KtlsPlan { tx: false, rx: true };
    let both = KtlsPlan { tx: true, rx: true };

    // Full 16 KiB limit permits requested kernel offload directions.
    assert_eq!(
        select_linux_ktls_directions(
            tx_only,
            TlsProtoVersion::Tls13,
            TlsAeadKind::Aes128Gcm,
            (6, 6),
            MAX_TLS_PLAINTEXT_LEN,
        ),
        Some(LinuxKtlsDirections {
            can_tx: true,
            can_rx: false,
        })
    );
    assert_eq!(
        select_linux_ktls_directions(
            rx_only,
            TlsProtoVersion::Tls13,
            TlsAeadKind::Aes128Gcm,
            (6, 6),
            MAX_TLS_PLAINTEXT_LEN,
        ),
        Some(LinuxKtlsDirections {
            can_tx: false,
            can_rx: true,
        })
    );
    assert_eq!(
        select_linux_ktls_directions(
            both,
            TlsProtoVersion::Tls13,
            TlsAeadKind::Aes128Gcm,
            (6, 6),
            MAX_TLS_PLAINTEXT_LEN,
        ),
        Some(LinuxKtlsDirections {
            can_tx: true,
            can_rx: true,
        })
    );

    // Reduced negotiated limit (< 16,384) declines kernel TX before ULP/extraction:
    // - TX-only returns None so caller stays in rustls without consuming the connection.
    // - RX-only keeps kernel RX and uses userspace TX (which enforces effective_max_plaintext).
    // - Bidirectional on Linux >= 6.0 declines kernel TX and keeps kernel RX + userspace TX.
    // - Bidirectional on Linux < 6.0 returns None so caller stays in rustls untouched.
    for reduced in [4_096_usize, 16_383_usize] {
        assert_eq!(
            select_linux_ktls_directions(
                tx_only,
                TlsProtoVersion::Tls13,
                TlsAeadKind::Aes128Gcm,
                (6, 6),
                reduced,
            ),
            None,
            "TX-only kTLS must leave connection in rustls for reduced limit {reduced}"
        );
        assert_eq!(
            select_linux_ktls_directions(
                rx_only,
                TlsProtoVersion::Tls13,
                TlsAeadKind::Aes128Gcm,
                (6, 6),
                reduced,
            ),
            Some(LinuxKtlsDirections {
                can_tx: false,
                can_rx: true,
            }),
            "RX-only kTLS stays eligible with userspace TX enforcing {reduced}"
        );
        assert_eq!(
            select_linux_ktls_directions(
                both,
                TlsProtoVersion::Tls13,
                TlsAeadKind::Aes128Gcm,
                (6, 6),
                reduced,
            ),
            Some(LinuxKtlsDirections {
                can_tx: false,
                can_rx: true,
            }),
            "bidirectional kTLS on >= 6.0 declines kernel TX and retains kernel RX for {reduced}"
        );
        assert_eq!(
            select_linux_ktls_directions(
                both,
                TlsProtoVersion::Tls13,
                TlsAeadKind::Aes128Gcm,
                (5, 15),
                reduced,
            ),
            None,
            "bidirectional kTLS on < 6.0 must stay in rustls when reduced limit declines TX"
        );
    }
}

#[tokio::test]
async fn userspace_ktls_enforces_negotiated_record_size_limit_on_plain_and_vectored_writes() {
    use std::io::Read as _;

    let cert = rcgen::generate_simple_self_signed(vec!["ktls.test".to_owned()])
        .expect("generate self-signed cert");
    let cert_der = cert.cert.der().clone();
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()),
    );
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut srv_cfg = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("server TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .expect("server cert");
    srv_cfg.enable_secret_extraction = true;
    srv_cfg.record_size_limit = Some(4_097);

    let mut roots = RootCertStore::empty();
    roots.add(cert_der).expect("add root cert");
    let mut cli_cfg_reduced = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .expect("client TLS 1.3/1.2")
        .with_root_certificates(roots)
        .with_no_client_auth()
        .with_client_hello_profile(crate::browser_tls::profile(
            weneed_config_adapter::BrowserFingerprint::Firefox148,
        ));
    cli_cfg_reduced.enable_secret_extraction = true;

    let mut client = ClientConnection::new(
        Arc::new(cli_cfg_reduced),
        ServerName::try_from("ktls.test").expect("valid DNS name"),
    )
    .expect("client connection");
    let mut server = ServerConnection::new(Arc::new(srv_cfg)).expect("server connection");
    complete_sync_handshake(&mut client, &mut server);

    let negotiated_limit = client.effective_max_plaintext();
    assert_eq!(
        negotiated_limit, 4_096,
        "TLS 1.3 record_size_limit=4097 yields 4096-byte effective plaintext limit"
    );

    // Declined activation on a non-TCP stream must return both client and server
    // rustls connections intact without consuming them.
    let dummy_io = 0_u8;
    let declined_client = try_activate_client_ktls_with_probe(
        &dummy_io,
        |_| None,
        client,
        KtlsPlan { tx: true, rx: true },
        false,
        true,
    )
    .expect("client precheck decline must not error");
    let KtlsActivation::LeaveInRustls(client) = declined_client else {
        panic!("non-TCP probe must leave client connection in rustls");
    };
    let declined_server = try_activate_server_ktls_with_probe(
        &dummy_io,
        |_| None,
        server,
        KtlsPlan { tx: true, rx: true },
        false,
        false,
        true,
    )
    .expect("server precheck decline must not error");
    let KtlsActivation::LeaveInRustls(mut server) = declined_server else {
        panic!("non-TCP probe must leave server connection in rustls");
    };

    // Extract secrets into userspace KtlsStream preserving negotiated effective_max_plaintext.
    let cli_secrets = client
        .dangerous_extract_secrets()
        .expect("extract client secrets");
    let (client_wire, mut server_wire) = tokio::io::duplex(256 * 1024);
    let mut ktls_client = KtlsStream::from_extracted_userspace_with_max_plaintext(
        client_wire,
        ProtocolVersion::TLSv1_3,
        cli_secrets,
        None,
        negotiated_limit,
    )
    .expect("userspace KtlsStream with reduced limit");

    // Write 10,000 B via plain AsyncWrite::write_all and 10,000 B via write_vectored.
    let plain_payload: Vec<u8> = (0..10_000_u32).map(|i| (i % 251) as u8).collect();
    let vec_payload_a: Vec<u8> = (0..3_000_u32).map(|i| ((i * 3) % 251) as u8).collect();
    let vec_payload_b: Vec<u8> = (0..7_000_u32).map(|i| ((i * 5) % 251) as u8).collect();
    let mut expected = plain_payload.clone();
    expected.extend_from_slice(&vec_payload_a);
    expected.extend_from_slice(&vec_payload_b);

    let send_task = tokio::spawn(async move {
        ktls_client
            .write_all(&plain_payload)
            .await
            .expect("plain write_all");
        let mut rem_a = &vec_payload_a[..];
        let mut rem_b = &vec_payload_b[..];
        while !rem_a.is_empty() || !rem_b.is_empty() {
            let slices = [io::IoSlice::new(rem_a), io::IoSlice::new(rem_b)];
            let n = ktls_client
                .write_vectored(&slices)
                .await
                .expect("vectored write");
            assert!(n > 0);
            if n <= rem_a.len() {
                rem_a = &rem_a[n..];
            } else {
                let b_take = n - rem_a.len();
                rem_a = &[];
                rem_b = &rem_b[b_take..];
            }
        }
        ktls_client.shutdown().await.expect("shutdown ktls client");
    });

    let mut raw_wire = Vec::new();
    server_wire
        .read_to_end(&mut raw_wire)
        .await
        .expect("read encrypted TLS wire bytes");
    send_task.await.expect("sender task join");

    // Inspect every on-wire TLS record length before feeding them to rustls ServerConnection.
    let mut off = 0usize;
    let mut record_count = 0usize;
    let max_wire_payload = negotiated_limit + 1 + 16;
    while off < raw_wire.len() {
        let len = usize::from(u16::from_be_bytes([raw_wire[off + 3], raw_wire[off + 4]]));
        assert!(
            len <= max_wire_payload,
            "wire TLS record payload {len} exceeded negotiated cap {max_wire_payload}"
        );
        off += 5 + len;
        record_count += 1;
    }
    assert!(
        record_count >= 5,
        "20,000 B across 4,096 B records must span at least 5 records, got {record_count}"
    );

    // Feed all captured records into the real rustls server enforcing record_size_limit=4097.
    let mut cursor = &raw_wire[..];
    let mut decrypted = Vec::new();
    let mut tmp = [0_u8; 4096];
    while !cursor.is_empty() {
        server.read_tls(&mut cursor).expect("server read_tls");
        server
            .process_new_packets()
            .expect("rustls server must accept all records under negotiated record_size_limit");
        loop {
            match server.reader().read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => decrypted.extend_from_slice(&tmp[..n]),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) => panic!("unexpected server read error: {err}"),
            }
        }
    }
    assert_eq!(decrypted, expected);
}
