// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Per-outbound and route-overridden anti-DPI datapath transforms
//! (`tcpFragment`, `tlsSpoof`, and `udpNoise`).

use weneed_routing_core::InclusiveRangeU64;

pub mod tcp_fragment;
pub mod tls_spoof;
pub mod udp_noise;
mod write_wake;

pub use tcp_fragment::{AntiDpiTcpConfig, AntiDpiTcpStream, MaybeAntiDpiTcpStream};
pub use tls_spoof::TcpSpoofBindContext;
pub use udp_noise::UdpNoiseSender;

#[must_use]
pub fn sample_range_u64(range: InclusiveRangeU64) -> u64 {
    if range.min >= range.max {
        return range.min;
    }
    let mut buf = [0_u8; 8];
    if aws_lc_rs::rand::fill(&mut buf).is_err() {
        return range.min;
    }
    let span = range.max - range.min;
    if span == u64::MAX {
        u64::from_le_bytes(buf)
    } else {
        range.min + (u64::from_le_bytes(buf) % (span + 1))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use weneed_routing_core::{
        InclusiveRangeU8, InclusiveRangeU64, TcpFragmentMode, TcpFragmentPlan, TlsSpoofMethod,
        TlsSpoofPlan, UdpNoiseApplyTo, UdpNoisePacketPlan, UdpNoisePayloadKind, UdpNoisePlan,
    };

    use super::*;

    fn parse_tls_records(mut bytes: &[u8]) -> Vec<Vec<u8>> {
        let mut records = Vec::new();
        while !bytes.is_empty() {
            assert!(bytes.len() >= 5, "truncated TLS record header");
            assert_eq!(bytes[0], 0x16, "expected handshake content type");
            let len = usize::from(u16::from_be_bytes([bytes[3], bytes[4]]));
            assert!(len > 0 && 5 + len <= bytes.len(), "invalid TLS record length");
            records.push(bytes[5..5 + len].to_vec());
            bytes = &bytes[5 + len..];
        }
        records
    }

    #[tokio::test]
    async fn tls_sni_split_record_and_packet_reassemble_intact_over_loopback() {
        let real_hello = tls_spoof::build_decoy_client_hello("real.example.test");
        let (_, _, sni) = tls_spoof::extract_tls_client_hello_sni(&real_hello).unwrap();
        assert_eq!(sni, "real.example.test");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let (mut srv, _) = listener.accept().await.unwrap();
            let mut out = Vec::new();
            srv.read_to_end(&mut out).await.unwrap();
            out
        });

        let sock = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut stream = AntiDpiTcpStream::new(
            sock,
            AntiDpiTcpConfig {
                fragment: Some(TcpFragmentPlan {
                    enabled: true,
                    mode: TcpFragmentMode::TlsSni {
                        split_packet: true,
                        split_record: true,
                        ack_fallback_ms: 1,
                    },
                }),
                tls_spoof: None,
                is_direct: true,
                spoof_bind: TcpSpoofBindContext::default(),
            },
        );
        stream.write_all(&real_hello).await.unwrap();
        stream.shutdown().await.unwrap();
        drop(stream);

        let received = server_task.await.unwrap();
        let records = parse_tls_records(&received);
        assert!(
            records.len() >= 2,
            "tlsSni with splitRecord=true must produce 2+ TLS handshake records, got {}",
            records.len()
        );
        let reassembled: Vec<u8> = records.into_iter().flatten().collect();
        assert_eq!(reassembled.as_slice(), &real_hello[5..]);
    }

    #[tokio::test]
    async fn tls_hello_and_tcp_segment_preserve_bytes_over_loopback() {
        let real_hello = tls_spoof::build_decoy_client_hello("hello.example.test");

        // 1. tlsHello
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv1 = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await.unwrap();
            buf
        });
        let sock = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut s1 = AntiDpiTcpStream::new(
            sock,
            AntiDpiTcpConfig {
                fragment: Some(TcpFragmentPlan {
                    enabled: true,
                    mode: TcpFragmentMode::TlsHello {
                        length_sequence_bytes: Box::new([InclusiveRangeU64 { min: 10, max: 10 }]),
                        interval_sequence_ms: Box::new([InclusiveRangeU64 { min: 0, max: 0 }]),
                        max_splits: InclusiveRangeU64 { min: 3, max: 3 },
                    },
                }),
                tls_spoof: None,
                is_direct: false,
                spoof_bind: TcpSpoofBindContext::default(),
            },
        );
        s1.write_all(&real_hello).await.unwrap();
        s1.shutdown().await.unwrap();
        drop(s1);
        let recv1 = srv1.await.unwrap();
        let parsed_records = parse_tls_records(&recv1);
        assert!(parsed_records.len() >= 2);
        assert_eq!(
            parsed_records.into_iter().flatten().collect::<Vec<u8>>(),
            &real_hello[5..]
        );

        // 2. tcpSegment (packets 1..=2) across 3 writes
        let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let srv2 = tokio::spawn(async move {
            let (mut s, _) = listener2.accept().await.unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await.unwrap();
            buf
        });
        let sock2 = tokio::net::TcpStream::connect(addr2).await.unwrap();
        let mut s2 = AntiDpiTcpStream::new(
            sock2,
            AntiDpiTcpConfig {
                fragment: Some(TcpFragmentPlan {
                    enabled: true,
                    mode: TcpFragmentMode::TcpSegment {
                        packets: InclusiveRangeU64 { min: 1, max: 2 },
                        length_sequence_bytes: Box::new([InclusiveRangeU64 { min: 4, max: 4 }]),
                        interval_sequence_ms: Box::new([InclusiveRangeU64 { min: 0, max: 0 }]),
                        max_splits: InclusiveRangeU64 { min: 0, max: 0 },
                    },
                }),
                tls_spoof: None,
                is_direct: true,
                spoof_bind: TcpSpoofBindContext::default(),
            },
        );
        s2.write_all(b"FIRST_WRITE_").await.unwrap();
        s2.write_all(b"SECOND_WRITE_").await.unwrap();
        s2.write_all(b"THIRD_WRITE").await.unwrap();
        s2.shutdown().await.unwrap();
        drop(s2);
        let recv2 = srv2.await.unwrap();
        assert_eq!(recv2, b"FIRST_WRITE_SECOND_WRITE_THIRD_WRITE");
    }

    #[tokio::test]
    async fn tls_spoof_fails_closed_before_sending_client_hello_and_passes_non_tls() {
        let real_hello = tls_spoof::build_decoy_client_hello("secret.example.test");
        let matching_hello = tls_spoof::build_decoy_client_hello("decoy.example.test");
        let spoof_plan = TlsSpoofPlan {
            enabled: true,
            server_name: Some("decoy.example.test".into()),
            method: TlsSpoofMethod::WrongSequence,
        };

        // 1. Mismatched SNI ClientHello MUST fail closed without leaking a single byte over loopback.
        for is_direct in [false, true] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = tokio::spawn(async move {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut buf = Vec::new();
                s.read_to_end(&mut buf).await.unwrap();
                buf
            });
            let sock = tokio::net::TcpStream::connect(addr).await.unwrap();
            let mut stream = AntiDpiTcpStream::new(
                sock,
                AntiDpiTcpConfig {
                    fragment: None,
                    tls_spoof: Some(spoof_plan.clone()),
                    is_direct,
                    spoof_bind: TcpSpoofBindContext::default(),
                },
            );
            let write_res = stream.write_all(&real_hello).await;
            assert!(
                write_res.is_err(),
                "unprivileged tlsSpoof must fail closed before transmitting ClientHello"
            );
            drop(stream);
            let leaked = srv.await.unwrap();
            assert!(
                leaked.is_empty(),
                "failed tlsSpoof leaked {} bytes of real ClientHello!",
                leaked.len()
            );
        }

        // 2. Non-TLS traffic & matching-SNI TLS on direct pass through transparently.
        for payload in [b"GET / HTTP/1.1\r\n\r\n".as_slice(), matching_hello.as_slice()] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = tokio::spawn(async move {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut buf = Vec::new();
                s.read_to_end(&mut buf).await.unwrap();
                buf
            });
            let sock = tokio::net::TcpStream::connect(addr).await.unwrap();
            let mut stream = AntiDpiTcpStream::new(
                sock,
                AntiDpiTcpConfig {
                    fragment: None,
                    tls_spoof: Some(spoof_plan.clone()),
                    is_direct: true,
                    spoof_bind: TcpSpoofBindContext::default(),
                },
            );
            stream.write_all(payload).await.unwrap();
            stream.shutdown().await.unwrap();
            drop(stream);
            let recv = srv.await.unwrap();
            assert_eq!(recv.as_slice(), payload);
        }
    }

    #[tokio::test]
    async fn udp_noise_emits_filtered_noise_before_app_datagram_and_respects_reset_secs() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let plan = Arc::new(UdpNoisePlan {
            enabled: true,
            reset_secs: InclusiveRangeU64 { min: 60, max: 60 },
            packets: Box::new([
                UdpNoisePacketPlan {
                    kind: UdpNoisePayloadKind::Bytes(Box::from(*b"IPV6_ONLY")),
                    delay_ms: InclusiveRangeU64 { min: 0, max: 0 },
                    apply_to: UdpNoiseApplyTo::Ipv6,
                },
                UdpNoisePacketPlan {
                    kind: UdpNoisePayloadKind::Random {
                        length: InclusiveRangeU64 { min: 12, max: 12 },
                        byte_range: InclusiveRangeU8 { min: 0x30, max: 0x39 },
                    },
                    delay_ms: InclusiveRangeU64 { min: 0, max: 0 },
                    apply_to: UdpNoiseApplyTo::Ipv4,
                },
                UdpNoisePacketPlan {
                    kind: UdpNoisePayloadKind::Bytes(Box::from(*b"PRE_NOISE")),
                    delay_ms: InclusiveRangeU64 { min: 0, max: 0 },
                    apply_to: UdpNoiseApplyTo::Both,
                },
            ]),
        });

        let mut sender = UdpNoiseSender::new(plan);
        sender
            .send_noise_if_needed(server_addr.ip(), |pkt| {
                let c = &client;
                async move { c.send_to(&pkt, server_addr).await.map(|_| ()) }
            })
            .await
            .unwrap();
        client.send_to(b"APP_DATA", server_addr).await.unwrap();
        sender.record_app_activity();

        // Immediate second call before 60s reset_secs must emit zero additional noise packets.
        let mut extra_noise = 0_usize;
        sender
            .send_noise_if_needed(server_addr.ip(), |_| {
                extra_noise += 1;
                async { Ok(()) }
            })
            .await
            .unwrap();
        assert_eq!(extra_noise, 0);

        let mut rx = [0_u8; 64];
        let (n1, _) = server.recv_from(&mut rx).await.unwrap();
        assert_eq!(n1, 12);
        assert!(rx[..n1].iter().all(|&b| (0x30..=0x39).contains(&b)));
        let (n2, _) = server.recv_from(&mut rx).await.unwrap();
        assert_eq!(&rx[..n2], b"PRE_NOISE");
        let (n3, _) = server.recv_from(&mut rx).await.unwrap();
        assert_eq!(&rx[..n3], b"APP_DATA");
    }
}
