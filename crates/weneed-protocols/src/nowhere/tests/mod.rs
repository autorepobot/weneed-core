// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Unit and loopback integration tests for the Nowhere (`NW3`) protocol engine.

mod egress_loopback;
mod fixture;
#[cfg(all(feature = "quic", feature = "udp-relay"))]
mod quic_loopback;
#[cfg(all(feature = "quic", feature = "udp-relay"))]
mod quic_pool_limits;
#[cfg(all(feature = "quic", feature = "udp-relay"))]
mod quic_receipts;
#[cfg(all(feature = "quic", feature = "udp-relay"))]
mod setup_io;
mod tls_loopback;

use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use weneed_nowhere_wire::auth::SharedKey;
use weneed_nowhere_wire::morph::{
    MorphCipher, MorphGrade, MorphKeys, MorphPreludePolicy, MorphSequence,
    generate_tcp_client_header, verify_and_decode_tcp_prelude,
};
use weneed_nowhere_wire::wire::{Request, SetupResult};
use weneed_routing_core::{Destination, DomainName, Host, Network};

use super::address::{encode_tcp_request, expect_setup_ready, read_request, send_setup_result};
use super::morph_tcp::MorphTcpStream;

struct ShortWriteAdapter<IO> {
    inner: IO,
}

impl<IO: AsyncRead + Unpin> AsyncRead for ShortWriteAdapter<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for ShortWriteAdapter<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let cap = buf.len().min(3);
        Pin::new(&mut self.inner).poll_write(cx, &buf[..cap])
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn request_streaming_reader_never_overreads_following_payload() {
    for host in [
        Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        Host::Ip(IpAddr::from([0x2a; 16])),
        Host::Domain(DomainName::new("portal.example").expect("valid test domain")),
    ] {
        let dest = Destination::new(Network::Tcp, host, 0xbeef);
        let mut wire = encode_tcp_request(&dest).expect("encode tcp request");
        wire.push(0x7a);
        let mut cursor = wire.as_slice();
        let decoded = read_request(&mut cursor, None).await.expect("decode tcp");
        assert!(matches!(decoded, Request::Tcp(_)));
        assert_eq!(cursor, &[0x7a]);
    }

    let udp_and_extra = [0xff_u8, 0x33_u8];
    let mut cursor = &udp_and_extra[1..];
    let decoded = read_request(&mut cursor, Some(udp_and_extra[0]))
        .await
        .expect("decode udp ignoring reserved bits");
    assert_eq!(decoded, Request::Udp);
    assert_eq!(cursor, &[0x33]);
}

#[tokio::test]
async fn setup_result_consumes_single_byte_and_maps_all_rejections() {
    for status in [
        SetupResult::Ready,
        SetupResult::InvalidRequest,
        SetupResult::FlowLimit,
        SetupResult::DialFailed,
        SetupResult::InternalError,
    ] {
        let mut buf = Vec::new();
        send_setup_result(&mut buf, status)
            .await
            .expect("write setup result");
        buf.push(0x99);
        let mut reader = buf.as_slice();
        assert_eq!(
            expect_setup_ready(&mut reader).await.is_ok(),
            status == SetupResult::Ready
        );
        assert_eq!(reader.read_u8().await.expect("trailing byte"), 0x99);
    }
}

#[tokio::test]
async fn morph_tcp_stream_preserves_offsets_across_short_writes_and_core_records() {
    let key = SharedKey::parse("0123456789abcdef0123456789abcdef").expect("valid key");
    let morph_keys = MorphKeys::derive(&key);
    let seq = MorphSequence::new_random().expect("random sequence");

    for grade in [MorphGrade::Core, MorphGrade::Full] {
        for cipher in [MorphCipher::Aes128Ctr, MorphCipher::ChaCha20Ietf] {
            for policy in [
                MorphPreludePolicy::Fade,
                MorphPreludePolicy::Low7,
                MorphPreludePolicy::Full8,
            ] {
                let (header, nonce, expected_id, expected_counter) =
                    generate_tcp_client_header(policy, &seq, &morph_keys)
                        .expect("client bootstrap header");
                let (client_raw, mut server_raw) = tokio::io::duplex(17);
                let mut client = MorphTcpStream::new_client(
                    ShortWriteAdapter { inner: client_raw },
                    grade,
                    cipher,
                    &morph_keys,
                    &header,
                    &nonce,
                );

                // Synthesize a TLS 1.3 ApplicationData record (type=23, 0x0303, len=64) followed
                // by a Handshake record (type=22, 0x0303, len=12) to exercise Core passthrough.
                let mut payload = vec![23, 0x03, 0x03, 0x00, 64];
                payload.extend((0u8..64).map(|v| v.wrapping_mul(7)));
                payload.extend_from_slice(&[22, 0x03, 0x03, 0x00, 12]);
                payload.extend_from_slice(b"hello-now3!!");

                let expected_c2s = payload.clone();
                let client_task = tokio::spawn(async move {
                    client.write_all(&payload).await.expect("client write_all");
                    client.flush().await.expect("client flush");
                    let mut reply = vec![0u8; 40];
                    client
                        .read_exact(&mut reply)
                        .await
                        .expect("client read_exact");
                    client.shutdown().await.expect("client shutdown");
                    reply
                });

                let mut wire_header = [0u8; 76];
                server_raw
                    .read_exact(&mut wire_header)
                    .await
                    .expect("server read 76B bootstrap");
                let mut prelude = [0u8; 64];
                prelude.copy_from_slice(&wire_header[..64]);
                let mut rx_nonce = [0u8; 12];
                rx_nonce.copy_from_slice(&wire_header[64..]);
                let (id, counter) = verify_and_decode_tcp_prelude(&prelude, &rx_nonce, &morph_keys)
                    .expect("verify prelude");
                assert_eq!((id, counter), (expected_id, expected_counter));

                let mut server = MorphTcpStream::new_server(
                    ShortWriteAdapter { inner: server_raw },
                    grade,
                    cipher,
                    &morph_keys,
                    &rx_nonce,
                );
                let mut got = vec![0u8; expected_c2s.len()];
                server
                    .read_exact(&mut got)
                    .await
                    .expect("server read_exact");
                assert_eq!(got, expected_c2s);

                let mut s2c = vec![23, 0x03, 0x03, 0x00, 35];
                s2c.extend_from_slice(&[0xa5; 35]);
                server.write_all(&s2c).await.expect("server write_all");
                server.shutdown().await.expect("server shutdown");

                let client_got = client_task.await.expect("client join");
                assert_eq!(client_got, s2c);
            }
        }
    }
}
