// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use super::wire::SESSION_VERSION_1;
use super::wire::{YAMUX_FLAG_ACK, YAMUX_FLAG_SYN, YAMUX_HEADER_LEN, YAMUX_INITIAL_WINDOW, YAMUX_TYPE_DATA, YAMUX_TYPE_WINDOW_UPDATE, YAMUX_VERSION, SMUX_VERSION_1, SMUX_VERSION_2, SMUX_CMD_PSH, SMUX_CMD_SYN, SMUX_HEADER_LEN};

mod carrier_progress;
mod flow_control;
mod h2_close;
mod h2_consumption;
mod h2_siblings;
mod opening;
mod padding_io;
mod smux_credit;
mod writer_pressure;
mod yamux_replenishment;

#[tokio::test]
async fn sing_mux_all_protocols_and_padding_roundtrip() {
    for proto in [
        SingMuxProtocol::H2Mux,
        SingMuxProtocol::Smux,
        SingMuxProtocol::Yamux,
    ] {
        for padding in [false, true] {
            let (c_io, s_io) = tokio::io::duplex(256 * 1024);
            let cancel = CancellationToken::new();
            let (client, server) = tokio::join!(
                SingMuxClientSession::connect(c_io, proto, padding, cancel.clone()),
                SingMuxServerSession::accept_connection(s_io, padding, cancel.clone()),
            );
            let client = client.unwrap();
            let mut server = server.unwrap();

            let server_task = tokio::spawn(async move {
                while let Some(mut inbound) = server.accept_stream().await.unwrap() {
                    tokio::spawn(async move {
                        let mut buf = Vec::new();
                        let _ = inbound.stream.read_to_end(&mut buf).await.unwrap();
                        inbound.stream.write_all(&buf).await.unwrap();
                        inbound.stream.shutdown().await.unwrap();
                    });
                }
            });

            // Exercise >= 20 separate writes (>16 padding frame threshold) on multiple concurrent streams.
            let mut stream = client
                .open_stream(&StreamRequest {
                    flags: 0,
                    destination: Destination {
                        address: Address::Domain("echo.test".to_owned()),
                        port: 443,
                    },
                })
                .await
                .unwrap();
            let mut sent = Vec::new();
            for i in 0..20usize {
                let msg = format!("msg-{i:02}-payload;");
                sent.extend_from_slice(msg.as_bytes());
                stream.write_all(msg.as_bytes()).await.unwrap();
            }
            stream.shutdown().await.unwrap();
            let mut echoed = Vec::new();
            stream.read_to_end(&mut echoed).await.unwrap();
            assert_eq!(echoed, sent, "echo mismatch for {proto:?} padding={padding}");

            drop(stream);
            client.shutdown().await;
            let _ = server_task.await;
        }
    }
}

#[tokio::test]
async fn sing_mux_require_padding_and_udp_packet_addr() {
    let (c_io, s_io) = tokio::io::duplex(64 * 1024);
    let cancel = CancellationToken::new();
    let (client_res, server_res) = tokio::join!(
        SingMuxClientSession::connect(c_io, SingMuxProtocol::Smux, false, cancel.clone()),
        SingMuxServerSession::accept_connection(s_io, true, cancel.clone()),
    );
    let _ = client_res;
    assert!(server_res.is_err(), "requirePadding must reject unpadded session");

    let (c_io, s_io) = tokio::io::duplex(64 * 1024);
    let (client, server) = tokio::join!(
        SingMuxClientSession::connect(c_io, SingMuxProtocol::Yamux, true, cancel.clone()),
        SingMuxServerSession::accept_connection(s_io, true, cancel.clone()),
    );
    let client = client.unwrap();
    let mut server = server.unwrap();
    let target = Destination {
        address: Address::Ipv4(Ipv4Addr::LOCALHOST),
        port: 5353,
    };
    let mut c_udp = SingMuxUdpStream::new(
        client
            .open_stream(&StreamRequest {
                flags: STREAM_FLAG_UDP | STREAM_FLAG_ADDR,
                destination: target.clone(),
            })
            .await
            .unwrap(),
        true,
        target.clone(),
    );
    c_udp.send_packet(&target, b"hello-udp").await.unwrap();
    let inbound = server.accept_stream().await.unwrap().unwrap();
    assert_eq!(inbound.request.flags, STREAM_FLAG_UDP | STREAM_FLAG_ADDR);
    let mut s_udp = SingMuxUdpStream::new(inbound.stream, true, target.clone());
    let (got_dest, got_payload) = s_udp.recv_packet().await.unwrap().unwrap();
    assert_eq!(got_dest.port, 5353);
    assert_eq!(got_payload, b"hello-udp");
    client.shutdown().await;
}

#[tokio::test]
async fn trojan_go_smux_v1_accepts_raw_substream_and_rejects_v2() {
    let (mut c_io, s_io) = tokio::io::duplex(64 * 1024);
    let cancel = CancellationToken::new();
    let mut server = TrojanGoSmuxServerSession::accept_connection(s_io, cancel.clone());

    // Write a smux v1 SYN (ver=1, cmd=0=SYN, len=0, sid=1) + PSH ("ping") + FIN.
    let mut syn = [0u8; SMUX_HEADER_LEN];
    syn[0] = SMUX_VERSION_1;
    syn[1] = SMUX_CMD_SYN;
    syn[4..8].copy_from_slice(&1u32.to_le_bytes());
    c_io.write_all(&syn).await.unwrap();

    let mut psh = Vec::from([SMUX_VERSION_1, SMUX_CMD_PSH]);
    psh.extend_from_slice(&(4u16.to_le_bytes()));
    psh.extend_from_slice(&1u32.to_le_bytes());
    psh.extend_from_slice(b"ping");
    c_io.write_all(&psh).await.unwrap();

    let mut sub = server.accept_stream().await.unwrap();
    let mut got = [0u8; 4];
    sub.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"ping");

    sub.write_all(b"pong").await.unwrap();
    sub.shutdown().await.unwrap();

    let mut resp_hdr = [0u8; SMUX_HEADER_LEN];
    c_io.read_exact(&mut resp_hdr).await.unwrap();
    assert_eq!(resp_hdr[0], SMUX_VERSION_1);
    assert_eq!(resp_hdr[1], SMUX_CMD_PSH);
    let rlen = usize::from(u16::from_le_bytes([resp_hdr[2], resp_hdr[3]]));
    let mut resp_body = vec![0u8; rlen];
    c_io.read_exact(&mut resp_body).await.unwrap();
    assert_eq!(&resp_body, b"pong");

    server.close();
    cancel.cancel();

    // Now verify smux v2 SYN is strictly rejected by Trojan-Go raw v1 mode.
    let (mut c2, s2) = tokio::io::duplex(4096);
    let cancel2 = CancellationToken::new();
    let mut server2 = TrojanGoSmuxServerSession::accept_connection(s2, cancel2.clone());
    let mut v2_syn = [0u8; SMUX_HEADER_LEN];
    v2_syn[0] = SMUX_VERSION_2;
    v2_syn[1] = SMUX_CMD_SYN;
    v2_syn[4..8].copy_from_slice(&1u32.to_le_bytes());
    c2.write_all(&v2_syn).await.unwrap();
    let mut tmp = [0u8; 8];
    let closed_eof = c2.read(&mut tmp).await.unwrap();
    assert_eq!(closed_eof, 0);
    assert!(server2.accept_stream().await.is_none());
    cancel2.cancel();
}

#[tokio::test]
async fn sing_mux_brutal_exchange_wire_ok_and_error() {
    for proto in [
        SingMuxProtocol::H2Mux,
        SingMuxProtocol::Smux,
        SingMuxProtocol::Yamux,
    ] {
        let (c_io, s_io) = tokio::io::duplex(64 * 1024);
        let cancel = CancellationToken::new();
        let (client_res, server_res) = tokio::join!(
            SingMuxClientSession::connect(c_io, proto, false, cancel.clone()),
            SingMuxServerSession::accept_connection(s_io, false, cancel.clone()),
        );
        let client = client_res.unwrap();
        let mut server = server_res.unwrap();

        let srv = tokio::spawn(async move {
            let mut sub = server.accept_stream().await.unwrap().unwrap();
            assert_eq!(sub.request.flags, 0);
            assert!(is_brutal_exchange_destination(&sub.request.destination));
            let mut bps = [0u8; 8];
            sub.stream.read_exact(&mut bps).await.unwrap();
            assert_eq!(u64::from_be_bytes(bps), 15_000_000); // 120 Mbps * 125_000 B/s
            sub.stream.send_success().await.unwrap();
            let mut reply = [0u8; 9];
            reply[0] = 1;
            reply[1..9].copy_from_slice(&25_000_000u64.to_be_bytes()); // 200 Mbps
            sub.stream.write_all(&reply).await.unwrap();
            sub.stream.flush().await.unwrap();
            sub.stream.shutdown().await.unwrap();
            drop(sub);
            while matches!(server.accept_stream().await, Ok(Some(_))) {}
        });

        client
            .exchange_brutal(
                weneed_config_adapter::NativeBrutalPlan {
                    enabled: true,
                    up_mbps: 50,
                    down_mbps: 120,
                },
                None,
            )
            .await
            .unwrap();
        client.shutdown().await;
        cancel.cancel();
        srv.await.unwrap();

        // Error rejection wire path ([0x00, uvarint(len), utf8]).
        let (c_io2, s_io2) = tokio::io::duplex(64 * 1024);
        let cancel2 = CancellationToken::new();
        let (client_res2, server_res2) = tokio::join!(
            SingMuxClientSession::connect(c_io2, proto, false, cancel2.clone()),
            SingMuxServerSession::accept_connection(s_io2, false, cancel2.clone()),
        );
        let client2 = client_res2.unwrap();
        let mut server2 = server_res2.unwrap();
        let srv2 = tokio::spawn(async move {
            let mut sub = server2.accept_stream().await.unwrap().unwrap();
            let mut bps = [0u8; 8];
            sub.stream.read_exact(&mut bps).await.unwrap();
            sub.stream.send_success().await.unwrap();
            let body = encode_brutal_error_body("brutal disabled by server");
            sub.stream.write_all(&body).await.unwrap();
            sub.stream.flush().await.unwrap();
            sub.stream.shutdown().await.unwrap();
            drop(sub);
            while matches!(server2.accept_stream().await, Ok(Some(_))) {}
        });
        let err = client2
            .exchange_brutal(
                weneed_config_adapter::NativeBrutalPlan {
                    enabled: true,
                    up_mbps: 50,
                    down_mbps: 120,
                },
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("brutal disabled by server"));
        client2.shutdown().await;
        cancel2.cancel();
        srv2.await.unwrap();
    }
}

#[tokio::test]
async fn sing_mux_record_budget_aligns_tx_and_preserves_full_rx_frames() {
    use tokio::io::AsyncWrite;

    struct CaptureIo {
        inner: tokio::io::DuplexStream,
        written: Arc<std::sync::Mutex<Vec<usize>>>,
    }

    impl AsyncRead for CaptureIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for CaptureIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let res = Pin::new(&mut self.inner).poll_write(cx, buf);
            if let Poll::Ready(Ok(n)) = &res {
                self.written.lock().expect("lock capture").push(*n);
            }
            res
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    for (proto, hdr_len, expected_payload) in [
        (SingMuxProtocol::Smux, SMUX_HEADER_LEN, 16_384 - SMUX_HEADER_LEN),
        (SingMuxProtocol::Yamux, YAMUX_HEADER_LEN, 16_384 - YAMUX_HEADER_LEN),
    ] {
        let (c_raw, s_raw) = tokio::io::duplex(256 * 1024);
        let c_written = Arc::new(std::sync::Mutex::new(Vec::new()));
        let c_io = CaptureIo {
            inner: c_raw,
            written: Arc::clone(&c_written),
        };
        let cancel = CancellationToken::new();
        // Client enforces 16_384 TLS budget; server has no cap so it can emit a full 32 KiB frame.
        let (client, server) = tokio::join!(
            SingMuxClientSession::connect_with_record_budget(
                c_io,
                proto,
                false,
                Some(16_384),
                cancel.clone(),
            ),
            SingMuxServerSession::accept_connection_with_record_budget(
                s_raw,
                false,
                None,
                cancel.clone(),
            ),
        );
        let client = client.expect("client connect");
        let mut server = server.expect("server accept");
        let big_reply = vec![0x7a_u8; 32 * 1024];
        let big_reply_srv = big_reply.clone();
        let srv_task = tokio::spawn(async move {
            let mut inbound = server
                .accept_stream()
                .await
                .expect("accept result")
                .expect("inbound stream");
            let mut req_buf = vec![0_u8; expected_payload];
            inbound.stream.read_exact(&mut req_buf).await.expect("read aligned request");
            inbound.stream.write_all(&big_reply_srv).await.expect("write 32k reply");
            inbound.stream.flush().await.expect("flush reply");
            inbound.stream.shutdown().await.expect("shutdown reply");
            drop(inbound);
            while matches!(server.accept_stream().await, Ok(Some(_))) {}
        });

        let mut stream = client
            .open_stream(&StreamRequest {
                flags: 0,
                destination: Destination {
                    address: Address::Domain("align.test".to_owned()),
                    port: 443,
                },
            })
            .await
            .expect("open stream");
        assert_eq!(stream.preferred_write_chunk(), Some(expected_payload));
        let payload = vec![0x51_u8; expected_payload];
        stream.write_all(&payload).await.expect("write aligned payload");
        stream.flush().await.expect("flush aligned payload");
        let mut rx = vec![0_u8; 32 * 1024];
        stream.read_exact(&mut rx).await.expect("read full 32k frame");
        assert_eq!(rx, big_reply);
        stream.shutdown().await.expect("shutdown client");
        drop(stream);
        client.shutdown().await;
        srv_task.await.expect("server join");
        let sizes = c_written.lock().expect("lock sizes").clone();
        assert!(
            sizes.contains(&(hdr_len + expected_payload)),
            "expected {proto:?} TX write of {} bytes, got {sizes:?}",
            hdr_len + expected_payload
        );
    }
}

#[tokio::test]
async fn yamux_sends_partial_remaining_window_without_deadlock() {
    let aligned_payload = 16_384 - YAMUX_HEADER_LEN;
    let total_payload = YAMUX_INITIAL_WINDOW as usize; // 256 KiB = 16 * 16_372 + 192
    let stream_req = StreamRequest {
        flags: 0,
        destination: Destination {
            address: Address::Domain("yamux-liveness.test".to_owned()),
            port: 443,
        },
    };
    let stream_req_len = stream_req.encode().expect("encode stream request").len();
    let expected_total_wire = stream_req_len + total_payload;
    let (c_io, mut s_io) = tokio::io::duplex(512 * 1024);
    let cancel = CancellationToken::new();

    // Raw Yamux peer that withholds WINDOW_UPDATE until the entire 256 KiB initial
    // stream window is filled (including the trailing partial window < aligned_payload),
    // then replenishes the window and reads the remaining bytes.
    let raw_peer = tokio::spawn(async move {
        let mut session_hdr = [0_u8; 3];
        s_io.read_exact(&mut session_hdr)
            .await
            .expect("sing-mux session header");
        assert_eq!(session_hdr[0], SESSION_VERSION_1);
        assert_eq!(session_hdr[1], SingMuxProtocol::Yamux as u8);

        let mut data_frame_lens = Vec::new();
        let mut wire_bytes = 0_usize;
        let mut window_replenished = false;
        let mut sid = 0_u32;

        while wire_bytes < expected_total_wire {
            let mut hdr = [0_u8; YAMUX_HEADER_LEN];
            s_io.read_exact(&mut hdr).await.expect("yamux header");
            let frame_type = hdr[1];
            let flags = u16::from_be_bytes([hdr[2], hdr[3]]);
            let frame_sid = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
            let length = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
            if sid == 0 && (flags & YAMUX_FLAG_SYN != 0) {
                sid = frame_sid;
                let mut ack = [0_u8; YAMUX_HEADER_LEN];
                ack[0] = YAMUX_VERSION;
                ack[1] = YAMUX_TYPE_WINDOW_UPDATE;
                ack[2..4].copy_from_slice(&YAMUX_FLAG_ACK.to_be_bytes());
                ack[4..8].copy_from_slice(&sid.to_be_bytes());
                s_io.write_all(&ack).await.expect("yamux ack");
                s_io.flush().await.expect("flush ack");
            }
            if frame_type == YAMUX_TYPE_DATA && length > 0 {
                let mut body = vec![0_u8; length];
                s_io.read_exact(&mut body).await.expect("yamux data body");
                data_frame_lens.push(length);
                wire_bytes += length;
                if !window_replenished && wire_bytes == YAMUX_INITIAL_WINDOW as usize {
                    let mut upd = [0_u8; YAMUX_HEADER_LEN];
                    upd[0] = YAMUX_VERSION;
                    upd[1] = YAMUX_TYPE_WINDOW_UPDATE;
                    upd[4..8].copy_from_slice(&sid.to_be_bytes());
                    upd[8..12].copy_from_slice(&YAMUX_INITIAL_WINDOW.to_be_bytes());
                    s_io.write_all(&upd).await.expect("yamux window update");
                    s_io.flush().await.expect("flush window update");
                    window_replenished = true;
                }
            }
        }
        assert!(window_replenished, "peer must observe exact initial window fill before replenishing");
        (wire_bytes - stream_req_len, data_frame_lens)
    });

    let client = SingMuxClientSession::connect_with_record_budget(
        c_io,
        SingMuxProtocol::Yamux,
        false,
        Some(16_384),
        cancel.clone(),
    )
    .await
    .expect("yamux client connect");

    let mut stream = client
        .open_stream(&stream_req)
        .await
        .expect("open yamux stream");
    assert_eq!(stream.preferred_write_chunk(), Some(aligned_payload));

    let payload = vec![0x3c_u8; total_payload];
    let (received_app_bytes, data_frame_lens) =
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            for chunk in payload.chunks(aligned_payload) {
                stream
                    .write_all(chunk)
                    .await
                    .expect("write aligned yamux chunk");
            }
            stream.flush().await.expect("flush yamux stream");
            raw_peer.await.expect("raw yamux peer join")
        })
        .await
        .expect("yamux must send partial remaining window without deadlocking");

    assert_eq!(received_app_bytes, total_payload);
    assert!(
        data_frame_lens.iter().all(|&len| len <= aligned_payload),
        "every yamux DATA frame must stay within aligned TLS budget {aligned_payload}: {data_frame_lens:?}"
    );
    drop(stream);
    client.shutdown().await;
}
