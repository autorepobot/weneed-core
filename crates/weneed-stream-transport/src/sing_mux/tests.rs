// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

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
