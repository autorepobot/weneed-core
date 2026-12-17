// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::net::UdpSocket;

fn make_long_pkt(dcid: &[u8], scid: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = vec![0xc0, 0x00, 0x00, 0x00, 0x01, u8::try_from(dcid.len()).unwrap()];
    out.extend_from_slice(dcid);
    out.push(u8::try_from(scid.len()).unwrap());
    out.extend_from_slice(scid);
    out.extend_from_slice(body);
    out
}

fn make_short_pkt(dcid: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = vec![0x41];
    out.extend_from_slice(dcid);
    out.extend_from_slice(body);
    out
}

async fn send_raw(sock: &Arc<dyn AsyncUdpSocket>, dest: SocketAddr, payload: &[u8]) {
    let mut poller = Arc::clone(sock).create_io_poller();
    loop {
        match sock.try_send(&Transmit {
            destination: dest,
            ecn: None,
            contents: payload,
            segment_size: None,
            src_ip: None,
        }) {
            Ok(()) => return,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx)).await.unwrap();
            }
            Err(e) => panic!("{e}"),
        }
    }
}

async fn recv_raw(sock: &Arc<dyn AsyncUdpSocket>) -> (Vec<u8>, SocketAddr) {
    let mut buf = [0u8; 256];
    let mut meta = [RecvMeta::default()];
    let count = std::future::poll_fn(|cx| {
        let mut slices = [IoSliceMut::new(&mut buf)];
        sock.poll_recv(cx, &mut slices, &mut meta)
    })
    .await
    .unwrap();
    assert!(count >= 1);
    (buf[..meta[0].len].to_vec(), meta[0].addr)
}

#[tokio::test]
async fn multi_socket_isolates_concurrent_connections_sharing_same_client_addr() {
    let s1 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let s2 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr1 = s1.local_addr().unwrap();
    let addr2 = s2.local_addr().unwrap();
    let a1 = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, s1).unwrap();
    let a2 = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, s2).unwrap();
    let server = MultiSocketUdpAdapter::new(vec![a1, a2]);

    let c_shared = UdpSocket::bind("127.0.0.1:0").unwrap();
    let c_sock = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, c_shared).unwrap();

    let c1_cid = [0x11; 8];
    let c2_cid = [0x22; 8];
    let s1_cid = [0xa1; 8];
    let s2_cid = [0xb2; 8];

    // Same client socket dials port 1 (Conn 1) and port 2 (Conn 2).
    send_raw(&c_sock, addr1, &make_long_pkt(&[0x01; 8], &c1_cid, b"init1")).await;
    let (_, client_addr) = recv_raw(&(Arc::clone(&server) as Arc<dyn AsyncUdpSocket>)).await;
    send_raw(&c_sock, addr2, &make_long_pkt(&[0x02; 8], &c2_cid, b"init2")).await;
    let (_, client_addr2) = recv_raw(&(Arc::clone(&server) as Arc<dyn AsyncUdpSocket>)).await;
    assert_eq!(client_addr, client_addr2);

    // Long-header TX replies go back from each connection's respective server port AND teach server CIDs.
    send_raw(
        &(Arc::clone(&server) as Arc<dyn AsyncUdpSocket>),
        client_addr,
        &make_long_pkt(&c1_cid, &s1_cid, b"srv1-init"),
    )
    .await;
    let (_, from_s1) = recv_raw(&c_sock).await;
    assert_eq!(from_s1, addr1);

    send_raw(
        &(Arc::clone(&server) as Arc<dyn AsyncUdpSocket>),
        client_addr,
        &make_long_pkt(&c2_cid, &s2_cid, b"srv2-init"),
    )
    .await;
    let (_, from_s2) = recv_raw(&c_sock).await;
    assert_eq!(from_s2, addr2);

    // Short-header TX for Conn 1 MUST still egress from addr1 even though Conn 2 arrived last from same client_addr!
    send_raw(
        &(Arc::clone(&server) as Arc<dyn AsyncUdpSocket>),
        client_addr,
        &make_short_pkt(&c1_cid, b"1rtt-c1"),
    )
    .await;
    let (_, from_s1_short) = recv_raw(&c_sock).await;
    assert_eq!(from_s1_short, addr1);

    // Migrating ONLY Conn 1 to socket 1 (addr2) via Short-Header RX updates Conn 1 -> addr2.
    send_raw(&c_sock, addr2, &make_short_pkt(&s1_cid, b"hop-c1")).await;
    let _ = recv_raw(&(Arc::clone(&server) as Arc<dyn AsyncUdpSocket>)).await;
    send_raw(
        &(Arc::clone(&server) as Arc<dyn AsyncUdpSocket>),
        client_addr,
        &make_short_pkt(&c1_cid, b"1rtt-c1-hopped"),
    )
    .await;
    let (_, from_hopped) = recv_raw(&c_sock).await;
    assert_eq!(from_hopped, addr2);
}

#[tokio::test]
async fn multi_socket_tag_ip_preserves_affinity_across_cid_rotation() {
    let s1 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let s2 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr1 = s1.local_addr().unwrap();
    let addr2 = s2.local_addr().unwrap();
    let a1 = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, s1).unwrap();
    let a2 = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, s2).unwrap();
    let server = MultiSocketUdpAdapter::new(vec![a1, a2]);

    let c_shared = UdpSocket::bind("127.0.0.1:0").unwrap();
    let c_sock = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, c_shared).unwrap();

    let make_long_pkt = |dcid: &[u8], scid: &[u8], body: &[u8]| -> Vec<u8> {
        let mut out = vec![0xc0, 0x00, 0x00, 0x00, 0x01, u8::try_from(dcid.len()).unwrap()];
        out.extend_from_slice(dcid);
        out.push(u8::try_from(scid.len()).unwrap());
        out.extend_from_slice(scid);
        out.extend_from_slice(body);
        out
    };
    let make_short_pkt = |dcid: &[u8], body: &[u8]| -> Vec<u8> {
        let mut out = vec![0x41];
        out.extend_from_slice(dcid);
        out.extend_from_slice(body);
        out
    };
    let send_raw = |sock: Arc<dyn AsyncUdpSocket>, dest: SocketAddr, src_ip: Option<IpAddr>, payload: Vec<u8>| async move {
        let mut poller = Arc::clone(&sock).create_io_poller();
        loop {
            match sock.try_send(&Transmit {
                destination: dest,
                ecn: None,
                contents: &payload,
                segment_size: None,
                src_ip,
            }) {
                Ok(()) => return,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx)).await.unwrap();
                }
                Err(e) => panic!("{e}"),
            }
        }
    };
    let recv_raw = |sock: Arc<dyn AsyncUdpSocket>| async move {
        let mut buf = [0u8; 256];
        let mut meta = [RecvMeta::default()];
        let count = std::future::poll_fn(|cx| {
            let mut slices = [IoSliceMut::new(&mut buf)];
            sock.poll_recv(cx, &mut slices, &mut meta)
        })
        .await
        .unwrap();
        assert!(count >= 1);
        (buf[..meta[0].len].to_vec(), meta[0].addr, meta[0].dst_ip)
    };

    send_raw(Arc::clone(&c_sock), addr1, None, make_long_pkt(&[1; 8], &[0x11; 8], b"i1")).await;
    let (_, client_addr, tag1_ip) = recv_raw(Arc::clone(&server) as Arc<dyn AsyncUdpSocket>).await;
    send_raw(Arc::clone(&c_sock), addr2, None, make_long_pkt(&[2; 8], &[0x22; 8], b"i2")).await;
    let (_, _, tag2_ip) = recv_raw(Arc::clone(&server) as Arc<dyn AsyncUdpSocket>).await;
    assert!(decode_tag_ip(tag1_ip).is_some());
    assert!(decode_tag_ip(tag2_ip).is_some());
    assert_ne!(tag1_ip, tag2_ip);

    // Even with a brand-new rotated client DCID (unseen in unencrypted Initial headers),
    // echoing Connection::local_ip (`tag1_ip` / `tag2_ip`) routes out of the exact server port.
    let rotated_cid1 = [0xaa; 8];
    let rotated_cid2 = [0xbb; 8];
    send_raw(
        Arc::clone(&server) as Arc<dyn AsyncUdpSocket>,
        client_addr,
        tag1_ip,
        make_short_pkt(&rotated_cid1, b"rot1"),
    )
    .await;
    let (_, from_1, _) = recv_raw(Arc::clone(&c_sock)).await;
    assert_eq!(from_1, addr1);

    send_raw(
        Arc::clone(&server) as Arc<dyn AsyncUdpSocket>,
        client_addr,
        tag2_ip,
        make_short_pkt(&rotated_cid2, b"rot2"),
    )
    .await;
    let (_, from_2, _) = recv_raw(Arc::clone(&c_sock)).await;
    assert_eq!(from_2, addr2);
}
