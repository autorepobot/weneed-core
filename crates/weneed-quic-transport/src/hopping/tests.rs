// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::MultiSocketUdpAdapter;
use std::net::UdpSocket;

async fn send_ready(sock: Arc<dyn AsyncUdpSocket>, transmit: Transmit<'_>) {
    let mut poller = Arc::clone(&sock).create_io_poller();
    loop {
        match sock.try_send(&transmit) {
            Ok(()) => return,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx))
                    .await
                    .unwrap();
            }
            Err(err) => panic!("unexpected try_send error: {err}"),
        }
    }
}

#[tokio::test]
async fn multi_socket_and_hopping_preserve_delivery_across_port_rotation() {
    let s1 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let s2 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr1 = s1.local_addr().unwrap();
    let addr2 = s2.local_addr().unwrap();
    let a1 = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, s1).unwrap();
    let a2 = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, s2).unwrap();
    let server = MultiSocketUdpAdapter::new(vec![a1, a2]);

    let c1 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let c_sock = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, c1).unwrap();
    let hopping_plan = NativeQuicHoppingPlan {
        ports: Box::from([(addr2.port(), addr2.port())]),
        ips: Box::from([NativeQuicHoppingTargetIp::Single(IpAddr::V4(Ipv4Addr::LOCALHOST))]),
        interval_secs: (5, 5),
    };
    let dialer: HopDialFn = Arc::new(|_dest| {
        Box::pin(async move {
            let s = UdpSocket::bind("127.0.0.1:0")?;
            quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, s)
        })
    });
    let hopper = HoppingUdpSocket::new(addr1, addr1, c_sock, hopping_plan, dialer);

    // Send initial datagram -> arrives on server socket 0 (`addr1`).
    send_ready(
        Arc::clone(&hopper) as Arc<dyn AsyncUdpSocket>,
        Transmit {
            destination: addr1,
            ecn: None,
            contents: b"hello-port-1",
            segment_size: None,
            src_ip: None,
        },
    )
    .await;
    let mut recv_buf = [0u8; 64];
    let mut metas = [RecvMeta::default()];
    let count = std::future::poll_fn(|cx| {
        let mut slices = [IoSliceMut::new(&mut recv_buf)];
        server.poll_recv(cx, &mut slices, &mut metas)
    })
    .await
    .unwrap();
    assert_eq!(&recv_buf[..metas[0].len], b"hello-port-1");
    assert_eq!(count, 1);
    let client_addr1 = metas[0].addr;

    // Simulate hop completion to `addr2` with fresh client local socket.
    let next_sock = (hopper.dialer)(addr2).await.unwrap();
    let new_local = next_sock.local_addr().unwrap();
    hopper.finish_hop(addr2, Ok(next_sock));
    assert_eq!(hopper.current_destination(), addr2);
    assert_eq!(hopper.current_local_addr().unwrap(), new_local);

    // Send from hopped local socket -> arrives on server socket 1 (`addr2`).
    send_ready(
        Arc::clone(&hopper) as Arc<dyn AsyncUdpSocket>,
        Transmit {
            destination: addr1,
            ecn: None,
            contents: b"hello-port-2",
            segment_size: None,
            src_ip: None,
        },
    )
    .await;
    let mut recv_buf2 = [0u8; 64];
    let mut metas2 = [RecvMeta::default()];
    let _ = std::future::poll_fn(|cx| {
        let mut slices = [IoSliceMut::new(&mut recv_buf2)];
        server.poll_recv(cx, &mut slices, &mut metas2)
    })
    .await
    .unwrap();
    assert_eq!(&recv_buf2[..metas2[0].len], b"hello-port-2");
    assert_ne!(metas2[0].addr, client_addr1);

    // Server reply to hopped client address routes back via socket 1 AND canonicalizes peer addr -> addr1.
    send_ready(
        Arc::clone(&server) as Arc<dyn AsyncUdpSocket>,
        Transmit {
            destination: metas2[0].addr,
            ecn: None,
            contents: b"reply-from-port-2",
            segment_size: None,
            src_ip: None,
        },
    )
    .await;
    let mut client_buf = [0u8; 64];
    let mut client_meta = [RecvMeta::default()];
    let _ = std::future::poll_fn(|cx| {
        let mut slices = [IoSliceMut::new(&mut client_buf)];
        hopper.poll_recv(cx, &mut slices, &mut client_meta)
    })
    .await
    .unwrap();
    assert_eq!(&client_buf[..client_meta[0].len], b"reply-from-port-2");
    assert_eq!(client_meta[0].addr, addr1);
}
