// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use weneed_stream_transport::proxy_protocol::{
    InboundEndpointContext, effective_udp_peer_ip, lookup_detour_udp_peer,
};

const BOUND: Duration = Duration::from_secs(20);

#[tokio::test]
async fn finished_carrier_closes_the_idle_bridge_while_both_halves_are_held() {
    let cancel = CancellationToken::new();
    let origin = SocketAddr::from(([192, 0, 2, 7], 31020));
    let (observed, peer) = tokio::sync::oneshot::channel();
    let open = open(Some(origin), None, &cancel, move |socket, local, _stop| {
        let socket = tokio::net::UdpSocket::from_std(socket)
            .map_err(|error| UdpDispatchError::Io(error.kind()))?;
        Ok(async move {
            let mut data = [0; 4];
            let (size, address) = socket
                .recv_from(&mut data)
                .await
                .expect("read loopback packet");
            assert_eq!(&data[..size], b"test");
            let mapping =
                weneed_stream_transport::proxy_protocol::lookup_detour_udp_peer(local, address);
            assert_eq!(mapping.and_then(|m| m.source), Some(origin));
            observed.send((local, address)).expect("report mapping");
            Ok(())
        })
    })
    .await
    .expect("open loopback");
    let (mut reader, mut writer) = open.connection.expect("datagram connection").split();
    writer.send(b"test").await.expect("send to carrier");
    let limit = Duration::from_secs(20);
    let (local, address) = tokio::time::timeout(limit, peer)
        .await
        .expect("carrier deadline")
        .expect("carrier ran");
    let closed = tokio::time::timeout(limit, reader.recv()).await;
    let mapping = weneed_stream_transport::proxy_protocol::lookup_detour_udp_peer(local, address);
    cancel.cancel();
    assert!(
        matches!(
            closed,
            Ok(Err(UdpDispatchError::Io(std::io::ErrorKind::UnexpectedEof)))
        ),
        "finished carrier left an open reader: {closed:?}, mapping={mapping:?}"
    );
    assert!(mapping.is_none(), "retained mapping: {mapping:?}");
    writer.close().await.expect("joined carrier");
}

#[tokio::test]
async fn real_source_survives_forwarding_and_close_joins_the_listener() {
    let real_client = SocketAddr::from(([203, 0, 113, 77], 55555));
    let outer_local = SocketAddr::from(([198, 51, 100, 5], 8443));
    let cancel = CancellationToken::new();
    let (report, observation) = tokio::sync::oneshot::channel();
    let (joined, stopped) = tokio::sync::oneshot::channel();
    let open = open(
        Some(real_client),
        Some(outer_local),
        &cancel,
        move |listener, local, stop| {
            let socket = UdpSocket::from_std(listener)?;
            Ok(async move {
                let mut data = [0u8; 64];
                let (n, peer) = socket.recv_from(&mut data).await?;
                let endpoint = InboundEndpointContext::direct_udp_or_detour(local, peer);
                assert_eq!(endpoint.verified_client(), Some(real_client));
                assert_eq!(endpoint.route_local(), outer_local);
                assert_eq!(effective_udp_peer_ip(local, peer), Some(real_client.ip()));
                assert_eq!(peer.ip(), Ipv4Addr::LOCALHOST);
                report
                    .send((local, peer))
                    .expect("report loopback addresses");
                assert_eq!(socket.send_to(&data[..n], peer).await?, n);
                let (empty, sender) = socket.recv_from(&mut data).await?;
                assert_eq!((empty, sender), (0, peer));
                assert_eq!(socket.send_to(&[], peer).await?, 0);
                stop.cancelled().await;
                joined.send(()).expect("record shutdown");
                Ok(())
            })
        },
    )
    .await
    .expect("bridge");
    let (mut reader, mut writer) = open.connection.expect("connection").split();
    tokio::time::timeout(BOUND, async {
        writer.send(b"hello-detour").await.expect("write");
        let (server, peer) = observation.await.expect("receive mapping");
        assert_eq!(reader.recv().await.expect("echo"), b"hello-detour");
        writer.send(&[]).await.expect("send empty datagram");
        assert_eq!(reader.recv().await.expect("empty datagram"), Vec::<u8>::new());
        writer.close().await.expect("drain driver");
        stopped.await.expect("orderly driver stop");
        assert!(lookup_detour_udp_peer(server, peer).is_none());
        writer.finish().await.expect("idempotent finish");
    })
    .await
    .expect("bridge deadline");
}

#[tokio::test]
async fn a_driver_error_survives_both_the_reader_and_repeated_close() {
    let cancel = CancellationToken::new();
    let open = open(None, None, &cancel, |_, _, _| {
        Ok(async { Err(io::ErrorKind::AddrNotAvailable.into()) })
    })
    .await
    .expect("opened");
    let (mut reader, mut writer) = open.connection.expect("connection").split();
    let cause = UdpDispatchError::Io(io::ErrorKind::AddrNotAvailable);
    let closed = tokio::time::timeout(BOUND, reader.recv())
        .await
        .expect("terminal read");
    assert_eq!(closed, Err(cause.clone()));
    assert_eq!(writer.close().await, Err(cause.clone()));
    assert_eq!(writer.close().await, Err(cause));
}

#[tokio::test]
async fn cancelled_before_open_never_starts_a_driver() {
    let stop = CancellationToken::new();
    stop.cancel();
    let mut launched = false;
    let result = open(None, None, &stop, |_, _, _| {
        launched = true;
        Ok(std::future::ready(Ok(())))
    })
    .await;
    assert!(!launched);
    assert!(matches!(
        result,
        Err(UdpDispatchError::Dispatch(
            crate::TcpDispatchError::Cancelled
        ))
    ));
}

#[tokio::test]
async fn parent_cancellation_interrupts_a_saturated_downlink_queue() {
    let a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bridge");
    let b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("peer");
    let parent = CancellationToken::new();
    let stop = CancellationToken::new();
    let (_upload, mut received) = mpsc::channel(1);
    let (download, mut delivered) = mpsc::channel(1);
    download.try_send(vec![1]).expect("fill queue");
    b.send_to(&[2], a.local_addr().expect("address"))
        .await
        .expect("send queued datagram");
    tokio::time::timeout(BOUND, a.readable())
        .await
        .expect("arrival")
        .expect("socket");
    let driver = async {
        stop.cancelled().await;
        Ok(())
    };
    let run = run(driver, &a, &mut received, &download, &parent, &stop);
    tokio::pin!(run);
    std::future::poll_fn(|cx| {
        assert!(run.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    assert_eq!(
        a.try_recv(&mut [0; 1])
            .expect_err("blocked on delivery")
            .kind(),
        io::ErrorKind::WouldBlock
    );
    parent.cancel();
    tokio::time::timeout(BOUND, run)
        .await
        .expect("join deadline")
        .expect("clean stop");
    assert_eq!(delivered.try_recv().expect("original packet"), [1]);
    assert!(stop.is_cancelled());
}
