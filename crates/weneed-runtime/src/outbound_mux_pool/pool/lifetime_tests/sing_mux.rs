// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::sing_mux::{SingMuxProtocol, SingMuxServerSession};
use tokio::io::AsyncWriteExt;

#[cfg(feature = "udp-relay")]
#[tokio::test]
async fn empty_datagrams_round_trip_on_fixed_and_addressed_sing_mux_streams() {
    tokio::time::timeout(BOUND, async {
        for protocol in [
            SingMuxProtocol::Smux,
            SingMuxProtocol::Yamux,
            SingMuxProtocol::H2Mux,
        ] {
            for multi in [false, true] {
                let (entry, mut server) = connected(protocol).await;
                let CarrierBackend::SingMux(client) = &entry.backend else {
                    panic!("expected sing-mux")
                };
                let target = route_dest_to_vless(&destination());
                let stream = client
                    .open_stream(&StreamRequest {
                        flags: STREAM_FLAG_UDP | if multi { STREAM_FLAG_ADDR } else { 0 },
                        destination: target.clone(),
                    })
                    .await
                    .expect("datagram stream");
                let mut outbound = SingMuxUdpStream::new(stream, multi, target.clone());
                outbound
                    .send_packet(&target, &[])
                    .await
                    .expect("send empty");
                let inbound = server
                    .accept_stream()
                    .await
                    .expect("accept")
                    .expect("logical stream");
                let mut peer = SingMuxUdpStream::new(inbound.stream, multi, target.clone());
                assert_eq!(
                    peer.recv_packet()
                        .await
                        .expect("read request")
                        .expect("packet")
                        .1,
                    b""
                );
                peer.send_packet(&target, &[]).await.expect("empty reply");
                peer.send_packet(&target, b"next")
                    .await
                    .expect("marker reply");
                assert_eq!(
                    outbound
                        .recv_packet()
                        .await
                        .expect("read reply")
                        .expect("packet")
                        .1,
                    b""
                );
                assert_eq!(
                    outbound
                        .recv_packet()
                        .await
                        .expect("read marker")
                        .expect("packet")
                        .1,
                    b"next"
                );
                assert!(entry.retire(Instant::now() + BOUND).await);
            }
        }
    })
    .await
    .expect("empty packet interop");
}

pub(super) async fn connected(protocol: SingMuxProtocol) -> (CarrierEntry, SingMuxServerSession) {
    let (local, peer) = tokio::io::duplex(256 * 1024);
    let cancel = CancellationToken::new();
    let (client, server) = tokio::join!(
        SingMuxClientSession::connect(local, protocol, false, cancel.clone()),
        SingMuxServerSession::accept_connection(peer, false, CancellationToken::new()),
    );
    (
        CarrierEntry::new_sing_mux(
            client.expect("client session"),
            cancel,
            None,
            crate::vless_raw_state::CarrierReuse::default(),
        ),
        server.expect("server session"),
    )
}

async fn tls_rollover(protocol: SingMuxProtocol) {
    use std::sync::atomic::AtomicU64;
    let (_listener, pool) = silent_carrier().await;
    let (mut entry, mut server) = connected(protocol).await;
    let generation = Arc::new(AtomicU64::new(1));
    entry.tls_guard = Some(weneed_tls_certs::raw_tls_config::ClientTlsSessionGuard {
        tls_auth_gen: Some((Arc::clone(&generation), 1)),
        client_cert_gen: None,
        cert_not_after_unix_secs: None,
        ntp_clock: None,
    });
    let token = entry.cancel.clone();
    let caller = CancellationToken::new();
    let held = pool
        .register_dial(
            pool.dials.reserve(),
            Ok(entry),
            Instant::now() + BOUND,
            &caller,
        )
        .await
        .expect("publish session");
    let weak = Arc::downgrade(&held.entry);
    let CarrierBackend::SingMux(client) = &held.entry.backend else {
        panic!("expected framed mux")
    };
    let mut upload = client
        .open_stream(&StreamRequest {
            flags: 0,
            destination: route_dest_to_vless(&destination()),
        })
        .await
        .expect("existing logical stream");
    upload.write_all(b"first").await.expect("first write");
    upload.flush().await.expect("admit request header");
    let mut incoming = server
        .accept_stream()
        .await
        .expect("accept stream")
        .expect("open server");
    drop(held);
    generation.fetch_add(1, Ordering::AcqRel);
    assert_pending(pool.acquire_carrier(Instant::now() + BOUND, &caller, None)).await;
    assert!(pool.state.lock().await.carriers.is_empty());
    assert!(!token.is_cancelled());
    upload
        .write_all(b"-last")
        .await
        .expect("old stream still writable");
    drop(upload);
    let mut received = [0; 10];
    incoming
        .stream
        .read_exact(&mut received)
        .await
        .expect("deliver tail before retirement");
    assert_eq!(&received, b"first-last");
    // No further admission or explicit collection is required to release it.
    loop {
        let released = pool.dials.changed.notified();
        tokio::pin!(released);
        released.as_mut().enable();
        if weak.upgrade().is_none() {
            break;
        }
        released.await;
    }
    assert!(token.is_cancelled());
    assert!(pool.shutdown_bounded(Instant::now() + BOUND).await);
}

#[tokio::test]
async fn changed_tls_generation_retires_framed_sessions_only_after_the_last_stream() {
    for protocol in [SingMuxProtocol::Smux, SingMuxProtocol::Yamux] {
        tokio::time::timeout(BOUND, tls_rollover(protocol))
            .await
            .expect("bounded framed drain");
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn abandoned_bandwidth_exchange_keeps_the_ready_session_owned() {
    tokio::time::timeout(BOUND,async {
        let (_listener,mut pool) = silent_carrier().await;
        pool.plan.brutal = Some(weneed_config_adapter::NativeBrutalPlan { enabled:true,up_mbps:1,down_mbps:1 });
        let (entry, mut server) = connected(SingMuxProtocol::Smux).await;
        let token = entry.cancel.clone();
        let caller = CancellationToken::new();
        let mut register = Box::pin(pool.register_dial(pool.dials.reserve(),Ok(entry),Instant::now()+BOUND,&caller));
        let mut incoming = tokio::select! {
            request = server.accept_stream() => request.expect("exchange request").expect("open carrier"),
            result = &mut register => panic!("unexpected publication {:?}",result.err()),
        };
        let mut rate = [0;8];
        incoming.stream.read_exact(&mut rate).await.expect("client rate");
        assert!(u64::from_be_bytes(rate)>0);
        drop(register);
        assert!(token.is_cancelled());
        assert!(pool.shutdown_bounded(Instant::now()+BOUND).await);
        assert_eq!(pool.dials.retiring.occupied(&pool.dials.changed),0);
    }).await.expect("bounded bandwidth handoff");
}

#[cfg(feature = "udp-relay")]
async fn backpressured_datagrams(close_writer: bool) {
    let (_listener, pool) = silent_carrier().await;
    let (entry, mut server) = connected(SingMuxProtocol::Smux).await;
    let CarrierBackend::SingMux(client) = &entry.backend else {
        panic!("expected framed mux")
    };
    let target = route_dest_to_vless(&destination());
    let stream = client
        .open_stream(&StreamRequest {
            flags: STREAM_FLAG_UDP,
            destination: target.clone(),
        })
        .await
        .expect("UDP logical stream");
    let (reader, mut writer) = {
        let mut state = pool.state.lock().await;
        let token = entry.cancel.clone();
        state.carriers.push(Arc::new(entry));
        state.start_udp(
            SingMuxUdpStream::new(stream, false, target.clone()),
            target.clone(),
            false,
            pool.pool_cancel.clone(),
            token,
        )
    };
    writer.send(b"request").await.expect("send first datagram");
    let incoming = server
        .accept_stream()
        .await
        .expect("accept UDP")
        .expect("live stream");
    let mut peer = SingMuxUdpStream::new(incoming.stream, false, target.clone());
    assert_eq!(
        peer.recv_packet()
            .await
            .expect("read packet")
            .expect("request")
            .1,
        b"request"
    );
    for _ in 0..=MUX_CHANNEL_CAP {
        peer.send_packet(&target, b"reply")
            .await
            .expect("fill local queue");
    }
    let MuxUdpReader::SingMux { rx, .. } = &reader else {
        panic!("UDP reader")
    };
    while rx.len() < MUX_CHANNEL_CAP {
        tokio::task::yield_now().await;
    }
    writer
        .send(b"while full")
        .await
        .expect("full reply queue cannot block submission");
    let sent = peer
        .recv_packet()
        .await
        .expect("receive second datagram")
        .expect("still open");
    assert_eq!(sent.1, b"while full");
    if close_writer {
        writer.close().await.expect("cancel full receive channel");
        writer.close().await.expect("repeat close");
        drop(writer);
    }
    assert!(pool.shutdown_bounded(Instant::now() + BOUND).await);
    assert_eq!(pool.state.lock().await.udp_drivers.len(), 0);
}

#[cfg(feature = "udp-relay")]
#[tokio::test]
async fn stalled_udp_receiver_does_not_pin_the_writer_or_the_pool() {
    for close in [true, false] {
        tokio::time::timeout(BOUND, backpressured_datagrams(close))
            .await
            .expect("bounded UDP shutdown");
    }
}
