// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::transport::Transport;
use super::*;
use weneed_stream_transport::sing_mux::{
    STREAM_FLAG_ADDR, STREAM_FLAG_UDP, SingMuxUdpStream, StreamRequest,
};

const PAYLOAD: &[u8] = b"mux-local-datagram";

#[tokio::test]
async fn cancelled_flush_does_not_acknowledge_or_duplicate_the_next_prefix() {
    tokio::time::timeout(BOUND, async {
        let (wire, mut monitor) = Transport::pair(None);
        let reader = ServerStreamReader::new(
            tokio::io::empty(),
            ShadowsocksMethod::None,
            None,
            Vec::new(),
        );
        let writer = ServerStreamWriter::new(
            wire,
            ShadowsocksMethod::None,
            Zeroizing::new(Vec::new()),
            None,
            None,
        );
        let (pipe, bridge) = server_bridge(reader, writer);
        let mut stream = bridge.track_writes(pipe);
        let token = CancellationToken::new();
        let mut driver = Box::pin(bridge.serve(std::future::pending(), &token, BOUND));
        stream.write_all(b"first").await.expect("first write");
        let first = tokio::select! {
            biased;
            result=stream.flush()=>panic!("first flush escaped {result:?}"),
            result=&mut driver=>panic!("premature end {result:?}"),
            event=monitor.next()=>event,
        };
        assert_eq!(first.bytes, 5);
        stream.write_all(b"last").await.expect("queue suffix");
        first.reply.send(Ok(())).expect("release first flush");
        let last = tokio::select! {
            biased;
            result=stream.flush()=>panic!("suffix received credit for prior bytes: {result:?}"),
            result=&mut driver=>panic!("premature end {result:?}"),
            event=monitor.next()=>event,
        };
        assert_eq!(last.bytes, 9);
        last.reply
            .send(Err(io::ErrorKind::TimedOut.into()))
            .expect("fail suffix");
        let error = driver.await.expect_err("physical error must reach server");
        assert_eq!(
            error,
            crate::AsyncSocksSessionError::from(crate::SocksSessionError::RelayIo {
                direction: crate::SocksRelayDirection::Downlink,
                operation: crate::SocksRelayOperation::Write,
                kind: io::ErrorKind::TimedOut,
            })
        );
        for result in [
            stream.flush().await,
            stream.write_all(b"cannot replay").await,
            stream.shutdown().await,
        ] {
            assert_eq!(
                result.expect_err("terminal failure").kind(),
                io::ErrorKind::TimedOut
            );
        }
        assert_eq!(monitor.data(), b"firstlast");
    })
    .await
    .expect("bounded sequential flush test");
}

#[tokio::test]
async fn a_dropped_bridge_driver_wakes_its_unconfirmed_output() {
    let (wire, mut monitor) = Transport::pair(None);
    let reader = ServerStreamReader::new(
        tokio::io::empty(),
        ShadowsocksMethod::None,
        None,
        Vec::new(),
    );
    let writer = ServerStreamWriter::new(
        wire,
        ShadowsocksMethod::None,
        Zeroizing::new(Vec::new()),
        None,
        None,
    );
    let (pipe, bridge) = server_bridge(reader, writer);
    let mut stream = bridge.track_writes(pipe);
    let token = CancellationToken::new();
    let mut driver = Box::pin(bridge.serve(std::future::pending(), &token, BOUND));
    stream.write_all(PAYLOAD).await.expect("buffer payload");
    let mut waiter = Box::pin(stream.flush());
    let event = tokio::time::timeout(BOUND, async {
        tokio::select! {
            biased;
            result=&mut waiter=>panic!("false early flush {result:?}"),
            result=&mut driver=>panic!("premature driver end {result:?}"),
            event=monitor.next()=>event,
        }
    })
    .await
    .expect("physical transient write");
    drop(driver);
    let error = tokio::time::timeout(BOUND, waiter)
        .await
        .expect("flush must wake")
        .expect_err("driver disappeared");
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
    assert!(event.reply.is_closed());
    assert_eq!(monitor.data(), PAYLOAD);
}

fn client(wire: Transport) -> ClientMuxBridge {
    let reader = ClientStreamReader::new(
        HeldReader {
            _owner: Arc::new(()),
            polled: None,
        },
        ShadowsocksMethod::None,
        Zeroizing::new(Vec::new()),
        None,
        Arc::new(PingPongBloomFilter::new_client()),
        None,
    );
    let writer = ClientStreamWriter {
        io: wire,
        mode: ClientWriterMode::None,
    };
    ClientMuxBridge::new(reader, writer)
}

async fn exchange(protocol: SingMuxProtocol, addressed: bool, fail: bool) {
    let (wire, mut monitor) = Transport::pair(Some(PAYLOAD));
    let cancel = CancellationToken::new();
    let session = client(wire)
        .connect(protocol, false, cancel.clone())
        .await
        .expect("SS carrier");
    let destination = weneed_vless_wire::Destination {
        address: weneed_vless_wire::Address::Ipv4(std::net::Ipv4Addr::LOCALHOST),
        port: 53,
    };
    let logical = session
        .open_stream(&StreamRequest {
            flags: STREAM_FLAG_UDP | if addressed { STREAM_FLAG_ADDR } else { 0 },
            destination: destination.clone(),
        })
        .await
        .expect("logical datagram stream");
    let mut stream = SingMuxUdpStream::new(logical, addressed, destination.clone());
    let mut send = Box::pin(stream.send_packet(&destination, PAYLOAD));
    let event = tokio::select! {
        biased;
        result=&mut send=>panic!("{protocol:?} packet completed before a physical flush: {result:?}"),
        event=monitor.next()=>event,
    };
    assert!(!event.shutdown);
    tokio::select! {
        biased;
        result=&mut send=>panic!("{protocol:?} still blocked: {result:?}"),
        ()=std::future::ready(())=>{}
    }
    if fail {
        event
            .reply
            .send(Err(io::ErrorKind::TimedOut.into()))
            .expect("fail physical flush");
        let error = send.await.expect_err("failed flush cannot succeed");
        assert_eq!(
            error.kind(),
            io::ErrorKind::TimedOut,
            "{protocol:?}, addressed={addressed}: {error}"
        );
        cancel.cancelled().await;
    } else {
        event.reply.send(Ok(())).expect("complete physical flush");
        send.await.expect("confirmed datagram");
    }
    assert_eq!(
        monitor
            .data()
            .windows(PAYLOAD.len())
            .filter(|bytes| *bytes == PAYLOAD)
            .count(),
        1
    );
    drop(stream);
    assert!(session.shutdown_bounded(Instant::now() + BOUND).await);
}

#[tokio::test]
async fn mux_datagrams_require_the_matching_physical_flush_on_every_backend() {
    for protocol in [
        SingMuxProtocol::Smux,
        SingMuxProtocol::Yamux,
        SingMuxProtocol::H2Mux,
    ] {
        for addressed in [false, true] {
            for fail in [true, false] {
                tokio::time::timeout(BOUND, exchange(protocol, addressed, fail))
                    .await
                    .expect("physical receipt and retirement");
            }
        }
    }
}

#[tokio::test]
async fn cancelling_setup_interrupts_a_blocked_physical_flush() {
    let (wire, mut monitor) = Transport::pair(None);
    let cancel = CancellationToken::new();
    let mut connect = Box::pin(client(wire).connect(SingMuxProtocol::Smux, false, cancel.clone()));
    tokio::time::timeout(BOUND, async {
        let mut pending = tokio::select! {
            _=&mut connect=>panic!("blocked handshake became visible"),
            event=monitor.next()=>event,
        };
        cancel.cancel();
        let error = connect.await.err().expect("cancelled setup");
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        pending.reply.closed().await;
    })
    .await
    .expect("setup teardown");
}

#[tokio::test]
async fn server_shutdown_waits_for_the_suffix_and_the_physical_fin() {
    tokio::time::timeout(BOUND,async {
        let (wire,mut monitor)=Transport::pair(None);
        let reader=ServerStreamReader::new(tokio::io::empty(),ShadowsocksMethod::None,None,Vec::new());
        let writer=ServerStreamWriter::new(wire,ShadowsocksMethod::None,Zeroizing::new(Vec::new()),None,None);
        let (stream,bridge)=server_bridge(reader,writer);
        let mut stream=bridge.track_writes(stream);
        let body=vec![0x63;64*1024+5];
        let application=async move {
            stream.write_all(&body).await.expect("queue more than the buffer");
            stream.flush().await.expect("flush the whole prefix");
            stream.shutdown().await.expect("physical FIN");
            stream.shutdown().await.expect("idempotent shutdown");
            Ok(crate::AsyncRawSocksSessionTermination::DirectionsClosed)
        };
        let token=CancellationToken::new();
        let mut service=Box::pin(bridge.serve(application,&token,BOUND));
        let mut count=0;
        loop {
            let event=tokio::select!{
                biased;
                result=&mut service=>panic!("application completed before physical retirement: {result:?}"),
                event=monitor.next()=>event,
            };
            if event.shutdown {
                assert_eq!(count,64*1024+5);
                event.reply.send(Ok(())).expect("release physical FIN");
                break;
            }
            assert!(event.bytes>count);
            count=event.bytes;
            event.reply.send(Ok(())).expect("release one chunk");
        }
        service.await.expect("server drain");
        assert_eq!(monitor.data(),vec![0x63;64*1024+5]);
    }).await.expect("large server suffix");
}
