// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::adaptive_udp_nat_pool::AdaptiveUdpNatConfig;
use crate::native_socks_transport::NativeFuture;
use crate::tuic::uot::{write_uot_length_packet, write_uot_multi_packet};
use crate::udp_hooks::{
    UdpConnection, UdpDestinationOpenRequest, UdpDispatchError, UdpDispatcher, UdpOpen,
};
use std::sync::Arc;
use std::task::Poll;
use tokio::io::{AsyncReadExt, duplex};
use weneed_routing_core::{DomainName, Host, InboundPrincipal, Network};

async fn assert_pending<T>(mut future: std::pin::Pin<&mut impl Future<Output = T>>) {
    std::future::poll_fn(|cx| {
        assert!(
            future.as_mut().poll(cx).is_pending(),
            "unexpected end of request"
        );
        Poll::Ready(())
    })
    .await;
}

fn connected() -> (Connected<'static>, mpsc::Sender<Vec<u8>>) {
    let (tx, rx) = mpsc::channel(1);
    let (discard, _requests) = mpsc::channel(1);
    let (receiver, _writer) = UdpConnection::from_channel(rx, discard).split();
    (Connected::new(receiver, None, None), tx)
}

#[tokio::test]
async fn a_reply_preserves_every_partial_connected_request() {
    let cancel = CancellationToken::new();
    let stream = CancellationToken::new();
    let mut request = Vec::new();
    write_uot_length_packet(&mut request, b"payload")
        .await
        .expect("encode");
    for split in 1..request.len() {
        let (mut session, tx) = connected();
        let (mut input, mut client) = duplex(32);
        let mut output = Vec::new();
        client.write_all(&request[..split]).await.expect("prefix");
        {
            let next = session.request(&mut input, &mut output, &cancel, &stream);
            tokio::pin!(next);
            assert_pending(next.as_mut()).await;
            tx.try_send(b"reply".to_vec()).expect("downlink");
            assert_pending(next.as_mut()).await;
            client.write_all(&request[split..]).await.expect("suffix");
            client.shutdown().await.expect("finish upload");
            assert_eq!(
                next.await.expect("connected frame").as_deref(),
                Some(b"payload".as_slice()),
                "split={split}"
            );
        }
        assert_eq!(output, b"\0\x05reply");
        assert_eq!(session.downloaded, 5);
    }
}

struct NoNetwork;

impl UdpDispatcher for NoNetwork {
    fn open_destination<'a>(
        &'a self,
        _: UdpDestinationOpenRequest<'a>,
        _: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<UdpOpen, UdpDispatchError>> {
        Box::pin(async { Err(UdpDispatchError::Unsupported) })
    }
}

#[tokio::test]
async fn a_reply_preserves_address_port_length_and_payload() {
    let cancel = CancellationToken::new();
    let stream = CancellationToken::new();
    let (pool, _unused) = AdaptiveUdpNatPool::new(AdaptiveUdpNatConfig::new(
        Arc::new(NoNetwork),
        None,
        None,
        None,
        None,
        InboundPrincipal::default(),
        weneed_config_adapter::NativeTunUdpNatPlan::default(),
        cancel.clone(),
    ));
    for host in [
        Host::Ip("192.0.2.4".parse().expect("IPv4")),
        Host::Ip("2001:db8::7".parse().expect("IPv6")),
        Host::Domain(DomainName::new("example.test".to_owned()).expect("domain")),
    ] {
        let target = Destination::new(Network::Udp, host, 5353);
        let mut request = Vec::new();
        write_uot_multi_packet(&mut request, &target, b"data")
            .await
            .expect("encode");
        for split in 1..request.len() {
            let (tx, receiver) = mpsc::channel(1);
            let mut session = Routed::new(&pool, receiver);
            let (mut input, mut client) = duplex(128);
            let mut output = Vec::new();
            client.write_all(&request[..split]).await.expect("prefix");
            {
                let next = session.request(&mut input, &mut output, &cancel, &stream);
                tokio::pin!(next);
                assert_pending(next.as_mut()).await;
                tx.try_send(AdaptiveUdpReply {
                    source: target.clone(),
                    payload: b"data".to_vec(),
                    outbound_index: 1,
                })
                .expect("reply");
                assert_pending(next.as_mut()).await;
                client.write_all(&request[split..]).await.expect("suffix");
                client.shutdown().await.expect("finish upload");
                assert_eq!(
                    next.await.expect("addressed frame"),
                    Some((target.clone(), b"data".to_vec())),
                    "split={split}"
                );
            }
            assert_eq!(output, request);
            assert_eq!(session.downloaded.get(&1), Some(&4));
            tokio::task::yield_now().await;
        }
    }
    pool.close().await;
}

#[tokio::test]
async fn selected_reply_finishes_before_stream_cancel_is_observed() {
    let (mut session, tx) = connected();
    let cancel = CancellationToken::new();
    let stream = CancellationToken::new();
    let (mut input, _client) = duplex(16);
    let (mut output, mut wire) = duplex(1);
    tx.try_send(b"ok".to_vec()).expect("downlink");
    {
        let next = session.request(&mut input, &mut output, &cancel, &stream);
        tokio::pin!(next);
        assert_pending(next.as_mut()).await;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(30), wire.read_u8())
                .await
                .expect("writer should have made progress")
                .expect("first length byte"),
            0
        );
        stream.cancel();
        let drain = async {
            let mut tail = [0; 3];
            wire.read_exact(&mut tail)
                .await
                .expect("complete selected reply");
            tail
        };
        let (termination, tail) =
            tokio::time::timeout(Duration::from_secs(30), async { tokio::join!(next, drain) })
                .await
                .expect("selected write must complete when the wire drains");
        assert_eq!(tail, *b"\x02ok");
        assert!(termination.expect("stop without an I/O failure").is_none());
    }
    assert_eq!(session.downloaded, 2);
}

#[tokio::test]
async fn empty_then_truncated_payloads_do_not_reuse_the_previous_frame() {
    let (mut session, _tx) = connected();
    let cancel = CancellationToken::new();
    let stream = CancellationToken::new();
    let mut input = b"\0\0\0\x02ok\0\x03no".as_slice();
    let mut output = Vec::new();
    for expected in [b"".as_slice(), b"ok".as_slice()] {
        let message = session
            .request(&mut input, &mut output, &cancel, &stream)
            .await
            .expect("complete frame")
            .expect("request");
        assert_eq!(message, expected);
    }
    let error = session
        .request(&mut input, &mut output, &cancel, &stream)
        .await
        .expect_err("incomplete payload");
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    assert_eq!(output, b"");
}
