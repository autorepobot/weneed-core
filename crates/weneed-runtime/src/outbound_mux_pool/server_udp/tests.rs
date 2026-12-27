// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use weneed_protocols::adaptive_udp_nat_pool::AdaptiveUdpNatConfig;
use weneed_protocols::native_socks_transport::NativeFuture;
use weneed_protocols::udp_hooks::{
    UdpDestinationOpenRequest, UdpDispatchError, UdpDispatcher, UdpOpen,
};

const LIMIT: Duration = Duration::from_secs(30);

struct Unused;
impl UdpDispatcher for Unused {
    fn open_destination<'a>(
        &'a self,
        _: UdpDestinationOpenRequest<'a>,
        _: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<UdpOpen, UdpDispatchError>> {
        Box::pin(async { Err(UdpDispatchError::Unsupported) })
    }
}

fn pool(idle: Option<Duration>) -> Arc<AdaptiveUdpNatPool> {
    let config = AdaptiveUdpNatConfig::new(
        Arc::new(Unused),
        None,
        None,
        None,
        None,
        weneed_routing_core::InboundPrincipal::default(),
        weneed_config_adapter::NativeTunUdpNatPlan::default(),
        CancellationToken::new(),
    )
    .with_udp_idle_policy(idle, None);
    AdaptiveUdpNatPool::new(config).0
}

async fn interrupted(idle: Option<Duration>, expected: Expired) {
    let monitor = pool(idle);
    let drain = CancellationToken::new();
    let (mut writer, mut peer) = tokio::io::duplex(1);
    let mut starts = 0;
    let result = {
        let send = in_flight(Some(&monitor), Duration::ZERO, &drain, async {
            starts += 1;
            writer.write_all(b"payload").await?;
            writer.flush().await
        });
        tokio::pin!(send);
        tokio::select! {
            biased;
            result=&mut send=>panic!("write must be physically blocked: {result:?}"),
            first=peer.read_u8()=>assert_eq!(first.expect("first physical byte"),b'p'),
        }
        send.await
    };
    assert_eq!(result.expect_err("unconfirmed write"), expected);
    assert_eq!(starts, 1);
    drop(writer);
    let mut tail = Vec::new();
    peer.read_to_end(&mut tail)
        .await
        .expect("read remaining prefix");
    assert!(
        tail.is_empty() || tail == b"a",
        "replayed or unexpected bytes: {tail:?}"
    );
    monitor.close().await;
}

#[tokio::test]
async fn a_partial_write_obeys_idle_and_an_unlimited_session_still_bounds_the_write() {
    tokio::time::timeout(LIMIT, async {
        tokio::join!(
            interrupted(Some(Duration::from_secs(1)), Expired::Idle),
            interrupted(None, Expired::Write),
        );
    })
    .await
    .expect("pending byte stream write never returned");
}

#[tokio::test]
async fn explicit_end_keeps_the_original_operation_and_propagates_its_error() {
    tokio::time::timeout(LIMIT, async {
        let monitor = pool(Some(Duration::from_secs(10)));
        let drain = CancellationToken::new();
        let release = CancellationToken::new();
        let (mut writer, mut peer) = tokio::io::duplex(1);
        let mut calls = 0;
        let result = {
            let active = in_flight(Some(&monitor), Duration::ZERO, &drain, async {
                calls += 1;
                writer.write_all(b"prefix").await?;
                release.cancelled().await;
                Err::<(), _>(std::io::Error::from(std::io::ErrorKind::ConnectionReset))
            });
            tokio::pin!(active);
            tokio::select! {
                biased;
                result=&mut active=>panic!("upload was not blocked: {result:?}"),
                first=peer.read_u8()=>assert_eq!(first.expect("first physical byte"),b'p'),
            }
            drain.cancel();
            let receive = async {
                let mut tail = [0; 5];
                peer.read_exact(&mut tail).await.expect("original suffix");
                assert_eq!(&tail, b"refix");
                release.cancel();
            };
            let (outcome, ()) = tokio::join!(active, receive);
            outcome
        };
        assert_eq!(calls, 1);
        assert_eq!(
            result
                .expect("END owns the operation")
                .expect_err("original error")
                .kind(),
            std::io::ErrorKind::ConnectionReset
        );
        monitor.close().await;
    })
    .await
    .expect("handoff stalled");
}
