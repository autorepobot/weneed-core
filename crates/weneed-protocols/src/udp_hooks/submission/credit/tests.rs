// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::udp_hooks::UdpDispatchError;
use std::io::ErrorKind;
use std::time::Duration;

#[tokio::test]
async fn only_a_success_published_before_drop_can_be_claimed() {
    let mut credits = Unclaimed::default();
    let live = CancellationToken::new();
    for (index, outcome, cancel_wait) in [
        (4, Ok(()), false),
        (4, Ok(()), true),
        (8, Err(UdpDispatchError::Io(ErrorKind::TimedOut)), false),
        (9, Err(UdpDispatchError::Io(ErrorKind::BrokenPipe)), true),
    ] {
        let cancel = CancellationToken::new();
        let (packet, receipt) = Routed::metered(&mut credits).prepare(vec![1, 2, 3]);
        let mut wait = Box::pin(receipt.wait(&cancel, index));
        tokio::select! {
            biased;
            result = &mut wait => panic!("unexpected early confirmation: {result:?}"),
            () = std::future::ready(()) => {}
        }
        packet.complete(&outcome);
        if cancel_wait {
            cancel.cancel();
            assert!(matches!(
                wait.await,
                Err(UdpDispatchError::Dispatch(
                    crate::TcpDispatchError::Cancelled
                ))
            ));
        } else {
            drop(wait);
        }
    }
    assert_eq!(credits.0, BTreeMap::from([(4, 6)]));
    let (packet, receipt) = Routed::metered(&mut credits).prepare(vec![7; 4]);
    packet.complete(&Ok(()));
    receipt
        .wait(&live, 4)
        .await
        .expect("owner consumed the confirmation");
    assert_eq!(credits.0, BTreeMap::from([(4, 6)]));
}

#[tokio::test]
async fn cancellation_closes_an_unresolved_receipt_without_waiting_for_the_writer() {
    let cancel = CancellationToken::new();
    let mut credits = Unclaimed::default();
    let (packet, receipt) = Routed::metered(&mut credits).prepare(vec![1]);
    cancel.cancel();
    let result = tokio::time::timeout(Duration::from_secs(30), receipt.wait(&cancel, 2))
        .await
        .expect("unresolved receipt blocked cancellation");
    assert!(matches!(
        result,
        Err(UdpDispatchError::Dispatch(
            crate::TcpDispatchError::Cancelled
        ))
    ));
    assert!(packet.abandoned());
    packet.complete(&Ok(()));
    assert!(credits.0.is_empty());
    let (lost, receipt) = Routed::metered(&mut credits).prepare(vec![2]);
    drop(lost);
    let running = CancellationToken::new();
    assert!(matches!(
        receipt.wait(&running, 3).await,
        Err(UdpDispatchError::Io(ErrorKind::BrokenPipe))
    ));
    assert!(credits.0.is_empty());
}

#[tokio::test]
async fn settled_uploads_preserve_zero_length_and_saturate_per_outbound() {
    let cancel = CancellationToken::new();
    cancel.cancel();
    let mut credits = Unclaimed(BTreeMap::from([(usize::MAX, u64::MAX - 1)]));
    for (index, data) in [(0, Vec::new()), (usize::MAX, vec![4, 5])] {
        let (packet, receipt) = Routed::metered(&mut credits).prepare(data);
        packet.complete(&Ok(()));
        assert!(matches!(
            receipt.wait(&cancel, index).await,
            Err(UdpDispatchError::Dispatch(
                crate::TcpDispatchError::Cancelled
            ))
        ));
    }
    assert_eq!(credits.0, BTreeMap::from([(0, 0), (usize::MAX, u64::MAX)]));
}
