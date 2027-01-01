// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Distinguish losing permission before a write from losing the write result.
use super::*;
use std::task::{Context, Poll, Waker};
use weneed_config_adapter::GeneralLimits;
use weneed_platform_net::connection_budget::CoreResourceBudgets;

fn limits() -> Destinations {
    Destinations::new(Some(CoreResourceBudgets::from_limits(GeneralLimits {
        max_udp_destinations_per_session: 1,
        ..Default::default()
    })))
}

fn address(id: u8) -> UdpDestKey {
    UdpDestKey::from_ip([192, 0, 2, id].into(), 41012)
}

fn limiter() -> PolicyRateLimiter {
    PolicyRateLimiter::new(weneed_config_adapter::NativeRateLimitPlan {
        upload_bytes_per_sec: 1,
        upload_burst_bytes: 1_200,
        download_bytes_per_sec: 0,
        download_burst_bytes: 0,
    })
}

#[test]
fn a_rate_refusal_refunds_one_writer_and_rechecks_capacity_before_spending_tokens() {
    let ledger = limits();
    let rate = limiter();
    let mut first = Dedicated::reserve(&ledger, address(1)).expect("first request");
    let mut same = Dedicated::reserve(&ledger, address(1)).expect("overlapping request");
    let too_large = DedicatedPacket::Incoming(vec![0; 1_201]);
    let burst = DedicatedPacket::Incoming(vec![0; 1_200]);
    let unexpected = || panic!("unexpected destination exhaustion");
    assert!(first.packet(&too_large, Some(&rate), unexpected).is_none());
    assert!(ledger.begin(address(2)).is_none(), "sibling still pending");
    assert!(same.packet(&too_large, Some(&rate), unexpected).is_none());
    let held = ledger.begin(address(2)).expect("both requests refused");
    let mut rejections = 0;
    assert!(
        first
            .packet(&burst, Some(&rate), || rejections += 1)
            .is_none()
    );
    assert_eq!(rejections, 1);
    drop(held);
    first
        .packet(&burst, Some(&rate), unexpected)
        .expect("a capacity refusal cannot spend upload tokens")
        .commit();
    assert!(same.packet(&too_large, Some(&rate), unexpected).is_none());
    assert!(ledger.begin(address(2)).is_none(), "submitted sibling");
}

#[test]
fn rate_approval_belongs_only_to_the_handed_off_datagram() {
    let ledger = limits();
    let rate = limiter();
    let mut relay = Dedicated::reserve(&ledger, address(1)).expect("open");
    let unexpected = || panic!("destination already admitted");
    let burst = DedicatedPacket::Incoming(vec![1; 1_200]);
    let approved = DedicatedPacket::FromWriter(vec![2; 1_200]);
    rate.try_consume_udp_upload(1_200)
        .expect("full-cone writer");
    relay
        .packet(&approved, Some(&rate), unexpected)
        .expect("handoff owns the same approval")
        .commit();
    assert!(relay.packet(&burst, Some(&rate), unexpected).is_none());
    assert!(ledger.begin(address(2)).is_none());
}

#[test]
fn dropping_a_queued_upload_and_interrupting_a_started_write_are_distinct() {
    for path in [UploadPath::FullCone, UploadPath::Dedicated] {
        for started in [false, true] {
            let ledger = limits();
            let granted = ledger.begin(address(1)).expect("first");
            let mut write = Box::pin(path.submit(granted, std::future::pending()));
            if started {
                assert_eq!(
                    write.as_mut().poll(&mut Context::from_waker(Waker::noop())),
                    Poll::Pending
                );
            }
            drop(write);
            assert_eq!(ledger.begin(address(2)).is_none(), started);
        }
    }
}

#[tokio::test]
async fn only_a_definitive_refusal_can_release_a_new_wire_destination() {
    use UdpDispatchError as Error;
    for path in [UploadPath::FullCone, UploadPath::Dedicated] {
        for (outcome, release) in [
            (Ok(()), false),
            (
                Err(Error::Selected {
                    index: 0,
                    error: Box::new(Error::MappingWithdrawn),
                }),
                true,
            ),
            (
                Err(Error::Unsupported),
                matches!(path, UploadPath::FullCone),
            ),
            (Err(Error::Dispatch(TcpDispatchError::Cancelled)), false),
            (Err(Error::Io(std::io::ErrorKind::BrokenPipe)), false),
        ] {
            let ledger = limits();
            let granted = ledger.begin(address(1)).expect("first");
            let response = path
                .submit(granted, std::future::ready(outcome.clone()))
                .await;
            assert_eq!(response, outcome);
            assert_eq!(ledger.begin(address(2)).is_some(), release);
        }
        let ledger = limits();
        ledger.begin(address(1)).expect("already active").commit();
        let again = ledger.begin(address(1)).expect("existing");
        let result = path
            .submit(again, std::future::ready(Err(Error::MappingWithdrawn)))
            .await;
        assert_eq!(result, Err(Error::MappingWithdrawn));
        assert!(ledger.begin(address(2)).is_none());
    }
}
