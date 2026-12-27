// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::connection_policy::EffectiveStreamTimeouts;
use crate::inbound::child_session::ChildSession;
use crate::vless_raw_state::RawRegistry;
use crate::xhttp_stream_io::XhttpStreamIo;
use std::future::poll_fn;
use std::sync::atomic::Ordering;
use std::task::Poll;
use tokio::sync::Semaphore;
use weneed_xhttp::xhttp_h1_server::H1ServerStreamEvent;
use weneed_xhttp::xhttp_h2_legacy::{LegacyDownlinkWriter, XhttpH2LegacyApplication};
use weneed_xhttp::xhttp_session_registry::XhttpSessionRegistry;

#[derive(Clone, Copy, Debug)]
enum Case {
    Idle,
    Gap,
    Tighter,
    Overall,
    Unsent,
}

async fn expiry(case: Case) -> Result<TestEnd, SocksSessionError> {
    let stop = CancellationToken::new();
    let registry = XhttpSessionRegistry::spawn(stop.clone()).expect("registry");
    let app = registry.claim_legacy_application("input").expect("GET");
    registry
        .admit_packet_up("input", 0, vec![1])
        .await
        .expect("initial POST");
    if matches!(case, Case::Gap) {
        registry
            .admit_packet_up("input", 2, vec![9])
            .await
            .expect("sequence gap");
    }
    let (events, mut response) = tokio::sync::mpsc::channel(2);
    let writer = LegacyDownlinkWriter::for_h1(events, &app.control);
    let mut stream = XhttpStreamIo::legacy(XhttpH2LegacyApplication::new_unified(
        app.upload,
        writer,
        app.control,
    ));
    stream
        .read_exact(&mut [0])
        .await
        .expect("consume handshake");
    let sessions = Arc::new(RawRegistry::default());
    let permit = Arc::new(Semaphore::new(1))
        .try_acquire_owned()
        .expect("handshake");
    let observer = ChildSession::with_handshake(&sessions, permit)
        .with_upload(stream.upload_boundary());
    let mut monitor = AsyncPolicyMonitor::new(
        None,
        Some(EffectiveStreamTimeouts {
            conn_idle: matches!(case, Case::Overall).then_some(Duration::from_secs(3)),
            uplink_only: Some(Duration::from_secs(if matches!(case, Case::Tighter) {
                2
            } else {
                5
            })),
            downlink_only: None,
            udp_idle: None,
            buffer_bytes: ASYNC_SOCKS_RELAY_BUFFER_BYTES,
            live_counters: None,
        }),
    );
    monitor.started_at -= Duration::from_secs(10);
    monitor.record_activity();
    let monitor = Arc::new(monitor);
    let fixture = Arc::new(Fixture::default());
    let mut target = TestReader {
        fixture: fixture.clone(),
        mode: ReadMode::Immediate,
        body_returned: true,
    };
    let mut upload = TestWriter(fixture);
    let mut report = TestReport::default();
    let (mut input, mut output) = tokio::io::split(stream);
    let relay = relay_streaming_directions_with_policy_dyn(
        &mut input,
        &mut output,
        &mut target,
        &mut upload,
        &[],
        SocksRelayContext {
            admitted_at: Instant::now(),
            cancellation: &stop,
            observer: &observer,
            policy: Some(&monitor),
        },
        &mut report,
    );
    tokio::pin!(relay);
    tokio::select! {
        result=&mut relay=>return result,
        event=response.recv()=>assert!(matches!(event,Some(H1ServerStreamEvent::Finish))),
    }
    if !matches!(case, Case::Unsent) {
        app.lease.finish_download();
    }
    // Move the policy deadline to the past without advancing the carrier
    // clock. The application must see the inbox verdict at its own deadline.
    monitor.downlink_eof_ns.store(0, Ordering::Release);
    monitor.last_activity_ns.store(0, Ordering::Release);
    monitor.notify.notify_waiters();
    if matches!(case, Case::Idle | Case::Gap) {
        poll_fn(|cx| {
            assert!(
                relay.as_mut().poll(cx).is_pending(),
                "policy obscured a pending upload"
            );
            Poll::Ready(())
        })
        .await;
        tokio::time::advance(Duration::from_secs(6)).await;
    }
    tokio::time::timeout(Duration::from_secs(30), relay)
        .await
        .expect("delivery verdict")
}

#[tokio::test(start_paused = true)]
async fn equal_deadlines_deliver_inbox_eof() {
    assert_eq!(expiry(Case::Idle).await, Ok(TestEnd::StreamingClosed));
}

#[tokio::test(start_paused = true)]
async fn a_sequence_gap_remains_an_upload_timeout() {
    assert!(matches!(
        expiry(Case::Gap).await,
        Err(SocksSessionError::RelayIo {
            direction: crate::SocksRelayDirection::Uplink,
            operation: crate::SocksRelayOperation::Read,
            kind: io::ErrorKind::TimedOut
        })
    ));
}

#[tokio::test(start_paused = true)]
async fn tighter_or_uncommitted_limits_stay_with_the_policy() {
    for case in [Case::Tighter, Case::Overall, Case::Unsent] {
        assert_eq!(expiry(case).await, Ok(TestEnd::Cancelled), "{case:?}");
    }
}
