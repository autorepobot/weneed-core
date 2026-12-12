// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Aggregate pending episodes, independent of socket-buffer geometry.
//! Injected poll outcomes exercise the adapter's production accounting seam;
//! these controls do not claim transport/backpressure qualification.

use super::{IoOperation, ObservedAsyncIo, RawServerAsyncObserver};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::Poll;
use std::time::Duration;

fn assert_raw(observer: &RawServerAsyncObserver, current: usize, peak: usize) {
    let snapshot = observer.snapshot();
    assert_eq!(snapshot.raw_io, current);
    assert_eq!(snapshot.raw_io_peak, peak);
}

#[test]
fn aggregate_raw_io_counts_overlapping_read_and_write_episodes() {
    let observer = RawServerAsyncObserver::new(4, 4);
    let state = observer.state();
    let mut reading = false;
    let mut writing = false;
    state.io_pending(true, IoOperation::Read, &mut reading);
    assert_raw(&observer, 1, 1);
    state.io_pending(true, IoOperation::Write, &mut writing);
    // Two independently pending directions coexist, although each
    // directional peak is only one. max(direction peaks) is incorrect.
    assert_raw(&observer, 2, 2);
    let snapshot = observer.snapshot();
    assert_eq!(snapshot.raw_reads_pending_peak, 1);
    assert_eq!(snapshot.raw_writes_pending_peak, 1);
    state.io_ready(true, IoOperation::Read, &mut reading);
    assert_raw(&observer, 1, 2);
    state.io_ready(true, IoOperation::Write, &mut writing);
    assert_raw(&observer, 0, 2);
}

#[test]
fn aggregate_raw_io_staggered_directions_do_not_sum_historical_peaks() {
    let observer = RawServerAsyncObserver::new(4, 4);
    for operation in [IoOperation::Read, IoOperation::Write, IoOperation::Shutdown] {
        let mut pending = false;
        observer.state().io_pending(true, operation, &mut pending);
        assert_raw(&observer, 1, 1);
        observer.state().io_ready(true, operation, &mut pending);
        assert_raw(&observer, 0, 1);
    }
    let snapshot = observer.snapshot();
    assert_eq!(snapshot.raw_reads_pending_peak, 1);
    assert_eq!(snapshot.raw_writes_pending_peak, 1);
    assert_eq!(snapshot.raw_shutdowns_pending_peak, 1);
    assert_eq!(snapshot.raw_io_peak, 1, "the episodes never overlapped");
}

#[test]
fn aggregate_raw_io_snapshot_peak_covers_observed_current() {
    let observer = RawServerAsyncObserver::new(4, 4);
    let state = observer.state();
    // Deterministically model the valid interval after current.fetch_add
    // and before peak.fetch_max, without scheduling-dependent assertions.
    state.raw_io_pending.current.store(2, Ordering::Release);
    state.raw_io_pending.peak.store(1, Ordering::Release);
    let during_increment = observer.snapshot();
    let stored_peak = state.raw_io_pending.get_peak();
    state.raw_io_pending.current.store(1, Ordering::Release);
    let after_concurrent_decrement = observer.snapshot();
    // End the injected interval before testing actual episode lifetimes.
    state.raw_io_pending.current.store(0, Ordering::Release);
    state.raw_io_pending.peak.store(0, Ordering::Release);
    assert_eq!(
        (during_increment.raw_io, during_increment.raw_io_peak),
        (2, 2)
    );
    assert_eq!(
        stored_peak, 2,
        "the actually observed high water is retained"
    );
    assert_eq!(
        (
            after_concurrent_decrement.raw_io,
            after_concurrent_decrement.raw_io_peak
        ),
        (1, 2)
    );

    let mut reading = false;
    let mut writing = false;
    state.io_pending(true, IoOperation::Read, &mut reading);
    state.io_pending(true, IoOperation::Write, &mut writing);
    assert_raw(&observer, 2, 2);
    state.io_ready(true, IoOperation::Read, &mut reading);
    state.io_ready(true, IoOperation::Write, &mut writing);
    assert_raw(&observer, 0, 2);
}

#[test]
fn aggregate_raw_io_repolls_are_idempotent_and_target_is_excluded() {
    let observer = RawServerAsyncObserver::new(4, 4);
    let state = observer.state();
    let mut reading = false;
    state.io_pending(true, IoOperation::Read, &mut reading);
    state.io_pending(true, IoOperation::Read, &mut reading);
    assert_raw(&observer, 1, 1);
    assert_eq!(observer.snapshot().read_poll_waits, 2);
    state.io_ready(true, IoOperation::Read, &mut reading);
    state.io_ready(true, IoOperation::Read, &mut reading);
    assert_raw(&observer, 0, 1);

    let mut target_reading = false;
    let mut target_writing = false;
    state.io_pending(false, IoOperation::Read, &mut target_reading);
    state.io_pending(false, IoOperation::Write, &mut target_writing);
    assert_raw(&observer, 0, 1);
    assert_eq!(observer.snapshot().target_reads_pending, 1);
    assert_eq!(observer.snapshot().target_writes_pending, 1);
    state.io_ready(false, IoOperation::Read, &mut target_reading);
    state.io_ready(false, IoOperation::Write, &mut target_writing);
    let snapshot = observer.snapshot();
    assert_eq!(snapshot.target_reads_pending, 0);
    assert_eq!(snapshot.target_writes_pending, 0);
    assert_raw(&observer, 0, 1);
}

fn observed_pair(observer: &RawServerAsyncObserver) -> (ObservedAsyncIo, tokio::net::TcpStream) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(5), async {
            let listener =
                tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
            let address = listener.local_addr()?;
            let (connected, accepted) =
                tokio::try_join!(tokio::net::TcpStream::connect(address), listener.accept(),)?;
            Ok::<_, io::Error>((ObservedAsyncIo::client(connected, observer), accepted.0))
        })
        .await
        .expect("bounded local socket construction")
        .expect("local socket construction")
    })
    // No real I/O follows runtime teardown. The two tests below inject only
    // accounting outcomes and exercise the actual adapter Drop path.
}

#[test]
fn aggregate_raw_io_adapter_ready_and_error_release_once() {
    let observer = RawServerAsyncObserver::new(4, 4);
    let (mut transport, _peer) = observed_pair(&observer);
    assert!(
        Pin::new(&mut transport)
            .after_write_poll(Poll::Pending, IoOperation::Write)
            .is_pending()
    );
    assert_raw(&observer, 1, 1);
    assert!(matches!(
        Pin::new(&mut transport).after_write_poll(Poll::Ready(Ok(4)), IoOperation::Write),
        Poll::Ready(Ok(4))
    ));
    assert_raw(&observer, 0, 1);
    assert!(
        Pin::new(&mut transport)
            .after_write_poll(Poll::Pending, IoOperation::Write)
            .is_pending()
    );
    let error = io::Error::from(io::ErrorKind::BrokenPipe);
    let result =
        Pin::new(&mut transport).after_write_poll(Poll::Ready(Err(error)), IoOperation::Write);
    assert!(matches!(result, Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::BrokenPipe));
    assert_raw(&observer, 0, 1);
    drop(transport);
    assert_raw(&observer, 0, 1);
}

#[test]
fn aggregate_raw_io_adapter_drop_releases_all_overlapping_directions() {
    let observer = RawServerAsyncObserver::new(4, 4);
    let (mut transport, _peer) = observed_pair(&observer);
    let state = Arc::clone(&transport.state);
    state.io_pending(true, IoOperation::Read, &mut transport.read_pending);
    state.io_pending(true, IoOperation::Write, &mut transport.write_pending);
    state.io_pending(true, IoOperation::Shutdown, &mut transport.shutdown_pending);
    // Snapshot before Drop documents all three live episodes, but perform
    // assertions after Drop so the owner is reclaimed even on failure.
    let before = observer.snapshot();
    drop(transport);
    let after = observer.snapshot();
    assert_eq!((before.raw_io, before.raw_io_peak), (3, 3));
    assert_eq!((after.raw_io, after.raw_io_peak), (0, 3));
    assert_eq!(after.raw_reads_pending, 0);
    assert_eq!(after.raw_writes_pending, 0);
    assert_eq!(after.raw_shutdowns_pending, 0);
}
