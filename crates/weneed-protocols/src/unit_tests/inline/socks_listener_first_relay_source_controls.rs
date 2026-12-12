// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

fn fact(raw: i32) -> crate::SocksRelayIoFact {
    crate::SocksRelayIoFact {
        stage: crate::SocksRelayIoStage::Read,
        direction: crate::SocksRelayDirection::Downlink,
        operation: crate::SocksRelayOperation::Read,
        kind: io::ErrorKind::ConnectionReset,
        raw_os_error: Some(raw),
        observed_at: Instant::now(),
        caller_cancelled: false,
        relay_aborted: false,
        socks_peer: None,
        socks_local: None,
    }
}

#[test]
fn first_failure_without_source_is_never_backfilled() {
    let counters = ListenerCounters::default();
    counters.record_session_failure(SocksSessionError::RelayAborted, None);
    counters.record_session_failure(
        SocksSessionError::InitialPayloadWriteZero { committed: 3 },
        Some(fact(10054)),
    );
    let first = counters.first_failure.lock().unwrap().unwrap();
    assert_eq!(first.error, Some(SocksSessionError::RelayAborted));
    assert!(first.relay_io.is_none());
}

#[test]
fn concurrent_session_error_and_source_are_selected_together() {
    let counters = ListenerCounters::default();
    let gate = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        for value in [1, 2] {
            let counters = &counters;
            let gate = &gate;
            scope.spawn(move || {
                gate.wait();
                counters.record_session_failure(
                    SocksSessionError::InitialPayloadWriteZero { committed: value },
                    Some(fact(i32::try_from(value).unwrap())),
                );
            });
        }
    });
    let first = counters.first_failure.lock().unwrap().unwrap();
    let Some(SocksSessionError::InitialPayloadWriteZero { committed }) = first.error else {
        panic!("missing selected error")
    };
    assert_eq!(
        first.relay_io.unwrap().raw_os_error,
        Some(i32::try_from(committed).unwrap())
    );
    assert_eq!(counters.failed.load(Ordering::Acquire), 2);
}
