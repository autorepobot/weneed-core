// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::Arc;
use std::thread;
use std::time::Duration;

use rustls::time_provider::TimeProvider;
use weneed_platform_net::NtpClock;

use crate::accept_stop::AcceptStopSignal;
use crate::ntp_time_provider::NtpTimeProvider;

#[test]
fn accept_stop_signal_cancels_and_unblocks_waiter() {
    let signal = AcceptStopSignal::new();
    let worker_signal = signal.clone();
    let handle = thread::spawn(move || {
        while !worker_signal.cancel.is_cancelled() {
            thread::sleep(Duration::from_millis(5));
        }
        worker_signal.mark_stopped();
    });

    signal.trigger_and_wait(|| false);
    assert!(signal.cancel.is_cancelled());
    handle.join().expect("worker thread should exit cleanly");
}

#[test]
fn ntp_time_provider_reflects_clock_offset() {
    let clock = Arc::new(NtpClock::new(true));
    let base = clock.now_unix_secs();
    clock.apply_sample(300_000, i64::try_from(base).unwrap_or(0) * 1000, 10);
    let provider = NtpTimeProvider(Arc::clone(&clock));
    let current = provider
        .current_time()
        .expect("NTP time provider always returns Some")
        .as_secs();
    assert!(current >= base + 295);
    assert!(format!("{provider:?}").contains("NtpTimeProvider"));
}
