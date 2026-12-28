// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{CancellationToken, Duration, spawn_mtls_watch};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::watch;
use tokio::time::{Instant as VirtualInstant, advance, timeout};
use weneed_tls_certs::tls_client_auth::ClientCertificateAdmission;

#[tokio::test(start_paused = true)]
async fn trusted_updates_keep_the_original_idle_cap_and_host_force_preempts_it() {
    for stop in [false, true] {
        let generation = Arc::new(AtomicU64::new(1));
        let sender = watch::Sender::new(1);
        let admission = ClientCertificateAdmission::from_watch_for_test(
            1,
            Arc::clone(&generation),
            sender.clone(),
            true,
            None,
            None,
            None,
        );
        let host = CancellationToken::new();
        let cap = Duration::from_secs(9);
        let (draining, forced, _guard) = spawn_mtls_watch(
            Some(&admission),
            CancellationToken::new(),
            host.clone(),
            cap,
        );
        generation.store(2, Ordering::Release);
        sender.send_replace(2);
        timeout(Duration::from_secs(1), draining.cancelled())
            .await
            .expect("start drain");
        let started = VirtualInstant::now();
        for value in 3..=10 {
            advance(Duration::from_secs(1)).await;
            generation.store(value, Ordering::Release);
            sender.send_replace(value);
            tokio::task::yield_now().await;
            assert!(!forced.is_cancelled());
        }
        if stop {
            host.cancel();
        }
        timeout(Duration::from_secs(2), forced.cancelled())
            .await
            .expect("original force deadline");
        assert_eq!(
            VirtualInstant::now() - started,
            if stop { Duration::from_secs(8) } else { cap }
        );
    }
}
