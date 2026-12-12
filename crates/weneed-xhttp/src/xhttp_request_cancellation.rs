// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use weneed_reality_server_flight::CancellationToken;

const CANCELLATION_LINK_POLL_INTERVAL: Duration = Duration::from_millis(20);

/// A bounded set of cancellation authorities for one logical XHTTP request.
///
/// The endpoint token remains owned by the physical transport. This set
/// carries request/session-local authorities so aborting one logical session
/// wakes its connect, handshake, upload, response, and retry waits without
/// cancelling an unrelated request on the same endpoint.
#[derive(Clone)]
pub struct XhttpRequestCancellation {
    first: CancellationToken,
    tokens: Arc<[CancellationToken]>,
}

/// Evidence captured only where an operation actually selects cancellation.
/// Keeping this authority set alive prevents identity reuse while an I/O error
/// travels back to its caller. No subscription or resource owner is retained.
#[derive(Debug)]
pub struct XhttpCancellationObservation {
    authorities: Arc<[CancellationToken]>,
    cancelled: Box<[bool]>,
}

impl XhttpCancellationObservation {
    #[must_use]
    pub fn matches(&self, cancellation: &XhttpRequestCancellation) -> bool {
        Arc::ptr_eq(&self.authorities, &cancellation.tokens)
    }

    #[must_use]
    pub fn authority_was_cancelled(&self, index: usize) -> bool {
        self.cancelled.get(index).copied().unwrap_or(false)
    }

    #[must_use]
    pub fn authority_matches(&self, index: usize, token: &CancellationToken) -> bool {
        self.authorities
            .get(index)
            .is_some_and(|authority| authority.same_authority(token))
    }

}

impl XhttpRequestCancellation {
    /// Snapshot the actual monotonic authorities on a cancellation branch.
    /// Normal checks do not allocate. An error retains the original authority
    /// identities and sampled values, never values re-read during relay cleanup.
    pub fn observe_cancelled(&self) -> Option<XhttpCancellationObservation> {
        if !self.is_cancelled() {
            return None;
        }
        Some(XhttpCancellationObservation {
            authorities: Arc::clone(&self.tokens),
            cancelled: self
                .tokens
                .iter()
                .map(CancellationToken::is_cancelled)
                .collect(),
        })
    }

    #[must_use]
    pub fn single(token: CancellationToken) -> Self {
        Self::from_tokens([token])
    }

    pub fn from_tokens<const N: usize>(tokens: [CancellationToken; N]) -> Self {
        debug_assert!(N > 0);
        let first = tokens.first().cloned().unwrap_or_else(CancellationToken::new);
        Self {
            first,
            tokens: Arc::from(tokens),
        }
    }

    #[must_use]
    pub const fn first(&self) -> &CancellationToken {
        &self.first
    }

    pub fn is_cancelled(&self) -> bool {
        self.tokens.iter().any(CancellationToken::is_cancelled)
    }

    /// Registers directly on each real authority. Dropping this future drops
    /// all subscriptions; it never spawns a linker task or polling thread.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub async fn cancelled(&self) {
        use std::future::{Future, poll_fn};
        use std::task::Poll;

        let mut waits = self
            .tokens
            .iter()
            .map(|token| Box::pin(token.cancelled()))
            .collect::<Vec<_>>();
        poll_fn(|context| {
            if self.is_cancelled() {
                return Poll::Ready(());
            }
            for wait in &mut waits {
                if wait.as_mut().poll(context).is_ready() {
                    return Poll::Ready(());
                }
            }
            Poll::Pending
        })
        .await;
    }

}

struct CancellationLinkCompletion<'a>(&'a AtomicBool);

impl Drop for CancellationLinkCompletion<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// Runs one blocking transport operation with a temporary token linked to
/// both the physical endpoint and every logical request authority.
///
/// The scoped watcher is always joined before returning, so linking cannot
/// leave a detached helper behind after a connect or handshake completes.
pub fn with_linked_cancellation<T>(
    cancellation: &CancellationToken,
    request_cancellation: Option<&XhttpRequestCancellation>,
    operation: impl FnOnce(CancellationToken) -> T,
) -> T {
    let Some(request_cancellation) = request_cancellation else {
        return operation(cancellation.clone());
    };

    let linked = CancellationToken::new();
    if cancellation.is_cancelled() || request_cancellation.is_cancelled() {
        linked.cancel();
    }
    let completed = AtomicBool::new(false);
    #[cfg(feature = "experimental-h1-async")]
    let observation = crate::xhttp_h1_close_observation::current();
    #[cfg(feature = "experimental-h1-async")]
    crate::xhttp_h1_close_observation::record("link_scope_begin");
    let result = thread::scope(|scope| {
        let completed_for_watcher = &completed;
        let linked_for_watcher = linked.clone();
        scope.spawn(move || {
            #[cfg(feature = "experimental-h1-async")]
            let _observation = observation.as_ref().map(|trace| trace.inherit("link"));
            #[cfg(feature = "experimental-h1-async")]
            crate::xhttp_h1_close_observation::record("link_worker_begin");
            while !completed_for_watcher.load(Ordering::Acquire) {
                if cancellation.is_cancelled() || request_cancellation.is_cancelled() {
                    linked_for_watcher.cancel();
                    break;
                }
                #[cfg(feature = "experimental-h1-async")]
                crate::xhttp_h1_close_observation::record("link_wait_begin");
                thread::sleep(CANCELLATION_LINK_POLL_INTERVAL);
                #[cfg(feature = "experimental-h1-async")]
                crate::xhttp_h1_close_observation::record("link_wait_end");
            }
            #[cfg(feature = "experimental-h1-async")]
            crate::xhttp_h1_close_observation::record("link_worker_exit");
        });
        let _completion = CancellationLinkCompletion(&completed);
        let result = operation(linked);
        #[cfg(feature = "experimental-h1-async")]
        crate::xhttp_h1_close_observation::record("link_operation_end");
        result
    });
    #[cfg(feature = "experimental-h1-async")]
    crate::xhttp_h1_close_observation::record("link_scope_joined");
    result
}

#[cfg(feature = "experimental-vless-raw-async")]
impl weneed_platform_net::hooks::PlatformCancellation for XhttpRequestCancellation {
    fn first(&self) -> &CancellationToken {
        Self::first(self)
    }

    fn is_cancelled(&self) -> bool {
        Self::is_cancelled(self)
    }

    async fn cancelled(&self) {
        Self::cancelled(self).await;
    }

    fn snapshot_cancellation_set(&self) -> weneed_platform_net::hooks::PlatformCancellationSet {
        use weneed_platform_net::hooks::PlatformCancellationSet;
        match self.tokens.as_ref() {
            [] => PlatformCancellationSet::single(self.first.clone()),
            [t0] => PlatformCancellationSet::single(t0.clone()),
            [t0, t1] => PlatformCancellationSet::from_tokens([t0.clone(), t1.clone()]),
            [t0, t1, t2] => {
                PlatformCancellationSet::from_tokens([t0.clone(), t1.clone(), t2.clone()])
            }
            [t0, t1, t2, t3] => PlatformCancellationSet::from_tokens([
                t0.clone(),
                t1.clone(),
                t2.clone(),
                t3.clone(),
            ]),
            [t0, t1, t2, t3, t4] => PlatformCancellationSet::from_tokens([
                t0.clone(),
                t1.clone(),
                t2.clone(),
                t3.clone(),
                t4.clone(),
            ]),
            [t0, t1, t2, t3, t4, t5] => PlatformCancellationSet::from_tokens([
                t0.clone(),
                t1.clone(),
                t2.clone(),
                t3.clone(),
                t4.clone(),
                t5.clone(),
            ]),
            [t0, t1, t2, t3, t4, t5, t6] => PlatformCancellationSet::from_tokens([
                t0.clone(),
                t1.clone(),
                t2.clone(),
                t3.clone(),
                t4.clone(),
                t5.clone(),
                t6.clone(),
            ]),
            [t0, t1, t2, t3, t4, t5, t6, t7, ..] => PlatformCancellationSet::from_tokens([
                t0.clone(),
                t1.clone(),
                t2.clone(),
                t3.clone(),
                t4.clone(),
                t5.clone(),
                t6.clone(),
                t7.clone(),
            ]),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    #[test]
    fn linked_completion_wait_returns_exact_value_and_joins_on_success_and_panic() {
        for repeat in 0..3 {
            for delay_ms in [0, 5, 10] {
                let physical = CancellationToken::new();
                let local = CancellationToken::new();
                let request = XhttpRequestCancellation::single(local.clone());
                let (value, operation_finished) =
                    with_linked_cancellation(&physical, Some(&request), |linked| {
                        thread::sleep(Duration::from_millis(delay_ms));
                        assert!(!linked.is_cancelled());
                        (b"exact operation result", Instant::now())
                    });
                assert_eq!(value, b"exact operation result");
                assert!(!physical.is_cancelled());
                assert!(!local.is_cancelled());
                eprintln!(
                    "H1_LINK_WAIT_CONTROL repeat={repeat} delay_ms={delay_ms} operation_to_join_us={} physical_cancelled=false result_exact=true",
                    operation_finished.elapsed().as_micros()
                );
            }
            let physical = CancellationToken::new();
            let request = XhttpRequestCancellation::single(CancellationToken::new());
            let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                with_linked_cancellation(&physical, Some(&request), |_| {
                    panic!("controlled operation panic")
                });
            }));
            assert!(panic.is_err());
            assert!(!physical.is_cancelled());
        }
    }

    #[test]
    fn linked_pre_and_inflight_cancel_stay_local_and_preserve_error_result() {
        for _ in 0..3 {
            let physical = CancellationToken::new();
            let local = CancellationToken::new();
            local.cancel();
            let request = XhttpRequestCancellation::single(local);
            assert_eq!(
                with_linked_cancellation(&physical, Some(&request), |linked| {
                    assert!(linked.is_cancelled());
                    Err::<(), _>("pre-cancelled")
                }),
                Err("pre-cancelled")
            );
            let local = CancellationToken::new();
            let request = XhttpRequestCancellation::single(local.clone());
            thread::scope(|scope| {
                scope.spawn(|| {
                    thread::sleep(Duration::from_millis(5));
                    local.cancel();
                });
                let outcome = with_linked_cancellation(&physical, Some(&request), |linked| {
                    let deadline = Instant::now() + Duration::from_secs(1);
                    while !linked.is_cancelled() && Instant::now() < deadline {
                        thread::sleep(Duration::from_millis(1));
                    }
                    assert!(linked.is_cancelled());
                    Err::<(), _>("inflight-cancelled")
                });
                assert_eq!(outcome, Err("inflight-cancelled"));
            });
            let sibling = XhttpRequestCancellation::single(CancellationToken::new());
            assert!(with_linked_cancellation(
                &physical,
                Some(&sibling),
                |linked| { !linked.is_cancelled() }
            ));
            assert!(!physical.is_cancelled());
        }
    }
}
