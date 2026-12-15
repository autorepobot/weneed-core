// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::Arc;

use weneed_reality_server_flight::CancellationToken;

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
