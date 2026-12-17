// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Decoupling traits allowing upper-layer runtime components (detour hubs,
//! multi-token request cancellation sets, and H1 diagnostic sinks) to plug
//! into [`crate::PlatformNetwork`] without introducing cyclic crate dependencies.

use std::any::Any;
use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;

use tokio::net::TcpStream as TokioTcpStream;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::Destination;

use crate::platform_network::PlatformNetworkError;

/// Boxed future returned by [`PlatformDetourHub::connect_tcp_destination_locked`].
pub type LockedDestinationConnectFuture<'a> = Pin<
    Box<dyn Future<Output = Result<(TokioTcpStream, usize), PlatformNetworkError>> + Send + 'a>,
>;

/// Abstract outbound detour hub plugged into [`crate::PlatformNetwork`] by `weneed-runtime`.
pub trait PlatformDetourHub: fmt::Debug + Send + Sync + Any {
    fn as_any(&self) -> &(dyn Any + Send + Sync);

    fn as_any_arc(self: Arc<Self>) -> Arc<dyn Any + Send + Sync>;

    fn connect_tcp<'a>(
        &'a self,
        outbound_index: usize,
        target: SocketAddr,
        deadline: Instant,
        cancel: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<TokioTcpStream, PlatformNetworkError>> + Send + 'a>>;

    fn connect_tcp_destination_locked(
        &self,
        outbound_index: usize,
        target: Destination,
        deadline: Instant,
        cancel: CancellationToken,
    ) -> LockedDestinationConnectFuture<'_>;
}

/// Bound TCP detour dialer returned by [`crate::PlatformNetwork::tcp_detour_dialer`].
#[derive(Clone, Debug)]
pub struct PlatformTcpDetourDialer {
    outbound_index: usize,
    hub: Arc<dyn PlatformDetourHub>,
}

impl PlatformTcpDetourDialer {
    #[must_use]
    pub fn new(outbound_index: usize, hub: Arc<dyn PlatformDetourHub>) -> Self {
        Self { outbound_index, hub }
    }

    #[must_use]
    pub const fn outbound_index(&self) -> usize {
        self.outbound_index
    }

    /// Connects to `target` over the configured TCP detour outbound.
    ///
    /// # Errors
    /// Propagates any detour dial, deadline, or cancellation failure as [`PlatformNetworkError`].
    pub async fn connect_tcp(
        &self,
        target: SocketAddr,
        deadline: Instant,
        cancel: CancellationToken,
    ) -> Result<TokioTcpStream, PlatformNetworkError> {
        self.hub
            .connect_tcp(self.outbound_index, target, deadline, cancel)
            .await
    }

    /// Connects to a routing `Destination` over the detour hub, locking the selected leaf outbound.
    ///
    /// # Errors
    /// Propagates any detour dial, deadline, or cancellation failure as [`PlatformNetworkError`].
    pub async fn connect_tcp_destination_locked(
        &self,
        target: Destination,
        deadline: Instant,
        cancel: CancellationToken,
    ) -> Result<(TokioTcpStream, usize), PlatformNetworkError> {
        self.hub
            .connect_tcp_destination_locked(self.outbound_index, target, deadline, cancel)
            .await
    }
}


/// Cancellation authorities shared by platform TCP dials and deferred TCP Fast Open.
pub trait PlatformCancellation: Sync {
    fn first(&self) -> &CancellationToken;

    fn is_cancelled(&self) -> bool;

    fn cancelled(&self) -> impl Future<Output = ()> + Send + '_;

    /// Preserve the complete set when an operation is deferred to its first write.
    fn snapshot_cancellation_set(&self) -> PlatformCancellationSet;
}

impl PlatformCancellation for CancellationToken {
    fn first(&self) -> &CancellationToken {
        self
    }

    fn is_cancelled(&self) -> bool {
        CancellationToken::is_cancelled(self)
    }

    async fn cancelled(&self) {
        CancellationToken::cancelled(self).await;
    }

    fn snapshot_cancellation_set(&self) -> PlatformCancellationSet {
        PlatformCancellationSet::single(self.clone())
    }
}

/// Bounded set of cancellation tokens implementing [`PlatformCancellation`].
#[derive(Clone, Debug)]
pub struct PlatformCancellationSet {
    first: CancellationToken,
    rest: Arc<[CancellationToken]>,
}

/// Immutable evidence captured where a pending operation observed cancellation.
#[derive(Debug)]
pub struct PlatformCancellationObservation {
    source: PlatformCancellationSet,
    cancelled: Box<[bool]>,
}

impl PlatformCancellationObservation {
    #[must_use]
    pub fn matches(&self, set: &PlatformCancellationSet) -> bool {
        self.source.first.same_authority(&set.first) && Arc::ptr_eq(&self.source.rest, &set.rest)
    }

    #[must_use]
    pub fn authority_was_cancelled(&self, index: usize) -> bool {
        self.cancelled.get(index).copied().unwrap_or(false)
    }

    #[must_use]
    pub fn authority_matches(&self, index: usize, token: &CancellationToken) -> bool {
        self.source.tokens().nth(index).is_some_and(|source| source.same_authority(token))
    }
}

impl PlatformCancellationSet {
    fn tokens(&self) -> impl Iterator<Item = &CancellationToken> {
        std::iter::once(&self.first).chain(self.rest.iter())
    }

    #[must_use]
    pub fn observe_cancelled(&self) -> Option<PlatformCancellationObservation> {
        self.is_cancelled().then(|| PlatformCancellationObservation {
            source: self.clone(),
            cancelled: self.tokens().map(CancellationToken::is_cancelled).collect(),
        })
    }

    #[must_use]
    pub fn single(token: CancellationToken) -> Self {
        Self {
            first: token,
            rest: Arc::from([]),
        }
    }

    #[must_use]
    pub fn from_tokens<const N: usize>(tokens: [CancellationToken; N]) -> Self {
        debug_assert!(N > 0);
        let mut iter = tokens.into_iter();
        let first = iter.next().unwrap_or_default();
        let rest: Arc<[CancellationToken]> = iter.collect();
        Self { first, rest }
    }
}

impl PlatformCancellation for PlatformCancellationSet {
    fn first(&self) -> &CancellationToken {
        &self.first
    }

    fn is_cancelled(&self) -> bool {
        self.first.is_cancelled() || self.rest.iter().any(CancellationToken::is_cancelled)
    }

    async fn cancelled(&self) {
        use std::future::poll_fn;
        use std::task::Poll;

        let mut waits = self.tokens()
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

    fn snapshot_cancellation_set(&self) -> PlatformCancellationSet {
        self.clone()
    }
}
