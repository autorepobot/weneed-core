// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Shared policy, configuration, cancellation, and dial value types used across
//! `weneed-protocols` and `weneed-runtime` without circular crate dependencies.

use std::error::Error;
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::CryptoProvider;
use weneed_config_adapter::CoreConfigPlan;
use weneed_reality_server_flight::CancellationToken;

use crate::{GrpcCorePolicy, SocksListenerPolicy, RealityClientDeadlinePolicy};

#[cfg(target_os = "linux")]
pub use weneed_platform_net::netns_runtime::LinuxNetnsHandle;
pub use weneed_platform_net::accept_stop::AcceptStopSignal;

pub const MAX_CORE_INBOUNDS: usize = 256;

/// Validated local resource and deadline policy for the initial Core Host.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CoreHostPolicy {
    max_socks_inbounds: u16,
    session_record_capacity: u16,
    listener: SocksListenerPolicy,
    connect_poll_interval: Duration,
    resolver_cancellation_bound: Duration,
    shutdown_timeout: Duration,
    shutdown_drain: Option<Duration>,
    startup_timeout: Option<Duration>,
    grpc: GrpcCorePolicy,
}

impl CoreHostPolicy {
    /// Upper bound on retained diagnostic records per Core generation.
    pub const MAX_SESSION_RECORD_CAPACITY: usize = 4096;

    /// Set the FIFO limit for completed native socket sessions. Detailed
    /// records are disabled by default (zero). Totals and task accounting
    /// are always collected.
    ///
    /// # Errors
    /// Returns an error if the requested limit exceeds the per-Core maximum.
    pub fn with_session_record_capacity(
        mut self,
        capacity: usize,
    ) -> Result<Self, CoreHostPolicyError> {
        if capacity > Self::MAX_SESSION_RECORD_CAPACITY {
            return Err(CoreHostPolicyError::SessionRecordCapacityExceeded);
        }
        self.session_record_capacity = u16::try_from(capacity)
            .map_err(|_| CoreHostPolicyError::SessionRecordCapacityExceeded)?;
        Ok(self)
    }

    #[must_use]
    pub const fn session_record_capacity(self) -> usize {
        self.session_record_capacity as usize
    }

    #[must_use]
    pub fn with_config_limits(mut self, config: &CoreConfigPlan) -> Self {
        let configured = config.max_streams_per_connection() as usize;
        if configured != 0 {
            self.grpc.max_streams_per_connection =
                self.grpc.max_streams_per_connection.min(configured);
        }
        let drain = Duration::from_secs(config.lifecycle().shutdown_drain_secs);
        self.shutdown_drain = Some(drain);
        let min_bound = drain.saturating_add(Duration::from_secs(5));
        if self.shutdown_timeout < min_bound {
            self.shutdown_timeout = min_bound;
        }
        let st = config.lifecycle().startup_timeout_secs;
        self.startup_timeout = (st > 0).then(|| Duration::from_secs(st));
        self
    }

    /// Raise `shutdown_timeout` to cover synchronous Windows TUN transaction restore.
    #[cfg(any(test, feature = "test-support", all(windows, feature = "udp-relay")))]
    #[must_use]
    pub fn with_windows_tun_teardown_allowance(mut self) -> Self {
        let min_bound = self
            .shutdown_drain
            .unwrap_or_default()
            .saturating_add(Duration::from_secs(30));
        self.shutdown_timeout = self.shutdown_timeout.max(min_bound);
        self
    }

    /// Return the configured `general.lifecycle.shutdownDrainSecs` grace period when derived from Native JSON.
    #[must_use]
    pub const fn shutdown_drain(self) -> Option<Duration> {
        self.shutdown_drain
    }

    /// Validate Core-wide listener, dispatcher, and shutdown bounds.
    ///
    /// # Errors
    ///
    /// Rejects zero/excess listener capacity, zero polling/deadline values, an
    /// unbounded dispatcher, or a child bound longer than its owning parent.
    pub fn new(
        max_socks_inbounds: usize,
        listener: SocksListenerPolicy,
        connect_poll_interval: Duration,
        resolver_cancellation_bound: Duration,
        shutdown_timeout: Duration,
    ) -> Result<Self, CoreHostPolicyError> {
        if max_socks_inbounds == 0 {
            return Err(CoreHostPolicyError::ZeroSocksInbounds);
        }
        if max_socks_inbounds > MAX_CORE_INBOUNDS {
            return Err(CoreHostPolicyError::TooManySocksInbounds);
        }
        if connect_poll_interval.is_zero() {
            return Err(CoreHostPolicyError::ZeroConnectPollInterval);
        }
        if resolver_cancellation_bound.is_zero() {
            return Err(CoreHostPolicyError::ZeroResolverCancellationBound);
        }
        if shutdown_timeout.is_zero() {
            return Err(CoreHostPolicyError::ZeroShutdownTimeout);
        }
        let dispatcher_bound = resolver_cancellation_bound.max(connect_poll_interval);
        if dispatcher_bound > listener.shutdown_timeout() {
            return Err(CoreHostPolicyError::DispatcherExceedsListenerShutdown);
        }
        if listener.shutdown_timeout() > shutdown_timeout {
            return Err(CoreHostPolicyError::ListenerExceedsCoreShutdown);
        }
        Ok(Self {
            max_socks_inbounds: u16::try_from(max_socks_inbounds)
                .map_err(|_| CoreHostPolicyError::TooManySocksInbounds)?,
            session_record_capacity: 0,
            listener,
            connect_poll_interval,
            resolver_cancellation_bound,
            shutdown_timeout,
            shutdown_drain: None,
            startup_timeout: None,
            grpc: GrpcCorePolicy::strict(),
        })
    }

    /// Return the maximum number of configured SOCKS listeners.
    #[must_use]
    pub const fn max_socks_inbounds(self) -> usize {
        self.max_socks_inbounds as usize
    }

    /// Return the shared per-listener policy.
    #[must_use]
    pub const fn listener(self) -> SocksListenerPolicy {
        self.listener
    }

    /// Return the Freedom connect cancellation polling interval.
    #[must_use]
    pub const fn connect_poll_interval(self) -> Duration {
        self.connect_poll_interval
    }

    /// Return the injected resolver's advertised cancellation bound.
    #[must_use]
    pub const fn resolver_cancellation_bound(self) -> Duration {
        self.resolver_cancellation_bound
    }

    /// Return the one non-refreshing Core shutdown bound.
    #[must_use]
    pub const fn shutdown_timeout(self) -> Duration {
        self.shutdown_timeout
    }

    /// Configure an optional wall-clock timeout covering Core startup readiness.
    #[must_use]
    pub const fn with_startup_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.startup_timeout = timeout;
        self
    }

    /// Return the configured `general.lifecycle.startupTimeoutSecs` budget when nonzero.
    #[must_use]
    pub const fn startup_timeout(self) -> Option<Duration> {
        self.startup_timeout
    }

    /// Configure the gRPC response and resource policy; validated at prepare.
    #[must_use]
    pub const fn with_grpc(mut self, grpc: GrpcCorePolicy) -> Self {
        self.grpc = grpc;
        self
    }

    #[must_use]
    pub const fn grpc(self) -> GrpcCorePolicy {
        self.grpc
    }
}

/// Invalid Core Host resource/deadline policy category.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoreHostPolicyError {
    /// At least one configured listener slot is required.
    ZeroSocksInbounds,
    /// The configured listener limit exceeds the fixed Core bound.
    TooManySocksInbounds,
    /// The requested session history exceeds the per-Core maximum.
    SessionRecordCapacityExceeded,
    /// Freedom connect cancellation cannot use a zero poll interval.
    ZeroConnectPollInterval,
    /// The injected resolver must advertise finite cooperative cancellation.
    ZeroResolverCancellationBound,
    /// Core shutdown must have a finite nonzero bound.
    ZeroShutdownTimeout,
    /// Dispatcher cancellation could outlive one listener owner.
    DispatcherExceedsListenerShutdown,
    /// A listener could outlive the Core-wide shutdown bound.
    ListenerExceedsCoreShutdown,
}

impl fmt::Display for CoreHostPolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::ZeroSocksInbounds => "Core SOCKS inbound capacity must be nonzero",
            Self::TooManySocksInbounds => "Core SOCKS inbound capacity is too large",
            Self::SessionRecordCapacityExceeded => "Core session record capacity exceeds its limit",
            Self::ZeroConnectPollInterval => "Core connect poll interval must be nonzero",
            Self::ZeroResolverCancellationBound => {
                "Core resolver cancellation bound must be nonzero"
            }
            Self::ZeroShutdownTimeout => "Core shutdown timeout must be nonzero",
            Self::DispatcherExceedsListenerShutdown => {
                "Core dispatcher cancellation exceeds listener shutdown"
            }
            Self::ListenerExceedsCoreShutdown => "Core listener shutdown exceeds Core shutdown",
        })
    }
}

impl Error for CoreHostPolicyError {}

/// Per-instance cryptographic dependencies and REALITY deadlines for client outbounds.
#[derive(Clone)]
pub struct CoreVlessClientConfig {
    reality_deadlines: RealityClientDeadlinePolicy,
    client_version: [u8; 3],
    crypto_provider: Arc<CryptoProvider>,
    fallback_verifier: Arc<dyn ServerCertVerifier>,
}

impl CoreVlessClientConfig {
    /// Build the standard lifecycle and TLS profile for a Core frontend.
    /// Uses the bundled `WebPKI` trust store when roots are omitted.
    ///
    /// # Errors
    ///
    /// Returns a verifier configuration error when the selected root store is unusable.
    pub fn standard(
        roots: Option<rustls::RootCertStore>,
    ) -> Result<Self, rustls::client::VerifierBuilderError> {
        const REALITY_TOTAL: Duration = Duration::from_secs(5);
        const REALITY_DIAL: Duration = Duration::from_secs(2);
        const REALITY_TLS: Duration = Duration::from_secs(2);
        const REALITY_POLL: Duration = Duration::from_millis(20);
        const _: () = assert!(
            !REALITY_TOTAL.is_zero()
                && !REALITY_DIAL.is_zero()
                && !REALITY_TLS.is_zero()
                && !REALITY_POLL.is_zero()
        );

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let roots =
            roots.unwrap_or_else(|| webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect());
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::clone(&provider),
        )
        .build()?;
        let reality = crate::RealityClientDeadlinePolicy::new(
            REALITY_TOTAL,
            REALITY_DIAL,
            REALITY_TLS,
            REALITY_POLL,
        )
        .map_err(|_| rustls::client::VerifierBuilderError::NoRootAnchors)?;
        Ok(Self::new(reality, [26, 6, 27], provider, verifier))
    }

    /// Construct an immutable per-instance VLESS client dependency set.
    #[must_use]
    pub fn new(
        reality_deadlines: RealityClientDeadlinePolicy,
        client_version: [u8; 3],
        crypto_provider: Arc<CryptoProvider>,
        fallback_verifier: Arc<dyn ServerCertVerifier>,
    ) -> Self {
        Self {
            reality_deadlines,
            client_version,
            crypto_provider,
            fallback_verifier,
        }
    }

    /// Return the connection and handshake deadlines for REALITY transports.
    #[must_use]
    pub const fn reality_deadlines(&self) -> RealityClientDeadlinePolicy {
        self.reality_deadlines
    }

    #[must_use]
    pub const fn client_version(&self) -> [u8; 3] {
        self.client_version
    }

    #[must_use]
    pub fn crypto_provider(&self) -> &Arc<CryptoProvider> {
        &self.crypto_provider
    }

    #[must_use]
    pub fn fallback_verifier(&self) -> &Arc<dyn ServerCertVerifier> {
        &self.fallback_verifier
    }
}

impl fmt::Debug for CoreVlessClientConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CoreVlessClientConfig")
            .field("reality_deadlines", &self.reality_deadlines)
            .field("client_version", &self.client_version)
            .field("crypto_provider", &"[configured]")
            .field("fallback_verifier", &"[configured]")
            .finish()
    }
}

/// Cancellation handle aggregating every `interruptExisting: true` generation token
/// crossed while resolving a target through nested outbound groups.
#[derive(Clone, Debug, Default)]
pub struct GroupCancellation {
    tokens: Vec<CancellationToken>,
}

impl GroupCancellation {
    #[must_use]
    pub fn from_tokens(tokens: Vec<CancellationToken>) -> Option<Self> {
        (!tokens.is_empty()).then_some(Self { tokens })
    }

    pub fn push(&mut self, token: CancellationToken) {
        self.tokens.push(token);
    }

    #[cfg(any(feature = "udp-relay", feature = "experimental-vless-raw-async"))]
    pub(crate) fn same_generation(&self, other: &Self) -> bool {
        self.tokens.len() == other.tokens.len()
            && self.tokens.iter().zip(&other.tokens)
                .all(|(left, right)| left.same_authority(right))
    }

    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.tokens.iter().any(CancellationToken::is_cancelled)
    }

    pub async fn cancelled(&self) {
        if self.is_cancelled() {
            return;
        }
        match self.tokens.as_slice() {
            [] => std::future::pending::<()>().await,
            [one] => one.cancelled().await,
            _ => {
                let mut futs: Vec<std::pin::Pin<Box<dyn Future<Output = ()> + Send + '_>>> = self
                    .tokens
                    .iter()
                    .map(|tok| Box::pin(tok.cancelled()) as _)
                    .collect();
                std::future::poll_fn(|cx| {
                    for fut in &mut futs {
                        if fut.as_mut().poll(cx).is_ready() {
                            return std::task::Poll::Ready(());
                        }
                    }
                    std::task::Poll::Pending
                })
                .await;
            }
        }
    }
}

/// Buffer sizing options applied before connecting an outbound `AF_UNIX` stream socket.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UnixDialBuffers {
    pub rx_buffer_bytes: Option<usize>,
    pub tx_buffer_bytes: Option<usize>,
}

impl UnixDialBuffers {
    #[must_use]
    pub fn from_dial_options(options: &weneed_config_adapter::OutboundDialOptions) -> Self {
        Self {
            rx_buffer_bytes: options
                .rx_buffer_bytes
                .and_then(|v| usize::try_from(v).ok())
                .filter(|&v| v > 0),
            tx_buffer_bytes: options
                .tx_buffer_bytes
                .and_then(|v| usize::try_from(v).ok())
                .filter(|&v| v > 0),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DirectSocketTarget {
    pub address: SocketAddr,
    pub source: Option<IpAddr>,
    pub verify_connected_peer: bool,
}
