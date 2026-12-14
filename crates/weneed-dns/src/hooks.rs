// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Runtime seam traits bridging `weneed-dns` to upper-layer proxy detour
//! dialers and shared QUIC client pools owned by `weneed-runtime`.

use std::any::Any;
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use tokio::io::{AsyncRead, AsyncWrite};
use weneed_config_adapter::{CoreConfigPlan, OutboundHandlerPlan};
use weneed_platform_net::PlatformNetwork;
use weneed_reality_server_flight::CancellationToken;

#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
use std::net::SocketAddr;
#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
use std::time::Duration;
#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
use weneed_config_adapter::{GeneralQuicLimits, NativeQuicGeneralPlan, RawTlsClientPlan};
#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
use weneed_platform_net::{PlatformNetworkError, ResolverScope, connection_budget::CoreResourceBudgets};
#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
use weneed_tls_certs::RawTlsConfigError;

/// Object-safe async byte stream returned by a DNS detour dialer.
pub trait DnsAsyncStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {
    /// Returns the underlying `TcpStream` (and whether kTLS should be blocked)
    /// when a direct TCP carrier backs this stream on Linux.
    #[cfg(target_os = "linux")]
    fn ktls_tcp_socket(&self) -> Option<(&tokio::net::TcpStream, bool)> {
        None
    }

    /// Downcast hook for runtime bridges.
    fn as_any(&self) -> &dyn Any;
}

/// Boxed future returned by [`DnsDetourClient::dial_host_tcp`].
pub type DnsDetourDialFuture<'a> =
    Pin<Box<dyn Future<Output = io::Result<Box<dyn DnsAsyncStream>>> + Send + 'a>>;

/// Prepared detour client capable of dialing a target DNS host:port over TCP.
pub trait DnsDetourClient: Send + Sync {
    fn dial_host_tcp<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        platform: &'a PlatformNetwork,
        deadline: Instant,
        cancel: &'a CancellationToken,
    ) -> DnsDetourDialFuture<'a>;

    /// Late-binds the live runtime outbound-group registry so dynamic policy groups
    /// (`selector` / `urlTest` / `fallback` / `loadBalance`) track live selection changes.
    fn set_outbound_groups(&self, _groups: &Arc<dyn Any + Send + Sync>) {}

    /// Monotonic selection generation of an underlying dynamic outbound group (0 for static
    /// leaf detours). DNS TCP/DoT/DoH connection pools key idle connections on this epoch so
    /// switching a selector/fallback/urlTest member immediately opens a fresh detour connection.
    fn selection_epoch(&self) -> u64 {
        0
    }
}

/// Runtime factory building prepared DNS detour clients from outbound plans.
pub trait DnsDetourPreparer: Send + Sync {
    /// Builds prepared DNS detour clients for the specified outbound indices.
    ///
    /// # Errors
    ///
    /// Returns an error description if any referenced outbound detour cannot be prepared.
    fn prepare_dns_detours(
        &self,
        outbounds: &[OutboundHandlerPlan],
        detour_indices: Vec<usize>,
        platform: &PlatformNetwork,
    ) -> Result<HashMap<usize, Arc<dyn DnsDetourClient>>, String>;

    /// Full-config preparation supporting dynamic outbound groups, `WireGuard` endpoints,
    /// Linux network namespaces, and escape platform policies (`DetourConfigSource::Full`).
    ///
    /// # Errors
    ///
    /// Returns an error description if any referenced outbound detour cannot be prepared.
    fn prepare_dns_detours_full(
        &self,
        config: &CoreConfigPlan,
        detour_indices: Vec<usize>,
        platform: &PlatformNetwork,
        dns_slot: Option<&Arc<OnceLock<crate::config_driven_dns::ConfiguredDnsResolver>>>,
        group_registry: Option<&Arc<dyn Any + Send + Sync>>,
    ) -> Result<HashMap<usize, Arc<dyn DnsDetourClient>>, String> {
        let _ = (dns_slot, group_registry);
        self.prepare_dns_detours(config.outbounds(), detour_indices, platform)
    }
}

static DNS_DETOUR_PREPARER: OnceLock<Arc<dyn DnsDetourPreparer>> = OnceLock::new();

/// Registers the process-wide DNS detour preparer (typically invoked once by `weneed-runtime`).
pub fn register_dns_detour_preparer(preparer: Arc<dyn DnsDetourPreparer>) {
    let _ = DNS_DETOUR_PREPARER.set(preparer);
}

/// Returns the registered DNS detour preparer, if installed.
#[must_use]
pub fn dns_detour_preparer() -> Option<&'static Arc<dyn DnsDetourPreparer>> {
    DNS_DETOUR_PREPARER.get()
}

/// Active UDP detour session for a single classic-UDP DNS query.
#[cfg(feature = "tun-tcp")]
pub trait DnsUdpDetourSession: Send {
    fn send<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>>;

    fn recv<'a>(&'a mut self) -> Pin<Box<dyn Future<Output = io::Result<Vec<u8>>> + Send + 'a>>;

    fn close<'a>(&'a mut self) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>;
}

/// Boxed future returned by [`DnsUdpDetourOpener::open_udp`].
#[cfg(feature = "tun-tcp")]
pub type DnsUdpDetourOpenFuture<'a> = Pin<
    Box<
        dyn Future<
                Output = Result<
                    Option<Box<dyn DnsUdpDetourSession>>,
                    weneed_platform_net::PlatformNetworkError,
                >,
            > + Send
            + 'a,
    >,
>;

/// Runtime hook opening a UDP detour session when `platform` carries a detour index.
#[cfg(feature = "tun-tcp")]
pub trait DnsUdpDetourOpener: Send + Sync {
    fn open_udp<'a>(
        &'a self,
        platform: &'a PlatformNetwork,
        target: weneed_routing_core::Destination,
        deadline: Instant,
        cancel: CancellationToken,
    ) -> Option<DnsUdpDetourOpenFuture<'a>>;
}

#[cfg(feature = "tun-tcp")]
static DNS_UDP_DETOUR_OPENER: OnceLock<Arc<dyn DnsUdpDetourOpener>> = OnceLock::new();

/// Registers the process-wide UDP DNS detour opener (invoked by `weneed-runtime`).
#[cfg(feature = "tun-tcp")]
pub fn register_dns_udp_detour_opener(opener: Arc<dyn DnsUdpDetourOpener>) {
    let _ = DNS_UDP_DETOUR_OPENER.set(opener);
}

/// Returns the registered UDP DNS detour opener, if installed.
#[cfg(feature = "tun-tcp")]
#[must_use]
pub fn dns_udp_detour_opener() -> Option<&'static Arc<dyn DnsUdpDetourOpener>> {
    DNS_UDP_DETOUR_OPENER.get()
}

/// RFC 9250 `DoQ` protocol error code (`DOQ_PROTOCOL_ERROR = 0x2`).
#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
pub const DOQ_PROTOCOL_ERROR: u32 = 2;

/// Typed failure returned by the injected DNS QUIC client pool.
#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DnsQuicFailure {
    Cancelled,
    Deadline,
    Platform(PlatformNetworkError),
    Network,
}

/// Parameters for acquiring or establishing a pooled DNS QUIC parent connection.
#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
pub struct DnsQuicDial<'a> {
    pub platform: &'a PlatformNetwork,
    pub remote: SocketAddr,
    pub detour_domain: Option<weneed_routing_core::DomainName>,
    pub source: Option<std::net::IpAddr>,
    pub deadline: Instant,
    pub cancel: &'a CancellationToken,
    pub scope: Option<ResolverScope>,
    /// True when launched as a secondary concurrent Happy Eyeballs probe while an earlier
    /// candidate is still in flight; avoids terminal `QuicMemoryBudget` rejection accounting
    /// when memory limits force serial degradation.
    pub is_staggered_probe: bool,
}

/// Stream reservation held across a single `DoQ` or `DoH3` query on a pooled parent.
#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
pub trait DnsQuicStreamReservation: Send {
    fn connection(&self) -> &quinn::Connection;
    fn local_addr(&self) -> Option<SocketAddr> {
        None
    }
    fn mark_opened(&mut self);
    fn record_doq_fin(&self, received: bool);
    /// Returns an HTTP/3 request sender bound to the pooled QUIC connection.
    ///
    /// # Errors
    ///
    /// Returns [`DnsQuicFailure`] if the underlying HTTP/3 sender is unavailable or closed.
    #[cfg(feature = "transport-xhttp-h3")]
    fn h3_sender(
        &self,
    ) -> Result<
        weneed_h3_transport::h3::client::SendRequest<
            weneed_h3_transport::h3_quinn::OpenStreams,
            bytes::Bytes,
        >,
        DnsQuicFailure,
    >;
}

/// Terminal transport diagnostics, independent of DNS query timeouts.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DnsQuicDrain {
    pub active_connections: usize,
    pub retiring_connections: usize,
    pub peak_retiring_per_pool: usize,
    pub retirement_waits: usize,
    pub endpoint_idle_timeouts: usize,
    pub driver_drain_timeouts: usize,
    pub supervisor_drain_timeouts: usize,
    pub forced_drains: usize,
    pub task_failures: usize,
    pub worker_budget_exceeded: bool,
    pub clean: bool,
}

/// Owner-scoped QUIC connection registry for `DoQ` and `DoH3` DNS resolvers.
#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
pub trait DnsQuicRegistry: Send + Sync {
    fn shutdown<'a>(&'a self, grace: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>;
    fn shutdown_snapshot(&self) -> Option<DnsQuicDrain> {
        None
    }
    fn as_any(&self) -> &dyn Any;
}

/// Boxed inner operation future executed on a reserved DNS QUIC parent stream.
#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
pub type DnsQuicOperationFuture<'a> =
    Pin<Box<dyn Future<Output = Box<dyn Any + Send>> + Send + 'a>>;

/// Type-erased callback invoked by [`DnsQuicClient::run_with_parent`].
#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
pub type DnsQuicOperation<'a> = Box<
    dyn FnOnce(Box<dyn DnsQuicStreamReservation>) -> DnsQuicOperationFuture<'a> + Send + 'a,
>;

/// Boxed future returned by [`DnsQuicClient::run_with_parent`].
#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
pub type DnsQuicRunFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Box<dyn Any + Send>, DnsQuicFailure>> + Send + 'a>>;

/// Per-resolver QUIC client created from a prepared `DoQ`/`DoH3` configuration.
#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
pub trait DnsQuicClient: Send + Sync {
    fn run_with_parent<'a>(
        &'a self,
        registry: &'a Arc<dyn DnsQuicRegistry>,
        dial: DnsQuicDial<'a>,
        operation: DnsQuicOperation<'a>,
    ) -> DnsQuicRunFuture<'a>;
}

/// Prepared `DoQ` or `DoH3` client configuration (TLS identity + QUIC parameters).
#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
pub trait DnsQuicPreparedEndpoint: Send + Sync {
    fn identity(&self) -> [u8; 32];
    fn client(&self) -> Arc<dyn DnsQuicClient>;
}

/// Runtime backend creating QUIC registries and prepared `DoQ`/`DoH3` endpoints.
#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
pub trait DnsQuicBackend: Send + Sync {
    /// Prepares a `DoQ` endpoint from raw TLS and QUIC configuration plans.
    ///
    /// # Errors
    ///
    /// Returns [`RawTlsConfigError`] if the TLS or QUIC client configuration is invalid.
    fn prepare_doq(
        &self,
        tls: &RawTlsClientPlan,
        quic: NativeQuicGeneralPlan,
        limits: GeneralQuicLimits,
    ) -> Result<Arc<dyn DnsQuicPreparedEndpoint>, RawTlsConfigError>;

    /// Prepares a `DoH3` endpoint from raw TLS and QUIC configuration plans.
    ///
    /// # Errors
    ///
    /// Returns [`RawTlsConfigError`] if the TLS or QUIC client configuration is invalid.
    #[cfg(feature = "transport-xhttp-h3")]
    fn prepare_doh3(
        &self,
        tls: &RawTlsClientPlan,
        quic: NativeQuicGeneralPlan,
        limits: GeneralQuicLimits,
    ) -> Result<Arc<dyn DnsQuicPreparedEndpoint>, RawTlsConfigError>;

    fn create_registry(
        &self,
        max_servers: usize,
        queue_capacity: usize,
        resource_budgets: Option<&Arc<CoreResourceBudgets>>,
        quic_limits: GeneralQuicLimits,
    ) -> Arc<dyn DnsQuicRegistry>;
}

#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
static DNS_QUIC_BACKEND: OnceLock<Arc<dyn DnsQuicBackend>> = OnceLock::new();

/// Registers the process-wide DNS QUIC backend (typically invoked once by `weneed-runtime`).
#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
pub fn register_dns_quic_backend(backend: Arc<dyn DnsQuicBackend>) {
    let _ = DNS_QUIC_BACKEND.set(backend);
}

/// Returns the registered DNS QUIC backend, if installed.
#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
#[must_use]
pub fn dns_quic_backend() -> Option<&'static Arc<dyn DnsQuicBackend>> {
    DNS_QUIC_BACKEND.get()
}

#[cfg(test)]
mod tests {
    use std::any::Any;
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    use super::DnsAsyncStream;
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    use super::{DOQ_PROTOCOL_ERROR, DnsQuicFailure};
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    use weneed_platform_net::PlatformNetworkError;

    struct DummyDnsStream(u32);

    impl AsyncRead for DummyDnsStream {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for DummyDnsStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl DnsAsyncStream for DummyDnsStream {
        fn as_any(&self) -> &dyn Any {
            self
        }
    }

    #[test]
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    fn doq_protocol_error_and_quic_failure_variants_match_contract() {
        assert_eq!(DOQ_PROTOCOL_ERROR, 0x2);
        assert_ne!(DnsQuicFailure::Cancelled, DnsQuicFailure::Deadline);
        assert_ne!(DnsQuicFailure::Deadline, DnsQuicFailure::Network);
        assert_eq!(
            DnsQuicFailure::Platform(PlatformNetworkError::Cancelled),
            DnsQuicFailure::Platform(PlatformNetworkError::Cancelled)
        );
    }

    #[test]
    fn dns_async_stream_seam_supports_typed_downcast() {
        let stream: Box<dyn DnsAsyncStream> = Box::new(DummyDnsStream(42));
        let downcast = stream
            .as_any()
            .downcast_ref::<DummyDnsStream>()
            .expect("DnsAsyncStream::as_any must downcast to concrete carrier");
        assert_eq!(downcast.0, 42);
    }
}
