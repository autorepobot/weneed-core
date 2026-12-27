// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::JoinSet;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{AddressSelector, Dialer, Resolver};
use weneed_vless_wire::Command;

use super::{HANDSHAKE_TIMEOUT, Stream, transport_config_with_quic_plan};
use weneed_quic_transport::runtime::{ConnectionGuard, Counters, StreamGuard, Tasks};
use crate::quic_socket::Socket;
pub use crate::quic_socket::PacketProtection;
use crate::plain_vless_server::PlainVlessServerPolicy;
use crate::plain_vless_tcp::VlessTcpService;
use crate::raw_server_async::{RawAsyncServeFatal, ReservedPermit, drain_all, serve_owned};
use crate::raw_server_async_establish::read_and_accept_stream;
use crate::raw_server_async_observe::{ObservedAsyncIo, RawServerAsyncObserver};
use crate::raw_server_async_relay::relay_plain_async;
use crate::raw_server_async_session::{
    RawSessionContext, RawSessionPermits, SessionTaskGuard, classify_accept_error,
    dispatch_respond_tail, record_relay_result, run_plain_encrypted_session,
};

#[derive(Clone)]
enum QuicServerTlsSource {
    Prepared(weneed_tls_certs::raw_tls_config::PreparedServerTls),
    Raw(Arc<rustls::ServerConfig>),
}

impl QuicServerTlsSource {
    fn current_config(&self) -> Arc<rustls::ServerConfig> {
        match self {
            Self::Prepared(prepared) => prepared.current_config(),
            Self::Raw(raw) => weneed_tls_certs::raw_tls_config::refresh_server_config_ech(raw),
        }
    }

    fn client_admission(
        &self,
        connection: &quinn::Connection,
    ) -> Result<
        weneed_tls_certs::tls_client_auth::ClientCertificateAdmission,
        weneed_tls_certs::tls_client_auth::ClientCertRejected,
    > {
        let peer = connection
            .peer_identity()
            .map(|peer| {
                peer.downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
                    .map_err(|_| weneed_tls_certs::tls_client_auth::ClientCertRejected)
            })
            .transpose()?;
        let certs = peer.as_deref().map(Vec::as_slice);
        match self {
            Self::Prepared(prepared) => prepared.client_admission(certs),
            Self::Raw(raw) => weneed_tls_certs::raw_tls_config::client_admission_for_server_config(raw, certs),
        }
    }
}

pub struct Config {
    tls: quinn::ServerConfig,
    automatic_keep_alive: bool,
    tls_source: QuicServerTlsSource,
    base_transport: Arc<quinn::TransportConfig>,
    migration: bool,
    max_pending_handshakes: usize,
    access_control: Option<Arc<weneed_config_adapter::InboundAccessControl>>,
    protection: PacketProtection,
    counters: Arc<Counters>,
    quic: weneed_config_adapter::NativeQuicGeneralPlan,
    disable_stateless_reset: bool,
    resource_budgets: Option<Arc<weneed_platform_net::connection_budget::CoreResourceBudgets>>,
    listener_budget: Option<Arc<weneed_platform_net::connection_budget::ConnectionBudget>>,
    memory_cost: u64,
    admission_stop: Option<CancellationToken>,
}

impl Config {
    pub fn monitor(&self) -> impl FnOnce() -> crate::QuicTransportSnapshot + use<> {
        let counters = Arc::clone(&self.counters);
        move || counters.snapshot()
    }

    /// Creates a QUIC server configuration using default QUIC transport settings.
    ///
    /// # Errors
    /// Returns [`crate::RawTlsConfigError`] if the TLS or QUIC crypto configuration is invalid.
    pub fn new(
        tls: Arc<rustls::ServerConfig>,
        plan: &weneed_config_adapter::QuicPlan,
        limits: PlainVlessServerPolicy,
        migration: bool,
        access_control: Option<Arc<weneed_config_adapter::InboundAccessControl>>,
    ) -> Result<Self, crate::RawTlsConfigError> {
        Self::new_with_quic(
            tls,
            plan,
            limits,
            migration,
            access_control,
            weneed_config_adapter::NativeQuicGeneralPlan::default(),
        )
    }

    /// Creates a QUIC server configuration with explicit general QUIC transport settings.
    ///
    /// # Errors
    /// Returns [`crate::RawTlsConfigError`] if the TLS or QUIC crypto configuration is invalid.
    pub fn new_with_quic(
        tls: Arc<rustls::ServerConfig>,
        plan: &weneed_config_adapter::QuicPlan,
        limits: PlainVlessServerPolicy,
        migration: bool,
        access_control: Option<Arc<weneed_config_adapter::InboundAccessControl>>,
        quic: weneed_config_adapter::NativeQuicGeneralPlan,
    ) -> Result<Self, crate::RawTlsConfigError> {
        let resource_budgets = weneed_platform_net::connection_budget::current_resource_budgets();
        let quic_limits = resource_budgets
            .as_ref()
            .map_or_else(weneed_config_adapter::GeneralQuicLimits::default, |budgets| {
                budgets.quic_limits()
            });
        Self::new_with_quic_and_limits(
            tls,
            plan,
            limits,
            migration,
            access_control,
            quic,
            quic_limits,
            0,
            resource_budgets,
        )
    }

    /// Creates a QUIC server configuration from prepared server TLS state and explicit QUIC limits.
    ///
    /// # Errors
    /// Returns [`crate::RawTlsConfigError`] if the TLS, packet protection, or QUIC crypto setup fails.
    #[allow(
        clippy::too_many_arguments,
        reason = "public QUIC server constructor takes explicit TLS, plan, policy, QUIC, and budget arguments"
    )]
    pub fn new_with_prepared_tls_and_limits(
        tls: weneed_tls_certs::raw_tls_config::PreparedServerTls,
        plan: &weneed_config_adapter::QuicPlan,
        limits: PlainVlessServerPolicy,
        migration: bool,
        access_control: Option<Arc<weneed_config_adapter::InboundAccessControl>>,
        quic: weneed_config_adapter::NativeQuicGeneralPlan,
        quic_limits: weneed_config_adapter::GeneralQuicLimits,
        max_streams_per_connection: u32,
        resource_budgets: Option<Arc<weneed_platform_net::connection_budget::CoreResourceBudgets>>,
    ) -> Result<Self, crate::RawTlsConfigError> {
        Self::new_with_source_and_limits(
            QuicServerTlsSource::Prepared(tls),
            plan,
            PacketProtection::new(plan),
            limits,
            migration,
            access_control,
            quic,
            quic_limits,
            max_streams_per_connection,
            resource_budgets,
        )
    }

    /// Creates a QUIC server configuration from a raw rustls server config and explicit QUIC limits.
    ///
    /// # Errors
    /// Returns [`crate::RawTlsConfigError`] if the TLS, packet protection, or QUIC crypto setup fails.
    #[allow(
        clippy::too_many_arguments,
        reason = "public QUIC server constructor takes explicit TLS, plan, policy, QUIC, and budget arguments"
    )]
    pub fn new_with_quic_and_limits(
        tls: Arc<rustls::ServerConfig>,
        plan: &weneed_config_adapter::QuicPlan,
        limits: PlainVlessServerPolicy,
        migration: bool,
        access_control: Option<Arc<weneed_config_adapter::InboundAccessControl>>,
        quic: weneed_config_adapter::NativeQuicGeneralPlan,
        quic_limits: weneed_config_adapter::GeneralQuicLimits,
        max_streams_per_connection: u32,
        resource_budgets: Option<Arc<weneed_platform_net::connection_budget::CoreResourceBudgets>>,
    ) -> Result<Self, crate::RawTlsConfigError> {
        Self::new_with_source_and_limits(
            QuicServerTlsSource::Raw(tls),
            plan,
            PacketProtection::new(plan),
            limits,
            migration,
            access_control,
            quic,
            quic_limits,
            max_streams_per_connection,
            resource_budgets,
        )
    }

    /// Creates a QUIC server configuration with explicit packet protection settings.
    ///
    /// # Errors
    /// Returns [`crate::RawTlsConfigError`] if the TLS, packet protection, or QUIC crypto setup fails.
    pub fn new_with_protection(
        tls: Arc<rustls::ServerConfig>,
        protection: PacketProtection,
        limits: PlainVlessServerPolicy,
        migration: bool,
        access_control: Option<Arc<weneed_config_adapter::InboundAccessControl>>,
        quic: weneed_config_adapter::NativeQuicGeneralPlan,
    ) -> Result<Self, crate::RawTlsConfigError> {
        let resource_budgets = weneed_platform_net::connection_budget::current_resource_budgets();
        let quic_limits = resource_budgets
            .as_ref()
            .map_or_else(weneed_config_adapter::GeneralQuicLimits::default, |budgets| {
                budgets.quic_limits()
            });
        Self::new_with_protection_and_limits(
            tls,
            protection,
            limits,
            migration,
            access_control,
            quic,
            quic_limits,
            0,
            resource_budgets,
        )
    }

    /// Creates a QUIC server configuration with explicit packet protection and QUIC limits.
    ///
    /// # Errors
    /// Returns [`crate::RawTlsConfigError`] if the TLS, packet protection, or QUIC crypto setup fails.
    #[allow(
        clippy::too_many_arguments,
        reason = "public packet-protection constructor accepts explicit TLS, policy, QUIC, and budget arguments"
    )]
    pub fn new_with_protection_and_limits(
        tls: Arc<rustls::ServerConfig>,
        protection: PacketProtection,
        limits: PlainVlessServerPolicy,
        migration: bool,
        access_control: Option<Arc<weneed_config_adapter::InboundAccessControl>>,
        quic: weneed_config_adapter::NativeQuicGeneralPlan,
        quic_limits: weneed_config_adapter::GeneralQuicLimits,
        max_streams_per_connection: u32,
        resource_budgets: Option<Arc<weneed_platform_net::connection_budget::CoreResourceBudgets>>,
    ) -> Result<Self, crate::RawTlsConfigError> {
        Self::new_with_source_and_limits(
            QuicServerTlsSource::Raw(tls),
            &weneed_config_adapter::QuicPlan::default(),
            protection,
            limits,
            migration,
            access_control,
            quic,
            quic_limits,
            max_streams_per_connection,
            resource_budgets,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "shared private constructor forwards all public QUIC server config parameters"
    )]
    fn new_with_source_and_limits(
        tls_source: QuicServerTlsSource,
        plan: &weneed_config_adapter::QuicPlan,
        protection: PacketProtection,
        limits: PlainVlessServerPolicy,
        migration: bool,
        access_control: Option<Arc<weneed_config_adapter::InboundAccessControl>>,
        quic: weneed_config_adapter::NativeQuicGeneralPlan,
        quic_limits: weneed_config_adapter::GeneralQuicLimits,
        max_streams_per_connection: u32,
        resource_budgets: Option<Arc<weneed_platform_net::connection_budget::CoreResourceBudgets>>,
    ) -> Result<Self, crate::RawTlsConfigError> {
        if !protection.is_valid() {
            return Err(crate::RawTlsConfigError::TlsConfiguration);
        }
        let initial_tls = tls_source.current_config();
        let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(initial_tls)
            .map_err(|_| crate::RawTlsConfigError::TlsConfiguration)?;
        let mut tls = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
        let effective_quic = weneed_config_adapter::NativeQuicGeneralPlan {
            gso: quic.gso && plan.gso(),
            ..quic
        };
        let (transport, memory_cost) = transport_config_with_quic_plan(
            true,
            plan,
            effective_quic,
            quic_limits,
            max_streams_per_connection,
        );
        let base_transport = Arc::new(transport);
        tls.transport_config(Arc::clone(&base_transport));
        tls.migration(migration)
            .validate_migrated_peer_address(true)
            .max_incoming(limits.max_pending_handshakes());
        let access_control_clone = access_control.clone();
        let per_ip = resource_budgets.as_ref().map(|budgets| Arc::clone(&budgets.per_ip));
        if access_control.is_some() || per_ip.is_some() {
            tls.peer_address_policy(move |peer| {
                access_control
                    .as_ref()
                    .is_none_or(|control| control.allows(peer.ip()))
                    && per_ip
                        .as_ref()
                        .is_none_or(|budget| budget.has_room(peer.ip()))
            });
        }
        let listener_budget = resource_budgets
            .as_ref()
            .map(|budgets| budgets.new_inbound_listener_budget());
        Ok(Self {
            tls,
            automatic_keep_alive: plan.automatic_keep_alive(),
            tls_source,
            base_transport,
            migration,
            max_pending_handshakes: limits.max_pending_handshakes(),
            access_control: access_control_clone,
            protection,
            counters: Arc::new(Counters::default()),
            quic: effective_quic,
            disable_stateless_reset: plan.disable_stateless_reset(),
            resource_budgets,
            listener_budget,
            memory_cost,
            admission_stop: None,
        })
    }

    #[must_use]
    pub fn with_listener_budget(
        mut self,
        budget: Arc<weneed_platform_net::connection_budget::ConnectionBudget>,
    ) -> Self {
        self.listener_budget = Some(budget);
        self
    }

    #[must_use]
    pub(crate) fn with_admission_stop(mut self, admission_stop: Option<CancellationToken>) -> Self {
        self.admission_stop = admission_stop;
        self
    }

    #[cfg(all(
        test,
        feature = "transport-xhttp-h3",
        feature = "experimental-h3"
    ))]
    #[must_use]
    pub(crate) const fn memory_cost(&self) -> u64 {
        self.memory_cost
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn base_transport(&self) -> &quinn::TransportConfig {
        &self.base_transport
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) const fn quic_general(&self) -> weneed_config_adapter::NativeQuicGeneralPlan {
        self.quic
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) const fn disable_stateless_reset(&self) -> bool {
        self.disable_stateless_reset
    }
}

fn build_server_endpoint(
    listener: UdpSocket,
    tls: quinn::ServerConfig,
    protection: PacketProtection,
    quic: weneed_config_adapter::NativeQuicGeneralPlan,
    disable_stateless_reset: bool,
    drivers: &Arc<Tasks>,
    ech_cache: Option<Arc<crate::quic_dns_inbound::QuicEchHelloCache>>,
) -> io::Result<quinn::Endpoint> {
    let (endpoint_config, reset_key) =
        weneed_quic_transport::prepare_endpoint_config(disable_stateless_reset)?;
    if !protection.is_enabled() && ech_cache.is_none() && quic.gso && quic.ecn && reset_key.is_none()
    {
        return quinn::Endpoint::new(
            endpoint_config,
            Some(tls),
            listener,
            Arc::clone(drivers) as Arc<dyn quinn::Runtime>,
        );
    }
    let mut sock: Arc<dyn quinn::AsyncUdpSocket> = if protection.is_enabled() {
        let socket = tokio::net::UdpSocket::from_std(listener)?;
        crate::quic_socket::wrap_abstract_udp_socket(
            Socket::new_with_udp_noise(
                weneed_platform_net::platform_network::OutboundSocket::new(socket, None),
                protection,
                None,
                None,
                Some(drivers.socket_tracker().guard()),
            ),
            quic,
        )
    } else if !quic.gso || !quic.ecn {
        crate::quic_socket::wrap_abstract_udp_socket(
            quinn::Runtime::wrap_udp_socket(&**drivers, listener)?,
            quic,
        )
    } else {
        quinn::Runtime::wrap_udp_socket(&**drivers, listener)?
    };
    if let Some(cache) = ech_cache {
        sock = crate::quic_dns_inbound::QuicEchPeekUdpSocket::wrap(sock, cache);
    }
    if let Some(key) = reset_key {
        sock = weneed_quic_transport::StatelessResetFilterSocket::new(sock, key);
    }
    quinn::Endpoint::new_with_abstract_socket(
        endpoint_config,
        Some(tls),
        sock,
        Arc::clone(drivers) as Arc<dyn quinn::Runtime>,
    )
}

async fn drain_server_endpoint(
    endpoint: quinn::Endpoint,
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
    drain: Duration,
    sessions: &mut JoinSet<()>,
    parents: &Tasks,
    drivers: &Tasks,
) {
    cancellation.cancel();
    observer.listener_alive(false);
    endpoint.set_server_config(None);
    let deadline = Instant::now() + drain;
    let join_sessions = async {
        if tokio::time::timeout_at(deadline.into(), drain_all(sessions, observer))
            .await
            .is_err()
        {
            observer.frontend_drain_timed_out();
            sessions.abort_all();
            drain_all(sessions, observer).await;
        }
    };
    tokio::join!(join_sessions, parents.drain(deadline, false));
    drivers
        .close_endpoint(endpoint, 0, deadline, true, std::future::pending())
        .await;
}

async fn serve_endpoint_loop<F, Fut>(
    listener: UdpSocket,
    config: Config,
    limits: PlainVlessServerPolicy,
    drain: Duration,
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
    on_stream: F,
) -> Option<io::Error>
where
    F: Fn(Stream, SocketAddr, RawSessionPermits, Instant, CancellationToken) -> Fut
        + Send
        + Sync
        + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let drivers = Arc::new(Tasks::new(Arc::clone(&config.counters)));
    let has_ech = crate::quic_dns_inbound::server_config_has_ech(&config.tls_source.current_config());
    let ech_cache = has_ech.then(|| Arc::new(crate::quic_dns_inbound::QuicEchHelloCache::new()));
    let endpoint = match build_server_endpoint(
        listener,
        config.tls,
        config.protection,
        config.quic,
        config.disable_stateless_reset,
        &drivers,
        ech_cache.clone(),
    ) {
        Ok(endpoint) => endpoint,
        Err(error) => return Some(error),
    };
    let counters = config.counters;
    let local_addr = endpoint.local_addr().ok();
    if let Some(address) = local_addr {
        counters.record_local_port(address.port());
    }
    let (tx, mut rx) = mpsc::channel(limits.max_pending_handshakes());
    let local_stop = CancellationToken::new();
    let parents = Tasks::new(Arc::clone(&counters));
    let acceptor = Arc::new(Acceptor {
        local_addr,
        automatic_keep_alive: config.automatic_keep_alive,
        parents: Arc::new(Semaphore::new(limits.max_active_connections())),
        tls: Arc::new(Semaphore::new(limits.max_pending_handshakes())),
        active: Arc::new(Semaphore::new(limits.max_active_connections())),
        handshakes: Arc::new(Semaphore::new(limits.max_pending_handshakes())),
        counters: Arc::clone(&counters),
        limits,
        cancel: local_stop.clone(),
        observer: observer.clone(),
        streams: tx,
        tls_source: config.tls_source,
        base_transport: config.base_transport,
        migration: config.migration,
        max_pending_handshakes: config.max_pending_handshakes,
        access_control: config.access_control,
        resource_budgets: config.resource_budgets,
        listener_budget: config.listener_budget,
        memory_cost: config.memory_cost,
        ech_cache,
    });
    let mut sessions = JoinSet::new();
    let admission_stop = config.admission_stop;
    let mut accepting = true;
    let fatal = loop {
        tokio::select! {
            biased;
            () = cancellation.cancelled() => break None,
            () = async {
                match &admission_stop {
                    Some(stop) => stop.cancelled().await,
                    None => std::future::pending().await,
                }
            }, if accepting => {
                accepting = false;
                endpoint.set_server_config(None);
            }
            joined = sessions.join_next(), if !sessions.is_empty() => {
                if let Some(joined) = joined { observer.task_joined(joined); }
                observer.session_task_count(sessions.len());
            }
            accepted = rx.recv() => {
                let Some(accepted) = accepted else {
                    break Some(io::Error::other("QUIC stream channel closed"));
                };
                let _ = observer.connection_accepted();
                observer.task_started();
                let task = SessionTaskGuard::new(observer);
                let stream_count = StreamGuard::new(Arc::clone(&counters));
                let fut = on_stream(
                    accepted.stream,
                    accepted.peer,
                    accepted.permits,
                    accepted.at,
                    local_stop.clone(),
                );
                sessions.spawn(async move {
                    let (_task, _stream_count) = (task, stream_count);
                    fut.await;
                });
                observer.session_task_count(sessions.len());
            }
            incoming = endpoint.accept(), if accepting => {
                let Some(incoming) = incoming else {
                    observer.accept_failed();
                    break Some(io::Error::other("QUIC endpoint stopped accepting"));
                };
                acceptor.admit(incoming, &parents);
            }
        }
    };
    drop(rx);
    drain_server_endpoint(
        endpoint,
        &local_stop,
        observer,
        drain,
        &mut sessions,
        &parents,
        &drivers,
    )
    .await;
    fatal.or_else(|| {
        (!counters.snapshot().clean()).then(|| io::Error::other("QUIC listener drain failed"))
    })
}

pub async fn serve_accepted_streams<F, Fut>(
    listener: UdpSocket,
    config: Config,
    limits: PlainVlessServerPolicy,
    drain: Duration,
    cancellation: CancellationToken,
    observer: RawServerAsyncObserver,
    on_stream: F,
) -> Option<io::Error>
where
    F: Fn(Stream, SocketAddr, RawSessionPermits, Instant, CancellationToken) -> Fut
        + Send
        + Sync
        + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    if let Err(err) = listener.set_nonblocking(true) {
        return Some(err);
    }
    observer.listener_alive(true);
    let res = serve_endpoint_loop(listener, config, limits, drain, &cancellation, &observer, on_stream).await;
    observer.listener_alive(false);
    res
}

/// Runs a blocking VLESS QUIC server over `listener` until `cancellation` triggers or a fatal error occurs.
///
/// # Errors
/// Returns [`RawAsyncServeFatal`] if configuring the listener socket or running the server fails fatally.
#[allow(
    clippy::too_many_lines,
    reason = "One listener owns endpoint startup and all joined tasks"
)]
pub fn serve<R, D, S>(
    listener: UdpSocket,
    service: Arc<VlessTcpService<R, D, S>>,
    config: Config,
    limits: PlainVlessServerPolicy,
    drain: Duration,
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
) -> Result<(), RawAsyncServeFatal>
where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    listener
        .set_nonblocking(true)
        .map_err(RawAsyncServeFatal::Listener)?;
    serve_owned(limits, true, cancellation, observer, |bridge| async move {
        let cancel = cancellation.clone();
        let obs = observer.clone();
        serve_async_with_handler(
            listener,
            config,
            limits,
            drain,
            cancel,
            obs,
            move |accepted_stream, peer, permits, at, limits, drain, cancel, observer| {
                let service = Arc::clone(&service);
                let bridge = bridge.clone();
                async move {
                    let context = RawSessionContext {
                        permits,
                        accepted_at: at,
                        peer: Some(peer),
                        cancellation: cancel,
                        observer,
                        bridge,
                    };
                    application(accepted_stream, service, limits, drain, context).await;
                }
            },
        )
        .await
    })
}

pub async fn serve_async_with_handler<F, Fut>(
    listener: UdpSocket,
    config: Config,
    limits: PlainVlessServerPolicy,
    drain: Duration,
    cancellation: CancellationToken,
    observer: RawServerAsyncObserver,
    on_stream: F,
) -> Option<io::Error>
where
    F: Fn(
            Stream,
            SocketAddr,
            RawSessionPermits,
            Instant,
            PlainVlessServerPolicy,
            Duration,
            CancellationToken,
            RawServerAsyncObserver,
        ) -> Fut
        + Send
        + Sync
        + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let on_stream = Arc::new(on_stream);
    let obs = observer.clone();
    serve_endpoint_loop(
        listener,
        config,
        limits,
        drain,
        &cancellation,
        &observer,
        move |stream, peer, permits, at, cancel| {
            let handler = Arc::clone(&on_stream);
            let obs = obs.clone();
            handler(stream, peer, permits, at, limits, drain, cancel, obs)
        },
    )
    .await
}

struct Accepted {
    stream: Stream,
    at: Instant,
    peer: SocketAddr,
    permits: RawSessionPermits,
}

struct Acceptor {
    local_addr: Option<SocketAddr>,
    automatic_keep_alive: bool,
    parents: Arc<Semaphore>,
    tls: Arc<Semaphore>,
    active: Arc<Semaphore>,
    handshakes: Arc<Semaphore>,
    counters: Arc<Counters>,
    limits: PlainVlessServerPolicy,
    cancel: CancellationToken,
    observer: RawServerAsyncObserver,
    streams: mpsc::Sender<Accepted>,
    tls_source: QuicServerTlsSource,
    base_transport: Arc<quinn::TransportConfig>,
    migration: bool,
    max_pending_handshakes: usize,
    access_control: Option<Arc<weneed_config_adapter::InboundAccessControl>>,
    resource_budgets: Option<Arc<weneed_platform_net::connection_budget::CoreResourceBudgets>>,
    listener_budget: Option<Arc<weneed_platform_net::connection_budget::ConnectionBudget>>,
    memory_cost: u64,
    ech_cache: Option<Arc<crate::quic_dns_inbound::QuicEchHelloCache>>,
}

impl Acceptor {
    fn admit(self: &Arc<Self>, incoming: quinn::Incoming, owner: &Tasks) {
        let (Ok(permit), Ok(tls_permit)) = (
            Arc::clone(&self.parents).try_acquire_owned(),
            Arc::clone(&self.tls).try_acquire_owned(),
        ) else {
            incoming.refuse();
            return;
        };
        let acceptor = Arc::clone(self);
        owner.spawn(async move {
            let _permit = permit;
            let _connection = ConnectionGuard::new(Arc::clone(&acceptor.counters));
            acceptor.forward(incoming, tls_permit).await;
        });
    }

    async fn accept_connecting(&self, incoming: quinn::Incoming) -> Option<quinn::Connecting> {
        let raw_peer = incoming.remote_address();
        let detour_meta = self
            .local_addr
            .and_then(|local| weneed_stream_transport::proxy_protocol::lookup_detour_udp_peer(local, raw_peer));
        let peer_ip = detour_meta.map_or_else(
            || Some(raw_peer.ip().to_canonical()),
            |meta| meta.source.map(|addr| addr.ip().to_canonical()),
        );
        let local_ip = detour_meta
            .and_then(|meta| meta.route_local.map(|addr| addr.ip().to_canonical()))
            .or_else(|| incoming.local_ip().map(|ip| ip.to_canonical()));
        let raw_hello = match &self.ech_cache {
            Some(cache) => cache.take_or_wait(incoming.orig_dst_cid().as_ref()).await,
            None => None,
        };
        let base_tls = self.tls_source.current_config();
        let active_tls = weneed_tls_certs::raw_tls_config::refresh_server_config_ech_for_hello(
            &base_tls,
            raw_hello.as_deref(),
        );
        let mut per_conn_tls = (*active_tls).clone();
        per_conn_tls.cert_resolver = Arc::new(weneed_tls_certs::raw_tls_config::ScopedAddrCertResolver {
            inner: Arc::clone(&active_tls.cert_resolver),
            peer_ip,
            local_ip,
        });
        if let Ok(quic_crypto) = quinn::crypto::rustls::QuicServerConfig::try_from(per_conn_tls) {
            let mut per_conn_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
            per_conn_cfg
                .transport_config(Arc::clone(&self.base_transport))
                .migration(self.migration)
                .validate_migrated_peer_address(true)
                .max_incoming(self.max_pending_handshakes);
            let acl_policy = self.access_control.clone();
            let per_ip_budget = self
                .resource_budgets
                .as_ref()
                .map(|budgets| Arc::clone(&budgets.per_ip));
            if acl_policy.is_some() || per_ip_budget.is_some() {
                let server_local = self.local_addr;
                per_conn_cfg.peer_address_policy(move |peer| {
                    let eff_ip = server_local.map_or_else(
                        || Some(peer.ip().to_canonical()),
                        |local| weneed_stream_transport::proxy_protocol::effective_udp_peer_ip(local, peer),
                    );
                    acl_policy
                        .as_ref()
                        .is_none_or(|control| eff_ip.is_some_and(|ip| control.allows(ip)))
                        && per_ip_budget
                            .as_ref()
                            .is_none_or(|budget| eff_ip.is_none_or(|ip| budget.has_room(ip)))
                });
            }
            incoming.accept_with(Arc::new(per_conn_cfg)).ok()
        } else {
            incoming.accept().ok()
        }
    }

    async fn dispatch_accepted_stream(
        &self,
        connection: &quinn::Connection,
        stream: Stream,
        at: Instant,
        peer: SocketAddr,
        timeout: Duration,
    ) -> bool {
        let prepare = async {
            let Ok(active_permit) = Arc::clone(&self.active).acquire_owned().await else {
                return;
            };
            let active = ReservedPermit::new(active_permit, &self.observer, false);
            let Ok(handshake_permit) = Arc::clone(&self.handshakes).acquire_owned().await else {
                return;
            };
            let handshake = ReservedPermit::new(handshake_permit, &self.observer, true);
            let _ = self
                .streams
                .send(Accepted {
                    stream,
                    at,
                    peer,
                    permits: RawSessionPermits::new(
                        active.admit(),
                        handshake.admit(),
                        &self.observer,
                    ),
                })
                .await;
        };
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => false,
            _ = connection.closed() => false,
            _ = tokio::time::timeout(timeout, prepare) => true,
        }
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Admits incoming QUIC connection, checks mTLS/budget/memory limits, and supervises accepted streams"
    )]
    async fn forward(&self, incoming: quinn::Incoming, tls_permit: OwnedSemaphorePermit) {
        let timeout = self
            .limits
            .handshake_timeout()
            .unwrap_or(HANDSHAKE_TIMEOUT)
            .min(HANDSHAKE_TIMEOUT);
        let Some(connecting) = self.accept_connecting(incoming).await else {
            return;
        };
        let connection = tokio::select! {
            biased;
            () = self.cancel.cancelled() => return,
            result = tokio::time::timeout(timeout, connecting) => {
                let Ok(Ok(connection)) = result else {
                    return;
                };
                connection
            }
        };
        drop(tls_permit);
        if self.automatic_keep_alive {
            super::adapt_keep_alive(&connection);
        }
        let _memory_guard = match &self.resource_budgets {
            Some(budgets) => {
                let Some(guard) = budgets.quic_memory.admit_inbound(
                    self.memory_cost, "quic", self.listener_budget.as_deref(),
                ) else {
                    connection.close(quinn::VarInt::from_u32(1), b"quic memory limit");
                    return;
                };
                Some(guard)
            }
            None => None,
        };
        let mut session_permit = match (&self.resource_budgets, &self.listener_budget) {
            (Some(budgets), Some(listener_budget)) => {
                let raw_peer = connection.remote_address();
                let eff_ip = self.local_addr.map_or_else(
                    || Some(raw_peer.ip().to_canonical()),
                    |local| weneed_stream_transport::proxy_protocol::effective_udp_peer_ip(local, raw_peer),
                );
                let Some(permit) = budgets.admit_outer_inbound(listener_budget, eff_ip) else {
                    connection.close(quinn::VarInt::from_u32(1), b"connection limit");
                    return;
                };
                Some(permit)
            }
            _ => None,
        };
        let Ok(mtls_admission) = self.tls_source.client_admission(&connection) else {
            connection.close(quinn::VarInt::from_u32(1), b"client certificate admission failed");
            return;
        };
        self.counters.connection_established();
        if let Some(handshake) = connection
            .handshake_data()
            .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        {
            self.observer.record_alpn(handshake.protocol.as_deref());
        }
        let mtls_monitoring = mtls_admission.needs_monitoring();
        let mtls_wait_adm = mtls_admission.clone();
        let mtls_wait = async move {
            if mtls_wait_adm.needs_monitoring() {
                mtls_wait_adm.wait_invalidated().await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        tokio::pin!(mtls_wait);
        loop {
            let stream = tokio::select! {
                biased;
                () = self.cancel.cancelled() => return,
                () = &mut mtls_wait, if mtls_monitoring => {
                    connection.close(quinn::VarInt::from_u32(1), b"client certificate invalidated");
                    return;
                }
                result = connection.accept_bi() => match result {
                    Ok((send, recv)) => Stream::new(send, recv),
                    Err(_) => return,
                },
            };
            if !mtls_admission.allows_request() {
                connection.close(quinn::VarInt::from_u32(1), b"client certificate invalidated");
                return;
            }
            let at = Instant::now();
            // Migration cannot publish a new peer before path validation.
            let peer = connection.remote_address();
            let eff_peer_ip = self.local_addr.map_or_else(
                || Some(peer.ip().to_canonical()),
                |local| weneed_stream_transport::proxy_protocol::effective_udp_peer_ip(local, peer),
            );
            if self
                .access_control
                .as_ref()
                .is_some_and(|acl| !eff_peer_ip.is_some_and(|ip| acl.allows(ip)))
            {
                connection.close(quinn::VarInt::from_u32(1), b"acl blocked migrated path");
                return;
            }
            if let Some(permit) = session_permit.as_mut()
                && let Some(ip) = eff_peer_ip
                && !permit.try_migrate_ip(ip)
            {
                connection.close(quinn::VarInt::from_u32(1), b"per-ip limit");
                return;
            }
            if !self
                .dispatch_accepted_stream(&connection, stream, at, peer, timeout)
                .await
            {
                return;
            }
        }
    }
}

async fn application<R, D, S>(
    stream: Stream,
    service: Arc<VlessTcpService<R, D, S>>,
    limits: PlainVlessServerPolicy,
    close_budget: Duration,
    context: RawSessionContext,
) where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let RawSessionContext {
        mut permits,
        accepted_at,
        peer,
        cancellation,
        observer,
        bridge,
    } = context;
    let deadline = accepted_at + limits.handshake_timeout().unwrap_or(HANDSHAKE_TIMEOUT);
    let stream = ObservedAsyncIo::client(stream, &observer);
    if let Some(encryption) = service.server_encryption() {
        Box::pin(run_plain_encrypted_session(
            stream,
            encryption,
            &service,
            peer.into(),
            Some(deadline),
            || permits.release_handshake(),
            &cancellation,
            &observer,
            &bridge,
            #[cfg(feature = "transport-ws")]
            None,
            #[cfg(feature = "transport-grpc")]
            false,
            #[cfg(feature = "transport-grpc")]
            None,
            #[cfg(feature = "transport-grpc")]
            None,
        ))
        .await;
        return;
    }
    let parsed =
        match read_and_accept_stream(stream, &service, Some(deadline), &cancellation, true).await {
            Ok(parsed) => parsed,
            Err(error) => {
                classify_accept_error(&error, &observer);
                return;
            }
        };
    if parsed.accepted.request().command() == Command::Udp {
        Box::pin(crate::vless_server_udp::serve(
            parsed,
            &service,
            crate::vless_server_udp::Session {
                bridge: &bridge,
                cancellation: &cancellation,
                observer: &observer,
                peer,
                deadline,
                close_budget,
                tls_boundary: None,
                peer_close: None,
            },
            || permits.release_handshake(),
        ))
        .await;
        return;
    }
    let Some((stream, target)) = dispatch_respond_tail(
        parsed.accepted,
        "QUIC transport requires plain VLESS body",
        &service,
        peer,
        Some(deadline),
        Some(deadline),
        &cancellation,
        &bridge,
        &observer,
    )
    .await
    else {
        return;
    };
    permits.release_handshake();
    observer.sessions_started();
    let revoke = target.permit().revocation_watch();
    let result = crate::raw_server_async_relay::relay_with_revocation(
        revoke,
        Box::pin(relay_plain_async(
            stream,
            target,
            parsed.uplink_prefix,
            &cancellation,
            &observer,
        )),
    )
    .await;
    record_relay_result(result, &observer);
}
