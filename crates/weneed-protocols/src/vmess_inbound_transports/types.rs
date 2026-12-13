// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[cfg(feature = "transport-xhttp-h3")]
use std::future::Future;
#[cfg(feature = "transport-xhttp")]
use std::io;
#[cfg(any(
    feature = "transport-xhttp",
    feature = "transport-mkcp",
    feature = "transport-quic"
))]
use std::net::SocketAddr;
#[cfg(feature = "transport-xhttp-h3")]
use std::pin::Pin;
#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp",
    feature = "transport-mkcp",
    feature = "transport-quic"
))]
use std::sync::Mutex;
use std::sync::Arc;
#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp",
    feature = "transport-mkcp",
    feature = "transport-quic"
))]
use std::time::Instant;
#[cfg(any(
    feature = "transport-grpc",
    feature = "transport-xhttp",
    feature = "transport-mkcp",
    feature = "transport-quic"
))]
use std::time::Duration;
#[cfg(feature = "transport-xhttp")]
use tokio::task::JoinSet;
#[cfg(any(
    feature = "transport-xhttp",
    feature = "transport-mkcp",
    feature = "transport-quic"
))]
use weneed_reality_server_flight::CancellationToken;
#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp",
    feature = "transport-mkcp",
    feature = "transport-quic"
))]
use crate::socks_async_session::{AsyncSocksSessionEvent, AsyncSocksSessionObserver};
#[cfg(any(
    feature = "transport-xhttp",
    feature = "transport-mkcp",
    feature = "transport-quic"
))]
use crate::sni_router::SniRouterServices;
#[cfg(feature = "transport-xhttp")]
use crate::vmess_inbound::PreparedVmessInbound;
#[cfg(feature = "transport-xhttp")]
use super::dispatch::{VmessXhttpAppConfig, run_vmess_xhttp_applications};

/// Shared UDP listener runtime parameters for `mKCP` and `QUIC` inbound carriers.
#[cfg(any(feature = "transport-mkcp", feature = "transport-quic"))]
pub struct UdpCarrierListenerContext {
    pub establishment_timeout: Duration,
    pub local_addr: SocketAddr,
    pub services: Arc<SniRouterServices>,
    pub listener_budget: Arc<crate::connection_budget::ConnectionBudget>,
    pub access_control: Option<Arc<weneed_config_adapter::InboundAccessControl>>,
    pub stop: CancellationToken,
}

/// Child-stream observer that holds a `RawRegistry` session lease and releases
/// handshake permits immediately once `VMess` header auth finishes.
#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp",
    feature = "transport-mkcp",
    feature = "transport-quic"
))]
pub struct VmessStreamObserver {
    pub(super) reg_guard: crate::outbound_mux_pool::MuxRegistryGuard,
    pub(super) handshake: Mutex<Option<tokio::sync::OwnedSemaphorePermit>>,
    pub(super) permits: Mutex<Option<crate::raw_server_async_session::RawSessionPermits>>,
    pub(super) on_handshake: Option<Box<dyn Fn() + Send + Sync>>,
}

#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp",
    feature = "transport-mkcp",
    feature = "transport-quic"
))]
impl VmessStreamObserver {
    pub fn empty(registry: &Arc<crate::vless_raw_state::RawRegistry>) -> Self {
        Self {
            reg_guard: crate::outbound_mux_pool::MuxRegistryGuard::register(registry),
            handshake: Mutex::new(None),
            permits: Mutex::new(None),
            on_handshake: None,
        }
    }

    #[cfg(any(feature = "transport-grpc", feature = "transport-quic"))]
    pub fn with_permits(
        registry: &Arc<crate::vless_raw_state::RawRegistry>,
        permits: crate::raw_server_async_session::RawSessionPermits,
    ) -> Self {
        Self {
            reg_guard: crate::outbound_mux_pool::MuxRegistryGuard::register(registry),
            handshake: Mutex::new(None),
            permits: Mutex::new(Some(permits)),
            on_handshake: None,
        }
    }

    #[cfg(feature = "transport-xhttp")]
    pub fn with_xhttp_handshake(
        registry: &Arc<crate::vless_raw_state::RawRegistry>,
        handshake: tokio::sync::OwnedSemaphorePermit,
        raw: Option<crate::raw_server_async_observe::RawServerAsyncObserver>,
    ) -> Self {
        Self {
            reg_guard: crate::outbound_mux_pool::MuxRegistryGuard::register(registry),
            handshake: Mutex::new(Some(handshake)),
            permits: Mutex::new(None),
            on_handshake: raw.map(|obs| {
                Box::new(move || {
                    obs.vless_response_flushed();
                }) as Box<dyn Fn() + Send + Sync>
            }),
        }
    }

    pub(super) fn release_handshake(&self) {
        if let Some(permit) = self
            .handshake
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            drop(permit);
            if let Some(cb) = &self.on_handshake {
                cb();
            }
        }
        if let Some(permits) = self
            .permits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_mut()
        {
            permits.release_handshake();
        }
    }
}

#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp",
    feature = "transport-mkcp",
    feature = "transport-quic"
))]
impl AsyncSocksSessionObserver for VmessStreamObserver {
    fn observe(&self, event: AsyncSocksSessionEvent, _at: Instant) {
        if matches!(event, AsyncSocksSessionEvent::HandshakeFinished) {
            self.release_handshake();
        }
    }

    fn core_session_id(&self) -> Option<usize> {
        Some(self.reg_guard.id)
    }
}

/// Prepared transport carrier for a native `VMess` inbound.
#[derive(Clone)]
pub enum VmessInboundTransport {
    Tcp(Option<Arc<weneed_config_adapter::TcpHttpHeaderPlan>>),
    #[cfg(feature = "transport-ws")]
    Ws(crate::ws_transport::WsOptions),
    #[cfg(feature = "transport-httpupgrade")]
    HttpUpgrade(Arc<weneed_config_adapter::HttpUpgradePlan>),
    #[cfg(feature = "transport-legacy-http")]
    Http1(Arc<weneed_config_adapter::LegacyHttpPlan>),
    #[cfg(feature = "transport-legacy-http")]
    H2(Arc<weneed_config_adapter::LegacyHttpPlan>),
    #[cfg(feature = "transport-grpc")]
    Grpc {
        options: crate::grpc_server::GrpcServerOptions,
        limits: crate::plain_vless_server::PlainVlessServerPolicy,
        drain_budget: Duration,
    },
    #[cfg(feature = "transport-xhttp")]
    Xhttp(Arc<VmessXhttpInbound>),
    #[cfg(feature = "transport-mkcp")]
    Mkcp {
        options: crate::mkcp::Options,
        max_active_sessions: usize,
        drain_budget: Duration,
    },
    #[cfg(feature = "transport-quic")]
    Quic(Arc<VmessQuicInbound>),
}

impl VmessInboundTransport {
    #[must_use]
    pub fn is_tcp_transport(&self) -> bool {
        match self {
            Self::Tcp(_) => true,
            #[cfg(feature = "transport-ws")]
            Self::Ws(_) => true,
            #[cfg(feature = "transport-httpupgrade")]
            Self::HttpUpgrade(_) => true,
            #[cfg(feature = "transport-legacy-http")]
            Self::Http1(_) | Self::H2(_) => true,
            #[cfg(feature = "transport-grpc")]
            Self::Grpc { .. } => true,
            #[cfg(feature = "transport-xhttp")]
            Self::Xhttp(xhttp) => xhttp.owns_tcp,
            #[cfg(feature = "transport-mkcp")]
            Self::Mkcp { .. } => false,
            #[cfg(feature = "transport-quic")]
            Self::Quic(_) => false,
        }
    }

    #[cfg(feature = "transport-xhttp")]
    #[must_use]
    pub fn is_xhttp(&self) -> bool {
        matches!(self, Self::Xhttp(_))
    }
}

/// Prepared QUIC parameters for one `VMess` `quic` UDP inbound.
#[cfg(feature = "transport-quic")]
pub struct VmessQuicInbound {
    pub tls: crate::raw_tls_config::PreparedServerTls,
    pub quic_plan: weneed_config_adapter::QuicPlan,
    pub limits: crate::plain_vless_server::PlainVlessServerPolicy,
    pub general_quic: weneed_config_adapter::NativeQuicGeneralPlan,
    pub drain_budget: Duration,
}

/// Shared per-inbound XHTTP state supporting H1, H2, and optional HTTP/3 UDP carriers.
#[cfg(feature = "transport-xhttp")]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum VmessXhttpTcpMode {
    PlainH1,
    PlainH2,
    PlainBoth,
    Tls,
    Reality,
    H3Only,
}

#[cfg(feature = "transport-xhttp")]
pub struct VmessXhttpInbound {
    pub tcp_mode: VmessXhttpTcpMode,
    pub owns_tcp: bool,
    pub options: crate::xhttp_server::Options,
    #[cfg(feature = "transport-xhttp-h3")]
    pub h3_config: Option<VmessXhttpH3Config>,
    pub(super) live: std::sync::OnceLock<Arc<VmessXhttpLive>>,
}

#[cfg(feature = "transport-xhttp-h3")]
pub struct VmessXhttpH3Config {
    pub tls: weneed_h3_transport::quinn::ServerConfig,
    pub prepared_tls: crate::raw_tls_config::PreparedServerTls,
    pub options: Arc<std::sync::Mutex<Option<crate::xhttp_h3_server::inbound::Options>>>,
    pub listener_policy: crate::SocksListenerPolicy,
    pub raw_observer: crate::raw_server_async_observe::RawServerAsyncObserver,
}

#[cfg(feature = "transport-xhttp")]
pub struct VmessXhttpLive {
    pub h1: Option<Arc<crate::XhttpH1PacketApplicationRouter>>,
    pub h1_policy: crate::H1ServerPolicy,
    pub h2: crate::XhttpH2ConnectionService,
    pub legacy: crate::xhttp_h2_legacy::XhttpH2LegacyExecutor,
    pub drain: Duration,
    pub raw_observer: crate::raw_server_async_observe::RawServerAsyncObserver,
}

#[cfg(feature = "transport-xhttp")]
impl VmessXhttpInbound {
    pub fn close_legacy(&self) {
        if let Some(live) = self.live.get() {
            live.legacy.close();
        }
    }

    /// Starts the `VMess` XHTTP runtime and spawns the background application dispatcher loop.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the XHTTP HTTP/2 listener fails to start.
    pub fn start_runtime(
        &self,
        prepared: Arc<PreparedVmessInbound>,
        services: Arc<SniRouterServices>,
        local_addr: SocketAddr,
        stop: CancellationToken,
        app_tasks: &mut JoinSet<()>,
    ) -> io::Result<()> {
        if self.live.get().is_some() {
            return Ok(());
        }
        let limits = self.options.limits;
        let capacity = limits.max_active_connections();
        let (dispatch, rx) = crate::xhttp_server::application_queue(limits, stop.clone());
        let (registry_policy, _) =
            crate::xhttp_session_registry::xhttp_registry_and_transition_policy(
                &self.options.plan,
                std::num::NonZeroUsize::new(capacity.saturating_mul(2))
                    .unwrap_or(std::num::NonZeroUsize::MIN),
            );
        let h2 = crate::XhttpH2ConnectionService::spawn_listener(
            &self.options.plan,
            stop.clone(),
            self.options.h2,
            registry_policy,
        )
        .map_err(io::Error::other)?
        .with_trusted_proxies(
            prepared.trusted_proxies.clone(),
            Some((Arc::clone(&services.log_runtime), prepared.tag.clone())),
        );
        let legacy = crate::xhttp_h2_legacy::XhttpH2LegacyExecutor::spawn(
            &self.options.plan,
            h2.application_registry(),
            dispatch.legacy.clone(),
            stop.clone(),
            limits.cancellation_poll(),
        );
        let h1 = self.options.has_h1.then(|| {
            Arc::new(crate::XhttpH1PacketApplicationRouter::for_listener(
                &self.options.plan,
                h2.envelope().clone(),
                dispatch.legacy.clone(),
                Arc::clone(&dispatch.duplex),
                legacy.clone(),
            ))
        });
        let raw_observer = crate::raw_server_async_observe::RawServerAsyncObserver::new(
            limits.max_active_connections(),
            limits.max_pending_handshakes(),
        );
        let live = Arc::new(VmessXhttpLive {
            h1,
            h1_policy: self.options.h1,
            h2,
            legacy,
            drain: self.options.drain,
            raw_observer,
        });
        let _ = self.live.set(Arc::clone(&live));
        let handshake = self.options.handshake;
        let drain = self.options.drain;
        app_tasks.spawn(run_vmess_xhttp_applications(
            rx,
            prepared,
            services,
            VmessXhttpAppConfig {
                local_addr,
                handshake,
                drain,
                stop,
                raw_observer: live.raw_observer.clone(),
            },
        ));
        Ok(())
    }

    /// Starts the shared XHTTP runtime for a `VLESS` inbound and spawns its application dispatcher loop.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the XHTTP HTTP/2 listener fails to start.
    #[cfg(feature = "transport-xhttp")]
    pub fn start_vless_runtime(
        &self,
        prepared: Arc<crate::vless_inbound_transports::PreparedVlessInbound>,
        services: Arc<SniRouterServices>,
        local_addr: SocketAddr,
        stop: CancellationToken,
        app_tasks: &mut JoinSet<()>,
    ) -> io::Result<()> {
        if self.live.get().is_some() {
            return Ok(());
        }
        let limits = self.options.limits;
        let capacity = limits.max_active_connections();
        let (dispatch, rx) = crate::xhttp_server::application_queue(limits, stop.clone());
        let (registry_policy, _) =
            crate::xhttp_session_registry::xhttp_registry_and_transition_policy(
                &self.options.plan,
                std::num::NonZeroUsize::new(capacity.saturating_mul(2))
                    .unwrap_or(std::num::NonZeroUsize::MIN),
            );
        let h2 = crate::XhttpH2ConnectionService::spawn_listener(
            &self.options.plan,
            stop.clone(),
            self.options.h2,
            registry_policy,
        )
        .map_err(io::Error::other)?
        .with_trusted_proxies(
            prepared.trusted_proxies.clone(),
            Some((Arc::clone(&services.log_runtime), prepared.tag.clone())),
        );
        let legacy = crate::xhttp_h2_legacy::XhttpH2LegacyExecutor::spawn(
            &self.options.plan,
            h2.application_registry(),
            dispatch.legacy.clone(),
            stop.clone(),
            limits.cancellation_poll(),
        );
        let h1 = self.options.has_h1.then(|| {
            Arc::new(crate::XhttpH1PacketApplicationRouter::for_listener(
                &self.options.plan,
                h2.envelope().clone(),
                dispatch.legacy.clone(),
                Arc::clone(&dispatch.duplex),
                legacy.clone(),
            ))
        });
        let raw_observer = prepared.state.raw.clone();
        let live = Arc::new(VmessXhttpLive {
            h1,
            h1_policy: self.options.h1,
            h2,
            legacy,
            drain: self.options.drain,
            raw_observer,
        });
        let _ = self.live.set(Arc::clone(&live));
        let handshake = self.options.handshake;
        let drain = self.options.drain;
        app_tasks.spawn(crate::vless_inbound_transports::run_vless_xhttp_applications(
            rx,
            prepared,
            services,
            crate::vless_inbound_transports::VlessXhttpAppConfig {
                local_addr,
                handshake,
                drain,
                stop,
                raw_observer: live.raw_observer.clone(),
            },
        ));
        Ok(())
    }

    /// Starts HTTP/3 UDP listeners for this XHTTP inbound and returns a future serving them until `stop`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if H3 is not enabled, the XHTTP runtime has not been started,
    /// or UDP H3 listener startup fails.
    #[cfg(feature = "transport-xhttp-h3")]
    pub fn start_and_serve_h3(
        &self,
        sockets: Vec<(
            std::net::UdpSocket,
            Option<Arc<weneed_config_adapter::InboundAccessControl>>,
        )>,
        base_acl: Option<&Arc<weneed_config_adapter::InboundAccessControl>>,
        budgets: Option<(
            &Arc<crate::connection_budget::CoreResourceBudgets>,
            &Arc<crate::connection_budget::ConnectionBudget>,
        )>,
        stop: CancellationToken,
    ) -> io::Result<Pin<Box<dyn Future<Output = ()> + Send>>> {
        self.start_and_serve_h3_observed(sockets, base_acl, budgets, stop, None)
    }

    /// Start H3 listeners, retaining terminal transport statistics for VLESS inbounds.
    ///
    /// # Errors
    /// Returns the listener preparation or binding failure.
    #[cfg(feature = "transport-xhttp-h3")]
    pub fn start_and_serve_h3_observed(
        &self,
        sockets: Vec<(
            std::net::UdpSocket,
            Option<Arc<weneed_config_adapter::InboundAccessControl>>,
        )>,
        base_acl: Option<&Arc<weneed_config_adapter::InboundAccessControl>>,
        budgets: Option<(
            &Arc<crate::connection_budget::CoreResourceBudgets>,
            &Arc<crate::connection_budget::ConnectionBudget>,
        )>,
        stop: CancellationToken,
        state: Option<Arc<crate::vless_inbound_transports::VlessInboundState>>,
    ) -> io::Result<Pin<Box<dyn Future<Output = ()> + Send>>> {
        let Some(cfg) = &self.h3_config else {
            return Err(io::Error::other("VMess XHTTP inbound does not have H3 enabled"));
        };
        let live = self
            .live
            .get()
            .ok_or_else(|| io::Error::other("VMess XHTTP runtime not started"))?;
        let opt_template = cfg
            .options
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let fallback_listener_policy = cfg.listener_policy;
        let mut built = Vec::with_capacity(sockets.len());
        for (sock, sock_acl) in sockets {
            let mut opts = opt_template.clone().unwrap_or_else(|| {
                crate::xhttp_h3_server::inbound::Options::new(
                    &self.options.plan,
                    self.options.limits,
                    fallback_listener_policy,
                )
            });
            if let Some((resource_budgets, listener_budget)) = budgets {
                opts = opts.with_resource_budgets(
                    Arc::clone(resource_budgets),
                    Arc::clone(listener_budget),
                );
            } else {
                opts = opts.without_outer_budgets();
            }
            let mut tls = cfg.tls.clone();
            tls.validate_migrated_peer_address(true);
            let acl = sock_acl.as_ref().or(base_acl).cloned();
            let per_ip = budgets
                .map(|(resource_budgets, _)| Arc::clone(&resource_budgets.per_ip))
                .or_else(|| opts.per_ip_budget());
            let acl_for_dyn = acl.clone();
            let per_ip_for_dyn = per_ip.clone();
            if acl.is_some() || per_ip.is_some() {
                tls.peer_address_policy(move |peer| {
                    acl.as_ref().is_none_or(|control| control.allows(peer.ip()))
                        && per_ip
                            .as_ref()
                            .is_none_or(|budget| budget.has_room(peer.ip()))
                });
            }
            built.push(
                crate::xhttp_h3_server::inbound::Listener::new(sock, tls, opts).with_dynamic_tls(
                    crate::xhttp_h3_server::inbound::H3TlsSource::Prepared(
                        cfg.prepared_tls.clone(),
                    ),
                    acl_for_dyn,
                    per_ip_for_dyn,
                ),
            );
        }
        let started = crate::xhttp_h3_server::inbound::start_listeners(
            built,
            live.h2.envelope().clone(),
            live.legacy.clone(),
            stop.clone(),
            state.as_ref().map_or(&cfg.raw_observer, |state| &state.raw),
        )?;
        let lease = state.as_ref().map(crate::vless_inbound_transports::VlessInboundState::listener);
        Ok(Box::pin(async move {
            let _lease = lease;
            let result = crate::xhttp_h3_server::inbound::serve_listeners(started, &stop).await;
            if let Some(state) = state {
                if result.1.is_err() {
                    state.raw.accept_failed();
                }
                let _ = state.h3.set(result);
            }
        }))
    }
}

