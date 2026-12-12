// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Shared inbound REALITY server lifecycle and async handshake CPU slot.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use weneed_config_adapter::{RealityServerPlan, RealityTargetPlan};
use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server_runtime::{RealityServerAlpnProfile, RealityServerRuntime};
use weneed_routing_core::{DomainName, ResolveQuery, Resolver};

use crate::PlatformNetwork;
use crate::raw_server_async_observe::RawServerAsyncObserver;
use crate::reality_server::{PreparedRealityServerInputs, RealityServer};
use crate::reality_server_async_cpu::{RealityCpuHandle, RealityCpuOwner};
use crate::reality_server_async_handshake::RealityAsyncTargetEndpoint;
use crate::reality_server_async_observe::RealityServerAsyncObserver;
use crate::server_network::ServerNetwork;
use crate::server_resolution::ServerResolutionBackend;

enum InboundRealityTarget {
    Literal(SocketAddr),
    Domain { name: DomainName, port: u16 },
    Placeholder,
}

pub struct LiveInboundReality {
    pub runtime: Arc<RealityServerRuntime>,
    pub network: Arc<ServerNetwork>,
    pub target_endpoint: RealityAsyncTargetEndpoint,
    pub cpu: RealityCpuHandle,
    pub raw_observer: RawServerAsyncObserver,
    pub reality_observer: RealityServerAsyncObserver,
}

pub struct InboundRealitySlot {
    inputs: Mutex<Option<PreparedRealityServerInputs>>,
    target: InboundRealityTarget,
    target_endpoint: RealityAsyncTargetEndpoint,
    live: OnceLock<LiveInboundReality>,
}

/// Shared runtime parameters for starting an inbound REALITY handshake CPU pool.
pub struct InboundRealityStartParams<'a> {
    pub max_active_connections: usize,
    pub max_pending_handshakes: usize,
    pub resolution_backend: &'a ServerResolutionBackend,
    pub platform: &'a PlatformNetwork,
    pub operation_timeout: Duration,
    pub poll: Duration,
    pub parent: &'a CancellationToken,
    pub stop: &'a CancellationToken,
}

impl InboundRealitySlot {
    /// Prepares an inbound REALITY slot using default HTTP/2+HTTP/1 or empty ALPN profile.
    ///
    /// # Errors
    ///
    /// Returns a static error reason if the target or REALITY server configuration is invalid.
    pub fn prepare(
        plan: &RealityServerPlan,
        has_alpn_fallback: bool,
    ) -> Result<Self, &'static str> {
        let alpn = if has_alpn_fallback {
            RealityServerAlpnProfile::H2AndHttp1
        } else {
            RealityServerAlpnProfile::None
        };
        Self::prepare_with_alpn(plan, alpn)
    }

    /// Prepares an inbound REALITY slot with an explicit ALPN profile.
    ///
    /// # Errors
    ///
    /// Returns a static error reason if the target or REALITY server configuration is invalid.
    pub fn prepare_with_alpn(
        plan: &RealityServerPlan,
        alpn: RealityServerAlpnProfile,
    ) -> Result<Self, &'static str> {
        let target = match plan.target() {
            RealityTargetPlan::Unix { .. } => {
                #[cfg(not(unix))]
                {
                    return Err("Unix REALITY target is unsupported on this platform");
                }
                #[cfg(unix)]
                {
                    InboundRealityTarget::Placeholder
                }
            }
            RealityTargetPlan::Tcp { .. }
                if plan.detour_index().is_some() || plan.domain_resolver().is_some() =>
            {
                InboundRealityTarget::Placeholder
            }
            RealityTargetPlan::Tcp { host, port } => {
                if let Ok(ip) = host.parse::<IpAddr>() {
                    InboundRealityTarget::Literal(SocketAddr::new(ip.to_canonical(), *port))
                } else {
                    let name = DomainName::new(host)
                        .map_err(|_| "inbound REALITY target domain is invalid")?;
                    InboundRealityTarget::Domain { name, port: *port }
                }
            }
        };
        let target_endpoint = RealityAsyncTargetEndpoint::from_plan(plan).unwrap_or_default();
        let inputs = RealityServer::prepare_inputs(plan, alpn)
            .map_err(|_| "inbound REALITY security preparation failed")?;
        Ok(Self {
            inputs: Mutex::new(Some(inputs)),
            target,
            target_endpoint,
            live: OnceLock::new(),
        })
    }

    #[must_use]
    pub fn with_vision_flow(self, vision_flow: bool) -> Self {
        let mut guard = self
            .inputs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(inputs) = guard.take() {
            *guard = Some(inputs.with_vision_flow(vision_flow));
        }
        drop(guard);
        self
    }

    #[must_use]
    pub fn get(&self) -> Option<&LiveInboundReality> {
        self.live.get()
    }

    /// Starts the REALITY handshake CPU worker pool and installs the live slot handle.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if inputs were already consumed, target resolution fails, or CPU worker startup fails.
    pub fn start(
        &self,
        params: &InboundRealityStartParams<'_>,
    ) -> io::Result<Option<RealityCpuOwner>> {
        let InboundRealityStartParams {
            max_active_connections,
            max_pending_handshakes,
            resolution_backend,
            platform,
            operation_timeout,
            poll,
            parent,
            stop,
        } = *params;
        if self.live.get().is_some() {
            return Ok(None);
        }
        let inputs = self
            .inputs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .ok_or_else(|| io::Error::other("inbound REALITY inputs already consumed"))?;
        let network = Arc::new(ServerNetwork::new(
            resolution_backend.clone(),
            platform.clone(),
            operation_timeout,
            poll,
        ));
        let context = network
            .begin(parent)
            .map_err(|err| io::Error::other(err.to_string()))?;
        let runtime = match &self.target {
            InboundRealityTarget::Placeholder => inputs
                .with_target_connector(network.reality_connector())
                .into_async_runtime_with_placeholder(),
            InboundRealityTarget::Literal(addr) => inputs
                .with_target_connector(network.reality_connector())
                .with_resolved_target(*addr)
                .map_err(|err| io::Error::other(err.to_string()))?
                .into_runtime(),
            InboundRealityTarget::Domain { name, port } => {
                let answers = network
                    .scoped_resolver(&context)
                    .lookup(name, ResolveQuery::BOTH)
                    .map_err(|err| io::Error::other(err.to_string()))?;
                let ip = answers
                    .first()
                    .ok_or_else(|| io::Error::other("empty DNS answer for REALITY target"))?;
                let resolved_target = SocketAddr::new(ip.to_canonical(), *port);
                inputs
                    .with_target_connector(network.reality_connector())
                    .with_resolved_target(resolved_target)
                    .map_err(|err| io::Error::other(err.to_string()))?
                    .into_runtime()
            }
        };
        let cpu_owner = RealityCpuOwner::start(max_pending_handshakes.max(1), stop.clone())
            .map_err(|err| io::Error::other(err.to_string()))?;
        let reality_observer = RealityServerAsyncObserver::default();
        reality_observer.install_cpu(cpu_owner.state());
        let raw_observer = RawServerAsyncObserver::new(
            max_active_connections.max(1),
            max_pending_handshakes.max(1),
        );
        raw_observer.install_reality(reality_observer.clone());
        let cpu = cpu_owner.handle();
        let _ = self.live.set(LiveInboundReality {
            runtime,
            network,
            target_endpoint: self.target_endpoint.clone(),
            cpu,
            raw_observer,
            reality_observer,
        });
        Ok(Some(cpu_owner))
    }
}
