// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};

use weneed_config_adapter::{
    NativeMultiplexProtocol, NativeOutboundMultiplexPlan, VlessFlow, VlessUdpEncoding,
    VlessXudpMuxPlan,
};

use super::protocol_plan::NativeEndpointProto;
#[cfg(any(
    feature = "transport-mkcp",
    feature = "transport-xhttp",
    feature = "transport-quic",
    feature = "transport-grpc"
))]
use super::transport::Transport;
use super::types::{
    NativeShadowsocksOutboundState, PhysicalServer, RawEndpoint, RawProtocolRuntime,
};

fn xudp_pool_plan(settings: Option<&VlessXudpMuxPlan>) -> NativeOutboundMultiplexPlan {
    let active = settings.filter(|x| x.enabled);
    let streams = active.map_or(1, |x| x.max_sessions_per_connection);
    NativeOutboundMultiplexPlan {
        enabled: true,
        protocol: NativeMultiplexProtocol::MuxCool,
        max_connections: active.map_or(0, |x| x.max_connections),
        scale_up_streams: streams,
        max_streams_per_connection: streams,
        idle_timeout_secs: active.map_or(NativeOutboundMultiplexPlan::DEFAULT_IDLE_TIMEOUT_SECS, |x| {
            x.idle_timeout_secs
        }),
        padding: false,
        only_tcp: false,
        brutal: None,
    }
}

impl RawEndpoint {
    pub(super) fn initialize_multiplexing(
        &mut self,
        protocol: NativeEndpointProto<'_>,
        runtime_owned: bool,
    ) {
        let (multiplex, encoding, xudp) = match protocol {
            NativeEndpointProto::Vless(p) => (
                p.multiplex(),
                Some(p.udp_encoding()),
                (p.udp_relay() && p.udp_encoding() == VlessUdpEncoding::Xudp)
                    .then(|| xudp_pool_plan(p.xudp_mux())),
            ),
            NativeEndpointProto::Vmess(p) => (
                p.multiplex(),
                Some(p.udp_encoding()),
                (p.udp_relay() && p.udp_encoding() == VlessUdpEncoding::Xudp)
                    .then(|| xudp_pool_plan(p.xudp_mux())),
            ),
            NativeEndpointProto::Trojan(p) => (
                p.multiplex(),
                None,
                (p.flow() == VlessFlow::Vision && p.udp_relay())
                    .then(|| xudp_pool_plan(p.xudp_mux())),
            ),
            NativeEndpointProto::Shadowsocks(p) => (p.multiplex(), None, None),
        };
        let main = multiplex.filter(|plan| plan.enabled).copied();
        // An auxiliary pool has no standalone shutdown owner. A reverse
        // bridge only needs the carrier itself, even with XUDP configured.
        let needs_xudp = runtime_owned
            && (matches!(protocol, NativeEndpointProto::Trojan(_))
                || main.is_none_or(|plan| plan.only_tcp));
        // Both factories must capture a bare carrier. Construct the pools before
        // attaching either one so the two pools cannot retain one another.
        let main_pool =
            main.map(|plan| crate::hooks::create_outbound_mux_pool(plan, encoding, self.clone()));
        let xudp_pool = xudp.filter(|_| needs_xudp).map(|plan| {
            crate::hooks::create_outbound_mux_pool(plan, Some(VlessUdpEncoding::Xudp), self.clone())
        });
        self.mux_pool = main_pool;
        self.xudp_mux_pool = xudp_pool;
    }

    #[must_use]
    pub fn udp_mux_pool(&self) -> Option<Arc<dyn crate::hooks::OutboundMuxPoolHandle>> {
        if let Some(pool) = &self.mux_pool
            && !pool.only_tcp()
        {
            return Some(Arc::clone(pool));
        }
        self.xudp_mux_pool.clone()
    }

    #[cfg(feature = "transport-grpc")]
    pub fn grpc_pool_mut(&mut self) -> Option<&mut crate::grpc_client::GrpcClientPool> {
        if let Transport::Grpc(pool) = &mut self.transport {
            Some(pool)
        } else {
            None
        }
    }

    #[must_use]
    pub const fn is_trojan(&self) -> bool {
        matches!(self.protocol, RawProtocolRuntime::Trojan(_))
    }

    #[must_use]
    pub const fn is_vmess_outbound(&self) -> bool {
        matches!(self.protocol, RawProtocolRuntime::Vmess(_))
    }

    #[must_use]
    pub const fn is_shadowsocks(&self) -> bool {
        matches!(self.protocol, RawProtocolRuntime::Shadowsocks(_))
    }

    pub(super) const fn shadowsocks_native(&self) -> Option<&NativeShadowsocksOutboundState> {
        match &self.protocol {
            RawProtocolRuntime::Shadowsocks(ss) => Some(ss),
            RawProtocolRuntime::Vless(_)
            | RawProtocolRuntime::Trojan(_)
            | RawProtocolRuntime::Vmess(_) => None,
        }
    }

    #[must_use]
    pub(super) fn allows_tcp_relay(&self) -> bool {
        match &self.protocol {
            RawProtocolRuntime::Vless(vless) => vless.tcp_relay(),
            RawProtocolRuntime::Trojan(trojan) => trojan.tcp_relay,
            RawProtocolRuntime::Vmess(carrier) => carrier.tcp_relay,
            RawProtocolRuntime::Shadowsocks(ss) => ss.plan.tcp_relay(),
        }
    }

    pub(super) fn now_unix_secs(&self) -> Option<i64> {
        self.ntp_clock
            .as_ref()
            .map(|clock| clock.now_unix_ms().div_euclid(1000))
    }

    #[cfg(feature = "transport-mkcp")]
    pub fn set_mkcp_driver_owner(&mut self, owner: &crate::mkcp::client::ClientDrivers) {
        if let Transport::Mkcp { driver, .. } = &mut self.transport {
            *driver = Some(owner.handle());
        }
    }

    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    pub fn set_quic_registry(&mut self, registry: &Arc<crate::vless_quic::client::ClientRegistry>) {
        #[cfg(feature = "transport-quic")]
        if let Transport::Quic { registry: slot, .. } = &mut self.transport {
            *slot = Some(Arc::clone(registry));
        }
        #[cfg(feature = "transport-xhttp-h3")]
        if let Transport::Xhttp(plan) = &mut self.transport {
            plan.quic = Some(Arc::clone(registry));
        }
    }

    #[cfg(feature = "transport-xhttp")]
    pub fn set_xhttp_tcp_registry(
        &mut self,
        registry: &Arc<crate::xhttp_tcp_tasks::XhttpTcpTasks>,
    ) {
        if let Transport::Xhttp(plan) = &mut self.transport {
            plan.tcp = Some(Arc::clone(registry));
        }
    }

    #[must_use]
    pub fn startup_physical_address_slot(&self) -> Option<Arc<OnceLock<SocketAddr>>> {
        match &self.dial.server {
            PhysicalServer::Startup(server) => Some(Arc::clone(server)),
            PhysicalServer::Scoped(_) | PhysicalServer::Endpoint(_) | PhysicalServer::Unix(_) => {
                None
            }
        }
    }
}
