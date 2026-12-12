// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use weneed_config_adapter::{
    NativeMultiplexProtocol, NativeOutboundMultiplexPlan, NativeVmessOutboundPlan, VlessFlow,
    VlessUdpEncoding,
};
use weneed_reality_server_flight::CancellationToken;

use crate::PlatformNetworkPurpose;
use crate::vless::VlessOutboundRuntime;
#[cfg(any(feature = "transport-ws", feature = "transport-grpc"))]
use crate::vless_raw_io::RawIo;
use crate::vless_raw_io::{self, OwnedRawIo};
use crate::vless_raw_state::{
    LiveGuard, RawSessionFacts, VlessRawFailure, VlessRawFailureKind as Kind,
    VlessRawPhase as Phase,
};

use super::helpers::send_header;
use super::types::{
    NativeShadowsocksOutboundState, NativeTrojanOutboundState, PhysicalServer, RawEndpoint,
    RawProtocolRuntime,
};

impl RawEndpoint {
    pub fn init_trojan_mux_pool(
        &mut self,
        trojan: &weneed_config_adapter::NativeTrojanOutboundPlan,
    ) -> Option<Arc<crate::outbound_mux_pool::OutboundMuxPool>> {
        self.mux_pool = trojan
            .multiplex()
            .filter(|m| m.enabled)
            .copied()
            .map(|plan| self.init_mux_pool_parts(plan, None));
        self.xudp_mux_pool = if trojan.flow() == VlessFlow::Vision && trojan.udp_relay() {
            let xudp_plan = match trojan.xudp_mux() {
                Some(xm) if xm.enabled => NativeOutboundMultiplexPlan {
                    enabled: true,
                    protocol: NativeMultiplexProtocol::MuxCool,
                    max_connections: xm.max_connections,
                    scale_up_streams: xm.max_sessions_per_connection,
                    max_streams_per_connection: xm.max_sessions_per_connection,
                    padding: false,
                    only_tcp: false,
                    brutal: None,
                },
                _ => NativeOutboundMultiplexPlan {
                    enabled: true,
                    protocol: NativeMultiplexProtocol::MuxCool,
                    max_connections: 0,
                    scale_up_streams: 1,
                    max_streams_per_connection: 1,
                    padding: false,
                    only_tcp: false,
                    brutal: None,
                },
            };
            let mut carrier = self.clone();
            carrier.mux_pool = None;
            carrier.xudp_mux_pool = None;
            Some(crate::hooks::create_outbound_mux_pool(
                xudp_plan,
                Some(VlessUdpEncoding::Xudp),
                carrier,
            ))
        } else {
            None
        };
        self.mux_pool.clone()
    }

    pub fn init_shadowsocks_mux_pool(
        &mut self,
        ss: &weneed_config_adapter::NativeShadowsocksOutboundPlan,
    ) -> Option<Arc<crate::outbound_mux_pool::OutboundMuxPool>> {
        let Some(plan) = ss.multiplex().filter(|m| m.enabled).copied() else {
            self.mux_pool = None;
            return None;
        };
        Some(self.init_mux_pool_parts(plan, None))
    }

    pub fn init_mux_pool(
        &mut self,
        vless: &weneed_config_adapter::VlessOutboundPlan,
    ) -> Option<Arc<crate::outbound_mux_pool::OutboundMuxPool>> {
        self.mux_pool = vless
            .multiplex()
            .filter(|m| m.enabled)
            .copied()
            .map(|plan| self.init_mux_pool_parts(plan, Some(vless.udp_encoding())));
        self.xudp_mux_pool = if vless.udp_relay()
            && vless.udp_encoding() == VlessUdpEncoding::Xudp
            && !vless
                .multiplex()
                .is_some_and(|m| m.enabled && !m.only_tcp)
        {
            let xudp_plan = match vless.xudp_mux() {
                Some(xm) if xm.enabled => NativeOutboundMultiplexPlan {
                    enabled: true,
                    protocol: NativeMultiplexProtocol::MuxCool,
                    max_connections: xm.max_connections,
                    scale_up_streams: xm.max_sessions_per_connection,
                    max_streams_per_connection: xm.max_sessions_per_connection,
                    padding: false,
                    only_tcp: false,
                    brutal: None,
                },
                _ => NativeOutboundMultiplexPlan {
                    enabled: true,
                    protocol: NativeMultiplexProtocol::MuxCool,
                    max_connections: 0,
                    scale_up_streams: 1,
                    max_streams_per_connection: 1,
                    padding: false,
                    only_tcp: false,
                    brutal: None,
                },
            };
            let mut carrier = self.clone();
            carrier.mux_pool = None;
            carrier.xudp_mux_pool = None;
            Some(crate::hooks::create_outbound_mux_pool(
                xudp_plan,
                Some(VlessUdpEncoding::Xudp),
                carrier,
            ))
        } else {
            None
        };
        self.mux_pool.clone()
    }

    pub fn init_mux_pool_vmess(
        &mut self,
        vmess: &NativeVmessOutboundPlan,
    ) -> Option<Arc<crate::outbound_mux_pool::OutboundMuxPool>> {
        self.mux_pool = vmess
            .multiplex()
            .filter(|m| m.enabled)
            .copied()
            .map(|plan| self.init_mux_pool_parts(plan, Some(vmess.udp_encoding())));
        self.xudp_mux_pool = if vmess.udp_relay()
            && vmess.udp_encoding() == VlessUdpEncoding::Xudp
            && !vmess
                .multiplex()
                .is_some_and(|m| m.enabled && !m.only_tcp)
        {
            let xudp_plan = match vmess.xudp_mux() {
                Some(xm) if xm.enabled => NativeOutboundMultiplexPlan {
                    enabled: true,
                    protocol: NativeMultiplexProtocol::MuxCool,
                    max_connections: xm.max_connections,
                    scale_up_streams: xm.max_sessions_per_connection,
                    max_streams_per_connection: xm.max_sessions_per_connection,
                    padding: false,
                    only_tcp: false,
                    brutal: None,
                },
                _ => NativeOutboundMultiplexPlan {
                    enabled: true,
                    protocol: NativeMultiplexProtocol::MuxCool,
                    max_connections: 0,
                    scale_up_streams: 1,
                    max_streams_per_connection: 1,
                    padding: false,
                    only_tcp: false,
                    brutal: None,
                },
            };
            let mut carrier = self.clone();
            carrier.mux_pool = None;
            carrier.xudp_mux_pool = None;
            Some(crate::hooks::create_outbound_mux_pool(
                xudp_plan,
                Some(VlessUdpEncoding::Xudp),
                carrier,
            ))
        } else {
            None
        };
        self.mux_pool.clone()
    }

    pub(super) fn init_mux_pool_parts(
        &mut self,
        plan: NativeOutboundMultiplexPlan,
        udp_encoding: Option<VlessUdpEncoding>,
    ) -> Arc<crate::outbound_mux_pool::OutboundMuxPool> {
        let mut carrier = self.clone();
        carrier.mux_pool = None;
        carrier.xudp_mux_pool = None;
        let pool = crate::hooks::create_outbound_mux_pool(
            plan,
            udp_encoding,
            carrier,
        );
        self.mux_pool = Some(Arc::clone(&pool));
        pool
    }

    #[must_use]
    pub fn udp_mux_pool(&self) -> Option<Arc<crate::outbound_mux_pool::OutboundMuxPool>> {
        if let Some(pool) = &self.mux_pool
            && !pool.only_tcp()
        {
            return Some(Arc::clone(pool));
        }
        self.xudp_mux_pool.clone()
    }

    pub fn set_ntp_clock(&mut self, clock: Option<Arc<crate::ntp_sync::NtpClock>>) {
        self.ntp_clock = clock;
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

    pub(super) const fn trojan_native(&self) -> Option<&NativeTrojanOutboundState> {
        match &self.protocol {
            RawProtocolRuntime::Trojan(trojan) => Some(trojan),
            RawProtocolRuntime::Vless(_)
            | RawProtocolRuntime::Vmess(_)
            | RawProtocolRuntime::Shadowsocks(_) => None,
        }
    }

    pub(super) const fn shadowsocks_native(&self) -> Option<&NativeShadowsocksOutboundState> {
        match &self.protocol {
            RawProtocolRuntime::Shadowsocks(ss) => Some(ss),
            RawProtocolRuntime::Vless(_)
            | RawProtocolRuntime::Trojan(_)
            | RawProtocolRuntime::Vmess(_) => None,
        }
    }

    pub(super) const fn tcp_purpose(&self) -> PlatformNetworkPurpose {
        match &self.protocol {
            RawProtocolRuntime::Vless(_) => PlatformNetworkPurpose::VlessRawTcp,
            RawProtocolRuntime::Trojan(_) => PlatformNetworkPurpose::TrojanRawTcp,
            RawProtocolRuntime::Vmess(_) => PlatformNetworkPurpose::VmessRawTcp,
            RawProtocolRuntime::Shadowsocks(_) => PlatformNetworkPurpose::ShadowsocksRawTcp,
        }
    }

    pub(super) fn allows_tcp_relay(&self) -> bool {
        match &self.protocol {
            RawProtocolRuntime::Vless(vless) => vless.tcp_relay(),
            RawProtocolRuntime::Trojan(trojan) => trojan.tcp_relay,
            RawProtocolRuntime::Vmess(carrier) => carrier.tcp_relay,
            RawProtocolRuntime::Shadowsocks(ss) => ss.plan.tcp_relay(),
        }
    }

    #[must_use]
    pub const fn vless_disallows_tcp(&self) -> bool {
        matches!(&self.protocol, RawProtocolRuntime::Vless(vless) if !vless.tcp_relay())
    }

    pub(super) fn now_unix_secs(&self) -> Option<i64> {
        self.ntp_clock
            .as_ref()
            .map(|clock| clock.now_unix_ms().div_euclid(1000))
    }

    pub(super) fn vless_runtime(&self, facts: &RawSessionFacts) -> Result<&VlessOutboundRuntime, VlessRawFailure> {
        match &self.protocol {
            RawProtocolRuntime::Vless(vless) => Ok(vless),
            RawProtocolRuntime::Trojan(_)
            | RawProtocolRuntime::Vmess(_)
            | RawProtocolRuntime::Shadowsocks(_) => {
                Err(facts.fail(VlessRawFailure::new(Phase::RequestHeader, Kind::Internal)))
            }
        }
    }

    pub(super) async fn transmit_plain_header(
        &self,
        io: &mut OwnedRawIo,
        header: Vec<u8>,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &RawSessionFacts,
    ) -> Result<(), VlessRawFailure> {
        let request_buffer =
            LiveGuard::with_amount(&self.counters.request_buffers, header.capacity());
        let result = {
            let send = self.send_plain_request(io, &header, facts);
            tokio::pin!(send);
            tokio::select! {
                biased;
                () = cancel.cancelled() => Err(VlessRawFailure::new(Phase::RequestHeader, Kind::Cancelled)),
                () = tokio::time::sleep_until(deadline.into()) => Err(VlessRawFailure::new(Phase::RequestHeader, Kind::Deadline)),
                result = &mut send => result,
            }
        };
        drop(header);
        drop(request_buffer);
        result.map_err(|e| facts.fail(e))?;
        facts.update(|s| s.request_submitted_at = Some(Instant::now()));
        Ok(())
    }

    #[cfg(feature = "transport-mkcp")]
    pub fn set_mkcp_driver_owner(&mut self, owner: &crate::mkcp::client::ClientDrivers) {
        if self.mkcp.is_some() {
            self.mkcp_driver = Some(owner.handle());
        }
    }

    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    pub fn set_quic_registry(&mut self, registry: &Arc<crate::vless_quic::client::ClientRegistry>) {
        self.quic_registry = Some(Arc::clone(registry));
    }

    #[cfg(feature = "transport-xhttp")]
    pub fn set_xhttp_tcp_registry(&mut self, registry: &Arc<crate::xhttp_tcp_tasks::XhttpTcpTasks>) {
        self.xhttp_tcp_registry = Some(Arc::clone(registry));
    }

    #[must_use]
    pub fn startup_physical_address_slot(&self) -> Option<Arc<OnceLock<SocketAddr>>> {
        match &self.server {
            PhysicalServer::Startup(server) => Some(Arc::clone(server)),
            PhysicalServer::Scoped(_) | PhysicalServer::Endpoint(_) | PhysicalServer::Unix(_) => {
                None
            }
        }
    }


    #[cfg(feature = "transport-ws")]
    pub(super) async fn establish_raw_carrier(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<(
        OwnedRawIo,
        vless_raw_io::EstablishmentAdmission,
        Option<crate::ws_transport::WsMaintenance<crate::ws_transport::WsClientIo<RawIo>>>,
    ), VlessRawFailure> {
        self.establish_raw_carrier_inner(deadline, cancel, facts, expected_scope, false)
            .await
    }

    #[cfg(feature = "transport-ws")]
    pub(super) async fn establish_mux_raw_carrier(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<(
        OwnedRawIo,
        vless_raw_io::EstablishmentAdmission,
        Option<crate::ws_transport::WsMaintenance<crate::ws_transport::WsClientIo<RawIo>>>,
    ), VlessRawFailure> {
        self.establish_raw_carrier_inner(deadline, cancel, facts, expected_scope, true)
            .await
    }

    #[cfg(feature = "transport-ws")]
    pub(super) async fn establish_raw_carrier_inner(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
        capture_brutal: bool,
    ) -> Result<(
        OwnedRawIo,
        vless_raw_io::EstablishmentAdmission,
        Option<crate::ws_transport::WsMaintenance<crate::ws_transport::WsClientIo<RawIo>>>,
    ), VlessRawFailure> {
        #[cfg(feature = "transport-grpc")]
        let io = if let Some(pool) = &self.grpc {
            let deadlines = crate::GrpcDeadlineHandle::default();
            let published = facts.grpc_deadlines.set(deadlines.clone());
            debug_assert!(published.is_ok(), "one gRPC owner per raw session");
            let stream = crate::grpc_client::GrpcClientIo::new_scoped(
                pool.clone(),
                deadline,
                cancel.clone(),
                Arc::clone(facts),
                deadlines,
                expected_scope,
            );
            RawIo::Grpc(Box::new(stream))
        } else {
            self.connect_transport(deadline, cancel, facts, expected_scope)
                .await
                .map_err(|e| facts.fail(e))?
        };
        #[cfg(not(feature = "transport-grpc"))]
        let io = self
            .connect_transport(deadline, cancel, facts, expected_scope)
            .await
            .map_err(|e| facts.fail(e))?;
        #[cfg(feature = "transport-grpc")]
        let serialize_io = !matches!(&io, RawIo::Grpc(_));
        #[cfg(not(feature = "transport-grpc"))]
        let serialize_io = true;
        #[cfg(feature = "transport-quic")]
        let serialize_io = serialize_io && self.quic.is_none();
        #[cfg(feature = "transport-xhttp-h3")]
        let serialize_io = serialize_io && self.xhttp_h3.is_none();
        #[cfg(feature = "transport-xhttp")]
        let serialize_io = serialize_io
            && self.xhttp_h2_upload.is_none()
            && self.xhttp_h1_packet.is_none()
            && self
                .xhttp_download
                .as_ref()
                .is_none_or(|download| download.managed.is_none());
        let admission = vless_raw_io::EstablishmentAdmission::new(
            self.platform.network_authority().clone(),
            expected_scope,
            io.network_lease().cloned(),
            serialize_io,
        );
        let io_admission = admission.clone();
        let brutal_tcp = if capture_brutal {
            io.brutal_tcp_handle()
        } else {
            None
        };
        let (io, maintenance) = if let Some(options) = &self.ws {
            let ordinary_wss = io.wss_tls_capable();
            let mut lazy =
                crate::ws_transport::WsClientIo::new(io, options.clone(), deadline, cancel.clone())
                    .with_carrier_observer(RawIo::tls_closure_snapshot);
            if ordinary_wss {
                lazy = lazy.with_wss_protocol_close(RawIo::poll_wss_close_notify);
            }
            let (shared, maintenance) = crate::ws_transport::shared_with_maintenance(lazy);
            (RawIo::Ws(Box::new(shared)), Some(maintenance))
        } else {
            (io, None)
        };
        let mut owned = OwnedRawIo::new(io, Arc::clone(facts), &self.counters)
            .map_err(|error| facts.fail(VlessRawFailure::io(Phase::Connect, &error)))?
            .with_establishment_admission(io_admission);
        owned.capture_brutal_tcp(brutal_tcp);
        Ok((owned, admission, maintenance))
    }

    #[cfg(not(feature = "transport-ws"))]
    pub(super) async fn establish_raw_carrier(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<(OwnedRawIo, vless_raw_io::EstablishmentAdmission), VlessRawFailure> {
        self.establish_raw_carrier_inner(deadline, cancel, facts, expected_scope, false)
            .await
    }

    #[cfg(not(feature = "transport-ws"))]
    pub(super) async fn establish_mux_raw_carrier(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<(OwnedRawIo, vless_raw_io::EstablishmentAdmission), VlessRawFailure> {
        self.establish_raw_carrier_inner(deadline, cancel, facts, expected_scope, true)
            .await
    }

    #[cfg(not(feature = "transport-ws"))]
    pub(super) async fn establish_raw_carrier_inner(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
        capture_brutal: bool,
    ) -> Result<(OwnedRawIo, vless_raw_io::EstablishmentAdmission), VlessRawFailure> {
        #[cfg(feature = "transport-grpc")]
        let io = if let Some(pool) = &self.grpc {
            let deadlines = crate::GrpcDeadlineHandle::default();
            let published = facts.grpc_deadlines.set(deadlines.clone());
            debug_assert!(published.is_ok(), "one gRPC owner per raw session");
            let stream = crate::grpc_client::GrpcClientIo::new_scoped(
                pool.clone(),
                deadline,
                cancel.clone(),
                Arc::clone(facts),
                deadlines,
                expected_scope,
            );
            RawIo::Grpc(Box::new(stream))
        } else {
            self.connect_transport(deadline, cancel, facts, expected_scope)
                .await
                .map_err(|e| facts.fail(e))?
        };
        #[cfg(not(feature = "transport-grpc"))]
        let io = self
            .connect_transport(deadline, cancel, facts, expected_scope)
            .await
            .map_err(|e| facts.fail(e))?;
        #[cfg(feature = "transport-grpc")]
        let serialize_io = !matches!(&io, RawIo::Grpc(_));
        #[cfg(not(feature = "transport-grpc"))]
        let serialize_io = true;
        #[cfg(feature = "transport-quic")]
        let serialize_io = serialize_io && self.quic.is_none();
        #[cfg(feature = "transport-xhttp-h3")]
        let serialize_io = serialize_io && self.xhttp_h3.is_none();
        #[cfg(feature = "transport-xhttp")]
        let serialize_io = serialize_io
            && self.xhttp_h2_upload.is_none()
            && self.xhttp_h1_packet.is_none()
            && self
                .xhttp_download
                .as_ref()
                .is_none_or(|download| download.managed.is_none());
        let admission = vless_raw_io::EstablishmentAdmission::new(
            self.platform.network_authority().clone(),
            expected_scope,
            io.network_lease().cloned(),
            serialize_io,
        );
        let brutal_tcp = if capture_brutal {
            io.brutal_tcp_handle()
        } else {
            None
        };
        let mut owned = OwnedRawIo::new(io, Arc::clone(facts), &self.counters)
            .map_err(|error| facts.fail(VlessRawFailure::io(Phase::Connect, &error)))?
            .with_establishment_admission(admission.clone());
        owned.capture_brutal_tcp(brutal_tcp);
        Ok((owned, admission))
    }

    pub(super) async fn prepare_trojan_io_and_header(
        &self,
        io: &mut OwnedRawIo,
        ss: Option<&weneed_config_adapter::TrojanShadowsocksPlan>,
        header: &[u8],
        defer_plain_header: bool,
        facts: &Arc<RawSessionFacts>,
        (deadline, cancel): (Instant, &CancellationToken),
    ) -> Result<Vec<u8>, VlessRawFailure> {
        if let Some(ss) = ss {
            #[cfg(feature = "transport-httpupgrade")]
            if self.http_upgrade.is_some() {
                let upgrade = self.upgrade_http(io, &[], facts);
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => return Err(facts.fail(VlessRawFailure::new(Phase::RequestHeader, Kind::Cancelled))),
                    () = tokio::time::sleep_until(deadline.into()) => return Err(facts.fail(VlessRawFailure::new(Phase::RequestHeader, Kind::Deadline))),
                    result = upgrade => { result.map_err(|e| facts.fail(e))?; }
                }
            }
            io.wrap_shadowsocks(ss)
                .map_err(|error| facts.fail(VlessRawFailure::io(Phase::RequestHeader, &error)))?;
            if defer_plain_header {
                return Ok(header.to_vec());
            }
            let send = send_header(io, header, facts, &self.counters);
            tokio::pin!(send);
            let result = tokio::select! {
                biased;
                () = cancel.cancelled() => Err(VlessRawFailure::new(Phase::RequestHeader, Kind::Cancelled)),
                () = tokio::time::sleep_until(deadline.into()) => Err(VlessRawFailure::new(Phase::RequestHeader, Kind::Deadline)),
                result = &mut send => result,
            };
            result.map_err(|e| facts.fail(e))?;
            facts.update(|s| s.request_submitted_at = Some(Instant::now()));
            return Ok(Vec::new());
        }
        #[cfg(feature = "transport-httpupgrade")]
        let has_http_upgrade = self.http_upgrade.is_some();
        #[cfg(not(feature = "transport-httpupgrade"))]
        let has_http_upgrade = false;
        if has_http_upgrade {
            let send = self.send_plain_request(io, header, facts);
            tokio::pin!(send);
            let result = tokio::select! {
                biased;
                () = cancel.cancelled() => Err(VlessRawFailure::new(Phase::RequestHeader, Kind::Cancelled)),
                () = tokio::time::sleep_until(deadline.into()) => Err(VlessRawFailure::new(Phase::RequestHeader, Kind::Deadline)),
                result = &mut send => result,
            };
            result.map_err(|e| facts.fail(e))?;
            facts.update(|s| s.request_submitted_at = Some(Instant::now()));
            return Ok(Vec::new());
        }
        if defer_plain_header {
            Ok(header.to_vec())
        } else {
            let send = send_header(io, header, facts, &self.counters);
            tokio::pin!(send);
            let result = tokio::select! {
                biased;
                () = cancel.cancelled() => Err(VlessRawFailure::new(Phase::RequestHeader, Kind::Cancelled)),
                () = tokio::time::sleep_until(deadline.into()) => Err(VlessRawFailure::new(Phase::RequestHeader, Kind::Deadline)),
                result = &mut send => result,
            };
            result.map_err(|e| facts.fail(e))?;
            facts.update(|s| s.request_submitted_at = Some(Instant::now()));
            Ok(Vec::new())
        }
    }

}
