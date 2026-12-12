// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[cfg(feature = "experimental-vless-raw-async")]
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
#[cfg(feature = "experimental-vless-raw-async")]
use std::sync::Mutex;
#[cfg(feature = "experimental-vless-raw-async")]
use std::time::{Duration, Instant};

#[cfg(feature = "experimental-vless-raw-async")]
use tokio::io::AsyncWriteExt;
use weneed_protocols::udp_hooks::{
    ProtocolFullConeReader, ProtocolFullConeWriter, ProtocolMultiTargetUdpReader,
    ProtocolMultiTargetUdpWriter, ProtocolUdpConnection, ProtocolUdpReader, ProtocolUdpWriter,
    TunUdpConnection, TunUdpError, TunUdpFullConeOpen, TunUdpFullConePacket, TunUdpFullConeReader,
    TunUdpFullConeWriter, TunUdpReader, TunUdpWriter,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, DomainName, EgressFilter, Host, Network};
use weneed_vless_session::{OutboundRequestSent, OutboundSession};
use weneed_vmess_wire::{BodyEncoder, ClientResponse};
#[cfg(feature = "experimental-vless-raw-async")]
use weneed_vmess_wire::{decode_packet_addr, encode_packet_addr};

#[cfg(feature = "experimental-vless-raw-async")]
use super::io_codecs::VlessNativeUdpReader;
use super::io_codecs::{
    GatedRawIo, RawReader, RuntimeUdpReader, RuntimeUdpWriter, VmessReader, VmessWriter,
};
use crate::PathLease;
use crate::TcpDispatchError;
use crate::native_socks_transport::NativeFuture;
use crate::platform_network::LeasedUdpSocket;
#[cfg(feature = "experimental-vless-raw-async")]
use crate::server_resolution::ServerResolutionBackend;

#[cfg(all(feature = "experimental-vless-raw-async", feature = "transport-ws"))]
pub(crate) struct WsMaintAbortGuard(pub(super) tokio::task::JoinHandle<()>);
#[cfg(all(feature = "experimental-vless-raw-async", feature = "transport-ws"))]
impl Drop for WsMaintAbortGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
#[derive(Default)]
pub(crate) struct PacketAddrDomainNatTable {
    forward: HashMap<(Box<str>, u16), SocketAddr>,
    reverse: HashMap<SocketAddr, Option<Destination>>,
}

#[cfg(feature = "experimental-vless-raw-async")]
impl PacketAddrDomainNatTable {
    pub(crate) fn record_domain(&mut self, domain: &DomainName, port: u16, resolved: SocketAddr) {
        let resolved = SocketAddr::new(resolved.ip().to_canonical(), resolved.port());
        let lower: Box<str> = domain
            .as_str()
            .trim_end_matches('.')
            .to_ascii_lowercase()
            .into_boxed_str();
        let dest = Destination::new(Network::Udp, Host::Domain(domain.clone()), port);
        self.forward.insert((lower, port), resolved);
        match self.reverse.get(&resolved) {
            None => {
                self.reverse.insert(resolved, Some(dest));
            }
            Some(Some(existing)) if existing == &dest => {}
            Some(_) => {
                self.reverse.insert(resolved, None);
            }
        }
    }

    pub(crate) fn record_ip(&mut self, addr: SocketAddr) {
        let addr = SocketAddr::new(addr.ip().to_canonical(), addr.port());
        if self.reverse.get(&addr).is_some_and(Option::is_some) {
            self.reverse.insert(addr, None);
        }
    }

    pub(crate) fn lookup_forward(&self, domain: &DomainName, port: u16) -> Option<SocketAddr> {
        let lower = domain
            .as_str()
            .trim_end_matches('.')
            .to_ascii_lowercase()
            .into_boxed_str();
        self.forward.get(&(lower, port)).copied()
    }

    pub(crate) fn resolve_reply(&self, src: SocketAddr) -> Destination {
        let canon = SocketAddr::new(src.ip().to_canonical(), src.port());
        if let Some(Some(dest)) = self.reverse.get(&canon) {
            return dest.clone();
        }
        Destination::new(Network::Udp, Host::Ip(canon.ip()), canon.port())
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
#[derive(Clone)]
pub(crate) struct PacketAddrResolver {
    backend: Option<ServerResolutionBackend>,
    scope: Option<crate::ResolverScope>,
    cancel: CancellationToken,
    nat: Arc<Mutex<PacketAddrDomainNatTable>>,
}

#[cfg(feature = "experimental-vless-raw-async")]
impl PacketAddrResolver {
    pub(crate) fn new(
        backend: Option<ServerResolutionBackend>,
        scope: Option<crate::ResolverScope>,
        cancel: CancellationToken,
        initial_logical: &Destination,
        initial_addr: SocketAddr,
    ) -> Self {
        let mut table = PacketAddrDomainNatTable::default();
        match initial_logical.host() {
            Host::Domain(domain) => {
                table.record_domain(domain, initial_logical.port(), initial_addr);
            }
            Host::Ip(_) => {
                table.record_ip(initial_addr);
            }
        }
        Self {
            backend,
            scope,
            cancel,
            nat: Arc::new(Mutex::new(table)),
        }
    }

    pub(crate) fn nat(&self) -> Arc<Mutex<PacketAddrDomainNatTable>> {
        Arc::clone(&self.nat)
    }

    pub(crate) async fn resolve_target(&self, target: &Destination) -> Result<SocketAddr, TunUdpError> {
        match target.host() {
            Host::Ip(ip) => {
                let addr = SocketAddr::new(ip.to_canonical(), target.port());
                self.nat
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .record_ip(addr);
                Ok(addr)
            }
            Host::Domain(domain) => {
                if let Some(cached) = self
                    .nat
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .lookup_forward(domain, target.port())
                {
                    return Ok(cached);
                }
                let Some(backend) = self.backend.clone() else {
                    return Err(TunUdpError::Dispatch(TcpDispatchError::DnsFailure));
                };
                let domain_owned = domain.clone();
                let scope = self.scope;
                let cancel = self.cancel.clone();
                let fake_ip = backend.fake_ip_registry();
                let deadline = Instant::now() + Duration::from_secs(10);
                let ips = tokio::task::spawn_blocking(move || {
                    backend.lookup_with_context_scoped(
                        &domain_owned,
                        weneed_routing_core::ResolveQuery::BOTH,
                        deadline,
                        &cancel,
                        scope,
                    )
                })
                .await
                .map_err(|_| TunUdpError::Dispatch(TcpDispatchError::DnsFailure))?
                .map_err(|err| match err {
                    weneed_routing_core::ResolveError::Cancelled => {
                        TunUdpError::Dispatch(TcpDispatchError::Cancelled)
                    }
                    weneed_routing_core::ResolveError::EmptyResponse => {
                        TunUdpError::Dispatch(TcpDispatchError::DnsNoAddress)
                    }
                    weneed_routing_core::ResolveError::UnexpectedFamily { .. } => {
                        TunUdpError::Dispatch(TcpDispatchError::DnsContract)
                    }
                    weneed_routing_core::ResolveError::Failed(_) => {
                        TunUdpError::Dispatch(TcpDispatchError::DnsFailure)
                    }
                })?;
                let first_ip = ips
                    .into_iter()
                    .map(|ip| ip.to_canonical())
                    .find(|ip| !fake_ip.as_ref().is_some_and(|reg| reg.contains_fake_ip(*ip)))
                    .ok_or(TunUdpError::Dispatch(TcpDispatchError::DnsNoAddress))?;
                let resolved = SocketAddr::new(first_ip, target.port());
                self.nat
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .record_domain(domain, target.port(), resolved);
                Ok(resolved)
            }
        }
    }
}

pub(crate) enum RuntimeUdpConnection {
    #[cfg(test)]
    Direct(Arc<LeasedUdpSocket>),
    DirectGuarded {
        socket: Arc<LeasedUdpSocket>,
        peer: SocketAddr,
        egress_filter: Option<Arc<EgressFilter>>,
        active_tun_subnets: crate::tcp_outbound::raw::ActiveTunSubnets,
        netns: Option<Box<str>>,
    },
    Raw {
        io: Box<GatedRawIo>,
        response: OutboundSession<OutboundRequestSent>,
    },
    Trojan {
        io: Box<GatedRawIo>,
        authentication: crate::trojan_protocol::PasswordHash,
        association: crate::trojan_protocol::Destination,
    },
    #[cfg(feature = "experimental-vless-raw-async")]
    NativeTrojan {
        io: Box<crate::vless_raw_io::OwnedRawIo>,
        authentication: crate::trojan_protocol::PasswordHash,
        association: crate::trojan_protocol::Destination,
        #[cfg(feature = "transport-ws")]
        ws_maintenance: Option<
            crate::ws_transport::WsMaintenance<
                crate::ws_transport::WsClientIo<crate::vless_raw_io::RawIo>,
            >,
        >,
        outbound_tag: Arc<str>,
        log_runtime: Arc<crate::LogRuntime>,
    },
    #[cfg(feature = "experimental-vless-raw-async")]
    Shadowsocks {
        reader: crate::shadowsocks_outbound::ShadowsocksUdpReader,
        writer: crate::shadowsocks_outbound::ShadowsocksUdpWriter,
        lease: Option<PathLease>,
        #[cfg(feature = "transport-mkcp")]
        mkcp_peer_close: Option<CancellationToken>,
    },
    Vmess {
        io: Box<GatedRawIo>,
        encoder: BodyEncoder,
        response: ClientResponse,
    },
    #[cfg(feature = "experimental-vless-raw-async")]
    NativeVmess {
        io: Box<crate::vless_raw_io::OwnedRawIo>,
        encoder: BodyEncoder,
        response: ClientResponse,
        packet_addr_target: Option<SocketAddr>,
        packet_addr_multi: Option<PacketAddrResolver>,
        #[cfg(feature = "transport-ws")]
        maintenance: Option<Arc<WsMaintAbortGuard>>,
    },
    #[cfg(feature = "experimental-vless-raw-async")]
    NativeVless {
        ready: Box<crate::socks_raw_async_session::VlessRawUploadReady>,
        lease: Option<PathLease>,
        packet_addr_target: Option<SocketAddr>,
        packet_addr_multi: Option<PacketAddrResolver>,
        #[cfg(feature = "transport-mkcp")]
        mkcp_peer_close: Option<CancellationToken>,
    },
    #[cfg(feature = "experimental-vless-raw-async")]
    SocksUdp {
        lease: PathLease,
        inner: crate::proxy_outbound::SocksUdpConnectionKind,
    },
    #[cfg(feature = "experimental-vless-raw-async")]
    Mux {
        reader: crate::outbound_mux_pool::MuxUdpReader,
        writer: crate::outbound_mux_pool::MuxUdpWriter,
    },
}

#[cfg(feature = "experimental-vless-raw-async")]
fn build_native_trojan_writer(
    write: tokio::io::WriteHalf<crate::vless_raw_io::OwnedRawIo>,
    authentication: crate::trojan_protocol::PasswordHash,
    association: crate::trojan_protocol::Destination,
    outbound_tag: Arc<str>,
    log_runtime: Arc<crate::LogRuntime>,
) -> crate::trojan_udp::TrojanUdpWriter<tokio::io::WriteHalf<crate::vless_raw_io::OwnedRawIo>> {
    crate::trojan_udp::TrojanUdpWriter::new_native(write, authentication, association, false)
        .with_oversize_warning(Arc::new(move |len| {
            log_runtime.emit_runtime(
                weneed_config_adapter::NativeLogLevel::Warn,
                "outbound.trojan",
                &format!(
                    "trojan outbound '{outbound_tag}' sending single extended UDP datagram ({len} bytes > 8192 bytes)"
                ),
            );
        }))
}

#[cfg(all(feature = "experimental-vless-raw-async", feature = "transport-ws"))]
type NativeVlessUdpSplit = (
    VlessNativeUdpReader<tokio::io::ReadHalf<crate::outbound_mux_pool::RawMuxCarrierIo>>,
    tokio::io::WriteHalf<crate::outbound_mux_pool::RawMuxCarrierIo>,
    Option<Arc<WsMaintAbortGuard>>,
);

#[cfg(all(
    feature = "experimental-vless-raw-async",
    not(feature = "transport-ws")
))]
type NativeVlessUdpSplit = (
    VlessNativeUdpReader<tokio::io::ReadHalf<crate::outbound_mux_pool::RawMuxCarrierIo>>,
    tokio::io::WriteHalf<crate::outbound_mux_pool::RawMuxCarrierIo>,
);

#[cfg(feature = "experimental-vless-raw-async")]
fn split_native_vless_carrier(
    #[cfg_attr(
        not(feature = "transport-ws"),
        allow(unused_mut, reason = "maintenance task is only taken when transport-ws is enabled")
    )]
    mut ready: Box<crate::socks_raw_async_session::VlessRawUploadReady>,
    #[cfg(feature = "transport-mkcp")] mkcp: bool,
) -> NativeVlessUdpSplit {
    #[cfg(feature = "transport-ws")]
    let maintenance = ready
        .maintenance
        .take()
        .map(|m| Arc::new(WsMaintAbortGuard(tokio::spawn(m))));
    let carrier = crate::outbound_mux_pool::RawMuxCarrierIo::new(ready.reader, ready.writer);
    let (read, write) = tokio::io::split(carrier);
    let reader = VlessNativeUdpReader::new(
        read,
        #[cfg(feature = "transport-mkcp")]
        mkcp,
    );
    (
        reader,
        write,
        #[cfg(feature = "transport-ws")]
        maintenance,
    )
}

impl RuntimeUdpConnection {
    pub(crate) fn lease(&self) -> Option<PathLease> {
        match self {
            #[cfg(test)]
            Self::Direct(socket) => Some(socket.lease().clone()),
            Self::DirectGuarded { socket, .. } => Some(socket.lease().clone()),
            Self::Raw { io, .. } | Self::Trojan { io, .. } | Self::Vmess { io, .. } => {
                Some(io.lease.clone())
            }
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::NativeTrojan { io, .. } | Self::NativeVmess { io, .. } => {
                io.network_lease().cloned()
            }
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::Shadowsocks { lease, .. } | Self::NativeVless { lease, .. } => lease.clone(),
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::SocksUdp { lease, .. } => Some(lease.clone()),
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::Mux { .. } => None,
        }
    }
    #[cfg(feature = "transport-mkcp")]
    pub(crate) fn mkcp_peer_close(&self) -> Option<CancellationToken> {
        match self {
            Self::Raw { io, .. } => io.inner.mkcp_peer_close(),
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::NativeTrojan { io, .. } | Self::NativeVmess { io, .. } => io.mkcp_peer_close(),
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::NativeVless {
                mkcp_peer_close, ..
            }
            | Self::Shadowsocks {
                mkcp_peer_close, ..
            } => mkcp_peer_close.clone(),
            _ => None,
        }
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    fn try_into_native_vless_multi_target(
        ready: Box<crate::socks_raw_async_session::VlessRawUploadReady>,
        resolver: PacketAddrResolver,
        #[cfg(feature = "transport-mkcp")] mkcp: bool,
    ) -> (MultiTargetProxyReader, MultiTargetProxyWriter) {
        #[cfg(feature = "transport-ws")]
        let (reader, write, maintenance) = split_native_vless_carrier(
            ready,
            #[cfg(feature = "transport-mkcp")]
            mkcp,
        );
        #[cfg(not(feature = "transport-ws"))]
        let (reader, write) = split_native_vless_carrier(
            ready,
            #[cfg(feature = "transport-mkcp")]
            mkcp,
        );
        let nat = resolver.nat();
        (
            MultiTargetProxyReader::NativeVlessPacketAddr {
                reader: Box::new(reader),
                nat,
                #[cfg(feature = "transport-ws")]
                _maintenance: maintenance.clone(),
            },
            MultiTargetProxyWriter::NativeVlessPacketAddr {
                io: write,
                resolver,
                #[cfg(feature = "transport-ws")]
                _maintenance: maintenance,
            },
        )
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    #[allow(
        clippy::boxed_local,
        reason = "kept boxed for 64-bit stack usage; 32-bit targets fall below Clippy's threshold"
    )]
    fn try_into_native_vmess_multi_target(
        io: Box<crate::vless_raw_io::OwnedRawIo>,
        encoder: BodyEncoder,
        response: ClientResponse,
        resolver: PacketAddrResolver,
        #[cfg(feature = "transport-ws")] maintenance: Option<Arc<WsMaintAbortGuard>>,
    ) -> (MultiTargetProxyReader, MultiTargetProxyWriter) {
        let (read, write) = tokio::io::split(*io);
        let nat = resolver.nat();
        (
            MultiTargetProxyReader::NativeVmessPacketAddr {
                reader: Box::new(VmessReader::new(read, response)),
                nat,
                #[cfg(feature = "transport-ws")]
                _maintenance: maintenance.clone(),
            },
            MultiTargetProxyWriter::NativeVmessPacketAddr {
                writer: Box::new(VmessWriter::new(write, encoder)),
                resolver,
                #[cfg(feature = "transport-ws")]
                _maintenance: maintenance,
            },
        )
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    #[allow(
        clippy::boxed_local,
        reason = "kept boxed for 64-bit stack usage; 32-bit targets fall below Clippy's threshold"
    )]
    fn try_into_native_trojan_multi_target(
        io: Box<crate::vless_raw_io::OwnedRawIo>,
        authentication: crate::trojan_protocol::PasswordHash,
        association: crate::trojan_protocol::Destination,
        #[cfg(feature = "transport-ws")] ws_maintenance: Option<
            crate::ws_transport::WsMaintenance<
                crate::ws_transport::WsClientIo<crate::vless_raw_io::RawIo>,
            >,
        >,
        outbound_tag: Arc<str>,
        log_runtime: Arc<crate::LogRuntime>,
    ) -> (MultiTargetProxyReader, MultiTargetProxyWriter) {
        let (read, write) = tokio::io::split(*io);
        let reader = crate::trojan_udp::TrojanUdpReader::new_native(read);
        let writer = build_native_trojan_writer(
            write,
            authentication,
            association,
            outbound_tag,
            log_runtime,
        );
        (
            MultiTargetProxyReader::NativeTrojan(Box::new(reader)),
            MultiTargetProxyWriter::NativeTrojan {
                writer: Box::new(writer),
                #[cfg(feature = "transport-ws")]
                ws_maintenance,
            },
        )
    }

    pub(crate) fn try_into_multi_target(
        self,
    ) -> Result<(MultiTargetProxyReader, MultiTargetProxyWriter), Box<Self>> {
        match self {
            Self::Trojan {
                io,
                authentication,
                association,
            } => {
                let (reader, writer) =
                    crate::trojan_udp::split_udp_association(*io, authentication, association);
                Ok((
                    MultiTargetProxyReader::Trojan(Box::new(reader)),
                    MultiTargetProxyWriter::Trojan(Box::new(writer)),
                ))
            }
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::NativeTrojan {
                io,
                authentication,
                association,
                #[cfg(feature = "transport-ws")]
                ws_maintenance,
                outbound_tag,
                log_runtime,
            } => Ok(Self::try_into_native_trojan_multi_target(
                io,
                authentication,
                association,
                #[cfg(feature = "transport-ws")]
                ws_maintenance,
                outbound_tag,
                log_runtime,
            )),
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::Shadowsocks { reader, writer, .. } if reader.supports_multi_target() => Ok((
                MultiTargetProxyReader::Shadowsocks(Box::new(reader)),
                MultiTargetProxyWriter::Shadowsocks(Box::new(writer)),
            )),
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::SocksUdp { inner, .. } if inner.supports_multi_target() => {
                let (reader, writer) = inner.split_raw();
                Ok((
                    MultiTargetProxyReader::SocksUdp(Box::new(reader)),
                    MultiTargetProxyWriter::SocksUdp(Box::new(writer)),
                ))
            }
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::Mux { reader, writer } if reader.supports_multi_target() => Ok((
                MultiTargetProxyReader::Mux(Box::new(reader)),
                MultiTargetProxyWriter::Mux(Box::new(writer)),
            )),
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::NativeVless {
                ready,
                packet_addr_multi: Some(resolver),
                #[cfg(feature = "transport-mkcp")]
                mkcp_peer_close,
                ..
            } => Ok(Self::try_into_native_vless_multi_target(
                ready,
                resolver,
                #[cfg(feature = "transport-mkcp")]
                mkcp_peer_close.is_some(),
            )),
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::NativeVmess {
                io,
                encoder,
                response,
                packet_addr_multi: Some(resolver),
                #[cfg(feature = "transport-ws")]
                maintenance,
                ..
            } => Ok(Self::try_into_native_vmess_multi_target(
                io,
                encoder,
                response,
                resolver,
                #[cfg(feature = "transport-ws")]
                maintenance,
            )),
            other => Err(Box::new(other)),
        }
    }

    #[allow(
        clippy::boxed_local,
        reason = "kept boxed for 64-bit stack usage; 32-bit targets fall below Clippy's threshold"
    )]
    fn split_raw_vless(
        io: Box<GatedRawIo>,
        response: OutboundSession<OutboundRequestSent>,
    ) -> (RuntimeUdpReader, RuntimeUdpWriter) {
        #[cfg(feature = "transport-mkcp")]
        let mkcp = io.inner.mkcp_peer_close().is_some();
        let (read, write) = tokio::io::split(*io);
        (
            RuntimeUdpReader::Raw(Box::new(RawReader {
                io: read,
                response: Some(response),
                prefix: Vec::new(),
                frame: Vec::new(),
                offset: 0,
                length: None,
                #[cfg(feature = "transport-mkcp")]
                mkcp,
            })),
            RuntimeUdpWriter::Raw(write),
        )
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    fn split_native_vless(
        ready: Box<crate::socks_raw_async_session::VlessRawUploadReady>,
        packet_addr_target: Option<SocketAddr>,
        #[cfg(feature = "transport-mkcp")] mkcp: bool,
    ) -> (RuntimeUdpReader, RuntimeUdpWriter) {
        #[cfg(feature = "transport-ws")]
        let (reader, write, maintenance) = split_native_vless_carrier(
            ready,
            #[cfg(feature = "transport-mkcp")]
            mkcp,
        );
        #[cfg(not(feature = "transport-ws"))]
        let (reader, write) = split_native_vless_carrier(
            ready,
            #[cfg(feature = "transport-mkcp")]
            mkcp,
        );
        (
            RuntimeUdpReader::NativeVless {
                reader: Box::new(reader),
                packet_addr: packet_addr_target.is_some(),
                #[cfg(feature = "transport-ws")]
                _maintenance: maintenance.clone(),
            },
            RuntimeUdpWriter::NativeVless {
                io: write,
                packet_addr_target,
                #[cfg(feature = "transport-ws")]
                _maintenance: maintenance,
            },
        )
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    #[allow(
        clippy::boxed_local,
        reason = "kept boxed for 64-bit stack usage; 32-bit targets fall below Clippy's threshold"
    )]
    fn split_native_vmess(
        io: Box<crate::vless_raw_io::OwnedRawIo>,
        encoder: BodyEncoder,
        response: ClientResponse,
        packet_addr_target: Option<SocketAddr>,
        #[cfg(feature = "transport-ws")] maintenance: Option<Arc<WsMaintAbortGuard>>,
    ) -> (RuntimeUdpReader, RuntimeUdpWriter) {
        let (read, write) = tokio::io::split(*io);
        (
            RuntimeUdpReader::NativeVmess {
                reader: Box::new(VmessReader::new(read, response)),
                packet_addr: packet_addr_target.is_some(),
                #[cfg(feature = "transport-ws")]
                _maintenance: maintenance.clone(),
            },
            RuntimeUdpWriter::NativeVmess {
                writer: Box::new(VmessWriter::new(write, encoder)),
                packet_addr_target,
                #[cfg(feature = "transport-ws")]
                _maintenance: maintenance,
            },
        )
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    #[allow(
        clippy::boxed_local,
        reason = "kept boxed for 64-bit stack usage; 32-bit targets fall below Clippy's threshold"
    )]
    fn split_native_trojan(
        io: Box<crate::vless_raw_io::OwnedRawIo>,
        authentication: crate::trojan_protocol::PasswordHash,
        association: crate::trojan_protocol::Destination,
        #[cfg(feature = "transport-ws")] ws_maintenance: Option<
            crate::ws_transport::WsMaintenance<
                crate::ws_transport::WsClientIo<crate::vless_raw_io::RawIo>,
            >,
        >,
        outbound_tag: Arc<str>,
        log_runtime: Arc<crate::LogRuntime>,
    ) -> (RuntimeUdpReader, RuntimeUdpWriter) {
        let owner = crate::trojan_udp::FixedTargetReplyOwner::new(association.clone());
        let (read, write) = tokio::io::split(*io);
        let reader = crate::trojan_udp::TrojanUdpReader::new_native(read);
        let writer = build_native_trojan_writer(
            write,
            authentication,
            association,
            outbound_tag,
            log_runtime,
        );
        (
            RuntimeUdpReader::NativeTrojan {
                reader: Box::new(reader),
                owner,
            },
            RuntimeUdpWriter::NativeTrojan {
                writer: Box::new(writer),
                #[cfg(feature = "transport-ws")]
                ws_maintenance,
            },
        )
    }

    #[allow(
        clippy::boxed_local,
        reason = "kept boxed for 64-bit stack usage; 32-bit targets fall below Clippy's threshold"
    )]
    fn split_trojan(
        io: Box<GatedRawIo>,
        authentication: crate::trojan_protocol::PasswordHash,
        association: crate::trojan_protocol::Destination,
    ) -> (RuntimeUdpReader, RuntimeUdpWriter) {
        let owner = crate::trojan_udp::FixedTargetReplyOwner::new(association.clone());
        let (reader, writer) =
            crate::trojan_udp::split_udp_association(*io, authentication, association);
        (
            RuntimeUdpReader::Trojan {
                reader: Box::new(reader),
                owner,
            },
            RuntimeUdpWriter::Trojan(Box::new(writer)),
        )
    }

    #[allow(
        clippy::boxed_local,
        reason = "kept boxed for 64-bit stack usage; 32-bit targets fall below Clippy's threshold"
    )]
    fn split_vmess(
        io: Box<GatedRawIo>,
        encoder: BodyEncoder,
        response: ClientResponse,
    ) -> (RuntimeUdpReader, RuntimeUdpWriter) {
        let (read, write) = tokio::io::split(*io);
        (
            RuntimeUdpReader::Vmess(Box::new(VmessReader::new(read, response))),
            RuntimeUdpWriter::Vmess(Box::new(VmessWriter::new(write, encoder))),
        )
    }

    pub(crate) fn split(self) -> (TunUdpReader, TunUdpWriter) {
        let (r, w) = match self {
            #[cfg(test)]
            Self::Direct(socket) => (
                RuntimeUdpReader::Direct(Arc::clone(&socket)),
                RuntimeUdpWriter::Direct(socket),
            ),
            Self::DirectGuarded {
                socket,
                peer,
                egress_filter,
                active_tun_subnets,
                netns,
            } => (
                RuntimeUdpReader::DirectGuarded {
                    socket: Arc::clone(&socket),
                    peer,
                    egress_filter,
                    active_tun_subnets,
                    netns,
                },
                RuntimeUdpWriter::Direct(socket),
            ),
            Self::Raw { io, response } => Self::split_raw_vless(io, response),
            Self::Trojan {
                io,
                authentication,
                association,
            } => Self::split_trojan(io, authentication, association),
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::NativeTrojan {
                io,
                authentication,
                association,
                #[cfg(feature = "transport-ws")]
                ws_maintenance,
                outbound_tag,
                log_runtime,
            } => Self::split_native_trojan(
                io,
                authentication,
                association,
                #[cfg(feature = "transport-ws")]
                ws_maintenance,
                outbound_tag,
                log_runtime,
            ),
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::Shadowsocks { reader, writer, .. } => (
                RuntimeUdpReader::Shadowsocks(Box::new(reader)),
                RuntimeUdpWriter::Shadowsocks(Box::new(writer)),
            ),
            Self::Vmess {
                io,
                encoder,
                response,
            } => Self::split_vmess(io, encoder, response),
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::NativeVmess {
                io,
                encoder,
                response,
                packet_addr_target,
                packet_addr_multi: _,
                #[cfg(feature = "transport-ws")]
                maintenance,
            } => Self::split_native_vmess(
                io,
                encoder,
                response,
                packet_addr_target,
                #[cfg(feature = "transport-ws")]
                maintenance,
            ),
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::NativeVless {
                ready,
                packet_addr_target,
                #[cfg(feature = "transport-mkcp")]
                mkcp_peer_close,
                ..
            } => Self::split_native_vless(
                ready,
                packet_addr_target,
                #[cfg(feature = "transport-mkcp")]
                mkcp_peer_close.is_some(),
            ),
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::SocksUdp { inner, .. } => return inner.split(),
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::Mux { reader, writer } => (
                RuntimeUdpReader::Mux(Box::new(reader)),
                RuntimeUdpWriter::Mux(Box::new(writer)),
            ),
        };
        (TunUdpReader::new(Box::new(r)), TunUdpWriter::new(Box::new(w)))
    }
}

impl ProtocolUdpConnection for RuntimeUdpConnection {
    fn lease(&self) -> Option<PathLease> {
        Self::lease(self)
    }

    #[cfg(feature = "transport-mkcp")]
    fn mkcp_peer_close(&self) -> Option<CancellationToken> {
        Self::mkcp_peer_close(self)
    }

    fn split_boxed(self: Box<Self>) -> (TunUdpReader, TunUdpWriter) {
        (*self).split()
    }

    fn try_into_multi_target(
        self: Box<Self>,
    ) -> Result<
        (
            Box<dyn ProtocolMultiTargetUdpReader>,
            Box<dyn ProtocolMultiTargetUdpWriter>,
        ),
        Box<dyn ProtocolUdpConnection>,
    > {
        match (*self).try_into_multi_target() {
            Ok((reader, writer)) => Ok((Box::new(reader), Box::new(writer))),
            Err(this) => Err(this),
        }
    }

    fn as_any(&self) -> &(dyn std::any::Any + Send) {
        self
    }

    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any + Send> {
        self
    }
}

impl From<RuntimeUdpConnection> for TunUdpConnection {
    fn from(conn: RuntimeUdpConnection) -> Self {
        Self::from_boxed(Box::new(conn))
    }
}

impl ProtocolUdpReader for RuntimeUdpReader {
    fn recv(&mut self) -> NativeFuture<'_, Result<Vec<u8>, TunUdpError>> {
        Box::pin(Self::recv(self))
    }
}

impl ProtocolUdpWriter for RuntimeUdpWriter {
    fn send<'a>(&'a mut self, payload: &'a [u8]) -> NativeFuture<'a, Result<(), TunUdpError>> {
        Box::pin(Self::send(self, payload))
    }

    fn close(&mut self) -> NativeFuture<'_, Result<(), TunUdpError>> {
        Box::pin(Self::close(self))
    }

    fn finish(&mut self) -> NativeFuture<'_, Result<(), TunUdpError>> {
        Box::pin(Self::finish(self))
    }
}

pub(super) fn trojan_dest_to_routing_dest(
    dest: &crate::trojan_protocol::Destination,
) -> Result<Destination, TunUdpError> {
    let host = match &dest.address {
        crate::trojan_protocol::Address::Ipv4(ip) => Host::Ip(IpAddr::V4(*ip)),
        crate::trojan_protocol::Address::Ipv6(ip) => Host::Ip(IpAddr::V6(*ip).to_canonical()),
        crate::trojan_protocol::Address::Domain(bytes) => {
            let text = std::str::from_utf8(bytes).map_err(|_| TunUdpError::Wire)?;
            let domain = DomainName::new(text.to_owned()).map_err(|_| TunUdpError::Wire)?;
            Host::Domain(domain)
        }
    };
    Ok(Destination::new(Network::Udp, host, dest.port))
}

pub(crate) enum MultiTargetProxyReader {
    Trojan(Box<crate::trojan_udp::TrojanUdpReader<tokio::io::ReadHalf<GatedRawIo>>>),
    #[cfg(feature = "experimental-vless-raw-async")]
    NativeTrojan(
        Box<
            crate::trojan_udp::TrojanUdpReader<
                tokio::io::ReadHalf<crate::vless_raw_io::OwnedRawIo>,
            >,
        >,
    ),
    #[cfg(feature = "experimental-vless-raw-async")]
    Shadowsocks(Box<crate::shadowsocks_outbound::ShadowsocksUdpReader>),
    #[cfg(feature = "experimental-vless-raw-async")]
    SocksUdp(Box<crate::proxy_outbound::SocksUdpReader>),
    #[cfg(feature = "experimental-vless-raw-async")]
    Mux(Box<crate::outbound_mux_pool::MuxUdpReader>),
    #[cfg(feature = "experimental-vless-raw-async")]
    NativeVlessPacketAddr {
        reader: Box<
            VlessNativeUdpReader<tokio::io::ReadHalf<crate::outbound_mux_pool::RawMuxCarrierIo>>,
        >,
        nat: Arc<Mutex<PacketAddrDomainNatTable>>,
        #[cfg(feature = "transport-ws")]
        _maintenance: Option<Arc<WsMaintAbortGuard>>,
    },
    #[cfg(feature = "experimental-vless-raw-async")]
    NativeVmessPacketAddr {
        reader: Box<VmessReader<tokio::io::ReadHalf<crate::vless_raw_io::OwnedRawIo>>>,
        nat: Arc<Mutex<PacketAddrDomainNatTable>>,
        #[cfg(feature = "transport-ws")]
        _maintenance: Option<Arc<WsMaintAbortGuard>>,
    },
}

impl MultiTargetProxyReader {
    pub(crate) async fn recv_with_addr(&mut self) -> Result<(Destination, Vec<u8>), TunUdpError> {
        match self {
            Self::Trojan(reader) => {
                let pkt = reader.recv().await?;
                Ok((trojan_dest_to_routing_dest(&pkt.destination)?, pkt.payload))
            }
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::NativeTrojan(reader) => {
                let pkt = reader.recv().await?;
                Ok((trojan_dest_to_routing_dest(&pkt.destination)?, pkt.payload))
            }
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::Shadowsocks(reader) => reader.recv_with_addr().await.map_err(Into::into),
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::SocksUdp(reader) => reader.recv_with_addr().await,
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::Mux(reader) => reader.recv_with_addr().await,
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::NativeVlessPacketAddr { reader, nat, .. } => {
                let pkt = reader.recv().await?;
                let (src, data) = decode_packet_addr(&pkt).map_err(|_| TunUdpError::Wire)?;
                let dest = nat
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .resolve_reply(src);
                Ok((dest, data.to_vec()))
            }
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::NativeVmessPacketAddr { reader, nat, .. } => {
                let pkt = reader.recv().await?;
                let (src, data) = decode_packet_addr(&pkt).map_err(|_| TunUdpError::Wire)?;
                let dest = nat
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .resolve_reply(src);
                Ok((dest, data.to_vec()))
            }
        }
    }
}

pub(crate) enum MultiTargetProxyWriter {
    Trojan(Box<crate::trojan_udp::TrojanUdpWriter<tokio::io::WriteHalf<GatedRawIo>>>),
    #[cfg(feature = "experimental-vless-raw-async")]
    NativeTrojan {
        writer: Box<
            crate::trojan_udp::TrojanUdpWriter<
                tokio::io::WriteHalf<crate::vless_raw_io::OwnedRawIo>,
            >,
        >,
        #[cfg(feature = "transport-ws")]
        ws_maintenance: Option<
            crate::ws_transport::WsMaintenance<
                crate::ws_transport::WsClientIo<crate::vless_raw_io::RawIo>,
            >,
        >,
    },
    #[cfg(feature = "experimental-vless-raw-async")]
    Shadowsocks(Box<crate::shadowsocks_outbound::ShadowsocksUdpWriter>),
    #[cfg(feature = "experimental-vless-raw-async")]
    SocksUdp(Box<crate::proxy_outbound::SocksUdpWriter>),
    #[cfg(feature = "experimental-vless-raw-async")]
    Mux(Box<crate::outbound_mux_pool::MuxUdpWriter>),
    #[cfg(feature = "experimental-vless-raw-async")]
    NativeVlessPacketAddr {
        io: tokio::io::WriteHalf<crate::outbound_mux_pool::RawMuxCarrierIo>,
        resolver: PacketAddrResolver,
        #[cfg(feature = "transport-ws")]
        _maintenance: Option<Arc<WsMaintAbortGuard>>,
    },
    #[cfg(feature = "experimental-vless-raw-async")]
    NativeVmessPacketAddr {
        writer: Box<VmessWriter<tokio::io::WriteHalf<crate::vless_raw_io::OwnedRawIo>>>,
        resolver: PacketAddrResolver,
        #[cfg(feature = "transport-ws")]
        _maintenance: Option<Arc<WsMaintAbortGuard>>,
    },
}

impl MultiTargetProxyWriter {
    pub(crate) async fn send_to(
        &mut self,
        target: &Destination,
        payload: &[u8],
    ) -> Result<(), TunUdpError> {
        match self {
            Self::Trojan(writer) => {
                let wire = crate::trojan_udp::wire_destination(target)
                    .map_err(|_| TunUdpError::Wire)?;
                writer.send(&wire, payload).await.map_err(Into::into)
            }
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::NativeTrojan { writer, .. } => {
                let wire = crate::trojan_udp::wire_destination(target)
                    .map_err(|_| TunUdpError::Wire)?;
                writer.send(&wire, payload).await.map_err(Into::into)
            }
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::Shadowsocks(writer) => writer.send_to(target, payload).await.map_err(Into::into),
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::SocksUdp(writer) => writer.send_to(target, payload).await,
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::Mux(writer) => writer.send_to(target, payload).await,
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::NativeVlessPacketAddr { io, resolver, .. } => {
                let addr = resolver.resolve_target(target).await?;
                let encoded = encode_packet_addr(addr, payload);
                let mut framed = Vec::with_capacity(encoded.len() + 2);
                weneed_vless_wire::encode_datagram(&mut framed, &encoded)
                    .map_err(|_| TunUdpError::Wire)?;
                io.write_all(&framed).await?;
                io.flush().await?;
                Ok(())
            }
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::NativeVmessPacketAddr {
                writer, resolver, ..
            } => {
                let addr = resolver.resolve_target(target).await?;
                let encoded = encode_packet_addr(addr, payload);
                writer.send(&encoded).await
            }
        }
    }

    pub(crate) async fn close(&mut self) -> Result<(), TunUdpError> {
        match self {
            Self::Trojan(writer) => writer.shutdown().await.map_err(Into::into),
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::NativeTrojan {
                writer,
                #[cfg(feature = "transport-ws")]
                ws_maintenance,
            } => {
                let res = writer.shutdown().await;
                #[cfg(feature = "transport-ws")]
                if let Some(mut maintenance) = ws_maintenance.take() {
                    let _ = maintenance.join_retirement().await;
                }
                res.map_err(Into::into)
            }
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::Shadowsocks(writer) => writer.close().await.map_err(Into::into),
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::SocksUdp(writer) => writer.finish().await,
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::Mux(writer) => writer.close().await,
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::NativeVlessPacketAddr { io, .. } => {
                let _ = io.shutdown().await;
                Ok(())
            }
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::NativeVmessPacketAddr { writer, .. } => writer.finish().await,
        }
    }
}

impl ProtocolMultiTargetUdpReader for MultiTargetProxyReader {
    fn recv_with_addr(&mut self) -> NativeFuture<'_, Result<(Destination, Vec<u8>), TunUdpError>> {
        Box::pin(Self::recv_with_addr(self))
    }
}

impl ProtocolMultiTargetUdpWriter for MultiTargetProxyWriter {
    fn send_to<'a>(
        &'a mut self,
        target: &'a Destination,
        payload: &'a [u8],
    ) -> NativeFuture<'a, Result<(), TunUdpError>> {
        Box::pin(Self::send_to(self, target, payload))
    }

    fn close(&mut self) -> NativeFuture<'_, Result<(), TunUdpError>> {
        Box::pin(Self::close(self))
    }
}

/// Links a parent session cancellation token with an optional `outbound[].group`
/// `interruptExisting: true` cancellation handle (`A-02`).
pub(super) fn link_group_cancellation(
    parent: &CancellationToken,
    group_cancel: Option<crate::outbound_group::GroupCancellation>,
) -> CancellationToken {
    let child = CancellationToken::new();
    if parent.is_cancelled()
        || group_cancel
            .as_ref()
            .is_some_and(crate::outbound_group::GroupCancellation::is_cancelled)
    {
        child.cancel();
        return child;
    }
    let parent_rx = parent.clone();
    let child_tx = child.clone();
    tokio::spawn(async move {
        if let Some(gc) = group_cancel {
            tokio::select! {
                () = parent_rx.cancelled() => child_tx.cancel(),
                () = gc.cancelled() => child_tx.cancel(),
                () = child_tx.cancelled() => {}
            }
        } else {
            tokio::select! {
                () = parent_rx.cancelled() => child_tx.cancel(),
                () = child_tx.cancelled() => {}
            }
        }
    });
    child
}

struct GroupCancelledUdpReader {
    inner: TunUdpReader,
    group_cancel: crate::outbound_group::GroupCancellation,
}

impl ProtocolUdpReader for GroupCancelledUdpReader {
    fn recv(&mut self) -> NativeFuture<'_, Result<Vec<u8>, TunUdpError>> {
        Box::pin(async move {
            if self.group_cancel.is_cancelled() {
                return Err(TunUdpError::Dispatch(TcpDispatchError::Cancelled));
            }
            tokio::select! {
                biased;
                () = self.group_cancel.cancelled() => {
                    Err(TunUdpError::Dispatch(TcpDispatchError::Cancelled))
                }
                res = self.inner.recv() => res,
            }
        })
    }
}

struct GroupCancelledUdpWriter {
    inner: TunUdpWriter,
    group_cancel: crate::outbound_group::GroupCancellation,
}

impl ProtocolUdpWriter for GroupCancelledUdpWriter {
    fn send<'a>(&'a mut self, payload: &'a [u8]) -> NativeFuture<'a, Result<(), TunUdpError>> {
        Box::pin(async move {
            if self.group_cancel.is_cancelled() {
                let _ = self.inner.close().await;
                return Err(TunUdpError::Dispatch(TcpDispatchError::Cancelled));
            }
            let res = tokio::select! {
                biased;
                () = self.group_cancel.cancelled() => None,
                res = self.inner.send(payload) => Some(res),
            };
            if let Some(res) = res {
                res
            } else {
                let _ = self.inner.close().await;
                Err(TunUdpError::Dispatch(TcpDispatchError::Cancelled))
            }
        })
    }

    fn close(&mut self) -> NativeFuture<'_, Result<(), TunUdpError>> {
        Box::pin(async move { self.inner.close().await })
    }

    fn finish(&mut self) -> NativeFuture<'_, Result<(), TunUdpError>> {
        Box::pin(async move { self.inner.finish().await })
    }
}

struct GroupCancelledMultiTargetReader {
    inner: Box<dyn ProtocolMultiTargetUdpReader>,
    group_cancel: crate::outbound_group::GroupCancellation,
}

impl ProtocolMultiTargetUdpReader for GroupCancelledMultiTargetReader {
    fn recv_with_addr(&mut self) -> NativeFuture<'_, Result<(Destination, Vec<u8>), TunUdpError>> {
        Box::pin(async move {
            if self.group_cancel.is_cancelled() {
                return Err(TunUdpError::Dispatch(TcpDispatchError::Cancelled));
            }
            tokio::select! {
                biased;
                () = self.group_cancel.cancelled() => {
                    Err(TunUdpError::Dispatch(TcpDispatchError::Cancelled))
                }
                res = self.inner.recv_with_addr() => res,
            }
        })
    }
}

struct GroupCancelledMultiTargetWriter {
    inner: Box<dyn ProtocolMultiTargetUdpWriter>,
    group_cancel: crate::outbound_group::GroupCancellation,
}

impl ProtocolMultiTargetUdpWriter for GroupCancelledMultiTargetWriter {
    fn send_to<'a>(
        &'a mut self,
        target: &'a Destination,
        payload: &'a [u8],
    ) -> NativeFuture<'a, Result<(), TunUdpError>> {
        Box::pin(async move {
            if self.group_cancel.is_cancelled() {
                let _ = self.inner.close().await;
                return Err(TunUdpError::Dispatch(TcpDispatchError::Cancelled));
            }
            let res = tokio::select! {
                biased;
                () = self.group_cancel.cancelled() => None,
                res = self.inner.send_to(target, payload) => Some(res),
            };
            if let Some(res) = res {
                res
            } else {
                let _ = self.inner.close().await;
                Err(TunUdpError::Dispatch(TcpDispatchError::Cancelled))
            }
        })
    }

    fn close(&mut self) -> NativeFuture<'_, Result<(), TunUdpError>> {
        Box::pin(async move { self.inner.close().await })
    }
}

struct GroupCancelledUdpConnection {
    inner: TunUdpConnection,
    group_cancel: crate::outbound_group::GroupCancellation,
}

impl ProtocolUdpConnection for GroupCancelledUdpConnection {
    fn lease(&self) -> Option<PathLease> {
        self.inner.lease()
    }

    #[cfg(feature = "transport-mkcp")]
    fn mkcp_peer_close(&self) -> Option<CancellationToken> {
        self.inner.mkcp_peer_close()
    }

    fn split_boxed(self: Box<Self>) -> (TunUdpReader, TunUdpWriter) {
        let this = *self;
        let (reader, writer) = this.inner.split();
        (
            TunUdpReader::new(Box::new(GroupCancelledUdpReader {
                inner: reader,
                group_cancel: this.group_cancel.clone(),
            })),
            TunUdpWriter::new(Box::new(GroupCancelledUdpWriter {
                inner: writer,
                group_cancel: this.group_cancel,
            })),
        )
    }

    fn try_into_multi_target(
        self: Box<Self>,
    ) -> Result<
        (
            Box<dyn ProtocolMultiTargetUdpReader>,
            Box<dyn ProtocolMultiTargetUdpWriter>,
        ),
        Box<dyn ProtocolUdpConnection>,
    > {
        let this = *self;
        match this.inner.try_into_multi_target() {
            Ok((reader, writer)) => Ok((
                Box::new(GroupCancelledMultiTargetReader {
                    inner: reader,
                    group_cancel: this.group_cancel.clone(),
                }),
                Box::new(GroupCancelledMultiTargetWriter {
                    inner: writer,
                    group_cancel: this.group_cancel,
                }),
            )),
            Err(single) => Err(Box::new(Self {
                inner: single,
                group_cancel: this.group_cancel,
            })),
        }
    }

    fn as_any(&self) -> &(dyn std::any::Any + Send) {
        self.inner.as_any()
    }

    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any + Send> {
        self.inner.into_any()
    }
}

pub(super) fn wrap_udp_connection_with_group_cancel(
    conn: TunUdpConnection,
    group_cancel: crate::outbound_group::GroupCancellation,
) -> TunUdpConnection {
    TunUdpConnection::from_boxed(Box::new(GroupCancelledUdpConnection {
        inner: conn,
        group_cancel,
    }))
}

struct CancelTokenOnDrop(CancellationToken);

impl Drop for CancelTokenOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

#[derive(Clone)]
enum FullConeCancel {
    /// Per-session linked `CancellationToken` backed by `link_group_cancellation`.
    /// Sharing `Arc<CancelTokenOnDrop>` across reader and writer guarantees that
    /// dropping both halves (even without `writer.close()`) cancels the child token
    /// so the bridge task exits cleanly.
    LinkedToken(Arc<CancelTokenOnDrop>),
    /// Direct `GroupCancellation` handle (zero spawned tasks; used for blackhole).
    Group(crate::outbound_group::GroupCancellation),
}

impl FullConeCancel {
    fn is_cancelled(&self) -> bool {
        match self {
            Self::LinkedToken(guard) => guard.0.is_cancelled(),
            Self::Group(gc) => gc.is_cancelled(),
        }
    }

    async fn cancelled(&self) {
        match self {
            Self::LinkedToken(guard) => guard.0.cancelled().await,
            Self::Group(gc) => gc.cancelled().await,
        }
    }

    fn cancel_on_close(&self) {
        if let Self::LinkedToken(guard) = self {
            guard.0.cancel();
        }
    }
}

struct GroupCancelledFullConeReader {
    inner: TunUdpFullConeReader,
    cancel: FullConeCancel,
}

impl ProtocolFullConeReader for GroupCancelledFullConeReader {
    fn is_blackhole(&self) -> bool {
        self.inner.is_blackhole()
    }

    fn recv_from(&mut self) -> NativeFuture<'_, Result<TunUdpFullConePacket, TunUdpError>> {
        Box::pin(async move {
            if self.cancel.is_cancelled() {
                return Err(TunUdpError::Dispatch(TcpDispatchError::Cancelled));
            }
            tokio::select! {
                biased;
                () = self.cancel.cancelled() => {
                    Err(TunUdpError::Dispatch(TcpDispatchError::Cancelled))
                }
                res = self.inner.recv_from() => res,
            }
        })
    }
}

struct GroupCancelledFullConeWriter {
    inner: TunUdpFullConeWriter,
    cancel: FullConeCancel,
}

impl ProtocolFullConeWriter for GroupCancelledFullConeWriter {
    fn send_to<'a>(
        &'a mut self,
        payload: &'a [u8],
        dst: SocketAddr,
    ) -> NativeFuture<'a, Result<(), TunUdpError>> {
        Box::pin(async move {
            if self.cancel.is_cancelled() {
                let _ = self.inner.close().await;
                return Err(TunUdpError::Dispatch(TcpDispatchError::Cancelled));
            }
            let res = tokio::select! {
                biased;
                () = self.cancel.cancelled() => None,
                res = self.inner.send_to(payload, dst) => Some(res),
            };
            if let Some(res) = res {
                res
            } else {
                let _ = self.inner.close().await;
                Err(TunUdpError::Dispatch(TcpDispatchError::Cancelled))
            }
        })
    }

    fn close(&mut self) -> NativeFuture<'_, Result<(), TunUdpError>> {
        Box::pin(async move {
            self.cancel.cancel_on_close();
            self.inner.close().await
        })
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self.inner.as_any()
    }
}

fn wrap_full_cone_open(mut open: TunUdpFullConeOpen, cancel: FullConeCancel) -> TunUdpFullConeOpen {
    open.reader = TunUdpFullConeReader::new(Box::new(GroupCancelledFullConeReader {
        inner: open.reader,
        cancel: cancel.clone(),
    }));
    open.writer = TunUdpFullConeWriter::new(Box::new(GroupCancelledFullConeWriter {
        inner: open.writer,
        cancel,
    }));
    open
}

pub(super) fn wrap_full_cone_open_with_cancel(
    open: TunUdpFullConeOpen,
    cancel: CancellationToken,
) -> TunUdpFullConeOpen {
    wrap_full_cone_open(open, FullConeCancel::LinkedToken(Arc::new(CancelTokenOnDrop(cancel))))
}

pub(super) fn wrap_full_cone_open_with_group_cancel(
    open: TunUdpFullConeOpen,
    group_cancel: crate::outbound_group::GroupCancellation,
) -> TunUdpFullConeOpen {
    wrap_full_cone_open(open, FullConeCancel::Group(group_cancel))
}
