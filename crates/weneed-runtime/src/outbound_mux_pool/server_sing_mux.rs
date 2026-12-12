// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[cfg(feature = "tun-tcp")]
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite};
#[cfg(feature = "tun-tcp")]
use tokio::sync::{Mutex, mpsc};
#[cfg(feature = "tun-tcp")]
use tokio::task::JoinHandle;
use tokio::task::JoinSet;
use weneed_config_adapter::{NativeAccountControl, NativeMultiplexProtocol};
#[cfg(feature = "tun-tcp")]
use weneed_protocols::hooks::XudpMigrationTableHandle;
use weneed_protocols::hooks::{
    InboundMuxDispatchContext, MuxRegistryGuard, NonSpinningMuxIo, NullMuxObserver,
};
use weneed_reality_server_flight::CancellationToken;
#[cfg(feature = "tun-tcp")]
use weneed_routing_core::Destination as RouteDest;
use weneed_vless_wire::{Address, Destination};

use crate::AdmittedPolicySession;
use crate::native_socks_transport::{NativeDispatch, NativeFrontendReport, NativeUploadReady};
#[cfg(feature = "tun-tcp")]
use crate::sing_mux::{STREAM_FLAG_ADDR, SingMuxUdpStream};
use crate::sing_mux::{
    InboundMuxStream, STREAM_FLAG_UDP, SingMuxProtocol, SingMuxServerSession,
    is_sing_mux_destination,
};
use crate::socks_async_session::AsyncSocksSessionError;
use crate::socks_handshake::{PendingSocksConnect, SocksConnectHost, SocksReplyVersion};
use crate::socks_raw_async_session::AsyncRawSocksSessionReport;
#[cfg(feature = "tun-tcp")]
use crate::tun_udp_outbound::{TunUdpDispatcher, TunUdpError};
use crate::vless_reverse::{MuxAddr, MuxTarget};

#[cfg(feature = "tun-tcp")]
use super::{MuxWireMsg, route_dest_to_vless, vless_dest_to_route_udp};
use super::vless_addr_to_connect_host;

pub(super) const fn map_sing_mux_proto(protocol: NativeMultiplexProtocol) -> Option<SingMuxProtocol> {
    match protocol {
        NativeMultiplexProtocol::H2Mux => Some(SingMuxProtocol::H2Mux),
        NativeMultiplexProtocol::SMux => Some(SingMuxProtocol::Smux),
        NativeMultiplexProtocol::YaMux => Some(SingMuxProtocol::Yamux),
        NativeMultiplexProtocol::MuxCool => None,
    }
}

// ============================================================================
// Inbound Multiplex Server Dispatch (`sing-mux` and forward `Command::Mux`)
// ============================================================================

#[cfg(feature = "tun-tcp")]
pub(super) fn xudp_table(handle: &Arc<dyn XudpMigrationTableHandle>) -> &XudpMigrationTable {
    static FALLBACK: std::sync::OnceLock<XudpMigrationTable> = std::sync::OnceLock::new();
    handle
        .as_any()
        .downcast_ref::<XudpMigrationTable>()
        .unwrap_or_else(|| FALLBACK.get_or_init(XudpMigrationTable::default))
}

#[cfg(feature = "tun-tcp")]
type XudpSessionKey = (Box<str>, [u8; 16], [u8; 8]);
#[cfg(feature = "tun-tcp")]
type XudpSessionMap = HashMap<XudpSessionKey, Arc<XudpSharedUdpSession>>;

#[derive(Default)]
pub(crate) struct XudpMigrationTable {
    #[cfg(feature = "tun-tcp")]
    pub(super) sessions: Mutex<XudpSessionMap>,
    pub(super) shutdown: CancellationToken,
}

impl XudpMigrationTable {
    pub(crate) async fn shutdown(&self) {
        self.shutdown.cancel();
        #[cfg(feature = "tun-tcp")]
        let active: Vec<Arc<XudpSharedUdpSession>> = {
            let mut guard = self.sessions.lock().await;
            guard.drain().map(|(_, s)| s).collect()
        };
        #[cfg(feature = "tun-tcp")]
        for session in active {
            session.cancel.cancel();
            if let Some(task) = session.task.lock().await.take() {
                let _ = task.await;
            }
        }
    }
}

#[cfg(feature = "tun-tcp")]
pub(super) struct XudpSharedUdpSession {
    pub(super) send_tx: mpsc::Sender<(RouteDest, Vec<u8>)>,
    pub(super) downlink: Arc<Mutex<(u64, u16, mpsc::Sender<MuxWireMsg>)>>,
    pub(super) cancel: CancellationToken,
    pub(super) policy_watch: Option<weneed_protocols::connection_policy::AdmittedPolicyWatch>,
    pub(super) task: Mutex<Option<JoinHandle<()>>>,
}

pub(super) fn is_forbidden_nested_mux_domain(domain: &str) -> bool {
    let trimmed = domain.trim_end_matches('.');
    trimmed.eq_ignore_ascii_case("sp.udp-over-tcp.arpa")
        || trimmed.eq_ignore_ascii_case("sp.v2.udp-over-tcp.arpa")
        || trimmed.eq_ignore_ascii_case("v1.mux.cool")
        || trimmed.eq_ignore_ascii_case("sp.mux.sing-box.arpa")
}

pub(super) fn is_forbidden_trojan_mux_domain(domain: &str) -> bool {
    let trimmed = domain.trim_end_matches('.');
    is_forbidden_nested_mux_domain(trimmed)
        || trimmed.eq_ignore_ascii_case("sp.packet-addr.v2fly.arpa")
}

pub(super) fn is_forbidden_nested_mux_vless_dest(dest: &Destination) -> bool {
    matches!(&dest.address, Address::Domain(d) if is_forbidden_nested_mux_domain(d))
}

pub(super) fn is_forbidden_trojan_mux_vless_dest(dest: &Destination) -> bool {
    matches!(&dest.address, Address::Domain(d) if is_forbidden_trojan_mux_domain(d))
}

pub(super) fn is_forbidden_nested_mux_target(target: &MuxTarget) -> bool {
    matches!(&target.addr, MuxAddr::Domain(d) if is_forbidden_nested_mux_domain(d))
}

pub(super) fn is_forbidden_trojan_mux_target(target: &MuxTarget) -> bool {
    matches!(&target.addr, MuxAddr::Domain(d) if is_forbidden_trojan_mux_domain(d))
}

pub(super) trait InboundMuxDispatchContextExt {
    fn account_ref(&self) -> Option<(&str, &NativeAccountControl)>;
    fn user_policy_name(&self) -> Option<&str>;
    fn tcp_pending_connect(&self, host: SocksConnectHost, port: u16) -> PendingSocksConnect;
    fn take_brutal_tcp(&self) -> Option<crate::sing_mux::BrutalTcpHandle>;
    #[cfg(feature = "tun-tcp")]
    fn inbound_udp_user(&self) -> weneed_protocols::udp_hooks::InboundUdpUser;

    #[cfg(feature = "tun-tcp")]
    async fn open_udp_destination(
        &self,
        udp_dispatcher: &Arc<dyn TunUdpDispatcher>,
        route_dst: RouteDest,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<crate::tun_udp_outbound::TunUdpOpen, TunUdpError>;
    fn admit_substream_opt(
        &self,
        substream_cancel: CancellationToken,
    ) -> Result<
        (
            Option<crate::connection_budget::StreamPermit>,
            Option<AdmittedPolicySession>,
        ),
        &'static str,
    >;
}

impl InboundMuxDispatchContextExt for InboundMuxDispatchContext {
    fn account_ref(&self) -> Option<(&str, &NativeAccountControl)> {
        self.account_id
            .as_deref()
            .zip(self.account_control.as_ref())
    }

    fn user_policy_name(&self) -> Option<&str> {
        self.account_control.as_ref()?.policy.as_deref()
    }

    fn tcp_pending_connect(&self, host: SocksConnectHost, port: u16) -> PendingSocksConnect {
        let mut pending = if let Some((acct, name)) = &self.trojan_user {
            if self.vless_identity.protocol() == weneed_routing_core::InboundProtocol::Shadowsocks {
                PendingSocksConnect::for_shadowsocks_proxy(
                    host,
                    port,
                    Vec::new(),
                    Some(Arc::clone(&self.vless_identity)),
                    Some((acct.clone(), name.clone())),
                )
            } else {
                PendingSocksConnect::for_trojan_proxy(
                    host,
                    port,
                    Vec::new(),
                    Some(Arc::clone(&self.vless_identity)),
                    Some((acct.clone(), name.clone())),
                )
            }
        } else if let Some((uuid, name)) = &self.vless_user {
            PendingSocksConnect::for_vless_proxy(
                host,
                port,
                Vec::new(),
                Some(Arc::clone(&self.vless_identity)),
                Some((*uuid, name.clone())),
                self.route_id,
            )
        } else if let Some((uuid, name)) = &self.vmess_user {
            PendingSocksConnect::for_vmess_proxy(
                host,
                port,
                Vec::new(),
                Some(Arc::clone(&self.vless_identity)),
                Some((*uuid, name.clone())),
            )
        } else {
            PendingSocksConnect::for_http_proxy(
                host,
                port,
                Vec::new(),
                Some(Arc::clone(&self.vless_identity)),
                self.account_id.clone(),
            )
        };
        if let Some(ep) = &self.endpoint_context {
            pending = pending.with_endpoint_context(ep.clone().without_brutal_tcp());
        }
        pending
    }

    fn take_brutal_tcp(&self) -> Option<crate::sing_mux::BrutalTcpHandle> {
        self.endpoint_context
            .as_ref()
            .and_then(crate::proxy_protocol::InboundEndpointContext::take_brutal_tcp)
    }

    #[cfg(feature = "tun-tcp")]
    fn inbound_udp_user(&self) -> weneed_protocols::udp_hooks::InboundUdpUser {
        if let Some((account_id, name)) = self.trojan_user.clone() {
            if self.vless_identity.protocol() == weneed_routing_core::InboundProtocol::Shadowsocks {
                weneed_protocols::udp_hooks::InboundUdpUser::Shadowsocks { account_id, name }
            } else {
                weneed_protocols::udp_hooks::InboundUdpUser::Trojan { account_id, name }
            }
        } else if let Some((uuid, name)) = &self.vless_user {
            weneed_protocols::udp_hooks::InboundUdpUser::Vless {
                uuid: *uuid,
                name: name.clone(),
                route_id: self.route_id,
            }
        } else if let Some((uuid, name)) = &self.vmess_user {
            weneed_protocols::udp_hooks::InboundUdpUser::Vmess {
                uuid: *uuid,
                name: name.clone(),
            }
        } else {
            weneed_protocols::udp_hooks::InboundUdpUser::None
        }
    }

    #[cfg(feature = "tun-tcp")]
    async fn open_udp_destination(
        &self,
        udp_dispatcher: &Arc<dyn TunUdpDispatcher>,
        route_dst: RouteDest,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<crate::tun_udp_outbound::TunUdpOpen, TunUdpError> {
        let user = if let Some((account_id, name)) = self.trojan_user.clone() {
            if self.vless_identity.protocol() == weneed_routing_core::InboundProtocol::Shadowsocks {
                weneed_protocols::udp_hooks::InboundUdpUser::Shadowsocks { account_id, name }
            } else {
                weneed_protocols::udp_hooks::InboundUdpUser::Trojan { account_id, name }
            }
        } else if let Some((uuid, name)) = &self.vless_user {
            weneed_protocols::udp_hooks::InboundUdpUser::Vless {
                uuid: *uuid,
                name: name.clone(),
                route_id: self.route_id,
            }
        } else if let Some((uuid, name)) = &self.vmess_user {
            weneed_protocols::udp_hooks::InboundUdpUser::Vmess {
                uuid: *uuid,
                name: name.clone(),
            }
        } else {
            weneed_protocols::udp_hooks::InboundUdpUser::None
        };
        udp_dispatcher
            .open_inbound_udp(
                weneed_protocols::udp_hooks::InboundUdpOpenRequest {
                    logical: route_dst,
                    deadline,
                    scope: None,
                    source: self.peer_addr,
                    inbound: Some(Arc::clone(&self.vless_identity)),
                    unassigned_host: false,
                    user,
                    initial_payload: None,
                    dscp: None,
                },
                cancel,
            )
            .await
    }

    fn admit_substream_opt(
        &self,
        substream_cancel: CancellationToken,
    ) -> Result<
        (
            Option<crate::connection_budget::StreamPermit>,
            Option<AdmittedPolicySession>,
        ),
        &'static str,
    > {
        let permit = self
            .streams
            .reserve()
            .map_err(|_| "logical stream budget exhausted")?;
        let policy = if let Some(parent) = self.parent_policy.as_ref() {
            Some(
                parent
                    .try_admit_substream(substream_cancel)
                    .map_err(|_| "policy denied or maxUserConnections exceeded")?,
            )
        } else {
            self.dispatcher
                .admit_socks_policy(
                    Some(&self.inbound_tag),
                    self.account_ref(),
                    self.peer_addr.map(|a| a.ip()),
                )
                .map_err(|_| "policy denied or maxUserConnections exceeded")?
        };
        Ok((permit, policy))
    }
}

pub(crate) async fn serve_inbound_sing_mux_io<IO>(
    stream: IO,
    require_padding: bool,
    ctx: InboundMuxDispatchContext,
    cancellation: &CancellationToken,
) -> Result<(), AsyncSocksSessionError>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let session_cancel = CancellationToken::new();
    let mut session = SingMuxServerSession::accept_connection(
        NonSpinningMuxIo(stream),
        require_padding,
        session_cancel,
    )
    .await
    .map_err(|e| {
        crate::SocksSessionError::Handshake(crate::SocksHandshakeIoError::Read { kind: e.kind() })
    })?;

    let mut tasks = JoinSet::new();
    let per_conn_limit = usize::try_from(ctx.max_streams_per_connection).unwrap_or(usize::MAX);
    let mut brutal_exchanged = false;
    loop {
        while tasks.try_join_next().is_some() {}
        let next = tokio::select! {
            biased;
            () = cancellation.cancelled() => break,
            joined = tasks.join_next(), if !tasks.is_empty() => {
                let _ = joined;
                continue;
            }
            res = session.accept_stream() => res,
        };
        let Ok(Some(sub)) = next else {
            break;
        };
        if sub.request.flags == 0
            && crate::sing_mux::is_brutal_exchange_destination(&sub.request.destination)
        {
            if brutal_exchanged {
                tokio::spawn(async move {
                    let _ = sub
                        .stream
                        .send_error_and_close("duplicate brutal bandwidth exchange")
                        .await;
                });
                continue;
            }
            brutal_exchanged = true;
            let brutal_tcp = ctx.take_brutal_tcp();
            let brutal_plan = ctx.brutal;
            let timeout = ctx.establishment_timeout;
            tasks.spawn(async move {
                handle_brutal_exchange_substream(sub, brutal_plan, brutal_tcp, timeout).await;
            });
            continue;
        }
        while tasks.try_join_next().is_some() {}
        if per_conn_limit > 0 && tasks.len() >= per_conn_limit {
            tokio::spawn(async move {
                let _ = sub.stream.send_error_and_close("stream limit exceeded").await;
            });
            continue;
        }
        let sub_ctx = ctx.clone();
        let sub_cancel = cancellation.clone();
        tasks.spawn(async move {
            Box::pin(handle_sing_mux_substream(sub, sub_ctx, sub_cancel)).await;
        });
    }
    let _ = ctx.take_brutal_tcp();
    session.close();
    while tasks.join_next().await.is_some() {}
    Ok(())
}

pub(super) async fn handle_brutal_exchange_substream(
    mut sub: InboundMuxStream,
    brutal: Option<weneed_config_adapter::NativeBrutalPlan>,
    brutal_tcp: Option<crate::sing_mux::BrutalTcpHandle>,
    timeout: Duration,
) {
    let mut client_bps_buf = [0u8; 8];
    let read_res = tokio::time::timeout(
        timeout,
        tokio::io::AsyncReadExt::read_exact(&mut sub.stream, &mut client_bps_buf),
    )
    .await;
    let Ok(Ok(_)) = read_res else {
        let _ = sub.stream.send_error_and_close("invalid brutal request").await;
        return;
    };
    let client_recv_bps = u64::from_be_bytes(client_bps_buf);
    if sub.stream.send_success().await.is_err() {
        return;
    }
    if let Some(plan) = brutal.filter(|b| b.enabled) {
        let server_recv_bps = weneed_config_adapter::mbps_to_bps(plan.down_mbps);
        let mut reply = [0u8; 9];
        if let Some((first, tail)) = reply.split_first_mut() {
            *first = 1;
            tail.copy_from_slice(&server_recv_bps.to_be_bytes());
        }
        if tokio::io::AsyncWriteExt::write_all(&mut sub.stream, &reply)
            .await
            .is_err()
        {
            return;
        }
        let _ = tokio::io::AsyncWriteExt::flush(&mut sub.stream).await;
        let _ = tokio::io::AsyncWriteExt::shutdown(&mut sub.stream).await;
        let send_bps = weneed_config_adapter::mbps_to_bps(plan.up_mbps)
            .min(client_recv_bps)
            .max(crate::sing_mux::BRUTAL_MIN_SPEED_BPS);
        if let Some(handle) = brutal_tcp {
            let _ = handle.apply_rate(send_bps);
        }
    } else {
        let reply = crate::sing_mux::encode_brutal_error_body("brutal disabled by server");
        let _ = tokio::io::AsyncWriteExt::write_all(&mut sub.stream, &reply).await;
        let _ = tokio::io::AsyncWriteExt::flush(&mut sub.stream).await;
        let _ = tokio::io::AsyncWriteExt::shutdown(&mut sub.stream).await;
    }
}

struct SingMuxSniffSource<'a, S> {
    stream: &'a mut weneed_xhttp::sing_mux::SingMuxServerStream<S>,
    replied: &'a mut bool,
    prefix: Vec<u8>,
    last_sniff_protocol: Option<weneed_routing_core::SniffProtocol>,
}

impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send>
    weneed_protocols::native_socks_transport::TcpSniffSource for SingMuxSniffSource<'_, S>
{
    fn sniff_initial_bytes<'a>(
        &'a mut self,
        dst_port: u16,
        plan: &'a weneed_routing_core::SniffRulePlan,
        capture_http_attrs: bool,
        already_sniffed: bool,
        cancellation: &'a CancellationToken,
    ) -> weneed_protocols::native_socks_transport::NativeFuture<
        'a,
        Result<Option<weneed_routing_core::SniffResult>, crate::TcpDispatchError>,
    > {
        Box::pin(async move {
            if !*self.replied {
                if self.stream.send_success().await.is_err() {
                    return Err(crate::TcpDispatchError::Cancelled);
                }
                *self.replied = true;
            }
            let res = weneed_protocols::native_socks_transport::sniff_buffered_reader(
                self.stream,
                &mut self.prefix,
                dst_port,
                plan,
                capture_http_attrs,
                already_sniffed,
                cancellation,
            )
            .await?;
            if let Some(ref matched) = res {
                self.last_sniff_protocol = Some(matched.protocol);
            }
            Ok(res)
        })
    }
}

async fn serve_sing_mux_tcp_dns_hijack(
    mut sub: InboundMuxStream,
    ctx: &InboundMuxDispatchContext,
    pending: &PendingSocksConnect,
    replied: bool,
    sniff_protocol: Option<weneed_routing_core::SniffProtocol>,
    sniff_prefix: Vec<u8>,
    cancellation: &CancellationToken,
) {
    if !replied && sub.stream.send_success().await.is_err() {
        return;
    }
    let (mut cr, mut cw) = tokio::io::split(sub.stream);
    let _ = weneed_protocols::native_socks_transport::serve_tcp_dns_hijack_split(
        ctx.dispatcher.dns_hijack(),
        Arc::clone(&ctx.vless_identity),
        pending,
        ctx.peer_addr,
        sniff_protocol,
        &mut cr,
        &mut cw,
        sniff_prefix,
        cancellation,
    )
    .await;
}

async fn relay_sing_mux_tcp_ready(
    sub: InboundMuxStream,
    ready: crate::socks_raw_async_session::RawUploadReady,
    ctx: &InboundMuxDispatchContext,
    admitted_policy: Option<AdmittedPolicySession>,
    sniff_prefix: Vec<u8>,
    deadline: Instant,
    cancellation: &CancellationToken,
) {
    let selected_outbound = ready.selected_outbound_index();
    let timeouts = ctx.dispatcher.effective_stream_timeouts(
        Some(&ctx.inbound_tag),
        ctx.user_policy_name(),
        selected_outbound,
    );
    let guarded = ready.with_policy_guard(admitted_policy, timeouts);
    let mut report = AsyncRawSocksSessionReport::new_report();
    let admitted_at = Instant::now();
    let (mut cr, mut cw) = tokio::io::split(sub.stream);
    let observer = NullMuxObserver;
    let _ = Box::pin(guarded.serve_ready_split_io(
        &mut cr,
        &mut cw,
        ctx.local_addr,
        sniff_prefix,
        SocksReplyVersion::V5,
        true,
        deadline,
        admitted_at,
        cancellation,
        &observer,
        &mut report,
    ))
    .await;
    let outbound_tag =
        selected_outbound.and_then(|idx| ctx.outbound_tags.get(idx).map(Box::as_ref));
    let counters = report.counters_mut();
    ctx.stats.record_bytes(
        Some(&ctx.inbound_tag),
        outbound_tag,
        ctx.account_id.as_deref(),
        counters.uplink.committed_bytes,
        counters.downlink.committed_bytes,
    );
}

async fn prepare_sing_mux_tcp_connect(
    sub: InboundMuxStream,
    ctx: &InboundMuxDispatchContext,
) -> Option<(InboundMuxStream, PendingSocksConnect)> {
    if !ctx.tcp_relay {
        let _ = sub.stream.send_error_and_close("TCP relay disabled").await;
        return None;
    }
    let Ok(connect_host) = vless_addr_to_connect_host(&sub.request.destination.address) else {
        let _ = sub.stream.send_error_and_close("invalid destination").await;
        return None;
    };
    let pending = ctx.tcp_pending_connect(connect_host, sub.request.destination.port);
    if !ctx.dispatcher.accepts_target(pending.host()) {
        let _ = sub.stream.send_error_and_close("address rejected").await;
        return None;
    }
    Some((sub, pending))
}

async fn handle_sing_mux_tcp_substream(
    sub: InboundMuxStream,
    ctx: InboundMuxDispatchContext,
    admitted_policy: Option<AdmittedPolicySession>,
    cancellation: CancellationToken,
) {
    let Some((mut sub, pending)) = prepare_sing_mux_tcp_connect(sub, &ctx).await else {
        return;
    };
    let deadline = Instant::now() + ctx.establishment_timeout;
    let mut replied = false;
    match ctx
        .dispatcher
        .precheck_static_route(&pending, ctx.peer_addr, &cancellation)
    {
        Ok(()) => {}
        Err(crate::TcpDispatchError::DnsIntercept) if ctx.dispatcher.dns_hijack().is_some() => {
            let _admitted = admitted_policy;
            serve_sing_mux_tcp_dns_hijack(
                sub,
                &ctx,
                &pending,
                false,
                None,
                Vec::new(),
                &cancellation,
            )
            .await;
            return;
        }
        Err(crate::TcpDispatchError::RouteDropped) => return,
        Err(_) => {
            let _ = sub.stream.send_error_and_close("blocked by route").await;
            return;
        }
    }

    let reg_guard = MuxRegistryGuard::register(&ctx.registry);
    let mut sniff_source = SingMuxSniffSource {
        stream: &mut sub.stream,
        replied: &mut replied,
        prefix: Vec::new(),
        last_sniff_protocol: None,
    };
    let outcome = ctx
        .dispatcher
        .dispatch_socks_with_sniff(
            &pending,
            Some(reg_guard.id),
            deadline,
            &cancellation,
            None,
            ctx.peer_addr,
            Some(&mut sniff_source),
        )
        .await;
    let sniff_prefix = sniff_source.prefix;
    let sniff_protocol = sniff_source.last_sniff_protocol;
    let ready = match outcome {
        Ok(NativeDispatch::UploadReady(r)) => r,
        Err(crate::TcpDispatchError::DnsIntercept) if ctx.dispatcher.dns_hijack().is_some() => {
            let _admitted = admitted_policy;
            serve_sing_mux_tcp_dns_hijack(
                sub,
                &ctx,
                &pending,
                replied,
                sniff_protocol,
                sniff_prefix,
                &cancellation,
            )
            .await;
            return;
        }
        Err(crate::TcpDispatchError::RouteDropped) => return,
        Ok(NativeDispatch::Blocked) | Err(crate::TcpDispatchError::RouteRejected) => {
            if !replied {
                let _ = sub.stream.send_error_and_close("blocked by route").await;
            }
            return;
        }
        Err(_) => {
            if !replied {
                let _ = sub.stream.send_error_and_close("outbound dial failed").await;
            }
            return;
        }
    };
    if !replied && sub.stream.send_success().await.is_err() {
        return;
    }
    relay_sing_mux_tcp_ready(
        sub,
        ready,
        &ctx,
        admitted_policy,
        sniff_prefix,
        deadline,
        &cancellation,
    )
    .await;
}

#[cfg(feature = "tun-tcp")]
async fn handle_sing_mux_udp_packet_addr(
    mut sub: InboundMuxStream,
    ctx: &InboundMuxDispatchContext,
    udp_dispatcher: &Arc<dyn TunUdpDispatcher>,
    fixed_vless: Destination,
    udp_session_permit: Option<crate::connection_budget::InboundUdpSessionPermit>,
    admitted_policy: Option<AdmittedPolicySession>,
    cancellation: &CancellationToken,
) {
    let policy_guard = admitted_policy;
    let policy_watch = policy_guard.as_ref().map(AdmittedPolicySession::watch);
    let rate_limiter = policy_guard
        .as_ref()
        .and_then(|p| p.rate_limiter().cloned());
    let udp_idle_base = ctx
        .dispatcher
        .effective_stream_timeouts(
            Some(&ctx.inbound_tag),
            ctx.account_control.as_ref().and_then(|c| c.policy.as_deref()),
            None,
        )
        .map_or(
            Some(weneed_protocols::connection_policy::DEFAULT_UDP_IDLE_TIMEOUT),
            |t| t.udp_idle,
        );
    if policy_guard
        .as_ref()
        .is_some_and(AdmittedPolicySession::is_expired_or_cancelled)
    {
        let _ = sub.stream.send_error_and_close("policy expired or evicted").await;
        return;
    }
    if sub.stream.send_success().await.is_err() {
        return;
    }
    let mut udp_io = SingMuxUdpStream::new(sub.stream, true, fixed_vless);
    let capture_domain = ctx
        .endpoint_context
        .as_ref()
        .and_then(crate::proxy_protocol::InboundEndpointContext::netns_capture_domain);
    let session_cancel = CancellationToken::new();
    let (pool, mut reply_rx) = weneed_protocols::adaptive_udp_nat_pool::AdaptiveUdpNatPool::new(
        weneed_protocols::adaptive_udp_nat_pool::AdaptiveUdpNatConfig::new(
            Arc::clone(udp_dispatcher),
            ctx.resource_budgets.clone(),
            Some(Arc::clone(&ctx.vless_identity)),
            ctx.peer_addr,
            None,
            ctx.inbound_udp_user(),
            ctx.udp_nat,
            session_cancel.clone(),
        )
        .with_dns_hijack(udp_dispatcher.dns_hijack())
        .with_local_addr(Some(ctx.local_addr))
        .with_capture_domain(capture_domain)
        .with_establishment_timeout(ctx.establishment_timeout)
        .with_source_rewritten(
            ctx.endpoint_context
                .as_ref()
                .is_some_and(crate::proxy_protocol::InboundEndpointContext::is_source_rewritten),
        )
        .with_session_permit(udp_session_permit)
        .with_rate_limiter(rate_limiter)
        .with_udp_idle_policy(udp_idle_base, None),
    );
    loop {
        let idle_deadline = pool.next_policy_idle_deadline();
        tokio::select! {
            biased;
            () = cancellation.cancelled() => break,
            () = async {
                match &policy_watch {
                    Some(w) => w.wait_cancelled_or_expired().await,
                    None => std::future::pending().await,
                }
            } => break,
            () = weneed_protocols::connection_policy::sleep_until_optional(idle_deadline) => {
                pool.evict_idle_by_policy().await;
                if pool.is_session_idle_expired() {
                    break;
                }
            }
            pkt = reply_rx.recv() => {
                let Some(reply) = pkt else { break };
                let vless_src = route_dest_to_vless(&reply.source);
                if udp_io.send_packet(&vless_src, &reply.payload).await.is_err() {
                    break;
                }
            }
            rec = udp_io.recv_packet() => {
                let Ok(Some((dst, data))) = rec else { break };
                if is_forbidden_nested_mux_vless_dest(&dst)
                    || (ctx.is_trojan && is_forbidden_trojan_mux_vless_dest(&dst))
                {
                    continue;
                }
                let Ok(route_dst) = vless_dest_to_route_udp(&dst) else { continue };
                let _ = pool.send_to(route_dst, data).await;
            }
        }
    }
    session_cancel.cancel();
    pool.close().await;
}

#[cfg(feature = "tun-tcp")]
#[allow(
    clippy::too_many_lines,
    reason = "connected sing-mux UDP substream handles policy watch, DNS hijack, rateLimit, and idle timeout in one loop"
)]
async fn handle_sing_mux_udp_connected(
    mut sub: InboundMuxStream,
    ctx: &InboundMuxDispatchContext,
    udp_dispatcher: &Arc<dyn TunUdpDispatcher>,
    fixed_vless: Destination,
    udp_session_permit: Option<crate::connection_budget::InboundUdpSessionPermit>,
    admitted_policy: Option<AdmittedPolicySession>,
    cancellation: &CancellationToken,
) {
    let _udp_session_permit = udp_session_permit;
    let policy_guard = admitted_policy;
    let policy_watch = policy_guard.as_ref().map(AdmittedPolicySession::watch);
    if policy_guard
        .as_ref()
        .is_some_and(AdmittedPolicySession::is_expired_or_cancelled)
    {
        let _ = sub.stream.send_error_and_close("policy expired or evicted").await;
        return;
    }
    let Ok(route_dst) = vless_dest_to_route_udp(&fixed_vless) else {
        let _ = sub
            .stream
            .send_error_and_close("invalid UDP destination")
            .await;
        return;
    };
    let deadline = Instant::now() + ctx.establishment_timeout;
    let target_port = route_dst.port();
    let open_fut = ctx.open_udp_destination(udp_dispatcher, route_dst, deadline, cancellation);
    let open = tokio::select! {
        biased;
        () = async {
            match &policy_watch {
                Some(w) => w.wait_cancelled_or_expired().await,
                None => std::future::pending().await,
            }
        } => {
            let _ = sub.stream.send_error_and_close("policy expired or evicted").await;
            return;
        }
        res = open_fut => res,
    };
    let open = match open {
        Ok(open) => open,
        Err(crate::tun_udp_outbound::TunUdpError::Dispatch(
            crate::TcpDispatchError::DnsIntercept,
        )) if udp_dispatcher.dns_hijack().is_some() => {
            let source_rewritten = ctx
                .endpoint_context
                .as_ref()
                .is_some_and(crate::proxy_protocol::InboundEndpointContext::is_source_rewritten);
            let capture_domain = ctx
                .endpoint_context
                .as_ref()
                .and_then(crate::proxy_protocol::InboundEndpointContext::netns_capture_domain);
            let user = ctx.inbound_udp_user();
            let Ok(open) = weneed_protocols::udp_hooks::TunUdpConnection::open_dns_hijack(
                udp_dispatcher.dns_hijack(),
                weneed_protocols::udp_hooks::UdpDnsHijackRequest {
                    identity: Arc::clone(&ctx.vless_identity),
                    source: ctx.peer_addr,
                    target_port,
                    source_rewritten,
                    user: &user,
                    capture_domain,
                },
                cancellation.clone(),
            ) else {
                let _ = sub.stream.send_error_and_close("DNS hijack failed").await;
                return;
            };
            open
        }
        Err(_) => {
            let _ = sub.stream.send_error_and_close("UDP dispatch failed").await;
            return;
        }
    };
    let Some(conn) = open.connection else {
        let _ = sub.stream.send_error_and_close("UDP blocked").await;
        return;
    };
    let _open_stream = open.stream;
    let rate_limiter = policy_guard
        .as_ref()
        .and_then(|p| p.rate_limiter().cloned());
    let udp_idle = ctx
        .dispatcher
        .effective_stream_timeouts(
            Some(&ctx.inbound_tag),
            ctx.account_control.as_ref().and_then(|c| c.policy.as_deref()),
            Some(open.outbound_index),
        )
        .map_or(
            Some(weneed_protocols::connection_policy::DEFAULT_UDP_IDLE_TIMEOUT),
            |t| t.udp_idle,
        );
    if sub.stream.send_success().await.is_err() {
        return;
    }
    let mut udp_io = SingMuxUdpStream::new(sub.stream, false, fixed_vless);
    let (mut r, mut w) = conn.split();
    let mut last_active = tokio::time::Instant::now();
    loop {
        let idle_deadline = udp_idle.map(|d| last_active + d);
        tokio::select! {
            biased;
            () = cancellation.cancelled() => break,
            () = async {
                match &policy_watch {
                    Some(w) => w.wait_cancelled_or_expired().await,
                    None => std::future::pending().await,
                }
            } => break,
            () = weneed_protocols::connection_policy::sleep_until_optional(idle_deadline) => break,
            rec = udp_io.recv_packet() => {
                match rec {
                    Ok(Some((_d, data))) => {
                        if let Some(limiter) = rate_limiter.as_ref()
                            && limiter.try_consume_udp_upload(data.len()).is_err()
                        {
                            continue;
                        }
                        if w.send(&data).await.is_err() { break; }
                        last_active = tokio::time::Instant::now();
                    }
                    _ => break,
                }
            }
            dn = r.recv() => {
                match dn {
                    Ok(data) => {
                        if let Some(limiter) = rate_limiter.as_ref()
                            && limiter.try_consume_udp_download(data.len()).is_err()
                        {
                            continue;
                        }
                        if udp_io.send_packet(&Destination { address: Address::Ipv4(std::net::Ipv4Addr::UNSPECIFIED), port: 0 }, &data).await.is_err() {
                            break;
                        }
                        last_active = tokio::time::Instant::now();
                    }
                    Err(_) => break,
                }
            }
        }
    }
}

#[cfg(feature = "tun-tcp")]
async fn handle_sing_mux_udp_substream(
    sub: InboundMuxStream,
    ctx: InboundMuxDispatchContext,
    admitted_policy: Option<AdmittedPolicySession>,
    cancellation: CancellationToken,
) {
    if !ctx.allow_udp || !ctx.udp_relay {
        let _ = sub.stream.send_error_and_close("UDP relay disabled").await;
        return;
    }
    let Some(udp_dispatcher) = ctx.udp_dispatcher.as_ref() else {
        let _ = sub
            .stream
            .send_error_and_close("UDP dispatcher unavailable")
            .await;
        return;
    };
    let packet_addr = (sub.request.flags & STREAM_FLAG_ADDR) != 0;
    let fixed_vless = sub.request.destination.clone();
    let Ok(udp_session_permit) =
        weneed_protocols::adaptive_udp_nat_pool::reserve_inbound_udp_nat_session(
            ctx.resource_budgets.as_ref(),
            &ctx.inbound_tag,
            ctx.udp_nat,
        )
    else {
        let _ = sub
            .stream
            .send_error_and_close("maxUdpSessions exceeded")
            .await;
        return;
    };
    if packet_addr {
        handle_sing_mux_udp_packet_addr(
            sub,
            &ctx,
            udp_dispatcher,
            fixed_vless,
            udp_session_permit,
            admitted_policy,
            &cancellation,
        )
        .await;
    } else {
        handle_sing_mux_udp_connected(
            sub,
            &ctx,
            udp_dispatcher,
            fixed_vless,
            udp_session_permit,
            admitted_policy,
            &cancellation,
        )
        .await;
    }
}

pub(super) async fn handle_sing_mux_substream(
    sub: InboundMuxStream,
    ctx: InboundMuxDispatchContext,
    cancellation: CancellationToken,
) {
    if is_sing_mux_destination(&sub.request.destination)
        || sub.request.is_forbidden_substream_destination()
        || is_forbidden_nested_mux_vless_dest(&sub.request.destination)
        || (ctx.is_trojan && is_forbidden_trojan_mux_vless_dest(&sub.request.destination))
    {
        let _ = sub
            .stream
            .send_error_and_close("nested multiplex or forbidden target is rejected")
            .await;
        return;
    }
    let (_permit, admitted_policy) = match ctx.admit_substream_opt(CancellationToken::new()) {
        Ok(ok) => ok,
        Err(msg) => {
            let _ = sub.stream.send_error_and_close(msg).await;
            return;
        }
    };
    let is_udp = (sub.request.flags & STREAM_FLAG_UDP) != 0;
    if !is_udp {
        Box::pin(handle_sing_mux_tcp_substream(
            sub,
            ctx,
            admitted_policy,
            cancellation,
        ))
        .await;
        return;
    }

    #[cfg(not(feature = "tun-tcp"))]
    {
        let _ = sub.stream.send_error_and_close("UDP relay disabled").await;
    }

    #[cfg(feature = "tun-tcp")]
    {
        Box::pin(handle_sing_mux_udp_substream(
            sub,
            ctx,
            admitted_policy,
            cancellation,
        ))
        .await;
    }
}

#[cfg(test)]
mod w2_sing_mux_audit_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use weneed_config_adapter::{NativeAccountControl, NativeConnectionPolicyPlan};
    use weneed_protocols::connection_policy::PolicyEnforcer;

    #[test]
    fn a15_mux_carrier_does_not_self_lock_at_max_user_connections_one() {
        let mut policy_cfg = NativeConnectionPolicyPlan::default();
        policy_cfg.global.max_user_connections = 1;
        let enforcer = Arc::new(PolicyEnforcer::new(
            policy_cfg,
            Arc::new(crate::NtpClock::new(false)),
        ));
        let control = NativeAccountControl::default();
        let client_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));

        // Outer carrier acquires an uncounted carrier session (holds 0 maxUserConnections slots).
        let carrier = Arc::new(
            enforcer
                .admit_carrier_session("in-mux", None, Some(("user-1", &control)), client_ip)
                .expect("carrier admission must succeed"),
        );

        // First substream acquires the single allowed slot -> succeeds (NO self-lockout!).
        let sub1 = carrier
            .try_admit_substream(CancellationToken::new())
            .expect("first substream must succeed at maxUserConnections=1");

        // Second concurrent substream exceeds maxUserConnections=1 -> rejected!
        assert!(
            carrier.try_admit_substream(CancellationToken::new()).is_err(),
            "second concurrent substream must be rejected at maxUserConnections=1"
        );

        // Dropping first substream releases the slot -> third substream succeeds!
        drop(sub1);
        let sub3 = carrier
            .try_admit_substream(CancellationToken::new())
            .expect("substream after release must succeed");
        drop(sub3);
    }

    #[test]
    fn b20_forbidden_nested_mux_and_trojan_magic_domains_rejected() {
        // Forbidden across ALL protocols (any port, case-insensitive, trailing-dot normalized).
        for dom in [
            "sp.udp-over-tcp.arpa",
            "sp.v2.udp-over-tcp.arpa",
            "v1.mux.cool",
            "sp.mux.sing-box.arpa",
            "SP.MUX.SING-BOX.ARPA.",
            "V1.MUX.COOL.",
        ] {
            assert!(is_forbidden_nested_mux_domain(dom), "must reject {dom}");
            for port in [80u16, 444, 666, 443] {
                let dest = Destination {
                    address: Address::Domain(dom.to_owned()),
                    port,
                };
                assert!(
                    is_forbidden_nested_mux_vless_dest(&dest),
                    "must reject {dom}:{port}"
                );
                let target = MuxTarget {
                    net: crate::vless_reverse::MuxNet::Tcp,
                    port,
                    addr: MuxAddr::Domain(dom.to_owned()),
                };
                assert!(
                    is_forbidden_nested_mux_target(&target),
                    "Mux.Cool must reject {dom}:{port}"
                );
            }
        }

        // sp.packet-addr.v2fly.arpa is rejected specifically for Trojan mux substreams.
        assert!(!is_forbidden_nested_mux_domain("sp.packet-addr.v2fly.arpa"));
        assert!(is_forbidden_trojan_mux_domain("sp.packet-addr.v2fly.arpa"));
        assert!(is_forbidden_trojan_mux_domain("sp.packet-addr.v2fly.arpa."));

        // Normal destination is allowed.
        let normal = Destination {
            address: Address::Domain("example.com".to_owned()),
            port: 443,
        };
        assert!(!is_forbidden_nested_mux_vless_dest(&normal));
        assert!(!is_forbidden_trojan_mux_vless_dest(&normal));
    }
}
