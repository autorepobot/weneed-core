// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeMap;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::task::{Context, Poll};
use std::time::Instant;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;
use tokio::task::{JoinHandle, JoinSet};
use weneed_protocols::hooks::{
    InboundMuxDispatchContext, NonSpinningMuxIo, NullMuxObserver,
};
use weneed_reality_server_flight::CancellationToken;
#[cfg(feature = "udp-relay")]
use weneed_routing_core::Destination as RouteDest;

use crate::AdmittedPolicySession;
use crate::connection_budget::StreamPermit;
use crate::native_socks_transport::{NativeDispatch, NativeFrontendReport, NativeUploadReady};
use crate::socks_async_session::AsyncSocksSessionError;
use crate::socks_handshake::{SocksConnectHost, SocksReplyVersion};
use crate::socks_raw_async_session::AsyncRawSocksSessionReport;
use crate::vless_reverse::{
    MAX_MUX_TCP_CHUNK, MUX_OPT_DATA, MuxFrame, MuxNet, MuxStatus, MuxTarget,
};
#[cfg(feature = "udp-relay")]
use {
    crate::connection_budget::InboundUdpSessionPermit,
    weneed_protocols::udp_hooks::UdpDispatcher,
    weneed_protocols::adaptive_udp_nat_pool::{
        AdaptiveUdpNatConfig, AdaptiveUdpNatPool, AdaptiveUdpReply,
        reserve_inbound_udp_nat_session,
    },
};

use super::client::{MuxCoolCloser, MuxTcpStreamReader, MuxTcpStreamWriter};
#[cfg(feature = "udp-relay")]
use super::migration;
use super::server_sing_mux::{
    InboundMuxDispatchContextExt, is_forbidden_nested_mux_target, is_forbidden_trojan_mux_target,
};
#[cfg(feature = "udp-relay")]
use super::{mux_target_to_route_udp, route_dest_to_mux_target};
use super::{
    MUX_CHANNEL_CAP, MUX_WRITER_CAP, MuxWireMsg, encode_forward_mux_frame,
    mux_addr_to_connect_host, read_forward_mux_frame,
};

enum InboundSubEntry {
    Tcp(mpsc::Sender<Vec<u8>>),
    #[cfg(feature = "udp-relay")]
    Udp {
        tx: mpsc::Sender<(RouteDest, Vec<u8>)>,
        default_dest: RouteDest,
        gid: Option<[u8; 8]>,
    },
}

enum NewFrameAction {
    Continue,
    Break,
    ProtocolError,
}

pub(super) fn mux_end_msg(session_id: u16) -> MuxWireMsg {
    MuxWireMsg::plain(MuxFrame {
        session_id,
        status: MuxStatus::End,
        opt: 0,
        target: None,
        endpoints: None,
        payload: None,
    })
}

fn spawn_mux_cool_server_writer<W>(
    mut wr: W,
    mut writer_rx: mpsc::Receiver<MuxWireMsg>,
    cancel_w: CancellationToken,
) -> JoinHandle<()>
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        loop {
            let msg = tokio::select! {
                biased;
                () = cancel_w.cancelled() => break,
                item = writer_rx.recv() => match item {
                    Some(f) => f,
                    None => break,
                }
            };
            let Ok(encoded) = encode_forward_mux_frame(&msg.frame, msg.global_id) else {
                break;
            };
            let write_res = tokio::select! {
                biased;
                () = cancel_w.cancelled() => break,
                res = async {
                    wr.write_all(&encoded).await?;
                    wr.flush().await
                } => res,
            };
            if write_res.is_err() {
                break;
            }
        }
        if !cancel_w.is_cancelled() {
            let _ = wr.shutdown().await;
        }
    })
}

fn prune_closed_subs(subs: &mut BTreeMap<u16, InboundSubEntry>, sub_tasks: &mut JoinSet<()>) {
    while sub_tasks.try_join_next().is_some() {}
    subs.retain(|_, entry| match entry {
        InboundSubEntry::Tcp(tx) => !tx.is_closed(),
        #[cfg(feature = "udp-relay")]
        InboundSubEntry::Udp { tx, .. } => !tx.is_closed(),
    });
}

struct MuxCoolTcpSubstreamArgs {
    sid: u16,
    port: u16,
    connect_host: SocksConnectHost,
    up_rx: mpsc::Receiver<Vec<u8>>,
    sub_ctx: InboundMuxDispatchContext,
    w_tx: mpsc::Sender<MuxWireMsg>,
    conn_cancel: CancellationToken,
    permit: Option<StreamPermit>,
    admitted_policy: Option<AdmittedPolicySession>,
}

async fn serve_mux_cool_tcp_dns_hijack(
    sub_ctx: &InboundMuxDispatchContext,
    pending: &crate::socks_handshake::PendingSocksConnect,
    sniff_protocol: Option<weneed_routing_core::SniffProtocol>,
    cr: &mut MuxNatReadAdapter,
    cw: &mut MuxNatWriteAdapter,
    sniff_prefix: Vec<u8>,
    conn_cancel: &CancellationToken,
) {
    let _ = weneed_protocols::native_socks_transport::serve_tcp_dns_hijack_split(
        sub_ctx.dispatcher.dns_hijack(),
        Arc::clone(&sub_ctx.identity),
        pending,
        sub_ctx.peer_addr,
        sniff_protocol,
        cr,
        cw,
        sniff_prefix,
        conn_cancel,
    )
    .await;
}

async fn relay_mux_cool_tcp_ready(
    ready: crate::socks_raw_async_session::RawUploadReady,
    sub_ctx: &InboundMuxDispatchContext,
    admitted_policy: Option<AdmittedPolicySession>,
    io: (&mut MuxNatReadAdapter, &mut MuxNatWriteAdapter),
    sniff_prefix: Vec<u8>,
    deadline: Instant,
    conn_cancel: &CancellationToken,
) {
    let (cr, cw) = io;
    let selected_outbound = ready.selected_outbound_index();
    let timeouts = sub_ctx.dispatcher.effective_stream_timeouts(
        Some(&sub_ctx.inbound_tag),
        sub_ctx.user_policy_name(),
        selected_outbound,
    );
    let guarded = ready.with_policy_guard(admitted_policy, timeouts);
    let mut report = AsyncRawSocksSessionReport::new_report();
    let observer = NullMuxObserver;
    let _ = Box::pin(guarded.serve_ready_split_io(
        cr,
        cw,
        sub_ctx.local_addr,
        sniff_prefix,
        SocksReplyVersion::V5,
        true,
        deadline,
        Instant::now(),
        conn_cancel,
        &observer,
        &mut report,
    ))
    .await;
    let outbound_tag =
        selected_outbound.and_then(|idx| sub_ctx.outbound_tags.get(idx).map(Box::as_ref));
    let counters = report.counters_mut();
    sub_ctx.stats.record_bytes(
        Some(&sub_ctx.inbound_tag),
        outbound_tag,
        sub_ctx.account_id.as_deref(),
        counters.uplink.committed_bytes,
        counters.downlink.committed_bytes,
    );
}

fn build_mux_cool_tcp_adapters(
    sid: u16,
    up_rx: mpsc::Receiver<Vec<u8>>,
    w_tx: &mpsc::Sender<MuxWireMsg>,
    conn_cancel: &CancellationToken,
) -> (MuxNatReadAdapter, MuxNatWriteAdapter) {
    let sub_cancel = CancellationToken::new();
    let reader = MuxTcpStreamReader::MuxCool {
        rx: up_rx,
        buf: Vec::new(),
        off: 0,
        cancel: sub_cancel.clone(),
        carrier_cancel: conn_cancel.clone(),
        active: Arc::new(AtomicUsize::new(1)),
    };
    let closer = MuxCoolCloser {
        session_id: sid,
        writer_tx: w_tx.clone(),
        sent: Arc::new(AtomicBool::new(false)),
    };
    let writer = MuxTcpStreamWriter::MuxCool {
        session_id: sid,
        writer_tx: w_tx.clone(),
        closer,
        cancel: sub_cancel,
        end_at: None,
    };
    (
        MuxNatReadAdapter { inner: reader },
        MuxNatWriteAdapter { inner: writer },
    )
}

async fn precheck_mux_cool_tcp_route(
    sub_ctx: &InboundMuxDispatchContext,
    pending: &crate::socks_handshake::PendingSocksConnect,
    cr: &mut MuxNatReadAdapter,
    cw: &mut MuxNatWriteAdapter,
    conn_cancel: &CancellationToken,
) -> bool {
    if !sub_ctx.dispatcher.accepts_target(pending.host()) {
        return false;
    }
    match sub_ctx
        .dispatcher
        .precheck_static_route(pending, sub_ctx.peer_addr, conn_cancel)
    {
        Ok(()) => true,
        Err(crate::TcpDispatchError::DnsIntercept) if sub_ctx.dispatcher.dns_hijack().is_some() => {
            serve_mux_cool_tcp_dns_hijack(
                sub_ctx,
                pending,
                None,
                cr,
                cw,
                Vec::new(),
                conn_cancel,
            )
            .await;
            false
        }
        Err(_) => false,
    }
}

async fn serve_mux_cool_tcp_substream(args: MuxCoolTcpSubstreamArgs) {
    let MuxCoolTcpSubstreamArgs {
        sid,
        port,
        connect_host,
        up_rx,
        sub_ctx,
        w_tx,
        conn_cancel,
        permit,
        admitted_policy,
    } = args;
    let _keep_permit = permit;
    let pending = sub_ctx.tcp_pending_connect(connect_host, port);
    let deadline = Instant::now() + sub_ctx.establishment_timeout;
    let (mut cr, mut cw) = build_mux_cool_tcp_adapters(sid, up_rx, &w_tx, &conn_cancel);

    if !precheck_mux_cool_tcp_route(&sub_ctx, &pending, &mut cr, &mut cw, &conn_cancel).await {
        let _admitted = admitted_policy;
        let _ = w_tx.try_send(mux_end_msg(sid));
        return;
    }

    let reg_guard = sub_ctx.registry.register();
    let mut sniff_source = weneed_protocols::native_socks_transport::BufferedStreamSniffSource::new(
        &mut cr,
        Vec::new(),
    );
    let outcome = sub_ctx
        .dispatcher
        .dispatch_tcp(crate::native_socks_transport::TcpDispatchRequest {
            pending: &pending,
            session_id: Some(reg_guard.id()),
            deadline,
            cancel: &conn_cancel,
            scope: None,
            source: sub_ctx.peer_addr,
            sniff_source: Some(&mut sniff_source),
            report_route_drop: true,
        })
        .await;
    let (sniff_prefix, sniff_protocol) = sniff_source.into_parts();
    let ready = match outcome {
        Ok(NativeDispatch::UploadReady(r)) => r,
        Err(crate::TcpDispatchError::DnsIntercept) if sub_ctx.dispatcher.dns_hijack().is_some() => {
            let _admitted = admitted_policy;
            serve_mux_cool_tcp_dns_hijack(
                &sub_ctx,
                &pending,
                sniff_protocol,
                &mut cr,
                &mut cw,
                sniff_prefix,
                &conn_cancel,
            )
            .await;
            drop(reg_guard);
            let _ = w_tx.try_send(mux_end_msg(sid));
            return;
        }
        _ => {
            drop(reg_guard);
            let _ = w_tx.try_send(mux_end_msg(sid));
            return;
        }
    };
    relay_mux_cool_tcp_ready(
        ready,
        &sub_ctx,
        admitted_policy,
        (&mut cr, &mut cw),
        sniff_prefix,
        deadline,
        &conn_cancel,
    )
    .await;
    drop(reg_guard);
}

#[cfg(feature = "udp-relay")]
fn build_mux_udp_nat_pool(
    sub_ctx: &InboundMuxDispatchContext,
    udp_dispatcher: &Arc<dyn UdpDispatcher>,
    cancel: CancellationToken,
    udp_session_permit: Option<InboundUdpSessionPermit>,
    admitted_policy: Option<&AdmittedPolicySession>,
) -> (Arc<AdaptiveUdpNatPool>, mpsc::Receiver<AdaptiveUdpReply>) {
    let capture_domain = sub_ctx
        .endpoint_context
        .as_ref()
        .and_then(crate::proxy_protocol::InboundEndpointContext::netns_capture_domain);
    let rate_limiter = admitted_policy.and_then(|p| p.rate_limiter().cloned());
    let udp_idle_base = sub_ctx
        .dispatcher
        .effective_stream_timeouts(
            Some(&sub_ctx.inbound_tag),
            sub_ctx
                .account_control
                .as_ref()
                .and_then(|c| c.policy.as_deref()),
            None,
        )
        .map_or(
            Some(weneed_protocols::connection_policy::DEFAULT_UDP_IDLE_TIMEOUT),
            |t| t.udp_idle,
        );
    AdaptiveUdpNatPool::new(
        AdaptiveUdpNatConfig::new(
            Arc::clone(udp_dispatcher),
            sub_ctx.resource_budgets.clone(),
            Some(Arc::clone(&sub_ctx.identity)),
            sub_ctx.peer_addr,
            None,
            sub_ctx.principal.clone(),
            sub_ctx.udp_nat,
            cancel,
        )
        .with_dns_hijack(udp_dispatcher.dns_hijack())
        .with_local_addr(Some(sub_ctx.local_addr))
        .with_capture_domain(capture_domain)
        .with_establishment_timeout(sub_ctx.establishment_timeout)
        .with_source_rewritten(
            sub_ctx
                .endpoint_context
                .as_ref()
                .is_some_and(crate::proxy_protocol::InboundEndpointContext::is_source_rewritten),
        )
        .with_session_permit(udp_session_permit)
        .with_rate_limiter(rate_limiter)
        .with_udp_idle_policy(udp_idle_base, None),
    )
}

#[cfg(feature = "udp-relay")]
struct XudpOpenArgs {
    sid: u16,
    gid: [u8; 8],
    route_dst: RouteDest,
    initial_payload: Option<Vec<u8>>,
    udp_dispatcher: Arc<dyn UdpDispatcher>,
}

#[cfg(feature = "udp-relay")]
struct XudpTaskArgs {
    sub_ctx: InboundMuxDispatchContext,
    udp_dispatcher: Arc<dyn UdpDispatcher>,
    shared: Arc<migration::Session>,
    up_rx: mpsc::Receiver<(RouteDest, Vec<u8>)>,
    permit: Option<StreamPermit>,
    admitted_policy: Option<AdmittedPolicySession>,
    udp_session_permit: Option<InboundUdpSessionPermit>,
}

#[cfg(feature = "udp-relay")]
async fn run_xudp_association(args: XudpTaskArgs) {
    let XudpTaskArgs {
        sub_ctx,
        udp_dispatcher,
        shared,
        mut up_rx,
        permit,
        admitted_policy,
        udp_session_permit,
    } = args;
    let policy_watch = admitted_policy.as_ref().map(AdmittedPolicySession::watch);
    let (pool, mut reply_rx) = build_mux_udp_nat_pool(
        &sub_ctx,
        &udp_dispatcher,
        shared.cancel.clone(),
        udp_session_permit,
        admitted_policy.as_ref(),
    );
    loop {
        let idle_deadline = pool.next_policy_idle_deadline();
        tokio::select! {
            biased;
            () = shared.cancel.cancelled() => break,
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
            pkt = up_rx.recv() => {
                let Some((destination, payload)) = pkt else { break };
                // A rejected datagram affects only its destination. Cancellation
                // closes the whole association, even during a pending open.
                tokio::select! {
                    biased;
                    () = shared.cancel.cancelled() => break,
                    sent = pool.send_to(destination, payload) => {
                        if sent.is_err() && shared.cancel.is_cancelled() { break; }
                    }
                }
            }
            dn = reply_rx.recv() => {
                let Some(reply) = dn else { break };
                shared.deliver(|session_id| MuxWireMsg::plain(MuxFrame {
                    session_id,
                    status: MuxStatus::Keep,
                    opt: MUX_OPT_DATA,
                    target: Some(route_dest_to_mux_target(&reply.source, MuxNet::Udp)),
                    endpoints: None,
                    payload: Some(reply.payload),
                })).await;
            }
        }
    }
    shared.cancel.cancel();
    pool.close().await;
    // An End acknowledgement must not precede the release of its permits.
    drop(admitted_policy);
    drop(permit);
    let (id, writer) = shared.current();
    // The transport may already be closed or draining a full output queue.
    match writer.try_send(mux_end_msg(id)) {
        Ok(()) | Err(mpsc::error::TrySendError::Full(_) | mpsc::error::TrySendError::Closed(_)) => {}
    }
}

#[cfg(feature = "udp-relay")]
fn open_xudp_global_substream(
    state: &mut MuxCoolLoopState<'_>,
    args: XudpOpenArgs,
) -> NewFrameAction {
    let XudpOpenArgs { sid, gid, route_dst, initial_payload, udp_dispatcher } = args;
    let key = (state.ctx.inbound_tag.clone(), state.ctx.account_user_id, gid);
    let route = (sid, state.writer_tx.clone());
    let session = migration::attach(&state.ctx.xudp_global, key, route, |route| {
        let cancel = CancellationToken::new();
        let (permit, admitted_policy) = state.ctx.admit_substream_opt(cancel.clone()).ok()?;
        let udp_session_permit = reserve_inbound_udp_nat_session(
            state.ctx.resource_budgets.as_ref(),
            &state.ctx.inbound_tag,
            state.ctx.udp_nat,
        ).ok()?;
        let (up_tx, up_rx) = mpsc::channel(MUX_CHANNEL_CAP);
        let policy = admitted_policy.as_ref().map(AdmittedPolicySession::watch);
        let shared = migration::Session::new(up_tx, route, cancel, policy);
        let mut sub_ctx = state.ctx.clone();
        sub_ctx.endpoint_context = sub_ctx
            .endpoint_context
            .map(crate::proxy_protocol::InboundEndpointContext::without_brutal_tcp);
        let task = run_xudp_association(XudpTaskArgs {
            sub_ctx,
            udp_dispatcher,
            shared: Arc::clone(&shared),
            up_rx,
            permit,
            admitted_policy,
            udp_session_permit,
        });
        Some((shared, task))
    });
    let reject = || {
        if state.writer_tx.try_send(mux_end_msg(sid)).is_ok() {
            NewFrameAction::Continue
        } else {
            NewFrameAction::Break
        }
    };
    let Some(session) = session else { return reject() };
    if let Some(p) = initial_payload.filter(|packet| !packet.is_empty()) {
        match session.uplink.try_send((route_dst.clone(), p)) {
            // Keep the bounded UDP drop policy for a saturated association.
            Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {}
            Err(mpsc::error::TrySendError::Closed(_)) => return reject(),
        }
    }
    state.subs.insert(sid, InboundSubEntry::Udp {
        tx: session.uplink.clone(),
        default_dest: route_dst,
        gid: Some(gid),
    });
    NewFrameAction::Continue
}

#[cfg(feature = "udp-relay")]
fn open_local_udp_substream(
    state: &mut MuxCoolLoopState<'_>,
    sid: u16,
    route_dst: RouteDest,
    initial_payload: Option<Vec<u8>>,
    udp_dispatcher: Arc<dyn UdpDispatcher>,
) {
    let Ok((permit, admitted_policy)) = state.ctx.admit_substream_opt(CancellationToken::new()) else {
        let _ = state.writer_tx.try_send(mux_end_msg(sid));
        return;
    };
    let Ok(udp_session_permit) = reserve_inbound_udp_nat_session(
        state.ctx.resource_budgets.as_ref(),
        &state.ctx.inbound_tag,
        state.ctx.udp_nat,
    ) else {
        let _ = state.writer_tx.try_send(mux_end_msg(sid));
        return;
    };
    let (up_tx, mut up_rx) = mpsc::channel::<(RouteDest, Vec<u8>)>(MUX_CHANNEL_CAP);
    if let Some(p) = initial_payload
        && !p.is_empty()
    {
        let _ = up_tx.try_send((route_dst.clone(), p));
    }
    state.subs.insert(
        sid,
        InboundSubEntry::Udp {
            tx: up_tx,
            default_dest: route_dst,
            gid: None,
        },
    );
    let w_tx = state.writer_tx.clone();
    let sub_cancel = state.cancellation.clone();
    let sub_ctx = state.ctx.clone();
    state.sub_tasks.spawn(async move {
        let keep_permit = permit;
        let policy_guard = admitted_policy;
        let policy_watch = policy_guard.as_ref().map(AdmittedPolicySession::watch);
        let session_cancel = CancellationToken::new();
        let (pool, mut reply_rx) = build_mux_udp_nat_pool(
            &sub_ctx,
            &udp_dispatcher,
            session_cancel.clone(),
            udp_session_permit,
            policy_guard.as_ref(),
        );
        loop {
            let idle_deadline = pool.next_policy_idle_deadline();
            tokio::select! {
                biased;
                () = sub_cancel.cancelled() => break,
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
                pkt = up_rx.recv() => {
                    let Some((dst, p)) = pkt else { break };
                    let _ = pool.send_to(dst, p).await;
                }
                dn = reply_rx.recv() => {
                    let Some(reply) = dn else { break };
                    if w_tx.send(MuxWireMsg::plain(MuxFrame {
                        session_id: sid,
                        status: MuxStatus::Keep,
                        opt: MUX_OPT_DATA,
                        target: Some(route_dest_to_mux_target(&reply.source, MuxNet::Udp)),
                        endpoints: None,
                        payload: Some(reply.payload),
                    })).await.is_err() {
                        break;
                    }
                }
            }
        }
        session_cancel.cancel();
        pool.close().await;
        // Release policy/stream permits before sending the End frame so a
        // client waiting on End sees the slot already freed.
        drop(policy_guard);
        drop(keep_permit);
        let _ = w_tx.try_send(mux_end_msg(sid));
    });
}

struct MuxCoolLoopState<'a> {
    per_conn_limit: usize,
    ctx: &'a InboundMuxDispatchContext,
    writer_tx: &'a mpsc::Sender<MuxWireMsg>,
    cancellation: &'a CancellationToken,
    subs: &'a mut BTreeMap<u16, InboundSubEntry>,
    sub_tasks: &'a mut JoinSet<()>,
}

async fn open_mux_cool_tcp_substream(
    state: &mut MuxCoolLoopState<'_>,
    frame: MuxFrame,
    target: &MuxTarget,
) -> NewFrameAction {
    if state.ctx.is_vision {
        return NewFrameAction::ProtocolError;
    }
    if !state.ctx.tcp_relay {
        let _ = state.writer_tx.send(mux_end_msg(frame.session_id)).await;
        return NewFrameAction::Continue;
    }
    let Ok(connect_host) = mux_addr_to_connect_host(&target.addr) else {
        let _ = state.writer_tx.try_send(mux_end_msg(frame.session_id));
        return NewFrameAction::Continue;
    };
    let Ok((permit, admitted_policy)) = state.ctx.admit_substream_opt(CancellationToken::new()) else {
        let _ = state.writer_tx.try_send(mux_end_msg(frame.session_id));
        return NewFrameAction::Continue;
    };
    let (up_tx, up_rx) = mpsc::channel::<Vec<u8>>(MUX_CHANNEL_CAP);
    if let Some(p) = frame.payload
        && !p.is_empty()
    {
        let _ = up_tx.try_send(p);
    }
    state
        .subs
        .insert(frame.session_id, InboundSubEntry::Tcp(up_tx));
    let args = MuxCoolTcpSubstreamArgs {
        sid: frame.session_id,
        port: target.port,
        connect_host,
        up_rx,
        sub_ctx: state.ctx.clone(),
        w_tx: state.writer_tx.clone(),
        conn_cancel: state.cancellation.clone(),
        permit,
        admitted_policy,
    };
    state.sub_tasks.spawn(serve_mux_cool_tcp_substream(args));
    NewFrameAction::Continue
}

async fn handle_mux_cool_new_frame(
    state: &mut MuxCoolLoopState<'_>,
    frame: MuxFrame,
    global_id: Option<[u8; 8]>,
) -> NewFrameAction {
    let Some(target) = frame.target.clone() else {
        return NewFrameAction::Break;
    };
    if is_forbidden_nested_mux_target(&target)
        || (state.ctx.is_trojan && is_forbidden_trojan_mux_target(&target))
    {
        let _ = state.writer_tx.send(mux_end_msg(frame.session_id)).await;
        return NewFrameAction::Continue;
    }
    prune_closed_subs(state.subs, state.sub_tasks);
    if state.subs.contains_key(&frame.session_id)
        || (state.per_conn_limit > 0 && state.subs.len() >= state.per_conn_limit)
    {
        let _ = state.writer_tx.send(mux_end_msg(frame.session_id)).await;
        return NewFrameAction::Continue;
    }
    if target.net == MuxNet::Tcp {
        return open_mux_cool_tcp_substream(state, frame, &target).await;
    }

    #[cfg(not(feature = "udp-relay"))]
    {
        let _ = global_id;
        let _ = state.writer_tx.try_send(mux_end_msg(frame.session_id));
    }
    #[cfg(feature = "udp-relay")]
    {
        if !state.ctx.allow_udp || !state.ctx.udp_relay {
            let _ = state.writer_tx.try_send(mux_end_msg(frame.session_id));
            return NewFrameAction::Continue;
        }
        let Some(udp_dispatcher) = state.ctx.udp_dispatcher.clone() else {
            return NewFrameAction::Continue;
        };
        let Ok(route_dst) = mux_target_to_route_udp(&target) else {
            return NewFrameAction::Continue;
        };
        let sid = frame.session_id;
        if let Some(gid) = global_id.filter(|g| *g != [0u8; 8]) {
            return open_xudp_global_substream(
                state,
                XudpOpenArgs {
                    sid,
                    gid,
                    route_dst,
                    initial_payload: frame.payload,
                    udp_dispatcher,
                },
            );
        }
        open_local_udp_substream(state, sid, route_dst, frame.payload, udp_dispatcher);
    }
    NewFrameAction::Continue
}

async fn handle_mux_cool_keep_frame(
    ctx: &InboundMuxDispatchContext,
    subs: &BTreeMap<u16, InboundSubEntry>,
    frame: MuxFrame,
) {
    let Some(p) = frame.payload else {
        return;
    };
    if p.is_empty() {
        return;
    }
    let Some(entry) = subs.get(&frame.session_id) else {
        return;
    };
    match entry {
        InboundSubEntry::Tcp(tx) => {
            let _ = tx.send(p).await;
        }
        #[cfg(feature = "udp-relay")]
        InboundSubEntry::Udp {
            tx, default_dest, ..
        } => {
            let pkt_dest = if let Some(ref t) = frame.target {
                if is_forbidden_nested_mux_target(t)
                    || (ctx.is_trojan && is_forbidden_trojan_mux_target(t))
                {
                    return;
                }
                let Ok(d) = mux_target_to_route_udp(t) else {
                    return;
                };
                d
            } else {
                default_dest.clone()
            };
            let _ = tx.send((pkt_dest, p)).await;
        }
    }
    #[cfg(not(feature = "udp-relay"))]
    let _ = ctx;
}

#[cfg(feature = "udp-relay")]
fn handle_mux_cool_end_frame(
    ctx: &InboundMuxDispatchContext,
    writer: &mpsc::Sender<MuxWireMsg>,
    subs: &mut BTreeMap<u16, InboundSubEntry>,
    session_id: u16,
) {
    let removed = subs.remove(&session_id);
    if let Some(InboundSubEntry::Udp { gid: Some(gid), .. }) = removed {
        let key = (ctx.inbound_tag.clone(), ctx.account_user_id, gid);
        migration::disconnect(&ctx.xudp_global, &key, session_id, writer);
    }
}

pub(crate) async fn serve_inbound_forward_mux_cool_io<IO>(
    stream: IO,
    ctx: InboundMuxDispatchContext,
    cancellation: &CancellationToken,
) -> Result<(), AsyncSocksSessionError>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut rd, wr) = tokio::io::split(NonSpinningMuxIo(stream));
    let (writer_tx, writer_rx) = mpsc::channel::<MuxWireMsg>(MUX_WRITER_CAP);
    let writer_task = spawn_mux_cool_server_writer(wr, writer_rx, cancellation.clone());

    let mut subs: BTreeMap<u16, InboundSubEntry> = BTreeMap::new();
    let mut sub_tasks = JoinSet::new();
    let per_conn_limit = usize::try_from(ctx.max_streams_per_connection).unwrap_or(usize::MAX);
    // A VLESS Vision account receiving empty `addons.flow == ""` with `Command = 3`
    // is permitted only as single-session XUDP (`SessionID == 0 && TargetNetwork == 0x02`).
    let empty_flow_vision_xudp_only = !ctx.is_vision && !ctx.tcp_relay;
    let mut empty_flow_vision_first_seen = false;
    let mut protocol_error = false;

    loop {
        prune_closed_subs(&mut subs, &mut sub_tasks);
        let next = tokio::select! {
            biased;
            () = cancellation.cancelled() => break,
            joined = sub_tasks.join_next(), if !sub_tasks.is_empty() => {
                let _ = joined;
                continue;
            }
            res = read_forward_mux_frame(&mut rd) => res,
        };
        let Ok((frame, global_id)) = next else {
            break;
        };
        if empty_flow_vision_xudp_only {
            if !validate_empty_flow_vision_xudp_frame(empty_flow_vision_first_seen, &frame) {
                protocol_error = true;
                break;
            }
            empty_flow_vision_first_seen = true;
        }
        match frame.status {
            MuxStatus::KeepAlive => {}
            MuxStatus::New => {
                let mut state = MuxCoolLoopState {
                    per_conn_limit,
                    ctx: &ctx,
                    writer_tx: &writer_tx,
                    cancellation,
                    subs: &mut subs,
                    sub_tasks: &mut sub_tasks,
                };
                match handle_mux_cool_new_frame(&mut state, frame, global_id).await {
                    NewFrameAction::Continue => {}
                    NewFrameAction::Break => break,
                    NewFrameAction::ProtocolError => {
                        protocol_error = true;
                        break;
                    }
                }
            }
            MuxStatus::Keep => {
                handle_mux_cool_keep_frame(&ctx, &subs, frame).await;
            }
            MuxStatus::End => {
                #[cfg(feature = "udp-relay")]
                handle_mux_cool_end_frame(&ctx, &writer_tx, &mut subs, frame.session_id);
                #[cfg(not(feature = "udp-relay"))]
                let _ = subs.remove(&frame.session_id);
            }
        }
    }

    if protocol_error {
        drop(subs);
        sub_tasks.abort_all();
        while sub_tasks.join_next().await.is_some() {}
        drop(writer_tx);
        writer_task.abort();
        let _ = writer_task.await;
        return Err(crate::SocksSessionError::Handshake(
            crate::SocksHandshakeIoError::Read {
                kind: io::ErrorKind::InvalidData,
            },
        )
        .into());
    }

    // Do not cancel or evict GlobalID XUDP sessions on carrier EOF so a new
    // carrier reusing the same GlobalID can migrate the shared UDP NAT socket;
    // explicit MuxStatus::End, the 120s idle timeout, and shutdown handle cleanup.
    drop(subs);
    while sub_tasks.join_next().await.is_some() {}
    drop(writer_tx);
    let _ = writer_task.await;
    Ok(())
}

pub(super) struct MuxNatReadAdapter {
    pub(super) inner: MuxTcpStreamReader,
}

impl AsyncRead for MuxNatReadAdapter {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let MuxTcpStreamReader::MuxCool {
            rx,
            buf: cache,
            off,
            cancel,
            ..
        } = &mut self.inner
        {
            if cancel.is_cancelled() {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::Interrupted)));
            }
            if let Some(avail) = cache.get(*off..)
                && !avail.is_empty()
            {
                let take = avail.len().min(buf.remaining());
                if let Some(chunk) = avail.get(..take) {
                    buf.put_slice(chunk);
                }
                *off = off.saturating_add(take);
                if *off >= cache.len() {
                    *off = 0;
                    cache.clear();
                }
                return Poll::Ready(Ok(()));
            }
            loop {
                match rx.poll_recv(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(None) => return Poll::Ready(Ok(())),
                    Poll::Ready(Some(data)) if data.is_empty() => {}
                    Poll::Ready(Some(data)) => {
                        let take = data.len().min(buf.remaining());
                        if let Some(chunk) = data.get(..take) {
                            buf.put_slice(chunk);
                        }
                        if take < data.len() {
                            *cache = data;
                            *off = take;
                        }
                        return Poll::Ready(Ok(()));
                    }
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

pub(super) struct MuxNatWriteAdapter {
    pub(super) inner: MuxTcpStreamWriter,
}

impl AsyncWrite for MuxNatWriteAdapter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let MuxTcpStreamWriter::MuxCool {
            session_id,
            writer_tx,
            cancel,
            ..
        } = &mut self.inner
        {
            if cancel.is_cancelled() {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::Interrupted)));
            }
            let take = buf.len().min(MAX_MUX_TCP_CHUNK);
            if take == 0 {
                return Poll::Ready(Ok(0));
            }
            let Some(chunk) = buf.get(..take) else {
                return Poll::Ready(Ok(0));
            };
            match writer_tx.try_send(MuxWireMsg::plain(MuxFrame {
                session_id: *session_id,
                status: MuxStatus::Keep,
                opt: MUX_OPT_DATA,
                target: None,
                endpoints: None,
                payload: Some(chunk.to_vec()),
            })) {
                Ok(()) => Poll::Ready(Ok(take)),
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)))
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            }
        } else {
            Poll::Ready(Ok(buf.len()))
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let MuxTcpStreamWriter::MuxCool { closer, .. } = &self.inner {
            closer.emit_end();
        }
        Poll::Ready(Ok(()))
    }
}

fn validate_empty_flow_vision_xudp_frame(first_seen: bool, frame: &MuxFrame) -> bool {
    if first_seen {
        frame.session_id == 0
            && frame.target.as_ref().is_none_or(|t| t.net == MuxNet::Udp)
    } else {
        matches!(frame.status, MuxStatus::New)
            && frame.session_id == 0
            && frame.target.as_ref().is_some_and(|t| t.net == MuxNet::Udp)
    }
}

#[cfg(test)]
mod empty_flow_vision_xudp_tests {
    use super::*;
    use crate::vless_reverse::MuxAddr;
    use std::net::Ipv4Addr;

    fn udp_target() -> MuxTarget {
        MuxTarget {
            net: MuxNet::Udp,
            port: 53,
            addr: MuxAddr::Ipv4(Ipv4Addr::LOCALHOST.octets()),
        }
    }

    fn tcp_target() -> MuxTarget {
        MuxTarget {
            net: MuxNet::Tcp,
            port: 80,
            addr: MuxAddr::Ipv4(Ipv4Addr::LOCALHOST.octets()),
        }
    }

    #[test]
    fn empty_flow_vision_command3_enforces_session_id_zero_and_udp_only() {
        // Positive: initial New frame with SessionID == 0 and UDP target succeeds.
        let ok_new = MuxFrame {
            session_id: 0,
            status: MuxStatus::New,
            opt: MUX_OPT_DATA,
            target: Some(udp_target()),
            endpoints: None,
            payload: Some(b"hi".to_vec()),
        };
        assert!(validate_empty_flow_vision_xudp_frame(false, &ok_new));

        // Positive: follow-up Keep/End frames with SessionID == 0 and UDP/None target succeed.
        let ok_keep = MuxFrame {
            session_id: 0,
            status: MuxStatus::Keep,
            opt: MUX_OPT_DATA,
            target: None,
            endpoints: None,
            payload: Some(b"more".to_vec()),
        };
        assert!(validate_empty_flow_vision_xudp_frame(true, &ok_keep));

        // Negative: SessionID != 0 rejected on initial and subsequent frames.
        let bad_sid_new = MuxFrame { session_id: 1, ..ok_new.clone() };
        assert!(!validate_empty_flow_vision_xudp_frame(false, &bad_sid_new));
        let bad_sid_keep = MuxFrame { session_id: 2, ..ok_keep.clone() };
        assert!(!validate_empty_flow_vision_xudp_frame(true, &bad_sid_keep));

        // Negative: TCP target rejected even with SessionID == 0.
        let bad_tcp = MuxFrame {
            target: Some(tcp_target()),
            ..ok_new.clone()
        };
        assert!(!validate_empty_flow_vision_xudp_frame(false, &bad_tcp));
        assert!(!validate_empty_flow_vision_xudp_frame(true, &bad_tcp));

        // Negative: initial frame not New is rejected.
        assert!(!validate_empty_flow_vision_xudp_frame(false, &ok_keep));
    }

    fn mux_context(is_vision: bool, is_trojan: bool) -> InboundMuxDispatchContext {
        use std::net::{IpAddr, SocketAddr};

        struct DummyTcpDispatcher;
        impl weneed_protocols::native_socks_transport::NativeTcpDispatcher for DummyTcpDispatcher {
            type Session = weneed_protocols::socks_raw_async_session::RawUploadReady;

            fn dispatch_tcp<'a>(
                &'a self,
                _request: crate::native_socks_transport::TcpDispatchRequest<'a>,
            ) -> weneed_protocols::native_socks_transport::NativeFuture<
                'a,
                Result<
                    weneed_protocols::native_socks_transport::NativeDispatch<Self::Session>,
                    crate::TcpDispatchError,
                >,
            > {
                Box::pin(async { Err(crate::TcpDispatchError::RouteRejected) })
            }
        }

        InboundMuxDispatchContext {
            inbound_tag: "test-mux".into(),
            identity: Arc::new(weneed_routing_core::InboundIdentity::new(
                "test-mux",
                weneed_routing_core::InboundProtocol::Vless,
            )),
            peer_addr: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50000)),
            local_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            allow_udp: true,
            tcp_relay: false,
            udp_relay: true,
            udp_nat: weneed_config_adapter::NativeTunUdpNatPlan::default(),
            is_vision,
            is_trojan,
            account_id: None,
            principal: weneed_routing_core::InboundPrincipal::default(),
            account_control: None,
            account_user_id: [0u8; 16],
            dispatcher: Arc::new(DummyTcpDispatcher),
            registry: Arc::new(crate::vless_raw_state::RawRegistry::default()),
            #[cfg(feature = "udp-relay")]
            udp_dispatcher: None,
            stats: Arc::new(crate::stats_runtime::StatsCollector::from_plan(
                &weneed_config_adapter::NativeStatsPlan::default(),
            )) as crate::stats_runtime::DynStatsCollector,
            outbound_tags: Arc::from(Vec::<Box<str>>::new()),
            streams: crate::connection_budget::StreamBudget::default(),
            establishment_timeout: std::time::Duration::from_secs(5),
            max_streams_per_connection: 64,
            xudp_global: Arc::new(weneed_protocols::hooks::NoopXudpMigrationTable),
            resource_budgets: None,
            endpoint_context: None,
            brutal: None,
            parent_policy: None,
        }
    }

    #[test]
    fn mux_substreams_preserve_account_kind_and_independent_route_metadata() {
        use weneed_protocols::native_socks_transport::build_tcp_dns_hijack_context;
        use weneed_protocols::socks_handshake::SocksConnectHost;
        use weneed_protocols::stats_hooks::StatsUserRef;
        use weneed_routing_core::{
            InboundIdentity, InboundPrincipal, InboundProtocol, OwnedInboundUser,
        };

        for (protocol, user, expected, route_id) in [
            (
                InboundProtocol::Shadowsocks,
                OwnedInboundUser::Account {
                    protocol: weneed_routing_core::AccountProtocol::Shadowsocks,
                    account_id: "ss-id".into(),
                    name: "shared".into(),
                },
                StatsUserRef::Account {
                    protocol: weneed_routing_core::AccountProtocol::Shadowsocks,
                    account_id: "ss-id",
                    name: Some("shared"),
                },
                None,
            ),
            (
                InboundProtocol::Trojan,
                OwnedInboundUser::Account {
                    protocol: weneed_routing_core::AccountProtocol::Trojan,
                    account_id: "tr-id".into(),
                    name: "shared".into(),
                },
                StatsUserRef::Account {
                    protocol: weneed_routing_core::AccountProtocol::Trojan,
                    account_id: "tr-id",
                    name: Some("shared"),
                },
                None,
            ),
            (
                InboundProtocol::Vless,
                OwnedInboundUser::Vless {
                    uuid: [1; 16],
                    name: "shared".into(),
                },
                StatsUserRef::Vless {
                    uuid: [1; 16],
                    name: Some("shared"),
                },
                Some(0),
            ),
            (
                InboundProtocol::Vmess,
                OwnedInboundUser::Vmess {
                    uuid: [2; 16],
                    name: "shared".into(),
                },
                StatsUserRef::Vmess {
                    uuid: [2; 16],
                    name: Some("shared"),
                },
                None,
            ),
        ] {
            let mut context = mux_context(false, protocol == InboundProtocol::Trojan);
            context.identity = Arc::new(InboundIdentity::new("test-mux", protocol));
            context.principal =
                InboundPrincipal::authenticated(user.clone()).with_route_id(route_id);
            let pending =
                context.tcp_pending_connect(SocksConnectHost::Ip(Ipv4Addr::LOCALHOST.into()), 53);
            assert_eq!(pending.stats_user(), Some(expected));
            assert_eq!(
                pending.routing_user().map(OwnedInboundUser::from_borrowed),
                Some(user.clone())
            );
            let dns = build_tcp_dns_hijack_context(&pending, None, None);
            assert_eq!(
                (dns.inbound_user, dns.inbound_route_id),
                (Some(user), route_id)
            );
        }
    }

    #[tokio::test]
    async fn vision_mux_cool_tcp_substream_returns_protocol_error_for_vless_and_trojan() {
        let tcp_frame = MuxFrame {
            session_id: 1,
            status: MuxStatus::New,
            opt: MUX_OPT_DATA,
            target: Some(tcp_target()),
            endpoints: None,
            payload: None,
        };

        // Both VLESS Vision XUDP (is_vision=true, is_trojan=false) AND Trojan Vision
        // (is_vision=true, is_trojan=true) must return ProtocolError to tear down the carrier!
        for is_trojan in [false, true] {
            let ctx = mux_context(true, is_trojan);
            let (writer_tx, _writer_rx) = mpsc::channel(4);
            let cancel = CancellationToken::new();
            let mut subs = BTreeMap::new();
            let mut sub_tasks = JoinSet::new();
            let mut state = MuxCoolLoopState {
                ctx: &ctx,
                per_conn_limit: 64,
                writer_tx: &writer_tx,
                cancellation: &cancel,
                subs: &mut subs,
                sub_tasks: &mut sub_tasks,
            };
            let action = open_mux_cool_tcp_substream(&mut state, tcp_frame.clone(), &tcp_target()).await;
            assert!(
                matches!(action, NewFrameAction::ProtocolError),
                "Vision (is_trojan={is_trojan}) TCP substream must return ProtocolError"
            );
        }

        // Non-Vision with tcp_relay=false returns Continue (sends Mux End without killing carrier).
        let ctx_non_vision = mux_context(false, false);
        let (writer_tx, mut writer_rx) = mpsc::channel(4);
        let cancel = CancellationToken::new();
        let mut subs = BTreeMap::new();
        let mut sub_tasks = JoinSet::new();
        let mut state = MuxCoolLoopState {
            ctx: &ctx_non_vision,
            per_conn_limit: 64,
            writer_tx: &writer_tx,
            cancellation: &cancel,
            subs: &mut subs,
            sub_tasks: &mut sub_tasks,
        };
        let action = open_mux_cool_tcp_substream(&mut state, tcp_frame, &tcp_target()).await;
        assert!(matches!(action, NewFrameAction::Continue));
        assert!(writer_rx.try_recv().is_ok());
    }
}
