// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Own the upload, replies and permits together until a UDP session ends.
//! Both local and migratable routes use the same ordered submission path.

use super::InboundMuxDispatchContextExt;
use super::{
    AdaptiveUdpNatPool, AdaptiveUdpReply, AdmittedPolicySession, Arc, CancellationToken,
    InboundMuxDispatchContext, InboundUdpSessionPermit, MUX_CHANNEL_CAP, MUX_OPT_DATA, MuxFrame,
    MuxNet, MuxStatus, MuxWireMsg, RouteDest, StreamPermit, UdpDispatcher, build_mux_udp_nat_pool,
    migration, mpsc, reserve_inbound_udp_nat_session, route_dest_to_mux_target,
};
use crate::outbound_mux_pool::{MUX_DRAIN_LIMIT, server_udp};
use std::time::Duration;
use tokio::time::Instant;

type Packet = (RouteDest, Vec<u8>);

pub(super) struct Association {
    ctx: InboundMuxDispatchContext,
    dispatcher: Arc<dyn UdpDispatcher>,
    session: Arc<migration::Session>,
    packets: mpsc::Receiver<Packet>,
    permit: Option<StreamPermit>,
    policy: Option<AdmittedPolicySession>,
    udp_permit: Option<InboundUdpSessionPermit>,
    carrier: Option<CancellationToken>,
}

impl Association {
    pub(super) fn prepare(
        ctx: &InboundMuxDispatchContext,
        dispatcher: Arc<dyn UdpDispatcher>,
        route: migration::Reply,
        carrier: Option<CancellationToken>,
    ) -> Option<(Arc<migration::Session>, Self)> {
        let cancel = CancellationToken::new();
        let (permit, policy) = ctx.admit_substream_opt(cancel.clone()).ok()?;
        let udp_permit = reserve_inbound_udp_nat_session(
            ctx.resource_budgets.as_ref(),
            &ctx.inbound_tag,
            ctx.udp_nat,
        )
        .ok()?;
        let (sender, packets) = mpsc::channel(MUX_CHANNEL_CAP);
        let watch = policy.as_ref().map(AdmittedPolicySession::watch);
        let session = migration::Session::new(sender, route, cancel, watch);
        let mut ctx = ctx.clone();
        if carrier.is_none() {
            ctx.endpoint_context = ctx
                .endpoint_context
                .map(crate::proxy_protocol::InboundEndpointContext::without_brutal_tcp);
        }
        Some((
            Arc::clone(&session),
            Self {
                ctx,
                dispatcher,
                session,
                packets,
                permit,
                policy,
                udp_permit,
                carrier,
            },
        ))
    }

    pub(super) async fn run(self) {
        let Self {
            ctx,
            dispatcher,
            session,
            mut packets,
            permit,
            policy,
            udp_permit,
            carrier,
        } = self;
        let (pool, replies) = build_mux_udp_nat_pool(
            &ctx,
            &dispatcher,
            session.cancel.clone(),
            session.finishing.clone(),
            udp_permit,
            policy.as_ref(),
        );
        let watch = policy.as_ref().map(AdmittedPolicySession::watch);
        // The deadline is armed by the reader. It interrupts work that was
        // already pending when END arrived, including admission or a reply.
        let sent = tokio::select! {
            biased;
            () = session.cancel.cancelled() => false,
            () = async {
                if let Some(token)=carrier { token.cancelled().await; }
                else { std::future::pending().await }
            } => false,
            () = async {
                if let Some(watch) = watch { watch.wait_cancelled_or_expired().await; }
                else { std::future::pending().await }
            } => false,
            () = deadline(&session) => false,
            result = upload(&session, &pool, &mut packets, ctx.establishment_timeout) => result,
            () = replies_to_carrier(&session,replies) => false,
        };
        let admitted = session.stop_upload() && packets.is_empty();
        drop(packets);
        let closed = close(&session, &pool).await;
        // Even a timed-out pool owns the session permit until it is dropped.
        drop(pool);
        drop(policy);
        drop(permit);
        let (id, _writer, ends) = session.current();
        ends.complete_upload(id, !(admitted && sent && closed));
    }
}

async fn deadline(session: &migration::Session) {
    session.finishing.cancelled().await;
    if let Some(when) = session.drain_deadline() {
        tokio::time::sleep_until(when).await;
    }
}

async fn close(session: &migration::Session, pool: &AdaptiveUdpNatPool) -> bool {
    let when = session
        .drain_deadline()
        .unwrap_or_else(|| Instant::now() + MUX_DRAIN_LIMIT);
    if tokio::time::timeout_at(when, pool.close()).await.is_err() || Instant::now() >= when {
        return false;
    }
    let stats = pool.stats_snapshot();
    stats.proxy_close_errors == 0
        && stats.proxy_close_timeouts == 0
        && stats.proxy_task_failures == 0
        && stats.active_proxy_tasks == 0
        && stats.active_reader_tasks == 0
        && stats.active_direct_sockets == 0
}

async fn upload(
    session: &migration::Session,
    pool: &AdaptiveUdpNatPool,
    packets: &mut mpsc::Receiver<Packet>,
    setup: Duration,
) -> bool {
    let mut clean = true;
    loop {
        let idle = pool.next_policy_idle_deadline();
        let packet = tokio::select! {
            biased;
            () = session.finishing.cancelled() => break,
            () = weneed_protocols::connection_policy::sleep_until_optional(idle) => {
                pool.evict_idle_by_policy().await;
                if pool.is_session_idle_expired() {
                    return clean && !session.finishing.is_cancelled();
                }
                continue;
            }
            item = packets.recv() => item,
        };
        let Some(packet) = packet else {
            return false;
        };
        match server_udp::in_flight(Some(pool), setup, &session.finishing, submit(pool, packet))
            .await
        {
            Ok(written) => clean &= written,
            // No retry can be safe after losing an in-flight receipt.
            Err(_) => return false,
        }
    }
    // The gate has already revoked all producers. Even an END without
    // DATA closes after everything previously admitted on this route.
    packets.close();
    while let Some(packet) = packets.recv().await {
        clean &= submit(pool, packet).await;
    }
    if let Some(packet) = session.take_terminal() {
        clean &= submit(pool, packet).await;
    }
    clean
}

async fn submit(pool: &AdaptiveUdpNatPool, (destination, payload): Packet) -> bool {
    // Never retry an uncertain submission, and keep later destinations usable.
    // An intentional silent policy drop has no remote error to report.
    pool.send_confirmed(destination, payload)
        .await
        .is_ok_and(|outcome| !outcome.blocked || outcome.dropped)
}

async fn replies_to_carrier(
    session: &migration::Session,
    mut replies: mpsc::Receiver<AdaptiveUdpReply>,
) {
    while let Some(reply) = replies.recv().await {
        // Continue draining during a pending send. A proxy writer may share
        // its driver with reply delivery and be waiting for receive capacity.
        if session.finishing.is_cancelled() {
            continue;
        }
        let delivery = session.deliver(|session_id| {
            MuxWireMsg::plain(MuxFrame {
                session_id,
                status: MuxStatus::Keep,
                opt: MUX_OPT_DATA,
                target: Some(route_dest_to_mux_target(&reply.source, MuxNet::Udp)),
                endpoints: None,
                payload: Some(reply.payload),
            })
        });
        if tokio::time::timeout(MUX_DRAIN_LIMIT, delivery)
            .await
            .is_err()
        {
            return;
        }
    }
}

#[cfg(test)]
mod drain_tests;
#[cfg(test)]
mod flow_tests;
#[cfg(test)]
mod test_support;
