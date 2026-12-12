// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use weneed_reality_server_flight::CancellationToken;
use weneed_tun_tcp::TunUdpSender;

use super::nat_engine::sleep_idle_or_pending;
use super::{
    Key, Payload, Reply, SessionGuard, SharedState, SocketGuard, TunUdpDispatcher, TunUdpEnd,
    TunUdpError, TunUdpRecord, update,
};

pub(super) struct LegacySessionArgs {
    pub(super) id: u64,
    pub(super) key: Key,
    pub(super) initial_payload: Vec<u8>,
    pub(super) initial_dscp: Option<u8>,
    pub(super) incoming: mpsc::Receiver<Payload>,
    pub(super) replies: mpsc::Sender<Reply>,
    pub(super) dispatcher: Arc<dyn TunUdpDispatcher>,
    pub(super) idle_timeout: Duration,
    pub(super) establishment_timeout: Duration,
    pub(super) max_payload: usize,
    pub(super) stop: CancellationToken,
    pub(super) state: SharedState,
    pub(super) guard: SessionGuard,
    pub(super) dns: Option<(crate::tun_dns::TunDns, TunUdpSender)>,
    pub(super) inbound: Option<Arc<weneed_routing_core::InboundIdentity>>,
}

#[allow(
    clippy::too_many_lines,
    reason = "One uniquely owned UDP session has explicit cancellation and fixed buffer bounds"
)]
pub(super) async fn session(args: LegacySessionArgs) -> TunUdpRecord {
    let LegacySessionArgs {
        id,
        key,
        initial_payload,
        initial_dscp,
        mut incoming,
        replies,
        dispatcher,
        idle_timeout,
        establishment_timeout,
        max_payload,
        stop,
        state,
        guard: _guard,
        dns,
        inbound,
    } = args;
    let identity = dns.as_ref().and_then(|(dns, _)| dns.identity(key.0.ip(), key.1.ip()));
    let mut record = TunUdpRecord {
        id,
        source: key.0,
        destination: key.1,
        logical_domain: identity
            .as_ref()
            .map(|identity| identity.domain.as_str().to_owned()),
        outbound_index: None,
        network_lease_id: None,
        blocked: false,
        sent_datagrams: 0,
        received_datagrams: 0,
        sent_bytes: 0,
        received_bytes: 0,
        end: TunUdpEnd::Cancelled,
    };
    if identity.is_none()
        && dns
            .as_ref()
            .is_some_and(|(dns, _)| dns.contains_fake_ip(key.1.ip()))
    {
        record.end = TunUdpEnd::Failed("unmapped or expired FakeIP target".into());
        return record;
    }
    let Some(deadline) = Instant::now().checked_add(establishment_timeout) else {
        record.end = TunUdpEnd::Failed("establishment deadline overflow".into());
        return record;
    };
    let deadline = identity
        .as_ref()
        .map_or(deadline, |identity| deadline.min(identity.valid_until));
    let logical = weneed_routing_core::Destination::new(
        weneed_routing_core::Network::Udp,
        identity.as_ref().map_or_else(
            || weneed_routing_core::Host::Ip(key.1.ip().to_canonical()),
            |identity| weneed_routing_core::Host::Domain(identity.domain.clone()),
        ),
        key.1.port(),
    );
    let opened = tokio::select! { biased;
        () = stop.cancelled() => return record,
        result = tokio::time::timeout(establishment_timeout, dispatcher.open_destination_for_inbound_with_payload_and_dscp(
            key.1, logical, deadline, &stop, identity.as_ref().map(|identity| identity.scope), Some(key.0), inbound, Some(&initial_payload), initial_dscp,
        )) => result,
    };
    let open = match (opened, dns.as_ref()) {
        (Ok(Ok(open)), _) => open,
        (
            Ok(Err(TunUdpError::Dispatch(crate::TcpDispatchError::DnsIntercept))),
            Some((dns, outgoing)),
        ) => {
            record.end = serve_routed_dns(
                dns,
                key,
                &mut incoming,
                outgoing,
                &stop,
                idle_timeout,
            )
            .await;
            return record;
        }
        (Ok(Err(error)), _) => {
            record.outbound_index = error.outbound_index();
            record.end = TunUdpEnd::Failed(format!("{error:?}"));
            return record;
        }
        (Err(_), _) => {
            record.end = TunUdpEnd::Failed("establishment timeout".into());
            return record;
        }
    };
    record.outbound_index = Some(open.outbound_index);
    let idle_timeout = match open.udp_timeout_secs_override {
        Some(0) => Duration::ZERO,
        Some(secs) => Duration::from_secs(secs),
        None => idle_timeout,
    };
    let _stream_permit = open.stream;
    let Some(connection) = open.connection else {
        record.blocked = true;
        loop {
            tokio::select! { biased;
                () = stop.cancelled() => break,
                result = async {
                    if idle_timeout.is_zero() {
                        Ok(incoming.recv().await)
                    } else {
                        tokio::time::timeout(idle_timeout, incoming.recv()).await
                    }
                } => match result {
                    Ok(Some(_payload)) => update(&state, |s| s.snapshot.blocked_datagrams += 1),
                    Ok(None) => break,
                    Err(_) => { record.end = TunUdpEnd::Idle; break; }
                }
            }
        }
        return record;
    };
    let lease = connection.lease();
    record.network_lease_id = lease.as_ref().map(crate::PathLease::id);
    update(&state, |s| s.snapshot.active_sockets += 1);
    let _socket_guard = SocketGuard(state.clone());
    #[cfg(feature = "transport-mkcp")]
    let peer_close = connection.mkcp_peer_close();
    let (mut reader, mut writer) = connection.split();
    let mut last_active = tokio::time::Instant::now();
    let inbound_tag_owned = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .inbound_tag
        .clone();
    let rate_limiter = dispatcher.new_unauth_inbound_udp_rate_limiter(inbound_tag_owned.as_deref());
    // Both directions refresh the same session activity time. These statistics
    // are bounded per-session state, never an event history.
    let activity = Arc::new(Mutex::new((last_active, 0u64, 0u64, 0u64, 0u64)));
    let receive_activity = activity.clone();
    let recv_limiter = rate_limiter.clone();
    // Receive is kept outside the select loop: dropping a partially read VLESS
    // frame after an unrelated upload would lose framing state.
    let receive = async {
        loop {
            let bytes = reader.recv().await?;
            if bytes.len() > max_payload {
                update(&state, |s| s.snapshot.oversized_responses += 1);
                continue;
            }
            if let Some(limiter) = recv_limiter.as_ref()
                && limiter.try_consume_udp_download(bytes.len()).is_err()
            {
                continue;
            }
            update(&state, |s| s.snapshot.received_datagrams += 1);
            {
                let mut a = receive_activity
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                a.0 = tokio::time::Instant::now();
                a.3 += 1;
                a.4 += bytes.len() as u64;
            }
            let payload = Payload::new(bytes, &state);
            let (delivered, received) = tokio::sync::oneshot::channel();
            if replies
                .try_send(Reply {
                    key,
                    id,
                    payload,
                    lease: lease.clone(),
                    delivered,
                })
                .is_err()
            {
                update(&state, |s| s.snapshot.response_drops += 1);
            } else {
                // A following EOF must not retire this generation ahead of a
                // complete datagram that is already awaiting packet admission.
                let _ = received.await;
            }
        }
        #[allow(
            unreachable_code,
            reason = "explicit Result type anchor for infinite receive loop terminated by ? or select cancellation"
        )]
        Ok::<(), crate::tun_udp_outbound::TunUdpError>(())
    };
    tokio::pin!(receive);
    let send_activity = activity.clone();
    let finish_upload = {
        let send = async {
            loop {
                #[cfg(feature = "transport-mkcp")]
                let input = if let Some(peer_close) = &peer_close {
                    tokio::select! {
                        biased;
                        () = peer_close.cancelled() => return Err(crate::tun_udp_outbound::TunUdpError::MkcpUploadClosed),
                        input = incoming.recv() => input,
                    }
                } else {
                    incoming.recv().await
                };
                #[cfg(not(feature = "transport-mkcp"))]
                let input = incoming.recv().await;
                let Some(payload) = input else { break };
                if let Some(limiter) = rate_limiter.as_ref()
                    && limiter.try_consume_udp_upload(payload.bytes.len()).is_err()
                {
                    continue;
                }
                writer.send(&payload.bytes).await?;
                {
                    let mut a = send_activity
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    a.0 = tokio::time::Instant::now();
                    a.1 += 1;
                    a.2 += payload.bytes.len() as u64;
                }
                update(&state, |s| s.snapshot.sent_datagrams += 1);
            }
            Ok::<(), crate::tun_udp_outbound::TunUdpError>(())
        };
        tokio::pin!(send);
        let mut finish_upload = false;
        #[allow(unused_mut, reason = "mKCP can retire just the UDP uplink")]
        let mut send_open = true;
        loop {
            let next_idle = (!idle_timeout.is_zero()).then_some(last_active + idle_timeout);
            tokio::select! { biased;
                () = stop.cancelled() => break,
                result = &mut receive => {
                    record.end = match result {
                        #[cfg(feature = "transport-mkcp")]
                        Err(crate::tun_udp_outbound::TunUdpError::MkcpEof) => TunUdpEnd::StreamClosed,
                        result => TunUdpEnd::Failed(format!("{result:?}")),
                    };
                    break;
                }
                result = &mut send, if send_open => {
                    match result {
                        Ok(()) => finish_upload = true,
                        #[cfg(feature = "transport-mkcp")]
                        Err(crate::tun_udp_outbound::TunUdpError::MkcpUploadClosed) => {
                            send_open = false;
                            continue;
                        }
                        Err(error) => record.end = TunUdpEnd::Failed(format!("{error:?}")),
                    }
                    break;
                }
                () = sleep_idle_or_pending(next_idle) => {
                    last_active = activity.lock().unwrap_or_else(std::sync::PoisonError::into_inner).0;
                    if tokio::time::Instant::now().duration_since(last_active) >= idle_timeout { record.end = TunUdpEnd::Idle; break; }
                }
            }
        }
        // Leaving this scope drops the actual pinned future. Cancellation,
        // idle expiry, receive EOF and send errors never wait for finish.
        finish_upload
    };
    if finish_upload {
        tokio::select! { biased;
            () = stop.cancelled() => {}
            result = writer.finish() => if let Err(error) = result {
                record.end = TunUdpEnd::Failed(format!("{error:?}"));
            }
        }
    }
    if !stop.is_cancelled() && !matches!(record.end, TunUdpEnd::Failed(_)) {
        match tokio::time::timeout(Duration::from_secs(5), writer.close()).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => record.end = TunUdpEnd::Failed(format!("UDP close: {error:?}")),
            Err(_) => record.end = TunUdpEnd::Failed("UDP close timeout".into()),
        }
    }
    let a = activity
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    record.sent_datagrams = a.1;
    record.sent_bytes = a.2;
    record.received_datagrams = a.3;
    record.received_bytes = a.4;
    record
}

pub(super) async fn serve_routed_dns(
    dns: &crate::tun_dns::TunDns,
    key: Key,
    incoming: &mut mpsc::Receiver<Payload>,
    outgoing: &TunUdpSender,
    stop: &CancellationToken,
    idle_timeout: Duration,
) -> TunUdpEnd {
    loop {
        let next = tokio::select! {
            biased;
            () = stop.cancelled() => return TunUdpEnd::Cancelled,
            next = async {
                if idle_timeout.is_zero() {
                    Ok(incoming.recv().await)
                } else {
                    tokio::time::timeout(idle_timeout, incoming.recv()).await
                }
            } => next,
        };
        let payload = match next {
            Ok(Some(payload)) => payload,
            Ok(None) => return TunUdpEnd::Cancelled,
            Err(_) => return TunUdpEnd::Idle,
        };
        dns.answer_udp(key.0, key.1, &payload.bytes, outgoing, stop)
            .await;
    }
}
