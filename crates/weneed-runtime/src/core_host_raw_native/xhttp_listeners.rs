// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! XHTTP application dispatch must be available before any H3 socket starts.

use super::bindings::RawInboundTarget;
use super::listener_tasks::ListenerTasks;
use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
#[cfg(feature = "transport-xhttp-h3")]
use weneed_protocols::inbound::PreparedInboundSlot as Slot;
use weneed_protocols::inbound::{BoundDatagram, InboundServices};
use weneed_reality_server_flight::CancellationToken;

pub(super) struct StopSignals<'a> {
    pub admission: &'a CancellationToken,
    pub sessions: &'a CancellationToken,
}

pub(super) fn start(
    services: &Arc<InboundServices>,
    tcp: &[RawInboundTarget],
    udp: &BTreeMap<usize, Vec<BoundDatagram>>,
    policy: &crate::CoreHostPolicy,
    stop: &StopSignals<'_>,
    tasks: &mut ListenerTasks,
) -> io::Result<()> {
    for (index, slot) in services.table.slots().iter().enumerate() {
        if slot.xhttp().is_none() {
            continue;
        }
        let local = || {
            tcp.iter()
                .find(|target| target.spec.index == index)
                .map(|target| target.bind_addr)
                .or_else(|| udp.get(&index)?.first().map(|s| s.local_addr))
                .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)))
        };
        let context = || {
            crate::inbound_detour::services_for_inbound_slot(
                services,
                index,
                policy.listener().session(),
            )
        };
        tasks.spawn_io(slot.start_xhttp(
            context(), local(), stop.admission.clone(), stop.sessions.clone(),
        )?);
    }
    Ok(())
}

#[cfg(feature = "transport-xhttp-h3")]
pub(super) fn accepts_group(slot: &Slot) -> bool {
    slot.xhttp().is_some_and(|x| x.supports_h3())
}

#[cfg(feature = "transport-xhttp-h3")]
pub(super) fn start_h3(
    services: &InboundServices,
    index: usize,
    group: Vec<BoundDatagram>,
    accept_stop: &CancellationToken,
    stop: &CancellationToken,
    tasks: &mut ListenerTasks,
) -> io::Result<()> {
    let invalid = || io::Error::other("invalid HTTP/3 inbound slot");
    let listener_budget = services.table.budget(index).ok_or_else(invalid)?;
    let budgets = Some((&services.resource_budgets, listener_budget));
    let sockets = group
        .into_iter()
        .map(|s| (s.socket, s.access_control))
        .collect();
    let slot = services.table.slots().get(index).ok_or_else(invalid)?;
    let xhttp = slot.xhttp().ok_or_else(invalid)?;
    let (state, stop) = match slot {
        Slot::Vless(v) => (Some(Arc::clone(&v.state)), v.state.stop.clone()),
        _ => (None, stop.clone()),
    };
    let acl = services
        .table
        .config()
        .inbounds()
        .get(index)
        .and_then(|h| h.access_control());
    let job = xhttp.start_h3(sockets, acl, budgets, stop, Some(accept_stop.clone()))?;
    let lease = state
        .as_ref()
        .map(crate::vless_inbound_transports::VlessInboundState::listener);
    tasks.spawn_io(async move {
        let _lease = lease;
        let result = job.await;
        let outcome = result.1.clone().map_err(io::Error::other);
        if let Some(state) = state {
            if outcome.is_err() {
                state.raw.accept_failed();
            }
            state
                .h3
                .set(result)
                .map_err(|_| io::Error::other("duplicate HTTP/3 listener result"))?;
        }
        outcome
    });
    Ok(())
}
