// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One peer flow may require multiple independently routed associations.
//! A worker owns both its channel and one slot until it finishes.

use super::super::admission::FlowCapacity;
use super::claims::Claims;
use super::full_cone::Upload;
use crate::TcpDispatchError;
use crate::udp_hooks::destinations::Destinations;
use crate::udp_hooks::slots::AssociationSlot;
use crate::udp_hooks::{
    RelayOffer, RelaySet, UdpDispatchError, UdpDispatcher, UdpFullConeOpen, UdpFullConeOpenRequest,
    UdpIngressTable,
};
use std::sync::Arc;
use tokio::sync::mpsc;
use weneed_reality_server_flight::CancellationToken;

pub(super) struct Associations {
    workers: RelaySet<u64, Upload, (u64, bool)>,
    routes: UdpIngressTable,
    claims: Claims,
    destinations: Destinations,
    next: u64,
}

impl Associations {
    pub(super) fn new(destinations: Destinations) -> Self {
        Self {
            workers: RelaySet::new(),
            routes: UdpIngressTable::default(),
            claims: Claims::default(),
            destinations,
            next: 0,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.workers.is_empty()
    }

    pub(super) async fn completed(&mut self) -> Option<bool> {
        loop {
            tokio::select! {
                biased;
                done = self.workers.completed() => {
                    let (id, idle) = done?;
                    self.routes.retire(id);
                    return Some(idle);
                }
                () = self.claims.changed() => self.claims.drain(&mut self.routes),
            }
        }
    }

    /// Return ownership only for an explicit fallback or a closed input.
    /// A hard route error or a full queue never authorizes a different route.
    pub(super) async fn offer<F>(
        &mut self,
        dispatcher: &Arc<dyn UdpDispatcher>,
        request: UdpFullConeOpenRequest<'_>,
        payload: Vec<u8>,
        cancel: &CancellationToken,
        reserve: impl FnOnce() -> Option<AssociationSlot<FlowCapacity>>,
        run: impl FnOnce(UdpFullConeOpen, mpsc::Receiver<Upload>) -> F,
    ) -> Result<Option<Vec<u8>>, UdpDispatchError>
    where
        F: Future<Output = bool> + Send + 'static,
    {
        let destination = request.raw_target.ok_or(UdpDispatchError::Dispatch(
            TcpDispatchError::InvalidDestination,
        ))?;
        let epoch = dispatcher.udp_route_epoch();
        let request = UdpFullConeOpenRequest {
            initial_payload: Some(&payload),
            ..request
        };
        self.claims.drain(&mut self.routes);
        let mut selected = match self
            .routes
            .select(dispatcher.as_ref(), &request, cancel)
            .await
        {
            Err(UdpDispatchError::Dispatch(TcpDispatchError::DnsIntercept)) => {
                return Ok(Some(payload));
            }
            result => result?,
        };
        // Reverse ownership uses the original endpoint. Only the selected
        // target consumes the peer flow's distinct destination budget.
        let admission = self
            .destinations
            .begin(selected.destination_charge())
            .ok_or(UdpDispatchError::MappingCapacity)?;
        if let Some((id, claim)) = self.claims.existing(&mut self.routes, &mut selected)? {
            let packet = Upload {
                claim,
                admission,
                destination,
                payload,
                route: selected.route.clone(),
                epoch,
            };
            match self.workers.try_offer(id, packet) {
                RelayOffer::Accepted => self.routes.accepted(selected, id),
                RelayOffer::Full => {
                    return Err(UdpDispatchError::Io(std::io::ErrorKind::WouldBlock));
                }
                RelayOffer::Closed(packet) => {
                    self.routes.retire(id);
                    return Ok(Some(packet.payload));
                }
            }
            return Ok(None);
        }

        let Some(slot) = reserve() else {
            return Err(UdpDispatchError::MappingCapacity);
        };
        let id = self.next.checked_add(1).ok_or(UdpDispatchError::Platform(
            crate::PlatformNetworkError::OutboundSocketLimit,
        ))?;
        let request = UdpFullConeOpenRequest {
            mapping: selected.bucket().mapping,
            filtering: selected.bucket().filtering,
            ..request
        };
        let open = match dispatcher
            .open_routed_udp(
                Arc::clone(dispatcher),
                request,
                selected.route.clone(),
                cancel,
            )
            .await
        {
            Err(UdpDispatchError::Dispatch(TcpDispatchError::DnsIntercept)) => {
                return Ok(Some(payload));
            }
            result => result?,
        };
        let (tx, rx) = mpsc::channel(256);
        tx.try_send(Upload {
            claim: self.claims.first(id, &selected),
            admission,
            destination,
            payload,
            route: selected.route.clone(),
            epoch,
        })
        .map_err(|_| UdpDispatchError::Io(std::io::ErrorKind::BrokenPipe))?;
        let worker = run(open, rx);
        self.workers.spawn(id, tx, async move {
            let _permit = slot;
            (id, worker.await)
        });
        self.routes.accepted(selected, id);
        self.next = id;
        Ok(None)
    }

    pub(super) async fn stop(&mut self) {
        self.workers.stop().await;
    }
}
