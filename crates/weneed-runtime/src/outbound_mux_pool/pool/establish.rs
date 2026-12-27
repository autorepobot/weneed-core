// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Acquisition owns a physical reservation before dialing. Once a session
//! exists, install it into that reservation before any further suspension.

use super::{
    AcquiredCarrier, Arc, AtomicU32, AtomicUsize, CancellationToken, CarrierBackend, CarrierEntry,
    DialSlot, Instant, Kind, MuxCoolClientSession, OutboundMuxPool, Phase, RawMuxCarrierIo,
    RawSessionFacts, ResolverScope, SingMuxClientSession, VlessRawFailure, map_sing_mux_proto,
    sing_mux_destination,
};

impl OutboundMuxPool {
    pub(super) async fn dial_new_carrier(
        &self,
        slot: &mut DialSlot<'_>,
        deadline: Instant,
        cancel: &CancellationToken,
        expected_scope: Option<ResolverScope>,
    ) -> Result<CarrierEntry, VlessRawFailure> {
        let facts = Arc::new(RawSessionFacts::for_mux_carrier());
        let proto = map_sing_mux_proto(self.plan.protocol);
        let carrier_cancel = CancellationToken::new();
        let invalid = || VlessRawFailure::new(Phase::RequestHeader, Kind::Internal);
        if self.carrier_endpoint.is_shadowsocks() {
            let proto = proto.ok_or_else(invalid)?;
            let (carrier, handle) = Box::pin(self.carrier_endpoint.open_shadowsocks_mux_carrier(
                deadline,
                cancel,
                Arc::clone(&facts),
                expected_scope,
            ))
            .await?;
            slot.brutal_tcp = handle;
            let session = carrier
                .connect(proto, self.plan.padding, carrier_cancel.clone())
                .await
                .map_err(|_| invalid())?;
            return Ok(CarrierEntry::new_sing_mux(
                session,
                carrier_cancel,
                facts.tls_session_guard(),
                facts.take_carrier_reuse(),
            ));
        }
        let dest = (!self.is_mux_cool()).then(sing_mux_destination);
        let (ready, handle) = Box::pin(self.carrier_endpoint.open_mux_carrier(
            dest,
            deadline,
            cancel,
            Arc::clone(&facts),
            expected_scope,
        ))
        .await?;
        slot.brutal_tcp = handle;
        let tls_guard = facts.tls_session_guard();
        let without_fin = crate::native_socks_transport::NativeStreamingWrite::end_policy(&ready.writer)
            .needs_post_drain();
        let carrier = RawMuxCarrierIo::new(ready.reader, ready.writer);
        if let Some(proto) = proto {
            // The immediate carrier can impose a tighter record budget than TLS.
            let budget =
                weneed_platform_net::RecordPlaintextBudget::preferred_write_chunk(&carrier)
                    .or_else(|| {
                        weneed_platform_net::RecordPlaintextBudget::effective_max_plaintext(
                            &carrier,
                        )
                    });
            let (carrier, returned) = super::carrier_end::Returned::lend(carrier, without_fin);
            let session = SingMuxClientSession::connect_with_record_budget(
                carrier,
                proto,
                self.plan.padding,
                budget,
                carrier_cancel.clone(),
            )
            .await
            .map_err(|_| invalid())?;
            let mut entry = CarrierEntry::new_sing_mux(
                session,
                carrier_cancel,
                tls_guard,
                facts.take_carrier_reuse(),
            );
            entry.returned = Some(returned);
            Ok(entry)
        } else {
            let (carrier, returned) = super::carrier_end::Returned::lend(carrier, without_fin);
            let session = MuxCoolClientSession::start(
                carrier,
                #[cfg(feature = "udp-relay")]
                self.udp_encoding,
                carrier_cancel.clone(),
            );
            Ok(CarrierEntry {
                backend: CarrierBackend::MuxCool(Arc::new(session)),
                cancel: carrier_cancel,
                opened_total: AtomicU32::new(0),
                reserved_opening: AtomicUsize::new(0),
                activity: super::Notify::new(),
                reuse: facts.take_carrier_reuse(),
                returned: Some(returned),
                tls_guard,
            })
        }
    }

    async fn negotiate(
        &self,
        slot: &mut DialSlot<'_>,
        entry: &CarrierEntry,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<(), VlessRawFailure> {
        let handle = slot.brutal_tcp.take();
        if let CarrierBackend::SingMux(session) = &entry.backend
            && let Some(brutal) = self
                .plan
                .brutal
                .filter(|b| cfg!(target_os = "linux") && b.enabled)
        {
            let failure = |reason| VlessRawFailure::new(Phase::RequestHeader, reason);
            tokio::select! {
                biased;
                () = self.pool_cancel.cancelled() => Err(failure(Kind::Cancelled)),
                () = cancel.cancelled() => Err(failure(Kind::Cancelled)),
                () = tokio::time::sleep_until(deadline.into()) => Err(failure(Kind::Deadline)),
                result = session.exchange_brutal(brutal,handle) => result.map_err(|_|failure(Kind::Internal)),
            }
        } else {
            Ok(())
        }
    }

    // Construct the guard synchronously, even if the returned future never
    // receives a first poll. Never leave a live backend in a bare Result at
    // the registry lock or during the optional bandwidth exchange.
    pub(super) fn register_dial<'a>(
        &'a self,
        mut slot: DialSlot<'a>,
        result: Result<CarrierEntry, VlessRawFailure>,
        deadline: Instant,
        cancel: &'a CancellationToken,
    ) -> impl Future<Output = Result<AcquiredCarrier, VlessRawFailure>> + 'a {
        let tracked = result.map(|entry| slot.track(entry));
        async move {
            let ready = match tracked {
                Ok(entry) => self
                    .negotiate(&mut slot, &entry, deadline, cancel)
                    .await
                    .map(|()| entry),
                Err(error) => Err(error),
            };
            let gate = self.lock_for_admission(deadline, cancel).await;
            let mut state = match gate {
                Ok(guard) => guard,
                Err(error) => {
                    slot.retire(deadline).await;
                    return Err(error);
                }
            };
            self.move_retired(&mut state);
            let cap = self.effective_hard_cap();
            match ready {
                Ok(entry) => {
                    let retiring = self.dials.retiring.occupied(&self.dials.changed);
                    if self.has_connection_capacity(state.carriers.len(), 0, retiring)
                        && let Some(acquired) =
                            self.try_reserve_carrier(std::slice::from_ref(&entry), cap)
                    {
                        state.idle.track(self, &entry);
                        state.carriers.push(entry);
                        slot.published();
                        return Ok(acquired);
                    }
                    drop(state);
                    slot.retire(deadline).await;
                    Err(VlessRawFailure::new(Phase::Connect, Kind::Internal))
                }
                Err(error) => {
                    // A failed scale-up may still use a published connection
                    // below the hard cap. The slot owns any failed handshake.
                    self.try_reserve_carrier(&state.carriers, cap).ok_or(error)
                }
            }
        }
    }
}
