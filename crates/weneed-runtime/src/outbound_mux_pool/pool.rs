// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[cfg(feature = "udp-relay")]
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::time::Instant;

#[cfg(feature = "udp-relay")]
use tokio::sync::mpsc;
use tokio::sync::{Mutex, Notify};
use weneed_config_adapter::{NativeMultiplexProtocol, NativeOutboundMultiplexPlan};
#[cfg(feature = "udp-relay")]
use weneed_config_adapter::VlessUdpEncoding;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::Destination as RouteDest;
#[cfg(feature = "udp-relay")]
use weneed_vless_wire::Destination;

#[cfg(feature = "udp-relay")]
use crate::TcpDispatchError;
use crate::ResolverScope;
#[cfg(feature = "udp-relay")]
use crate::sing_mux::{STREAM_FLAG_ADDR, STREAM_FLAG_UDP, SingMuxUdpStream};
use crate::sing_mux::{SingMuxClientSession, StreamRequest, sing_mux_destination};
use crate::socks_raw_async_session::RawUploadReady;
#[cfg(feature = "udp-relay")]
use weneed_protocols::udp_hooks::{UdpConnection, UdpDispatchError};
use crate::vless_raw_native::RawEndpoint;
use crate::vless_raw_state::{
    RawSessionFacts, VlessRawFailure, VlessRawFailureKind as Kind, VlessRawPhase as Phase,
};

#[cfg(feature = "udp-relay")]
use super::MUX_CHANNEL_CAP;
#[cfg(feature = "udp-relay")]
use super::client::{MuxUdpReader, MuxUdpWriter};
use super::client::{
    MuxCoolClientSession, MuxTcpStreamReader, MuxTcpStreamWriter, MuxUploadReady,
};
use super::server_sing_mux::map_sing_mux_proto;
use super::{MUX_COOL_HARD_SESSION_CAP, RawMuxCarrierIo, route_dest_to_vless};

// ============================================================================
// OutboundMuxPool (Watermarks & Multi-Carrier Scaling)
// ============================================================================

pub(super) enum CarrierBackend {
    SingMux(Arc<SingMuxClientSession>),
    MuxCool(Arc<MuxCoolClientSession>),
}

impl CarrierBackend {
    pub(super) fn is_closed(&self) -> bool {
        match self {
            Self::SingMux(s) => s.is_closed(),
            Self::MuxCool(s) => s.is_closed(),
        }
    }

    pub(super) fn active_streams(&self) -> usize {
        match self {
            Self::SingMux(s) => s.active_streams(),
            Self::MuxCool(s) => s.active_streams(),
        }
    }
}

pub(super) struct CarrierEntry {
    pub(super) backend: CarrierBackend,
    pub(super) cancel: CancellationToken,
    pub(super) opened_total: AtomicU32,
    pub(super) reserved_opening: AtomicUsize,
    pub(super) tls_guard: Option<weneed_tls_certs::raw_tls_config::ClientTlsSessionGuard>,
}

impl CarrierEntry {
    fn new_sing_mux(
        sess: SingMuxClientSession,
        cancel: CancellationToken,
        tls_guard: Option<weneed_tls_certs::raw_tls_config::ClientTlsSessionGuard>,
    ) -> Self {
        Self {
            backend: CarrierBackend::SingMux(Arc::new(sess)),
            cancel,
            opened_total: AtomicU32::new(0),
            reserved_opening: AtomicUsize::new(0),
            tls_guard,
        }
    }

    pub(super) fn effective_load(&self) -> usize {
        self.backend
            .active_streams()
            .saturating_add(self.reserved_opening.load(Ordering::Acquire))
    }

    pub(super) fn is_usable(&self, is_mux_cool: bool) -> bool {
        if self.backend.is_closed() {
            return false;
        }
        if self
            .tls_guard
            .as_ref()
            .is_some_and(weneed_tls_certs::raw_tls_config::ClientTlsSessionGuard::is_stale)
        {
            return false;
        }
        if is_mux_cool && self.opened_total.load(Ordering::Acquire) >= MUX_COOL_HARD_SESSION_CAP {
            return false;
        }
        true
    }
}

pub(super) struct AcquiredCarrier {
    pub(super) entry: Arc<CarrierEntry>,
}

impl Drop for AcquiredCarrier {
    fn drop(&mut self) {
        self.entry.reserved_opening.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(super) struct MuxPoolState {
    pub(super) carriers: Vec<Arc<CarrierEntry>>,
    pub(super) connecting: usize,
    pub(super) closed: bool,
}

pub(super) struct WaiterSlot<'a>(&'a AtomicUsize);

impl<'a> WaiterSlot<'a> {
    pub(super) fn enter(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(counter)
    }
}

impl Drop for WaiterSlot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(crate) struct OutboundMuxPool {
    pub(super) plan: NativeOutboundMultiplexPlan,
    #[cfg(feature = "udp-relay")]
    pub(super) udp_encoding: Option<VlessUdpEncoding>,
    pub(super) carrier_endpoint: Box<RawEndpoint>,
    pub(super) state: Mutex<MuxPoolState>,
    pub(super) connecting_waiters: AtomicUsize,
    pub(super) state_changed: Notify,
    pub(super) pool_cancel: CancellationToken,
}

impl OutboundMuxPool {
    pub(crate) fn new(
        plan: NativeOutboundMultiplexPlan,
        #[cfg(feature = "udp-relay")]
        udp_encoding: Option<VlessUdpEncoding>,
        carrier_endpoint: RawEndpoint,
    ) -> Self {
        crate::protocols_runtime_bridge::ensure_protocols_runtime_hooks_installed();
        Self {
            plan,
            #[cfg(feature = "udp-relay")]
            udp_encoding,
            carrier_endpoint: Box::new(carrier_endpoint),
            state: Mutex::new(MuxPoolState {
                carriers: Vec::new(),
                connecting: 0,
                closed: false,
            }),
            connecting_waiters: AtomicUsize::new(0),
            state_changed: Notify::new(),
            pool_cancel: CancellationToken::new(),
        }
    }

    pub(crate) const fn only_tcp(&self) -> bool {
        self.plan.only_tcp
    }

    pub(super) fn is_mux_cool(&self) -> bool {
        self.plan.protocol == NativeMultiplexProtocol::MuxCool
    }

    pub(super) fn effective_hard_cap(&self) -> usize {
        let cfg_cap = usize::try_from(self.plan.max_streams_per_connection).unwrap_or(usize::MAX);
        if self.is_mux_cool() {
            cfg_cap.min(usize::try_from(MUX_COOL_HARD_SESSION_CAP).unwrap_or(1024))
        } else {
            cfg_cap
        }
    }

    pub(super) fn pick_least_loaded(
        carriers: &[Arc<CarrierEntry>],
        is_mux_cool: bool,
        below_limit: usize,
    ) -> Option<Arc<CarrierEntry>> {
        carriers
            .iter()
            .filter(|c| {
                c.is_usable(is_mux_cool)
                    && (below_limit == 0 || c.effective_load() < below_limit)
            })
            .min_by_key(|c| c.effective_load())
            .cloned()
    }

    fn try_reserve_carrier(
        carriers: &[Arc<CarrierEntry>],
        is_mux_cool: bool,
        below_limit: usize,
    ) -> Option<AcquiredCarrier> {
        let entry = Self::pick_least_loaded(carriers, is_mux_cool, below_limit)?;
        if !is_mux_cool
            || entry.opened_total.fetch_add(1, Ordering::AcqRel) < MUX_COOL_HARD_SESSION_CAP
        {
            entry.reserved_opening.fetch_add(1, Ordering::AcqRel);
            return Some(AcquiredCarrier { entry });
        }
        None
    }

    async fn dial_and_register_carrier(
        &self,
        is_mux_cool: bool,
        hard_cap: usize,
        deadline: Instant,
        cancel: &CancellationToken,
        expected_scope: Option<ResolverScope>,
    ) -> Result<AcquiredCarrier, VlessRawFailure> {
        let dial_res = Box::pin(self.dial_new_carrier(deadline, cancel, expected_scope)).await;
        let mut guard = self.state.lock().await;
        guard.connecting = guard.connecting.saturating_sub(1);
        match dial_res {
            Ok(new_entry) => {
                let entry = Arc::new(new_entry);
                if is_mux_cool {
                    entry.opened_total.store(1, Ordering::Release);
                }
                entry.reserved_opening.fetch_add(1, Ordering::AcqRel);
                guard.carriers.push(Arc::clone(&entry));
                drop(guard);
                self.state_changed.notify_waiters();
                Ok(AcquiredCarrier { entry })
            }
            Err(err) => {
                // Fall back to any live active carrier below hard capacity (e.g., global socket cap blocked scale-up).
                guard.carriers.retain(|c| {
                    let usable = c.is_usable(is_mux_cool);
                    if !usable && c.effective_load() == 0 {
                        c.cancel.cancel();
                    }
                    usable
                });
                if let Some(acquired) =
                    Self::try_reserve_carrier(&guard.carriers, is_mux_cool, hard_cap)
                {
                    drop(guard);
                    self.state_changed.notify_waiters();
                    return Ok(acquired);
                }
                drop(guard);
                self.state_changed.notify_waiters();
                Err(err)
            }
        }
    }

    pub(super) async fn acquire_carrier(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        expected_scope: Option<ResolverScope>,
    ) -> Result<AcquiredCarrier, VlessRawFailure> {
        Box::pin(async move {
        let is_mux_cool = self.is_mux_cool();
        let hard_cap = self.effective_hard_cap();
        let scale_up = if is_mux_cool {
            hard_cap.max(1)
        } else {
            usize::try_from(self.plan.scale_up_streams.max(1)).unwrap_or(8)
        };
        let max_conns = usize::try_from(self.plan.max_connections).unwrap_or(usize::MAX);

        loop {
            if self.pool_cancel.is_cancelled() || cancel.is_cancelled() {
                return Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled));
            }
            if Instant::now() >= deadline {
                return Err(VlessRawFailure::new(Phase::Connect, Kind::Deadline));
            }

            let mut need_dial = false;
            let mut waiter_slot = None;
            let notified = self.state_changed.notified();
            tokio::pin!(notified);
            {
                let mut guard = self.state.lock().await;
                if guard.closed {
                    return Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled));
                }
                guard.carriers.retain(|c| {
                    let usable = c.is_usable(is_mux_cool);
                    if !usable && c.effective_load() == 0 {
                        c.cancel.cancel();
                    }
                    usable
                });

                let scale_limit = if hard_cap == 0 {
                    scale_up
                } else {
                    scale_up.min(hard_cap)
                };
                if let Some(acquired) =
                    Self::try_reserve_carrier(&guard.carriers, is_mux_cool, scale_limit)
                {
                    return Ok(acquired);
                }

                let cur_waiters = self.connecting_waiters.load(Ordering::Acquire);
                let in_flight_soft_cap = guard.connecting.saturating_mul(scale_limit.max(1));
                let in_flight_demand = guard.connecting.saturating_add(cur_waiters);
                let can_wait_on_connecting =
                    guard.connecting > 0 && in_flight_demand < in_flight_soft_cap;

                let total_slots = guard.carriers.len() + guard.connecting;
                if !can_wait_on_connecting && (max_conns == 0 || total_slots < max_conns) {
                    guard.connecting += 1;
                    need_dial = true;
                } else if !can_wait_on_connecting
                    && let Some(acquired) =
                        Self::try_reserve_carrier(&guard.carriers, is_mux_cool, hard_cap)
                {
                    return Ok(acquired);
                } else if guard.connecting == 0 {
                    return Err(VlessRawFailure::new(Phase::Connect, Kind::Internal));
                } else {
                    waiter_slot = Some(WaiterSlot::enter(&self.connecting_waiters));
                    notified.as_mut().enable();
                }
            }

            if need_dial {
                return self
                    .dial_and_register_carrier(
                        is_mux_cool,
                        hard_cap,
                        deadline,
                        cancel,
                        expected_scope,
                    )
                    .await;
            }

            tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled)),
                () = self.pool_cancel.cancelled() => return Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled)),
                () = tokio::time::sleep_until(deadline.into()) => return Err(VlessRawFailure::new(Phase::Connect, Kind::Deadline)),
                () = &mut notified => {}
            }
            drop(waiter_slot);
        }
        })
        .await
    }

    #[cfg(target_os = "linux")]
    async fn negotiate_sing_mux_brutal(
        &self,
        sess: &SingMuxClientSession,
        brutal_tcp: Option<crate::sing_mux::BrutalTcpHandle>,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<(), VlessRawFailure> {
        if let Some(brutal) = self.plan.brutal.filter(|b| b.enabled) {
            let exchange = tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    sess.shutdown().await;
                    return Err(VlessRawFailure::new(Phase::RequestHeader, Kind::Cancelled));
                }
                () = tokio::time::sleep_until(deadline.into()) => {
                    sess.shutdown().await;
                    return Err(VlessRawFailure::new(Phase::RequestHeader, Kind::Deadline));
                }
                res = sess.exchange_brutal(brutal, brutal_tcp) => res,
            };
            if exchange.is_err() {
                sess.shutdown().await;
                return Err(VlessRawFailure::new(Phase::RequestHeader, Kind::Internal));
            }
        }
        Ok(())
    }

    pub(super) async fn dial_new_carrier(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        expected_scope: Option<ResolverScope>,
    ) -> Result<CarrierEntry, VlessRawFailure> {
        Box::pin(async move {
        let facts = Arc::new(RawSessionFacts::new());
        let tls_facts = Arc::clone(&facts);
        if self.carrier_endpoint.is_shadowsocks() {
            let Some(proto) = map_sing_mux_proto(self.plan.protocol) else {
                return Err(VlessRawFailure::new(Phase::RequestHeader, Kind::Internal));
            };
            let (carrier, brutal_tcp) = Box::pin(self.carrier_endpoint.open_shadowsocks_mux_carrier(
                deadline,
                cancel,
                facts,
                expected_scope,
            ))
            .await?;
            let tls_guard = tls_facts.tls_session_guard();
            let carrier_cancel = CancellationToken::new();
            let sess = tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(VlessRawFailure::new(Phase::RequestHeader, Kind::Cancelled)),
                () = tokio::time::sleep_until(deadline.into()) => return Err(VlessRawFailure::new(Phase::RequestHeader, Kind::Deadline)),
                res = SingMuxClientSession::connect(carrier, proto, self.plan.padding, carrier_cancel.clone()) => {
                    res.map_err(|_| VlessRawFailure::new(Phase::RequestHeader, Kind::Internal))?
                }
            };
            #[cfg(target_os = "linux")]
            self.negotiate_sing_mux_brutal(&sess, brutal_tcp, deadline, cancel)
                .await?;
            #[cfg(not(target_os = "linux"))]
            let _ = brutal_tcp;
            return Ok(CarrierEntry::new_sing_mux(sess, carrier_cancel, tls_guard));
        }
        let dest = if self.is_mux_cool() {
            None
        } else {
            Some(sing_mux_destination())
        };
        let (ready, brutal_tcp) = Box::pin(self
            .carrier_endpoint
            .open_mux_carrier(dest, deadline, cancel, facts, expected_scope))
            .await?;
        let tls_guard = tls_facts.tls_session_guard();
        let carrier = RawMuxCarrierIo::new(ready.reader, ready.writer);
        let outer_max_plaintext =
            weneed_platform_net::RecordPlaintextBudget::effective_max_plaintext(&carrier);
        let carrier_cancel = CancellationToken::new();

        if let Some(proto) = map_sing_mux_proto(self.plan.protocol) {
            let sess = tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(VlessRawFailure::new(Phase::RequestHeader, Kind::Cancelled)),
                () = tokio::time::sleep_until(deadline.into()) => return Err(VlessRawFailure::new(Phase::RequestHeader, Kind::Deadline)),
                res = SingMuxClientSession::connect_with_record_budget(carrier, proto, self.plan.padding, outer_max_plaintext, carrier_cancel.clone()) => {
                    res.map_err(|_| VlessRawFailure::new(Phase::RequestHeader, Kind::Internal))?
                }
            };
            #[cfg(target_os = "linux")]
            self.negotiate_sing_mux_brutal(&sess, brutal_tcp, deadline, cancel)
                .await?;
            #[cfg(not(target_os = "linux"))]
            let _ = brutal_tcp;
            Ok(CarrierEntry::new_sing_mux(sess, carrier_cancel, tls_guard))
        } else {
            let _ = brutal_tcp;
            let sess = MuxCoolClientSession::start(
                carrier,
                #[cfg(feature = "udp-relay")]
                self.udp_encoding,
                carrier_cancel.clone(),
            );
            Ok(CarrierEntry {
                backend: CarrierBackend::MuxCool(Arc::new(sess)),
                cancel: carrier_cancel,
                opened_total: AtomicU32::new(0),
                reserved_opening: AtomicUsize::new(0),
                tls_guard,
            })
        }
        })
        .await
    }

    pub(crate) async fn open_tcp(
        &self,
        target: &RouteDest,
        deadline: Instant,
        cancel: &CancellationToken,
        expected_scope: Option<ResolverScope>,
    ) -> Result<RawUploadReady, VlessRawFailure> {
        Box::pin(async move {
        let carrier = self.acquire_carrier(deadline, cancel, expected_scope).await?;
        let pair = match &carrier.entry.backend {
            CarrierBackend::SingMux(sess) => {
                let req = StreamRequest {
                    flags: 0,
                    destination: route_dest_to_vless(target),
                };
                let stream = tokio::select! {
                    biased;
                    () = cancel.cancelled() => return Err(VlessRawFailure::new(Phase::RequestHeader, Kind::Cancelled)),
                    () = tokio::time::sleep_until(deadline.into()) => return Err(VlessRawFailure::new(Phase::RequestHeader, Kind::Deadline)),
                    res = sess.open_stream(&req) => {
                        res.map_err(|_| VlessRawFailure::new(Phase::RequestHeader, Kind::Internal))?
                    }
                };
                let preferred_write_chunk = stream.preferred_write_chunk();
                let (rd, wr) = tokio::io::split(stream);
                MuxUploadReady {
                    reader: MuxTcpStreamReader::SingMux(rd),
                    writer: MuxTcpStreamWriter::SingMux {
                        wr,
                        preferred_write_chunk,
                        end_at: None,
                        cancel: CancellationToken::new(),
                    },
                }
            }
            CarrierBackend::MuxCool(sess) => {
                let (reader, writer) = sess
                    .open_tcp(target)
                    .await
                    .map_err(|_| VlessRawFailure::new(Phase::RequestHeader, Kind::Internal))?;
                MuxUploadReady { reader, writer }
            }
        };
        Ok(RawUploadReady::External(Box::new(pair)))
        })
        .await
    }

    #[cfg(feature = "udp-relay")]
    pub(crate) async fn open_udp_with_mode(
        &self,
        target: &RouteDest,
        allow_multi_target: bool,
        deadline: Instant,
        cancel: &CancellationToken,
        expected_scope: Option<ResolverScope>,
    ) -> Result<UdpConnection, UdpDispatchError> {
        Box::pin(async move {
        if self.plan.only_tcp {
            return Err(UdpDispatchError::Unsupported);
        }
        let carrier = self
            .acquire_carrier(deadline, cancel, expected_scope)
            .await
            .map_err(|e| match e.kind {
                Kind::Cancelled => UdpDispatchError::Dispatch(TcpDispatchError::Cancelled),
                Kind::Deadline => UdpDispatchError::Dispatch(TcpDispatchError::DeadlineExceeded),
                Kind::Platform(p) => UdpDispatchError::Platform(p),
                _ => UdpDispatchError::Dispatch(TcpDispatchError::EndpointEstablishment {
                    protocol: self.carrier_endpoint.protocol_label(),
                }),
            })?;
        match &carrier.entry.backend {
            CarrierBackend::SingMux(sess) => {
                let packet_addr = allow_multi_target;
                let flags = if packet_addr {
                    STREAM_FLAG_UDP | STREAM_FLAG_ADDR
                } else {
                    STREAM_FLAG_UDP
                };
                let vless_target = route_dest_to_vless(target);
                let req = StreamRequest {
                    flags,
                    destination: vless_target.clone(),
                };
                let stream = tokio::select! {
                    biased;
                    () = cancel.cancelled() => return Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled)),
                    () = tokio::time::sleep_until(deadline.into()) => return Err(UdpDispatchError::Dispatch(TcpDispatchError::DeadlineExceeded)),
                    res = sess.open_stream(&req) => res.map_err(|_| UdpDispatchError::Wire)?,
                };
                let (in_tx, in_rx) =
                    mpsc::channel::<io::Result<(Destination, Vec<u8>)>>(MUX_CHANNEL_CAP);
                let (out_tx, mut out_rx) =
                    mpsc::channel::<(Destination, Vec<u8>)>(MUX_CHANNEL_CAP);
                let sub_cancel = CancellationToken::new();
                let sub_cancel_d = sub_cancel.clone();
                let pool_cancel = self.pool_cancel.clone();
                let mut udp_stream = SingMuxUdpStream::new(stream, packet_addr, vless_target.clone());
                let driver = tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            biased;
                            () = sub_cancel_d.cancelled() => break,
                            () = pool_cancel.cancelled() => break,
                            pkt = out_rx.recv() => {
                                let Some((dst, data)) = pkt else { break };
                                if udp_stream.send_packet(&dst, &data).await.is_err() {
                                    break;
                                }
                            }
                            rec = udp_stream.recv_packet() => {
                                match rec {
                                    Ok(Some((src, data))) => {
                                        if in_tx.send(Ok((src, data))).await.is_err() {
                                            break;
                                        }
                                    }
                                    Ok(None) => break,
                                    Err(err) => {
                                        let _ = in_tx.send(Err(err)).await;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                });
                Ok(crate::udp_outbound::RuntimeUdpConnection::Mux {
                    reader: MuxUdpReader::SingMux {
                        rx: in_rx,
                        multi_target: allow_multi_target,
                        cancel: sub_cancel.clone(),
                    },
                    writer: MuxUdpWriter::SingMux {
                        tx: out_tx,
                        target: vless_target,
                        multi_target: allow_multi_target,
                        cancel: sub_cancel,
                        driver: Some(driver),
                    },
                }.into())
            }
            CarrierBackend::MuxCool(sess) => {
                let (reader, writer) = sess
                    .open_udp_with_mode(target, allow_multi_target)
                    .await
                    .map_err(|_| UdpDispatchError::Wire)?;
                Ok(crate::udp_outbound::RuntimeUdpConnection::Mux { reader, writer }.into())
            }
        }
        })
        .await
    }

    pub(crate) async fn shutdown(&self) {
        self.pool_cancel.cancel();
        let carriers = {
            let mut guard = self.state.lock().await;
            guard.closed = true;
            std::mem::take(&mut guard.carriers)
        };
        self.state_changed.notify_waiters();
        for c in carriers {
            c.cancel.cancel();
            match &c.backend {
                CarrierBackend::SingMux(s) => s.shutdown().await,
                CarrierBackend::MuxCool(s) => s.shutdown().await,
            }
        }
    }

    pub(crate) async fn shutdown_bounded(&self, deadline: Instant) -> bool {
        self.pool_cancel.cancel();
        let carriers = {
            let mut guard = self.state.lock().await;
            guard.closed = true;
            std::mem::take(&mut guard.carriers)
        };
        self.state_changed.notify_waiters();
        let mut clean = true;
        for c in carriers {
            c.cancel.cancel();
            match &c.backend {
                CarrierBackend::SingMux(s) => clean &= s.shutdown_bounded(deadline).await,
                CarrierBackend::MuxCool(s) => s.shutdown().await,
            }
        }
        clean
    }
}

#[cfg(test)]
mod mux_pool_policy_tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    #[tokio::test]
    async fn outbound_mux_carrier_entry_evicts_on_tls_auth_gen_client_cert_gen_and_expiry() {
        let (a, _b) = tokio::io::duplex(4096);
        let cancel = CancellationToken::new();
        let sess = MuxCoolClientSession::start(
            a,
            #[cfg(feature = "udp-relay")]
            None,
            cancel.clone(),
        );
        let tls_auth_gen = Arc::new(AtomicU64::new(1));
        let client_cert_gen = Arc::new(AtomicU64::new(1));
        let ntp = Arc::new(weneed_platform_net::NtpClock::new(true));
        let target_2030_ms: i64 = 1_893_456_000_000;
        let offset_2030 = target_2030_ms - weneed_platform_net::ntp_clock::system_now_unix_ms();
        ntp.apply_sample(offset_2030, target_2030_ms, 5);
        let not_after_2035: i64 = 2_051_222_400;

        let make_entry = |gen_snap: u64, cli_snap: u64| {
            let (s_a, _s_b) = tokio::io::duplex(4096);
            let c = CancellationToken::new();
            let mc = MuxCoolClientSession::start(
                s_a,
                #[cfg(feature = "udp-relay")]
                None,
                c.clone(),
            );
            CarrierEntry {
                backend: CarrierBackend::MuxCool(Arc::new(mc)),
                cancel: c,
                opened_total: AtomicU32::new(0),
                reserved_opening: AtomicUsize::new(0),
                tls_guard: Some(weneed_tls_certs::raw_tls_config::ClientTlsSessionGuard {
                    tls_auth_gen: Some((Arc::clone(&tls_auth_gen), gen_snap)),
                    client_cert_gen: Some((Arc::clone(&client_cert_gen), cli_snap)),
                    cert_not_after_unix_secs: Some(not_after_2035),
                    ntp_clock: Some(Arc::clone(&ntp)),
                }),
            }
        };

        // Positive: fresh carrier with matching gens and valid cert is usable.
        let entry1 = CarrierEntry {
            backend: CarrierBackend::MuxCool(Arc::new(sess)),
            cancel,
            opened_total: AtomicU32::new(0),
            reserved_opening: AtomicUsize::new(0),
            tls_guard: Some(weneed_tls_certs::raw_tls_config::ClientTlsSessionGuard {
                tls_auth_gen: Some((Arc::clone(&tls_auth_gen), 1)),
                client_cert_gen: Some((Arc::clone(&client_cert_gen), 1)),
                cert_not_after_unix_secs: Some(not_after_2035),
                ntp_clock: Some(Arc::clone(&ntp)),
            }),
        };
        assert!(entry1.is_usable(true), "fresh mux carrier must be usable");

        // Negative 1: tls_auth_gen bump immediately marks carrier unusable.
        tls_auth_gen.fetch_add(1, Ordering::AcqRel);
        assert!(
            !entry1.is_usable(true),
            "tls_auth_gen advance must evict pooled mux carrier"
        );

        // Positive 2 + Negative 2: new carrier at gen=2 is usable; client_cert_gen bump evicts it.
        let entry2 = make_entry(2, 1);
        assert!(entry2.is_usable(true));
        client_cert_gen.fetch_add(1, Ordering::AcqRel);
        assert!(
            !entry2.is_usable(true),
            "client_cert_gen advance must evict pooled mux carrier"
        );

        // Positive 3 + Negative 3: new carrier at (2, 2) is usable; NTP past notAfter evicts it.
        let entry3 = make_entry(2, 2);
        assert!(entry3.is_usable(true));
        let target_2036_ms: i64 = (not_after_2035 + 60) * 1000;
        let offset_2036 = target_2036_ms - weneed_platform_net::ntp_clock::system_now_unix_ms();
        ntp.apply_sample(offset_2036, target_2036_ms, 5);
        assert!(
            !entry3.is_usable(true),
            "NTP past peer/client cert notAfter must evict pooled mux carrier"
        );

        entry1.cancel.cancel();
        entry2.cancel.cancel();
        entry3.cancel.cancel();
    }
}
