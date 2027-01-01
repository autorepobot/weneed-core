// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::time::Instant;

use tokio::sync::{Mutex, Notify};
#[cfg(feature = "udp-relay")]
use weneed_config_adapter::VlessUdpEncoding;
use weneed_config_adapter::{NativeMultiplexProtocol, NativeOutboundMultiplexPlan};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::Destination as RouteDest;

use crate::ResolverScope;
#[cfg(feature = "udp-relay")]
use crate::TcpDispatchError;
#[cfg(feature = "udp-relay")]
use crate::sing_mux::{STREAM_FLAG_ADDR, STREAM_FLAG_UDP, SingMuxUdpStream};
use crate::sing_mux::{SingMuxClientSession, StreamRequest, sing_mux_destination};
use crate::socks_raw_async_session::RawUploadReady;
use crate::vless_raw_native::RawEndpoint;
use crate::vless_raw_state::{
    RawSessionFacts, VlessRawFailure, VlessRawFailureKind as Kind, VlessRawPhase as Phase,
};
#[cfg(feature = "udp-relay")]
use weneed_protocols::udp_hooks::{UdpConnection, UdpDispatchError};

#[cfg(feature = "udp-relay")]
use super::MUX_CHANNEL_CAP;
use super::client::{MuxCoolClientSession, MuxTcpStreamReader, MuxTcpStreamWriter, MuxUploadReady};
#[cfg(feature = "udp-relay")]
use super::client::{MuxUdpReader, MuxUdpWriter};
use super::server_sing_mux::map_sing_mux_proto;
use super::{MUX_COOL_HARD_SESSION_CAP, RawMuxCarrierIo, route_dest_to_vless};

mod admission;
use super::carrier_end;
mod dial_slots;
mod establish;
mod idle;
mod retirement;
#[cfg(feature = "udp-relay")]
mod udp;
use dial_slots::{DialSlot, DialSlots};

// ============================================================================
// OutboundMuxPool (Watermarks & Multi-Carrier Scaling)
// ============================================================================

pub(super) enum CarrierBackend {
    SingMux(Arc<SingMuxClientSession>),
    MuxCool(Arc<MuxCoolClientSession>),
}

impl CarrierBackend {
    fn idle_drain_started(&self) -> bool {
        matches!(self, Self::SingMux(session) if session.idle_drain_started())
    }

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
    activity: Notify,
    reuse: crate::vless_raw_state::CarrierReuse,
    returned: Option<Arc<carrier_end::Returned>>,
    pub(super) tls_guard: Option<weneed_tls_certs::raw_tls_config::ClientTlsSessionGuard>,
}

impl CarrierEntry {
    async fn drain_writer(&self) -> Result<(), carrier_end::EndFailure> {
        if self.transport_ended() && self.backend.is_closed() {
            return Ok(());
        }
        match &self.backend {
            CarrierBackend::SingMux(session) => {
                if let Err(error) = session.flush_pending_frames().await
                    && !self.transport_ended()
                {
                    return Err(carrier_end::EndFailure::Write(error.kind()));
                }
            }
            CarrierBackend::MuxCool(session) => {
                if self.returned.as_ref().is_some_and(|io| io.expects_response_end()) {
                    session.seal_replies();
                }
                session.drain_writer().await;
            }
        }
        Ok(())
    }

    async fn drain_replies(&self, deadline: Instant) -> Result<(), carrier_end::EndFailure> {
        use carrier_end::EndFailure;
        let Some(io) = &self.returned else {
            return Ok(());
        };
        if !io.expects_response_end() {
            return Ok(());
        }
        // Keep the original decoder and its partially read frame alive.
        // Do not grant a fresh deadline after the writer has finished.
        let drain = async {
            match &self.backend {
                CarrierBackend::MuxCool(session) => session.finish_replies().await,
                CarrierBackend::SingMux(session) => session
                    .finish_idle_replies()
                    .await
                    .map_err(|error| error.kind()),
            }
        };
        tokio::time::timeout_at(deadline.into(), drain)
            .await
            .map_err(|_| EndFailure::Read(std::io::ErrorKind::TimedOut))?
            .map_err(|kind| io.driver_error().unwrap_or(EndFailure::Read(kind)))
    }

    async fn retire(&self, deadline: Instant) -> bool {
        self.cancel.cancel();
        match &self.backend {
            CarrierBackend::SingMux(session) => session.shutdown_bounded(deadline).await,
            CarrierBackend::MuxCool(session) => session.shutdown_bounded(deadline).await,
        }
    }

    fn transport_ended(&self) -> bool {
        self.returned.as_ref().is_some_and(|transport| transport.ended())
    }

    async fn wait_transport_end(&self) {
        match &self.returned {
            Some(transport) => transport.wait_end().await,
            None => std::future::pending().await,
        }
    }

    fn new_sing_mux(
        sess: SingMuxClientSession,
        cancel: CancellationToken,
        tls_guard: Option<weneed_tls_certs::raw_tls_config::ClientTlsSessionGuard>,
        reuse: crate::vless_raw_state::CarrierReuse,
    ) -> Self {
        Self {
            backend: CarrierBackend::SingMux(Arc::new(sess)),
            cancel,
            opened_total: AtomicU32::new(0),
            reserved_opening: AtomicUsize::new(0),
            activity: Notify::new(),
            reuse,
            returned: None,
            tls_guard,
        }
    }

    pub(super) fn effective_load(&self) -> usize {
        self.reserved_opening
            .load(Ordering::Acquire)
            .saturating_add(self.backend.active_streams())
    }

    pub(super) fn is_usable(&self, is_mux_cool: bool) -> bool {
        if self.cancel.is_cancelled() || self.transport_ended() || self.backend.is_closed() {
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
    changed: Arc<Notify>,
}

impl AcquiredCarrier {
    fn committed_mux_cool(&self) {
        self.entry.opened_total.fetch_add(1, Ordering::AcqRel);
    }
}

impl Drop for AcquiredCarrier {
    fn drop(&mut self) {
        if self.entry.reserved_opening.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.entry.activity.notify_waiters();
        }
        self.changed.notify_waiters();
    }
}

#[derive(Default)]
pub(super) struct MuxPoolState {
    pub(super) carriers: Vec<Arc<CarrierEntry>>,
    pub(super) closed: bool,
    idle: idle::IdleWorkers,
    #[cfg(feature = "udp-relay")]
    udp_drivers: super::udp_drivers::UdpDrivers,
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
    pub(super) state: Arc<Mutex<MuxPoolState>>,
    pub(super) connecting_waiters: AtomicUsize,
    dials: Arc<DialSlots>,
    idle_drain: CancellationToken,
    pub(super) pool_cancel: CancellationToken,
}

impl OutboundMuxPool {
    pub(crate) fn new(
        plan: NativeOutboundMultiplexPlan,
        #[cfg(feature = "udp-relay")] udp_encoding: Option<VlessUdpEncoding>,
        carrier_endpoint: RawEndpoint,
    ) -> Self {
        crate::protocols_runtime_bridge::ensure_protocols_runtime_hooks_installed();
        Self {
            plan,
            #[cfg(feature = "udp-relay")]
            udp_encoding,
            carrier_endpoint: Box::new(carrier_endpoint),
            state: Arc::new(Mutex::new(MuxPoolState::default())),
            connecting_waiters: AtomicUsize::new(0),
            dials: Arc::new(DialSlots::default()),
            idle_drain: CancellationToken::new(),
            pool_cancel: CancellationToken::new(),
        }
    }

    pub(crate) const fn only_tcp(&self) -> bool {
        self.plan.only_tcp
    }

    pub(crate) fn begin_idle_drain(&self) {
        self.idle_drain.cancel();
    }

    pub(crate) fn drain_pending(&self) -> bool {
        let Ok(state) = self.state.try_lock() else {
            return true;
        };
        !state.carriers.is_empty() || self.dials.count() != 0 || self.dials.retiring.pending()
    }

    pub(super) fn is_mux_cool(&self) -> bool {
        self.plan.protocol == NativeMultiplexProtocol::MuxCool
    }

    pub(crate) async fn open_tcp(
        &self,
        target: &RouteDest,
        deadline: Instant,
        cancel: &CancellationToken,
        expected_scope: Option<ResolverScope>,
    ) -> Result<RawUploadReady, VlessRawFailure> {
        let carrier = Box::pin(self.acquire_carrier(deadline, cancel, expected_scope)).await?;
        let open = async {
            match &carrier.entry.backend {
                CarrierBackend::SingMux(session) => {
                    let request = StreamRequest {
                        flags: 0,
                        destination: route_dest_to_vless(target),
                    };
                    let stream = session.open_stream(&request).await?;
                    let preferred_write_chunk = stream.preferred_write_chunk();
                    let (reader, wr) = tokio::io::split(stream);
                    Ok::<_, std::io::Error>(MuxUploadReady {
                        reader: MuxTcpStreamReader::SingMux(reader),
                        writer: MuxTcpStreamWriter::SingMux {
                            wr,
                            preferred_write_chunk,
                            end_at: None,
                            cancel: CancellationToken::new(),
                        },
                    })
                }
                CarrierBackend::MuxCool(session) => {
                    let (reader, writer) = session.open_tcp(target).await?;
                    carrier.committed_mux_cool();
                    Ok(MuxUploadReady { reader, writer })
                }
            }
        };
        let failure = |kind| VlessRawFailure::new(Phase::RequestHeader, kind);
        let pair = tokio::select! {
            biased;
            () = self.pool_cancel.cancelled() => return Err(failure(Kind::Cancelled)),
            () = cancel.cancelled() => return Err(failure(Kind::Cancelled)),
            () = tokio::time::sleep_until(deadline.into()) => return Err(failure(Kind::Deadline)),
            result = Box::pin(open) => result.map_err(|_|failure(Kind::Internal))?,
        };
        Ok(RawUploadReady::External(Box::new(pair)))
    }

    pub(crate) async fn shutdown_bounded(&self, deadline: Instant) -> bool {
        // Close admission even if a different runtime still holds the gate.
        self.pool_cancel.cancel();
        self.dials.changed.notify_waiters();
        self.dials.retiring.stop();
        let Ok(mut state) = tokio::time::timeout_at(deadline.into(), self.state.lock()).await
        else {
            return false;
        };
        state.closed = true;
        state.idle.stop();
        for entry in state.carriers.drain(..) {
            entry.cancel.cancel();
            self.dials.retiring.push(entry, &self.dials.changed);
        }
        #[cfg(feature = "udp-relay")]
        let udp_clean = state.join_udp(deadline).await;
        #[cfg(not(feature = "udp-relay"))]
        let udp_clean = true;
        let timers_clean = state.idle.join(deadline).await;
        drop(state);
        let settled = self.dials.drained(deadline).await;
        self.dials.retiring.shutdown_bounded(deadline).await && settled && udp_clean && timers_clean
    }
}

#[cfg(test)]
mod lifetime_tests;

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
                activity: Notify::new(),
                reuse: crate::vless_raw_state::CarrierReuse::default(),
                returned: None,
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
            activity: Notify::new(),
            reuse: crate::vless_raw_state::CarrierReuse::default(),
            returned: None,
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
