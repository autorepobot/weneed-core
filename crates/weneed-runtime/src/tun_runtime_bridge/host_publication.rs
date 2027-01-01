// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One gate per prepared system host, shared by dry-run metadata and live startup.
//! Only pending ownership crosses the gate. A published device drains through its owner.

use std::io;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Instant;
#[cfg(feature = "quic")]
use crate::tcp_outbound::raw::{IdleQuicPools, IdleQuicRelease};
use weneed_tun_platform::tun_core::{CoreStop, PacketSessionAdmission};
use weneed_tun_platform::tun_hooks::SystemTunStartError;

#[derive(Default)]
enum Phase {
    #[default]
    Preparing,
    Registered(CoreStop),
    Cancelled,
    Published,
}

impl Phase {
    fn registered(&self) -> io::Result<&CoreStop> {
        match self {
            Self::Registered(stop) => Ok(stop),
            // The host can still be acquiring its state lock. Its token
            // broadcast is later than this authoritative cancellation.
            Self::Cancelled => Err(io::Error::new(
                io::ErrorKind::Interrupted,
                SystemTunStartError::Cancelled,
            )),
            Self::Preparing | Self::Published => {
                Err(io::Error::other("TUN startup is not awaiting publication"))
            }
        }
    }
}

struct PublishedSessions {
    observations: super::TunSessions,
    admission: PacketSessionAdmission,
}

#[derive(Default)]
struct State {
    phase: Mutex<Phase>,
    sessions: OnceLock<PublishedSessions>,
    proxy_listener: OnceLock<crate::core_host::AcceptStopSignal>,
    #[cfg(feature = "quic")]
    idle: OnceLock<IdleQuicPools>,
    rollback: OnceLock<Instant>,
    auxiliary: OnceLock<Vec<&'static str>>,
    #[cfg(test)]
    pause: OnceLock<Arc<super::StartupPause>>,
}

#[derive(Clone, Default)]
pub(crate) struct TunStartup(Arc<State>);

impl TunStartup {
    // Only the lifecycle owner adopts listener admission. Session readers
    // never acquire a handle that can stop a listener or cancel a flow.
    pub(super) fn register_proxy_listener(
        &self,
        signal: crate::core_host::AcceptStopSignal,
    ) -> io::Result<()> {
        self.0
            .proxy_listener
            .set(signal)
            .map_err(|_| io::Error::other("co-hosted listener already registered"))
    }

    pub(crate) fn proxy_listener(&self) -> Option<crate::core_host::AcceptStopSignal> {
        self.0.proxy_listener.get().cloned()
    }

    pub(super) fn register_sessions(
        &self,
        observations: super::TunSessions,
        admission: PacketSessionAdmission,
    ) -> io::Result<()> {
        self.0
            .sessions
            .set(PublishedSessions {
                observations,
                admission,
            })
            .map_err(|_| io::Error::other("TUN session sources already registered"))
    }

    pub(crate) fn sessions(&self) -> Option<&super::TunSessions> {
        self.0.sessions.get().map(|current| &current.observations)
    }

    pub(crate) fn close_packet_admission(&self) {
        if let Some(current) = self.0.sessions.get() {
            current.admission.close();
        }
    }

    #[cfg(feature = "quic")]
    pub(super) fn observe_pools(&self, sweep: IdleQuicPools) -> io::Result<()> {
        self.0.idle.set(sweep).map_err(|_| io::Error::other("TUN pools already registered"))
    }

    #[cfg(feature = "quic")]
    pub(crate) fn retire_idle(&self) -> IdleQuicRelease {
        if !matches!(*self.phase(), Phase::Published) {
            return IdleQuicRelease::default();
        }
        self.0.idle.get().map_or_default(IdleQuicPools::begin)
    }

    fn phase(&self) -> MutexGuard<'_, Phase> {
        self.0
            .phase
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn register(&self, stop: &CoreStop) {
        let mut phase = self.phase();
        if matches!(*phase, Phase::Preparing) {
            *phase = Phase::Registered(stop.clone());
        } else {
            // A watchdog can stop the host before its live dispatcher exists.
            drop(phase);
            stop.request();
        }
    }

    pub(super) fn check_pending(&self) -> io::Result<()> {
        self.phase().registered().map(|_| ())
    }

    pub(super) fn publish(&self) -> io::Result<()> {
        let mut phase = self.phase();
        // This operation only tests authority and opens the atomic packet gate.
        // It does not signal listeners, call device code, or suspend.
        phase.registered()?.activate_packets()?;
        *phase = Phase::Published;
        Ok(())
    }

    /// Claim the stop under the publication gate. Call the authority and wake
    /// workers only after releasing both this gate and the host state lock.
    pub(crate) fn cancel_pending(&self, now: Instant) -> Option<CoreStop> {
        let mut phase = self.phase();
        if matches!(*phase, Phase::Cancelled | Phase::Published) {
            return None;
        }
        self.0.rollback.get_or_init(|| now);
        match std::mem::replace(&mut *phase, Phase::Cancelled) {
            Phase::Registered(stop) => Some(stop),
            _ => None,
        }
    }

    pub(super) fn rollback_start(&self) -> Instant {
        *self.0.rollback.get_or_init(Instant::now)
    }

    pub(super) fn record_auxiliary(&self, failed: Vec<&'static str>) {
        self.0.auxiliary.get_or_init(|| failed);
    }

    pub(super) fn auxiliary_failures(&self) -> &[&'static str] {
        self.0.auxiliary.get().map_or(&[], Vec::as_slice)
    }
}

#[cfg(test)]
impl TunStartup {
    pub(crate) fn stop_claimed(&self) -> bool {
        matches!(*self.phase(), Phase::Cancelled)
    }

    pub(crate) fn pause_at(&self, point: super::StartupFault) -> Arc<super::StartupPause> {
        let pause = super::StartupPause::at(point);
        assert!(
            self.0.pause.set(Arc::clone(&pause)).is_ok(),
            "one startup pause"
        );
        pause
    }

    pub(super) async fn checkpoint(&self, point: super::StartupFault) {
        if let Some(pause) = self.0.pause.get()
            && pause.point == point
        {
            pause.reached.notify_one();
            pause.resume.notified().await;
        }
    }
}
