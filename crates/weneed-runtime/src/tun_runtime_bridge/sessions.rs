// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Generation-local read access for the packet owner and its optional proxy.
//! Only the bounded proxy history survives as shared mutable data.

use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};

use super::{TunCoreReport, TunCoreSnapshot, TunCoreState, TunUdpSnapshot};
use crate::core_host_raw_native::{
    CoreNativeRawSocksObserver, CoreNativeRawSocksReport, CoreNativeRawSocksSnapshot,
    SessionHistory,
};
use crate::tun_udp::UdpState;

/// Device-owned TCP flows and UDP associations, excluding co-hosted proxies.
/// The two owners are sampled independently. No shared I/O counter is summed.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TunSessionSnapshot {
    pub tcp_active: usize,
    pub tcp_reports_completed: usize,
    pub udp_active: usize,
    pub udp_reports_completed: usize,
}

impl TunSessionSnapshot {
    /// Only count device-owned business, even if a proxy uses the same registry.
    #[must_use]
    pub const fn active_sessions(self) -> usize {
        self.tcp_active.saturating_add(self.udp_active)
    }

    #[must_use]
    pub const fn reports_completed(self) -> usize {
        self.tcp_reports_completed
            .saturating_add(self.udp_reports_completed)
    }

    fn capture(tcp: TunCoreSnapshot, udp: TunUdpSnapshot) -> Self {
        Self {
            tcp_active: tcp.active,
            tcp_reports_completed: tcp.reports_completed,
            udp_active: udp.active_sessions,
            udp_reports_completed: udp.reports_completed,
        }
    }
}

struct ProxySource {
    live: Weak<CoreNativeRawSocksObserver>,
    history: Arc<SessionHistory>,
    terminal: OnceLock<Box<CoreNativeRawSocksReport>>,
}

pub(crate) struct TunSessions {
    tcp: Weak<Mutex<TunCoreState>>,
    udp: Weak<Mutex<UdpState>>,
    terminal: OnceLock<TunSessionSnapshot>,
    proxy: Option<ProxySource>,
}

impl TunSessions {
    pub(super) fn new(
        tcp: &Arc<Mutex<TunCoreState>>,
        udp: &Arc<Mutex<UdpState>>,
        listener: Option<Arc<CoreNativeRawSocksObserver>>,
    ) -> Self {
        Self {
            tcp: Arc::downgrade(tcp),
            udp: Arc::downgrade(udp),
            terminal: OnceLock::new(),
            proxy: listener.map(|owner| ProxySource {
                live: Arc::downgrade(&owner),
                history: owner.history(),
                terminal: OnceLock::new(),
            }),
        }
    }

    pub(super) fn finish_packets(&self, report: &TunCoreReport) {
        self.terminal
            .get_or_init(|| TunSessionSnapshot::capture(report.snapshot, report.udp.snapshot));
    }

    pub(super) fn finish_proxy(&self, report: CoreNativeRawSocksReport) {
        if let Some(proxy) = &self.proxy {
            proxy.terminal.get_or_init(|| Box::new(report));
        }
    }

    pub(crate) fn packets(&self) -> Option<TunSessionSnapshot> {
        if let Some(value) = self.terminal.get() {
            return Some(*value);
        }
        let (Some(tcp), Some(udp)) = (self.tcp.upgrade(), self.udp.upgrade()) else {
            return self.terminal.get().copied();
        };
        let stream = tcp.lock().unwrap_or_else(PoisonError::into_inner).snapshot;
        Some(TunSessionSnapshot::capture(
            stream,
            crate::tun_udp::snapshot(&udp),
        ))
    }

    pub(crate) fn history(&self) -> Option<Arc<SessionHistory>> {
        self.proxy
            .as_ref()
            .map(|source| Arc::clone(&source.history))
    }

    /// Check the actual owners without summing shared registrations. An
    /// archived report or unconsumed detail never keeps a generation alive.
    pub(crate) fn has_active_sessions(&self) -> bool {
        if let Some(proxy) = &self.proxy
            && proxy.terminal.get().is_none()
            && let Some(owner) = proxy.live.upgrade()
            && owner.has_cohosted_ingress()
        {
            return true;
        }
        self.terminal.get().is_none()
            && self
                .packets()
                .is_some_and(|view| view.active_sessions() != 0)
    }

    pub(crate) fn proxy_report(&self) -> Option<&CoreNativeRawSocksReport> {
        self.proxy.as_ref()?.terminal.get().map(AsRef::as_ref)
    }

    pub(crate) fn proxy_snapshot(&self) -> Option<CoreNativeRawSocksSnapshot> {
        let proxy = self.proxy.as_ref()?;
        if let Some(report) = self.proxy_report() {
            return Some(report.snapshot);
        }
        // During the worker handoff the live owner may already be gone.
        // Its accounting state is the same one used by terminal readers.
        Some(proxy.live.upgrade().map_or_else(
            || proxy.history.listener_snapshot(),
            |owner| owner.snapshot(),
        ))
    }
}
