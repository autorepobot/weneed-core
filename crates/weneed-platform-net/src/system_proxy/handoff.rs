// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The reload owner alone moves each slot between pending, adopted and restored states.
//! Backends receive an immutable predecessor snapshot and own their inverse writes.
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

mod reservation;
pub use reservation::HandoffSlotState;
use reservation::{Reservation, SharedSlot};

use super::{desktop, recovery::Refresh, wininet};
use crate::LogRuntime;
use desktop::DesktopKvBackend;
use weneed_config_adapter::NativeSystemProxyPlan;
#[cfg(target_os = "macos")]
use weneed_network_source::macos_proxy;
use wininet::{ManagedValues, SystemProxyBackend, WinInetProxyState};

#[derive(Clone)]
pub enum HandoffSlotKind {
    #[cfg(target_os = "macos")]
    MacOs(macos_proxy::Changes),
    WinInet {
        backend: Arc<dyn SystemProxyBackend>,
        baseline: WinInetProxyState,
        written: ManagedValues,
    },
    Desktop {
        backend: Arc<dyn DesktopKvBackend>,
        baseline: BTreeMap<String, Option<String>>,
        written: BTreeMap<String, Option<String>>,
    },
}

impl HandoffSlotKind {
    fn into_terminal(self) -> Journal {
        match self {
            #[cfg(target_os = "macos")]
            Self::MacOs(changes) => Journal::MacOs(macos_proxy::Undo::terminal(changes)),
            Self::WinInet {
                backend,
                baseline,
                written,
            } => Journal::WinInet(backend, wininet::terminal(&baseline, written)),
            Self::Desktop {
                backend,
                baseline,
                written,
            } => Journal::Desktop(backend, desktop::terminal(baseline, written)),
        }
    }
}

// A provisional inverse and a terminal release have independent lifetimes,
// but use the same per-store conditional operations and remaining records.
enum Journal {
    #[cfg(target_os = "macos")]
    MacOs(macos_proxy::Undo),
    WinInet(Arc<dyn SystemProxyBackend>, wininet::Undo),
    Desktop(Arc<dyn DesktopKvBackend>, desktop::Undo),
}

impl Journal {
    fn is_empty(&self) -> bool {
        match self {
            #[cfg(target_os = "macos")]
            Self::MacOs(undo) => undo.is_empty(),
            Self::WinInet(_, undo) => undo.is_empty(),
            Self::Desktop(_, undo) => undo.is_empty(),
        }
    }
    fn cede_to(&mut self, newer: &Self) {
        match (self, newer) {
            #[cfg(target_os = "macos")]
            (Self::MacOs(old), Self::MacOs(new)) => old.cede_to(new),
            (Self::WinInet(_, old), Self::WinInet(_, new)) => old.cede_to(new),
            (Self::Desktop(_, old), Self::Desktop(_, new)) => old.cede_to(new),
            _ => {}
        }
    }
    fn blocked(&self) -> bool {
        match self {
            #[cfg(target_os = "macos")]
            Self::MacOs(_) => false,
            Self::WinInet(_, undo) => undo.blocked(),
            Self::Desktop(_, undo) => undo.blocked(),
        }
    }
    fn revert(
        &mut self,
        stopped: Option<&AtomicBool>,
        log: Option<&LogRuntime>,
        refresh: Refresh<'_>,
    ) -> io::Result<()> {
        match self {
            #[cfg(target_os = "macos")]
            Self::MacOs(changes) => macos_proxy::rollback(changes, stopped),
            Self::WinInet(backend, journal) => {
                wininet::revert(backend.as_ref(), journal, stopped, log, refresh)
            }
            Self::Desktop(backend, journal) => {
                desktop::revert(backend.as_ref(), journal, stopped, log, refresh)
            }
        }
    }
}

fn cleanup_warning(log: Option<&LogRuntime>, message: &str) {
    if log.is_some() {
        super::emit_system_proxy_warning(log, message);
    } else {
        crate::log_runtime::emit_global_runtime_warn("core.systemProxy", message);
    }
}

/// Uncommitted takeover of a predecessor generation's OS proxy state.
struct PendingTakeover {
    predecessor: Reservation,
    writes: Journal,
}

// Keep the reservation until the confirmed writes have a new owner, even
// if installation failed before a guard could be returned.
fn finish_install<T>(
    owner: Option<Reservation>,
    result: io::Result<T>,
    writes: Journal,
) -> io::Result<(T, Option<PendingTakeover>)> {
    match result {
        Ok(changed) => Ok((
            changed,
            owner.map(|predecessor| PendingTakeover {
                predecessor,
                writes,
            }),
        )),
        Err(error) => {
            if let Some(reservation) = owner {
                reservation.remember(writes);
            }
            Err(error)
        }
    }
}

/// Handle carried from the active Core instance into a reload.
#[derive(Clone)]
pub struct SystemProxyHandoffHandle {
    state: SharedSlot,
}

struct Frame {
    previous: Option<SharedSlot>,
    identity: Arc<()>,
}

thread_local! {
    static HANDOFFS: RefCell<Vec<Rc<Frame>>> = const { RefCell::new(Vec::new()) };
}

impl Frame {
    fn mark_stopped(&self) {
        if let Some(previous) = &self.previous {
            reservation::mark_stopped(previous);
        }
    }
}

/// Only the reload thread owns this frame. A worker can hold the slot or
/// its reservation independently without access to the thread-local stack.
pub struct SystemProxyHandoffGuard(Rc<Frame>);

impl SystemProxyHandoffGuard {
    pub fn mark_old_stopped(&mut self) {
        self.0.mark_stopped();
    }

    /// A candidate may be committed only by the frame that reserved its predecessor.
    pub fn mark_adopted(&mut self, candidate: Option<&SystemProxyHandoffHandle>) {
        if let Some(handle) = candidate {
            reservation::adopt(&handle.state, &self.0.identity);
        }
    }
}

impl Drop for SystemProxyHandoffGuard {
    fn drop(&mut self) {
        // Do not pop an unrelated nested frame, including during unwinding.
        // A destroyed thread-local stack no longer holds any frames.
        HANDOFFS
            .try_with(|stack| {
                stack
                    .borrow_mut()
                    .retain(|frame| !Rc::ptr_eq(frame, &self.0));
            })
            .unwrap_or_default();
        if let Some(previous) = &self.0.previous {
            reservation::finish_stopped(previous);
        }
    }
}

#[must_use]
pub fn enter_system_proxy_handoff(
    handle: Option<&SystemProxyHandoffHandle>,
) -> SystemProxyHandoffGuard {
    let frame = Rc::new(Frame {
        previous: handle.map(|handle| Arc::clone(&handle.state)),
        identity: Arc::new(()),
    });
    HANDOFFS.with(|stack| stack.borrow_mut().push(Rc::clone(&frame)));
    SystemProxyHandoffGuard(frame)
}

fn defer_scoped_drop(slot: &SharedSlot) -> bool {
    HANDOFFS
        .try_with(|stack| {
            stack.borrow().iter().rev().any(|frame| {
                if frame
                    .previous
                    .as_ref()
                    .is_some_and(|prev| Arc::ptr_eq(prev, slot))
                {
                    frame.mark_stopped();
                    true
                } else {
                    false
                }
            })
        })
        .unwrap_or(false)
}

fn predecessor() -> io::Result<Option<(Reservation, HandoffSlotKind)>> {
    let frame = HANDOFFS
        .try_with(|stack| stack.borrow().last().cloned())
        .ok()
        .flatten();
    let Some(frame) = frame else {
        return Ok(None);
    };
    match &frame.previous {
        Some(previous) => Reservation::claim(previous, &frame.identity),
        None => Ok(None),
    }
}

/// Active OS system-proxy transaction guard owned by `CoreOwned` until shutdown.
pub struct SystemProxyGuard {
    slot: Option<SharedSlot>,
}

impl SystemProxyGuard {
    #[cfg(any(test, not(windows)))]
    pub(super) const fn inactive() -> Self {
        Self { slot: None }
    }

    fn installed(
        kind: HandoffSlotKind,
        log: Option<Arc<LogRuntime>>,
        takeover: Option<PendingTakeover>,
    ) -> Self {
        Self {
            slot: Some(reservation::installed(kind, log, takeover)),
        }
    }

    /// Applies `plan` against an explicit [`SystemProxyBackend`] with partial-failure rollback
    /// and reload baseline preservation.
    ///
    /// # Errors
    /// Returns an `io::Error` if reading or writing any attribute fails after rolling back
    /// previously written attributes.
    pub fn apply_with_backend(
        plan: &NativeSystemProxyPlan,
        backend: Arc<dyn SystemProxyBackend>,
        log: Option<Arc<LogRuntime>>,
    ) -> io::Result<Self> {
        let (owner, history) = match predecessor()? {
            Some((
                owner,
                HandoffSlotKind::WinInet {
                    backend: prior,
                    baseline,
                    written,
                },
            )) if prior.store_identity() == backend.store_identity() => {
                (Some(owner), Some((baseline, written)))
            }
            _ => (None, None),
        };
        let mut undo = wininet::Undo::default();
        let result = wininet::apply(
            plan,
            backend.as_ref(),
            history,
            owner.as_ref().map(Reservation::stopped),
            &mut undo,
            log.as_deref(),
        );
        let (changed, takeover) =
            finish_install(owner, result, Journal::WinInet(Arc::clone(&backend), undo))?;
        let kind = HandoffSlotKind::WinInet {
            backend,
            baseline: changed.baseline,
            written: changed.written,
        };
        Ok(Self::installed(kind, log, takeover))
    }

    /// Applies `plan` against a key/value desktop proxy backend with rollback and reload handoff.
    ///
    /// # Errors
    /// Returns an `io::Error` if reading or mutating any desktop proxy entry fails.
    pub fn apply_with_kv_backend(
        plan: &NativeSystemProxyPlan,
        backend: Arc<dyn DesktopKvBackend>,
        log: Option<Arc<LogRuntime>>,
    ) -> io::Result<Self> {
        let (owner, history) = match predecessor()? {
            Some((
                owner,
                HandoffSlotKind::Desktop {
                    backend: prior,
                    baseline,
                    written,
                },
            )) if prior.backend_tag() == backend.backend_tag()
                && prior.store_identity() == backend.store_identity() =>
            {
                (Some(owner), Some((baseline, written)))
            }
            _ => (None, None),
        };
        let mut undo = desktop::Undo::default();
        let result = desktop::apply(
            plan,
            backend.as_ref(),
            history,
            owner.as_ref().map(Reservation::stopped),
            &mut undo,
            log.as_deref(),
        );
        let (changed, takeover) =
            finish_install(owner, result, Journal::Desktop(Arc::clone(&backend), undo))?;
        let kind = HandoffSlotKind::Desktop {
            backend,
            baseline: changed.baseline,
            written: changed.written,
        };
        Ok(Self::installed(kind, log, takeover))
    }

    #[cfg(target_os = "macos")]
    pub(super) fn apply_macos(
        plan: &NativeSystemProxyPlan,
        log: Option<Arc<LogRuntime>>,
    ) -> io::Result<Self> {
        let (owner, previous) = match predecessor()? {
            Some((owner, HandoffSlotKind::MacOs(changes))) => (Some(owner), Some(changes)),
            _ => (None, None),
        };
        let socks = plan.target_kind() == weneed_config_adapter::NativeSystemProxyTargetKind::Socks;
        let mut undo = macos_proxy::Undo::default();
        let result = macos_proxy::apply(
            plan.endpoint(),
            socks,
            super::macos::bypass(plan),
            previous
                .as_ref()
                .zip(owner.as_ref().map(Reservation::stopped)),
            &mut undo,
        );
        let (mut changes, takeover) = finish_install(owner, result, Journal::MacOs(undo))?;
        for warning in changes.take_warnings() {
            cleanup_warning(log.as_deref(), &warning);
        }
        if takeover.is_none() && changes.is_empty() {
            super::emit_system_proxy_warning(
                log.as_deref(),
                "no enabled macOS service needs a proxy update, skipping general.systemProxy",
            );
            return Ok(Self::inactive());
        }
        // Even an empty active set can have released predecessor-owned
        // services. Keep its undo receipt until the host actually commits.
        Ok(Self::installed(
            HandoffSlotKind::MacOs(changes),
            log,
            takeover,
        ))
    }

    #[must_use]
    pub fn handoff_handle(&self) -> Option<SystemProxyHandoffHandle> {
        self.slot.as_ref().map(|state| SystemProxyHandoffHandle {
            state: Arc::clone(state),
        })
    }

    /// Restores managed attributes whose current value still matches what this guard wrote,
    /// preserving any external modifications.
    pub fn restore(&mut self) {
        if let Some(slot) = self.slot.take() {
            reservation::restore(&slot);
        }
    }
}

impl Drop for SystemProxyGuard {
    fn drop(&mut self) {
        if self.slot.as_ref().is_some_and(defer_scoped_drop) {
            return;
        }
        self.restore();
    }
}
