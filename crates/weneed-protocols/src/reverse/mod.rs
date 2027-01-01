// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Protocol-neutral reverse tunnel executor, layered drain budget, and two-phase
//! hot-reload pool handoff shared across reverse tunnel transport protocols.
//!
//! Architectural invariant: this module is strictly protocol-agnostic and never imports
//! concrete reverse transport protocol modules.

mod runtime;
#[cfg(feature = "experimental-vless-raw-async")]
mod handoff;

pub use runtime::{
    CloseBudget, DrainTrigger, ReverseIoRuntime, ReverseShutdown, effective_drain_timeout,
};

#[cfg(feature = "experimental-vless-raw-async")]
pub use handoff::{
    ActiveReversePools, ClaimFence, PoolActivity, PoolLease, ReverseCommitAction, ReversePoolDigest,
    ReversePoolHandle,
    ReverseReloadHandoffGuard, ReverseReloadHandoffHandle, ReverseStartupContext,
    ReverseTransaction, current_reverse_handoff, enter_reverse_reload_handoff,
};
