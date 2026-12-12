// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

mod bridge;
mod handoff;
mod portal;
mod streams;

pub use bridge::{BridgeDispatchTargets, BridgePool};
pub use handoff::{
    ActiveReversePools, BridgeManager, ReverseReloadHandoffGuard, ReverseReloadHandoffHandle,
    current_reverse_handoff, enter_reverse_reload_handoff,
};
pub use portal::{PortalOutboundEndpoint, PortalPool, PortalRegistry};
pub use streams::{
    ReverseIoRuntime, ReverseStreamReader, ReverseStreamWriter, ReverseUdpReader, ReverseUdpWriter,
    ReverseUploadReady,
};
