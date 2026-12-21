// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

mod activation;
mod bridge;
mod handoff;
mod payload;
mod portal;
mod runtime;
mod streams;
mod substreams;

pub use activation::BridgeStartup;
pub use bridge::{BridgeDispatchTargets, BridgePool};
pub use handoff::{
    ActiveReversePools, ReverseReloadHandoffGuard, ReverseReloadHandoffHandle, ReverseTransaction,
    current_reverse_handoff, enter_reverse_reload_handoff, prepare_vless_reverse_pools,
    stage_vless_reverse,
};
pub(crate) use portal::PortalSession;
pub use portal::{PortalOutboundEndpoint, PortalPool, PortalRegistry};
pub use runtime::{ReverseIoRuntime, ReverseShutdown};
pub use streams::{
    ReverseStreamReader, ReverseStreamWriter, ReverseUdpReader, ReverseUdpWriter,
    ReverseUploadReady,
};
