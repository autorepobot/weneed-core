// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Lifetime of QUIC endpoints, connections, streams and their reserved windows.
//! The protocol supplies authentication and session selection, while the host
//! owns the I/O runtime and the shutdown deadline.

mod drivers;
mod keep_alive;
mod owners;
mod pool;
mod retirement;
mod window;

pub use drivers::{
    ConnectionGuard, Counters, ListenerDrivers, RetiringConnection, SocketCloseGuard,
    SocketTracker, StreamGuard, Tasks,
};
pub use owners::{IdleRetirement, IdleSweep, Monitor, SessionOwners};
pub use keep_alive::{ActivityLease, OnDemandKeepAlive, automatic_interval};
pub use pool::{
    STOP_BUDGET, SessionError, SessionIo, SessionPool, SessionResources, StreamLease,
    receive_packet,
};
pub use retirement::Retirement;
pub use window::{Window, WindowHandoffs, WindowSource};

/// Configure both datagram queues and reserve their matching capacity.
pub fn configure_datagram_budget(
    transport: &mut quinn::TransportConfig,
    windows: weneed_config_adapter::EffectiveQuicWindows,
    queues: weneed_config_adapter::QuicDatagrams,
) -> u64 {
    let bytes = queues.bytes_per_direction();
    transport.datagram_receive_buffer_size((bytes != 0).then_some(bytes));
    transport.datagram_send_buffer_size(bytes);
    windows.reservation(transport.is_chrome_parrot(), queues)
}
