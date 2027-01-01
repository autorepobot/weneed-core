// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Connection-local TCP tuning for the management accept loop.
use super::{ApiPhysicalListener, TcpStream};

pub(super) fn apply(listener: &ApiPhysicalListener, socket: &TcpStream) {
    let Some(enabled) = listener.current_state().transport.tcp_no_delay else {
        return;
    };
    let apply_option = || {
        #[cfg(test)]
        if let Some(probe) = listener.accepted_tcp.get() {
            probe(socket, enabled)?;
        }
        socket.set_nodelay(enabled)
    };
    // The accept loop is also this listener's entire session executor.
    // Diagnostics must never wait for a log sink or schedule unowned work.
    let result = apply_option();
    if let Some(monitor) = &listener.tcp_monitor {
        monitor.record(enabled, result);
    }
}
