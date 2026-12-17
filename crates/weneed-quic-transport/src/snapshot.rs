// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Lifecycle accounting for QUIC stream carriers and protocol-specific pools.

/// Cumulative QUIC carrier and session ownership. The same counters cover
/// the endpoint drivers, connection drivers and connection supervisor tasks.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct QuicTransportSnapshot {
    /// Owned parents, including handshakes and retiring connections.
    pub connections: usize,
    /// Parents closed to new traffic whose transport cleanup is still pending.
    pub retiring_connections: usize,
    /// Highest simultaneous retirement count in any single registry or pool.
    pub peak_retiring_per_pool: usize,
    /// Waits for a retiring parent's transport slot or window release.
    pub retirement_waits: usize,
    pub connections_established: usize,
    pub streams: usize,
    pub streams_opened: usize,
    pub last_local_port: usize,
    pub sockets_opened: usize,
    pub sockets_closed: usize,
    pub workers_started: usize,
    pub workers_joined: usize,
    pub worker_budget_exceeded: bool,
    pub tasks_started: usize,
    pub tasks_joined: usize,
    pub task_failures: usize,
    /// Total phase timeouts, not a count of distinct connections.
    pub drain_timeouts: usize,
    pub endpoint_idle_timeouts: usize,
    pub driver_drain_timeouts: usize,
    pub supervisor_drain_timeouts: usize,
    pub path_revocations: usize,
    pub forced_drains: usize,
    /// Exhaustion of the optional short idle grace for pooled transports.
    pub pool_grace_expirations: usize,
    /// Unexpected completion of an XHTTP/3 connection driver.
    pub h3_driver_failures: usize,
}

impl QuicTransportSnapshot {
    /// Includes handshakes. Counter samples may span a concurrent transition.
    #[must_use]
    pub const fn active_connections(self) -> usize {
        self.connections.saturating_sub(self.retiring_connections)
    }

    /// Combine disjoint owner reports once. Peaks remain per pool and the
    /// most recent nonzero local port is retained for diagnostics.
    pub fn include_pool(&mut self, pool: Self) {
        self.connections = self.connections.saturating_add(pool.connections);
        self.retiring_connections = self
            .retiring_connections
            .saturating_add(pool.retiring_connections);
        self.retirement_waits = self.retirement_waits.saturating_add(pool.retirement_waits);
        self.connections_established = self
            .connections_established
            .saturating_add(pool.connections_established);
        self.streams = self.streams.saturating_add(pool.streams);
        self.streams_opened = self.streams_opened.saturating_add(pool.streams_opened);
        self.sockets_opened = self.sockets_opened.saturating_add(pool.sockets_opened);
        self.sockets_closed = self.sockets_closed.saturating_add(pool.sockets_closed);
        self.workers_started = self.workers_started.saturating_add(pool.workers_started);
        self.workers_joined = self.workers_joined.saturating_add(pool.workers_joined);
        self.tasks_started = self.tasks_started.saturating_add(pool.tasks_started);
        self.tasks_joined = self.tasks_joined.saturating_add(pool.tasks_joined);
        self.task_failures = self.task_failures.saturating_add(pool.task_failures);
        self.drain_timeouts = self.drain_timeouts.saturating_add(pool.drain_timeouts);
        self.endpoint_idle_timeouts = self
            .endpoint_idle_timeouts
            .saturating_add(pool.endpoint_idle_timeouts);
        self.driver_drain_timeouts = self
            .driver_drain_timeouts
            .saturating_add(pool.driver_drain_timeouts);
        self.supervisor_drain_timeouts = self
            .supervisor_drain_timeouts
            .saturating_add(pool.supervisor_drain_timeouts);
        self.path_revocations = self.path_revocations.saturating_add(pool.path_revocations);
        self.forced_drains = self.forced_drains.saturating_add(pool.forced_drains);
        self.pool_grace_expirations = self
            .pool_grace_expirations
            .saturating_add(pool.pool_grace_expirations);
        self.h3_driver_failures = self
            .h3_driver_failures
            .saturating_add(pool.h3_driver_failures);
        self.peak_retiring_per_pool = self.peak_retiring_per_pool.max(pool.peak_retiring_per_pool);
        self.worker_budget_exceeded |= pool.worker_budget_exceeded;
        if pool.last_local_port != 0 {
            self.last_local_port = pool.last_local_port;
        }
    }

    #[must_use]
    pub const fn clean(self) -> bool {
        self.connections == 0
            && self.retiring_connections == 0
            && self.streams == 0
            && self.tasks_started == self.tasks_joined
            && self.workers_started == self.workers_joined
            && self.sockets_opened == self.sockets_closed
            && !self.worker_budget_exceeded
            && self.task_failures == 0
            && self.drain_timeouts == 0
            && self.h3_driver_failures == 0
    }
}

#[cfg(test)]
mod tests {
    use super::QuicTransportSnapshot as Snapshot;
    #[test]
    fn aggregation_keeps_pool_workers_and_stream_failures() {
        let mut report = Snapshot {
            streams_opened: 5,
            peak_retiring_per_pool: 4,
            last_local_port: 80,
            ..Snapshot::default()
        };
        report.include_pool(Snapshot {
            streams: 1,
            streams_opened: 2,
            peak_retiring_per_pool: 3,
            workers_started: 2,
            workers_joined: 1,
            worker_budget_exceeded: true,
            h3_driver_failures: 1,
            ..Snapshot::default()
        });
        assert!(!report.clean());
        assert_eq!((report.streams, report.streams_opened), (1, 7));
        assert_eq!(report.peak_retiring_per_pool, 4);
        assert_eq!(report.last_local_port, 80);
        assert_eq!((report.workers_started, report.workers_joined), (2, 1));
        assert_eq!(report.h3_driver_failures, 1);
        assert!(report.worker_budget_exceeded);
    }
}
