// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Final accounting after the dispatcher and its runtime have stopped.

use std::time::{Duration, Instant};

use super::CoreNativeRawSocksReport;
use crate::tcp_outbound::raw::TransportShutdown;

impl CoreNativeRawSocksReport {
    pub(super) fn complete(
        &mut self,
        closed: Option<&TransportShutdown>,
        started: Instant,
        limit: Duration,
        migrations_clean: bool,
    ) {
        #[cfg(any(
            feature = "transport-grpc",
            feature = "transport-mkcp",
            feature = "quic",
            feature = "transport-xhttp"
        ))]
        if let Some(receipt) = closed {
            #[cfg(feature = "transport-grpc")]
            {
                self.snapshot.grpc = receipt.grpc;
            }
            #[cfg(feature = "transport-mkcp")]
            {
                self.snapshot.mkcp = receipt.mkcp;
            }
            #[cfg(feature = "quic")]
            {
                self.snapshot.quic = receipt.quic;
            }
            #[cfg(feature = "transport-xhttp")]
            {
                self.xhttp_tcp_tasks = receipt.xhttp;
            }
        }
        self.shutdown_duration = started.elapsed();
        self.shutdown_bound_exceeded = self.shutdown_duration > limit;
        let s = self.snapshot;
        self.resource_cleanup_clean = self.listener_tasks.clean()
            && migrations_clean
            && closed.is_none_or(TransportShutdown::tasks_clean)
            && !s.listener_alive
            && !s.owner_alive
            && s.worker_threads == 0
            && s.active == 0
            && s.handshakes == 0
            && s.sockets == 0
            && s.reserved_active == 0
            && s.reserved_handshakes == 0
            && s.tasks_started == s.tasks_finished
            && s.tasks_started == s.tasks_joined
            && s.frontend_tasks == 0
            && s.session_future_bytes == 0
            && s.relay_socket_reads_pending == 0
            && s.relay_socket_writes_pending == 0
            && s.registry_entries == 0
            && s.establishment_attempts == 0
            && s.raw_io == 0
            && s.raw_reads_pending == 0
            && s.raw_writes_pending == 0
            && s.raw_shutdowns_pending == 0
            && s.reality_handshakes == 0
            && s.tls_handshakes == 0
            && s.request_buffer_bytes == 0
            && s.response_buffer_bytes == 0;
        #[cfg(feature = "transport-grpc")]
        {
            self.resource_cleanup_clean &= s
                .grpc
                .is_none_or(crate::grpc_client::GrpcClientSnapshot::clean);
        }
        self.resource_cleanup_clean &= s.auth.worker_alive == 0
            && s.auth.queued == 0
            && s.auth.active == 0
            && s.auth.submitted == s.auth.finished;
        #[cfg(feature = "transport-mkcp")]
        {
            self.resource_cleanup_clean &= s.mkcp.is_none_or(crate::MkcpClientSnapshot::clean);
        }
        #[cfg(feature = "quic")]
        {
            self.resource_cleanup_clean &= s.quic.is_none_or(crate::QuicTransportSnapshot::clean);
        }
        self.clean = !self.cleanup_failed()
            && self.exit_error.is_none()
            && s.session_errors == 0
            && s.close_errors == 0;
        #[cfg(feature = "transport-mkcp")]
        {
            self.clean &= s.mkcp.is_none_or(|mkcp| mkcp.failed == 0);
        }
    }
}
