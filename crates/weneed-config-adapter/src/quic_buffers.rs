// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Buffer policy shared by configuration diagnostics and live QUIC transports.
use crate::{
    CHROME_PARROT_CONN_RECEIVE_WINDOW, DEFAULT_QUIC_CLIENT_INIT_CONN_RECEIVE_WINDOW,
    DEFAULT_QUIC_CLIENT_INIT_STREAM_RECEIVE_WINDOW, DEFAULT_QUIC_CLIENT_MAX_CONN_RECEIVE_WINDOW,
    DEFAULT_QUIC_CLIENT_MAX_STREAM_RECEIVE_WINDOW, DEFAULT_QUIC_DNS_CLIENT_STREAM_RECEIVE_WINDOW,
    DEFAULT_QUIC_DOH3_CLIENT_CONN_RECEIVE_WINDOW, DEFAULT_QUIC_DOH3_CLIENT_SEND_WINDOW,
    DEFAULT_QUIC_DOH3_SERVER_CONN_RECEIVE_WINDOW, DEFAULT_QUIC_DOH3_SERVER_SEND_WINDOW,
    DEFAULT_QUIC_DOH3_SERVER_STREAM_RECEIVE_WINDOW, DEFAULT_QUIC_DOQ_CLIENT_CONN_RECEIVE_WINDOW,
    DEFAULT_QUIC_DOQ_CLIENT_SEND_WINDOW, DEFAULT_QUIC_DOQ_SERVER_CONN_RECEIVE_WINDOW,
    DEFAULT_QUIC_DOQ_SERVER_SEND_WINDOW, DEFAULT_QUIC_DOQ_SERVER_STREAM_RECEIVE_WINDOW,
    DEFAULT_QUIC_SERVER_INIT_CONN_RECEIVE_WINDOW, DEFAULT_QUIC_SERVER_INIT_STREAM_RECEIVE_WINDOW,
    DEFAULT_QUIC_SERVER_MAX_CONN_RECEIVE_WINDOW, DEFAULT_QUIC_SERVER_MAX_STREAM_RECEIVE_WINDOW,
    EffectiveQuicWindows, GeneralQuicLimits, NativeHysteria2InboundPlan,
    NativeHysteria2OutboundPlan, NativeQuicWindowPlan, NativeTuicInboundPlan,
    NativeTuicOutboundPlan, TuicUdpEncoding,
};

pub const DEFAULT_QUIC_PROXY_SEND_WINDOW: u64 = 10 * 1024 * 1024;

/// Queues requested by the application. Chrome's transport-only minimum receive
/// buffer is excluded, including the extra 64 bytes on heartbeat-only connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicDatagrams {
    Disabled,
    Heartbeat,
    Relay,
}

impl QuicDatagrams {
    #[must_use]
    pub const fn bytes_per_direction(self) -> usize {
        match self {
            Self::Disabled => 0,
            Self::Heartbeat => 64 * 1024,
            Self::Relay => 1024 * 1024,
        }
    }

    #[must_use]
    pub const fn with_windows(self, window_bytes: u64) -> u64 {
        window_bytes.saturating_add(2 * self.bytes_per_direction() as u64)
    }
}

impl NativeHysteria2OutboundPlan {
    /// Client queues must be available before the server's relay response.
    #[must_use]
    pub const fn datagram_queues(&self) -> QuicDatagrams {
        QuicDatagrams::Relay
    }
}

impl NativeHysteria2InboundPlan {
    #[must_use]
    pub fn datagram_queues(&self) -> QuicDatagrams {
        if self.udp_relay() {
            QuicDatagrams::Relay
        } else {
            QuicDatagrams::Disabled
        }
    }
}

impl NativeTuicOutboundPlan {
    #[must_use]
    pub fn datagram_queues(&self) -> QuicDatagrams {
        if self.udp_relay() && self.udp_encoding() == TuicUdpEncoding::Native {
            QuicDatagrams::Relay
        } else {
            QuicDatagrams::Heartbeat
        }
    }
}

impl NativeTuicInboundPlan {
    #[must_use]
    pub const fn datagram_queues(&self) -> QuicDatagrams {
        if self.udp_relay() {
            QuicDatagrams::Relay
        } else {
            QuicDatagrams::Heartbeat
        }
    }
}

impl NativeQuicWindowPlan {
    #[must_use]
    pub fn proxy_windows(self, server: bool, limits: GeneralQuicLimits) -> EffectiveQuicWindows {
        let (init_stream, max_stream, init_conn, max_conn) = if server {
            (
                DEFAULT_QUIC_SERVER_INIT_STREAM_RECEIVE_WINDOW,
                DEFAULT_QUIC_SERVER_MAX_STREAM_RECEIVE_WINDOW,
                DEFAULT_QUIC_SERVER_INIT_CONN_RECEIVE_WINDOW,
                DEFAULT_QUIC_SERVER_MAX_CONN_RECEIVE_WINDOW,
            )
        } else {
            (
                DEFAULT_QUIC_CLIENT_INIT_STREAM_RECEIVE_WINDOW,
                DEFAULT_QUIC_CLIENT_MAX_STREAM_RECEIVE_WINDOW,
                DEFAULT_QUIC_CLIENT_INIT_CONN_RECEIVE_WINDOW,
                DEFAULT_QUIC_CLIENT_MAX_CONN_RECEIVE_WINDOW,
            )
        };
        self.resolve_windows(
            init_stream,
            max_stream,
            init_conn,
            max_conn,
            DEFAULT_QUIC_PROXY_SEND_WINDOW,
            limits,
        )
    }
}

impl EffectiveQuicWindows {
    #[must_use]
    pub fn dns(doq: bool, server: bool, limits: GeneralQuicLimits) -> Self {
        let (stream, conn, send) = match (doq, server) {
            (true, false) => (
                DEFAULT_QUIC_DNS_CLIENT_STREAM_RECEIVE_WINDOW,
                DEFAULT_QUIC_DOQ_CLIENT_CONN_RECEIVE_WINDOW,
                DEFAULT_QUIC_DOQ_CLIENT_SEND_WINDOW,
            ),
            (false, false) => (
                DEFAULT_QUIC_DNS_CLIENT_STREAM_RECEIVE_WINDOW,
                DEFAULT_QUIC_DOH3_CLIENT_CONN_RECEIVE_WINDOW,
                DEFAULT_QUIC_DOH3_CLIENT_SEND_WINDOW,
            ),
            (true, true) => (
                DEFAULT_QUIC_DOQ_SERVER_STREAM_RECEIVE_WINDOW,
                DEFAULT_QUIC_DOQ_SERVER_CONN_RECEIVE_WINDOW,
                DEFAULT_QUIC_DOQ_SERVER_SEND_WINDOW,
            ),
            (false, true) => (
                DEFAULT_QUIC_DOH3_SERVER_STREAM_RECEIVE_WINDOW,
                DEFAULT_QUIC_DOH3_SERVER_CONN_RECEIVE_WINDOW,
                DEFAULT_QUIC_DOH3_SERVER_SEND_WINDOW,
            ),
        };
        NativeQuicWindowPlan::default().resolve_windows(stream, stream, conn, conn, send, limits)
    }

    /// Quinn pins the Chrome receive window after applying the configured caps.
    #[must_use]
    pub const fn reservation(self, chrome: bool, queues: QuicDatagrams) -> u64 {
        let receive = if chrome {
            CHROME_PARROT_CONN_RECEIVE_WINDOW
        } else {
            self.max_conn
        };
        queues.with_windows(quic_window_bytes(receive, self.send))
    }
}

#[must_use]
pub const fn quic_window_bytes(receive: u64, send: u64) -> u64 {
    let sum = receive.saturating_add(send);
    if sum == 0 { 1 } else { sum }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_reservations_use_pinned_receive_and_capped_send() {
        let plan = NativeQuicWindowPlan::default();
        for server in [false, true] {
            let windows = plan.proxy_windows(server, GeneralQuicLimits::default());
            assert_eq!(windows.max_stream, 8_388_608);
            assert_eq!(windows.send, 10_485_760);
            assert_eq!(
                windows.reservation(false, QuicDatagrams::Disabled),
                31_457_280
            );
            assert_eq!(windows.reservation(false, QuicDatagrams::Relay), 33_554_432);
        }
        let limits = GeneralQuicLimits {
            receive_window_bytes: 524_288,
            send_window_bytes: 524_288,
            ..GeneralQuicLimits::default()
        };
        let windows = plan.proxy_windows(false, limits);
        assert_eq!(windows.reservation(false, QuicDatagrams::Relay), 3_145_728);
        assert_eq!(windows.reservation(true, QuicDatagrams::Relay), 18_350_080);
        assert_eq!(
            windows.reservation(true, QuicDatagrams::Disabled),
            16_252_928
        );
    }
}
