// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! QUIC v1 transport configuration, Morph UDP 12-byte MTU deduction, memory
//! budget cost accounting, and TLS 1.3 Exporter helpers for Nowhere (`NW3`).

use std::io;
use std::time::Duration;

use rustls::pki_types::CertificateDer;
use weneed_config_adapter::{
    DEFAULT_QUIC_PROXY_SEND_WINDOW, GeneralQuicLimits, NativeNowhereOutboundPlan,
    NativeQuicCongestion, NativeQuicGeneralPlan, QuicDatagrams,
};
use weneed_nowhere_wire::auth::{EXPORTER_LABEL, EXPORTER_LEN};
use weneed_nowhere_wire::morph::{MORPH_UDP_NONCE_LEN, QUIC_VERSION_1};
use weneed_quic_transport::runtime::configure_datagram_budget;
use weneed_quic_transport::{QuicTransportSpec, QuicWindowDefaults, build_transport_windows};
use zeroize::Zeroizing;

use super::super::Portal;

const MORPH_UDP_NONCE_U16: u16 = 12;
const _: () = assert!(MORPH_UDP_NONCE_LEN == MORPH_UDP_NONCE_U16 as usize);
const DEFAULT_MAX_UDP_PAYLOAD_SIZE: u16 = 1472;
const DEFAULT_PMTU_UPPER_BOUND: u16 = 1452;
const QUIC_MIN_INITIAL_MTU: u16 = 1200;
#[cfg(feature = "udp-relay")]
const BASE_MTU_MAX_DATAGRAM_THRESHOLD: usize = 1180;

pub(in crate::nowhere) fn effective_stream_limit(node_max: u32, global_max: u32) -> u32 {
    let raw = if global_max == 0 {
        node_max
    } else {
        node_max.min(global_max)
    };
    raw.max(1)
}

fn normalize_quic_congestion(congestion: Option<NativeQuicCongestion>) -> NativeQuicCongestion {
    congestion.unwrap_or_default()
}

/// Applies QUIC v1 version locking and (when Morph UDP is enabled) deducts the
/// outer 12-byte Morph Nonce from `EndpointConfig::max_udp_payload_size` (`1460`).
pub(in crate::nowhere) fn configure_endpoint_config(
    endpoint_cfg: &mut quinn::EndpointConfig,
    morph_enabled: bool,
) -> io::Result<()> {
    endpoint_cfg.supported_versions(vec![QUIC_VERSION_1]);
    if morph_enabled {
        endpoint_cfg
            .max_udp_payload_size(DEFAULT_MAX_UDP_PAYLOAD_SIZE - MORPH_UDP_NONCE_U16)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
    }
    Ok(())
}

fn apply_morph_mtu_deduction(
    transport: &mut quinn::TransportConfig,
    morph_enabled: bool,
    configured_initial_mtu: u16,
    disable_pmtud: bool,
) {
    if !morph_enabled {
        return;
    }
    let effective_initial = configured_initial_mtu
        .saturating_sub(MORPH_UDP_NONCE_U16)
        .max(QUIC_MIN_INITIAL_MTU);
    transport.initial_mtu(effective_initial);
    if !disable_pmtud {
        let mut pmtud = quinn::MtuDiscoveryConfig::default();
        pmtud.upper_bound(
            (DEFAULT_PMTU_UPPER_BOUND - MORPH_UDP_NONCE_U16).max(effective_initial),
        );
        transport.mtu_discovery_config(Some(pmtud));
    }
}

/// Builds the Portal server [`quinn::TransportConfig`], exact per-connection
/// `QuicMemoryBudget` cost (matching `weneed-config-adapter::quic_buffers`),
/// and post-authentication bidirectional stream limit.
///
/// Pre-authentication `max_concurrent_bidi_streams` starts at `1` (Stream 0 only)
/// and `max_concurrent_uni_streams` is locked to `0`; `session.rs` raises bidi
/// stream credit to `post_auth_stream_limit` after Stream 0 `AuthFrame` succeeds.
pub(super) fn build_server_transport_config(
    portal: &Portal,
    global_max_streams_per_conn: u32,
) -> io::Result<(quinn::TransportConfig, u64, u32)> {
    let q = portal.plan.quic().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Nowhere Portal missing QUIC settings",
        )
    })?;
    let post_auth_streams =
        effective_stream_limit(q.max_incoming_streams, global_max_streams_per_conn);
    let congestion = normalize_quic_congestion(portal.plan.congestion());
    let morph_enabled = portal.plan.morph().enabled;
    let effective_initial = if morph_enabled {
        q.initial_packet_size_bytes
            .saturating_sub(MORPH_UDP_NONCE_U16)
            .max(QUIC_MIN_INITIAL_MTU)
    } else {
        q.initial_packet_size_bytes.max(QUIC_MIN_INITIAL_MTU)
    };

    let (mut transport, windows) = build_transport_windows(&QuicTransportSpec {
        congestion: &congestion,
        windows: q.windows,
        max_idle_timeout: Duration::from_secs(u64::from(q.max_idle_timeout_secs.get())),
        keep_alive_interval: None,
        initial_packet_size_bytes: effective_initial,
        disable_path_mtu_discovery: q.disable_path_mtu_discovery,
        node_gso: q.gso,
        general_quic: portal.general_quic,
        limits: portal.quic_limits,
        window_defaults: QuicWindowDefaults::server(),
        default_send_window: DEFAULT_QUIC_PROXY_SEND_WINDOW,
        max_concurrent_bidi_streams: Some(1),
        max_concurrent_uni_streams: Some(0),
        congestion_override: None,
    });
    apply_morph_mtu_deduction(
        &mut transport,
        morph_enabled,
        q.initial_packet_size_bytes,
        q.disable_path_mtu_discovery,
    );

    let queues = if portal.plan.udp_relay() {
        QuicDatagrams::Relay
    } else {
        QuicDatagrams::Disabled
    };
    let base_cost = configure_datagram_budget(&mut transport, windows, queues);
    let cost = base_cost.saturating_add(portal.plan.effective_udp_queue_bytes());
    Ok((transport, cost, post_auth_streams))
}

/// Builds the Vector or Egress client [`quinn::TransportConfig`] and exact per-connection
/// `QuicMemoryBudget` reservation cost.
pub(in crate::nowhere) fn build_client_transport_config(
    plan: &NativeNowhereOutboundPlan,
    general_quic: NativeQuicGeneralPlan,
    limits: GeneralQuicLimits,
    max_incoming_bidi_streams: u32,
) -> Option<(quinn::TransportConfig, u64)> {
    let q = plan.quic()?;
    let congestion = normalize_quic_congestion(plan.congestion());
    let morph_enabled = plan.morph().enabled;
    let effective_initial = if morph_enabled {
        q.initial_packet_size_bytes
            .saturating_sub(MORPH_UDP_NONCE_U16)
            .max(QUIC_MIN_INITIAL_MTU)
    } else {
        q.initial_packet_size_bytes.max(QUIC_MIN_INITIAL_MTU)
    };
    let seconds = q.keep_alive_secs();
    let keep_alive = (seconds > 0).then(|| Duration::from_secs(u64::from(seconds)));

    let (mut transport, windows) = build_transport_windows(&QuicTransportSpec {
        congestion: &congestion,
        windows: q.windows,
        max_idle_timeout: Duration::from_secs(u64::from(q.max_idle_timeout_secs.get())),
        keep_alive_interval: keep_alive,
        initial_packet_size_bytes: effective_initial,
        disable_path_mtu_discovery: q.disable_path_mtu_discovery,
        node_gso: q.gso,
        general_quic,
        limits,
        window_defaults: QuicWindowDefaults::client(),
        default_send_window: DEFAULT_QUIC_PROXY_SEND_WINDOW,
        max_concurrent_bidi_streams: Some(max_incoming_bidi_streams),
        max_concurrent_uni_streams: Some(0),
        congestion_override: None,
    });
    apply_morph_mtu_deduction(
        &mut transport,
        morph_enabled,
        q.initial_packet_size_bytes,
        q.disable_path_mtu_discovery,
    );

    let queues = if plan.udp_relay() {
        QuicDatagrams::Relay
    } else {
        QuicDatagrams::Disabled
    };
    let base_cost = configure_datagram_budget(&mut transport, windows, queues);
    let cost = base_cost.saturating_add(plan.effective_udp_queue_bytes());
    Some((transport, cost))
}

/// Computes the effective QUIC DATAGRAM payload limit for `split_quic_udp_datagram`,
/// deducting any unclamped portion of the 12-byte Morph UDP Nonce at base 1200 MTU
/// without double-subtracting once PMTUD raises the inner QUIC path MTU.
#[cfg(feature = "udp-relay")]
#[must_use]
pub(super) fn effective_datagram_data_limit(
    conn: &quinn::Connection,
    morph_enabled: bool,
    initial_packet_size_bytes: u16,
) -> Option<usize> {
    let max_size = conn.max_datagram_size()?;
    if !morph_enabled {
        return Some(max_size);
    }
    let unclamped_slack = if initial_packet_size_bytes < QUIC_MIN_INITIAL_MTU + MORPH_UDP_NONCE_U16
        && max_size <= BASE_MTU_MAX_DATAGRAM_THRESHOLD
    {
        usize::from((QUIC_MIN_INITIAL_MTU + MORPH_UDP_NONCE_U16) - initial_packet_size_bytes)
    } else {
        0
    };
    Some(max_size.saturating_sub(unclamped_slack))
}

pub(super) fn export_quic_authentication(
    conn: &quinn::Connection,
) -> io::Result<(Zeroizing<[u8; EXPORTER_LEN]>, Option<String>)> {
    let hs = conn
        .handshake_data()
        .and_then(|info| info.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .ok_or_else(|| io::Error::other("missing Nowhere QUIC handshake data"))?;
    if hs.protocol.as_deref() != Some(&b"nw3"[..]) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Nowhere QUIC ALPN mismatch",
        ));
    }
    let mut exporter = Zeroizing::new([0u8; EXPORTER_LEN]);
    conn.export_keying_material(&mut exporter[..], EXPORTER_LABEL, b"")
        .map_err(|_| io::Error::other("Nowhere QUIC TLS exporter failed"))?;
    Ok((exporter, hs.server_name))
}

#[must_use]
pub(super) fn peer_certificates(
    conn: &quinn::Connection,
) -> Option<Vec<CertificateDer<'static>>> {
    conn.peer_identity().and_then(|data| {
        data.downcast::<Vec<CertificateDer<'static>>>()
            .ok()
            .map(|certs| *certs)
    })
}
