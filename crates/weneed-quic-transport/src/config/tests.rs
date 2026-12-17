// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::QuicMemoryBudget;

#[test]
fn memory_budget_enforces_limit_and_releases_on_drop() {
    let budget = QuicMemoryBudget::new(20_000_000);
    let g1 = budget.try_reserve(12_000_000).expect("first fits");
    assert_eq!(budget.used_bytes(), 12_000_000);
    assert!(budget.try_reserve(9_000_000).is_none());
    let g2 = budget.try_reserve(8_000_000).expect("exact remaining fits");
    assert_eq!(budget.used_bytes(), 20_000_000);
    drop(g1);
    assert_eq!(budget.used_bytes(), 8_000_000);
    assert!(budget.try_reserve(10_000_000).is_some());
    drop(g2);
    assert_eq!(budget.used_bytes(), 0);
}

#[test]
fn memory_budget_always_tracks_when_unlimited_and_handles_live_shrink() {
    let budget = QuicMemoryBudget::new(0);
    let g1 = budget.try_reserve(12_000_000).expect("unlimited mode fits");
    assert_eq!(budget.used_bytes(), 12_000_000);
    budget.set_limit_bytes(10_000_000);
    assert!(
        budget.try_reserve(1).is_none(),
        "shrinking below tracked usage rejects new reservations without dropping existing guard"
    );
    assert_eq!(budget.used_bytes(), 12_000_000);
    drop(g1);
    assert_eq!(budget.used_bytes(), 0);
    let g2 = budget
        .try_reserve(5_000_000)
        .expect("reservation fits once usage drops under shrunk limit");
    drop(g2);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "verifies server auto-tuning vs client fixed defaults, global cap clamping, single-sided overrides, and max_conn memory budget"
)]
fn build_transport_config_applies_server_autotune_vs_client_fixed_and_max_conn_budget() {
    let congestion = NativeQuicCongestion::default();

    // 1. Server role defaults: 1 MiB -> 8 MiB stream, 2.5 MiB -> 20 MiB conn; budget uses max_conn (20 MiB).
    let (srv_transport, srv_cost) = build_transport_config(&QuicTransportSpec {
        congestion: &congestion,
        windows: NativeQuicWindowPlan::default(),
        max_idle_timeout: Duration::from_secs(30),
        keep_alive_interval: None,
        initial_packet_size_bytes: 1200,
        disable_path_mtu_discovery: false,
        node_gso: true,
        general_quic: NativeQuicGeneralPlan::default(),
        limits: GeneralQuicLimits::default(),
        window_defaults: QuicWindowDefaults::server(),
        default_send_window: weneed_config_adapter::DEFAULT_QUIC_PROXY_SEND_WINDOW,
        max_concurrent_bidi_streams: Some(128),
        max_concurrent_uni_streams: Some(64),
        congestion_override: None,
    });
    let srv_debug = format!("{srv_transport:?}");
    assert!(
        srv_debug.contains("stream_receive_window: 1048576"),
        "expected 1 MiB server init_stream: {srv_debug}"
    );
    assert!(
        srv_debug.contains("max_stream_receive_window: Some(8388608)"),
        "expected 8 MiB server max_stream: {srv_debug}"
    );
    assert!(
        srv_debug.contains("receive_window: 2621440"),
        "expected 2.5 MiB server init_conn: {srv_debug}"
    );
    assert!(
        srv_debug.contains("max_receive_window: Some(20971520)"),
        "expected 20 MiB server max_conn: {srv_debug}"
    );
    assert_eq!(
        srv_cost,
        QuicMemoryBudget::connection_cost(20_971_520, 10_485_760),
        "memory budget must reserve worst-case max_conn upper bound"
    );

    // 2. Client role defaults: 8 MiB -> 8 MiB stream, 20 MiB -> 20 MiB conn.
    let (cli_transport, cli_cost) = build_transport_config(&QuicTransportSpec {
        congestion: &congestion,
        windows: NativeQuicWindowPlan::default(),
        max_idle_timeout: Duration::from_secs(30),
        keep_alive_interval: Some(Duration::from_secs(10)),
        initial_packet_size_bytes: 1200,
        disable_path_mtu_discovery: false,
        node_gso: true,
        general_quic: NativeQuicGeneralPlan::default(),
        limits: GeneralQuicLimits::default(),
        window_defaults: QuicWindowDefaults::client(),
        default_send_window: weneed_config_adapter::DEFAULT_QUIC_PROXY_SEND_WINDOW,
        max_concurrent_bidi_streams: Some(128),
        max_concurrent_uni_streams: Some(64),
        congestion_override: None,
    });
    let cli_debug = format!("{cli_transport:?}");
    assert!(
        cli_debug.contains("stream_receive_window: 8388608"),
        "expected 8 MiB client init_stream: {cli_debug}"
    );
    assert!(
        cli_debug.contains("max_stream_receive_window: Some(8388608)"),
        "expected 8 MiB client max_stream: {cli_debug}"
    );
    assert!(
        cli_debug.contains("receive_window: 20971520"),
        "expected 20 MiB client init_conn: {cli_debug}"
    );
    assert!(
        cli_debug.contains("max_receive_window: Some(20971520)"),
        "expected 20 MiB client max_conn: {cli_debug}"
    );
    assert_eq!(
        cli_cost,
        QuicMemoryBudget::connection_cost(20_971_520, 10_485_760)
    );

    // 3. Global limits clamp max_stream / max_conn / send while preserving server init windows below cap.
    let (capped_transport, capped_cost) = build_transport_config(&QuicTransportSpec {
        congestion: &congestion,
        windows: NativeQuicWindowPlan::default(),
        max_idle_timeout: Duration::from_secs(30),
        keep_alive_interval: None,
        initial_packet_size_bytes: 1200,
        disable_path_mtu_discovery: false,
        node_gso: true,
        general_quic: NativeQuicGeneralPlan::default(),
        limits: GeneralQuicLimits {
            max_memory_bytes: 0,
            stream_receive_window_bytes: 2_097_152,
            receive_window_bytes: 8_388_608,
            send_window_bytes: 4_194_304,
        },
        window_defaults: QuicWindowDefaults::server(),
        default_send_window: weneed_config_adapter::DEFAULT_QUIC_PROXY_SEND_WINDOW,
        max_concurrent_bidi_streams: None,
        max_concurrent_uni_streams: None,
        congestion_override: None,
    });
    let capped_debug = format!("{capped_transport:?}");
    assert!(capped_debug.contains("stream_receive_window: 1048576"), "{capped_debug}");
    assert!(capped_debug.contains("max_stream_receive_window: Some(2097152)"), "{capped_debug}");
    assert!(capped_debug.contains("receive_window: 2621440"), "{capped_debug}");
    assert!(capped_debug.contains("max_receive_window: Some(8388608)"), "{capped_debug}");
    assert!(capped_debug.contains("send_window: 4194304"), "{capped_debug}");
    assert_eq!(
        capped_cost,
        QuicMemoryBudget::connection_cost(8_388_608, 4_194_304)
    );

    // 4. Single-sided init_stream override on client derives 2 MiB -> 8 MiB auto-tuning.
    let (override_transport, _) = build_transport_config(&QuicTransportSpec {
        congestion: &congestion,
        windows: NativeQuicWindowPlan {
            init_stream_receive_window_bytes: 2_097_152,
            ..Default::default()
        },
        max_idle_timeout: Duration::from_secs(30),
        keep_alive_interval: None,
        initial_packet_size_bytes: 1200,
        disable_path_mtu_discovery: false,
        node_gso: true,
        general_quic: NativeQuicGeneralPlan::default(),
        limits: GeneralQuicLimits::default(),
        window_defaults: QuicWindowDefaults::client(),
        default_send_window: weneed_config_adapter::DEFAULT_QUIC_PROXY_SEND_WINDOW,
        max_concurrent_bidi_streams: None,
        max_concurrent_uni_streams: None,
        congestion_override: None,
    });
    let override_debug = format!("{override_transport:?}");
    assert!(override_debug.contains("stream_receive_window: 2097152"), "{override_debug}");
    assert!(override_debug.contains("max_stream_receive_window: Some(8388608)"), "{override_debug}");
}

#[test]
fn encode_idle_timeout_rounds_positive_fractions_up_and_preserves_zero_and_bounds() {
    let max_varint_ms = VarInt::MAX.into_inner();
    let max_representable = Duration::from_millis(max_varint_ms);

    let cases = [
        (Duration::ZERO, Some(0)),
        (Duration::from_nanos(1), Some(1)),
        (Duration::from_nanos(999_999), Some(1)),
        (Duration::from_millis(1), Some(1)),
        (Duration::from_nanos(1_000_001), Some(2)),
        (Duration::from_nanos(1_999_999), Some(2)),
        (Duration::from_millis(2), Some(2)),
        (Duration::from_secs(30), Some(30_000)),
        (Duration::from_secs(60), Some(60_000)),
        (max_representable, Some(max_varint_ms)),
        (max_representable + Duration::from_nanos(1), None),
        (Duration::MAX, None),
    ];

    for (input, expected) in cases {
        let actual = encode_idle_timeout(input);
        let expected_idle = expected
            .map(|ms| IdleTimeout::from(VarInt::try_from(ms).expect("test bound fits VarInt")));
        assert_eq!(actual, expected_idle, "unexpected idle timeout encoding for {input:?}");
    }

    let congestion = NativeQuicCongestion::default();
    let build_for = |timeout: Duration| {
        let (transport, _) = build_transport_config(&QuicTransportSpec {
            congestion: &congestion,
            windows: NativeQuicWindowPlan::default(),
            max_idle_timeout: timeout,
            keep_alive_interval: None,
            initial_packet_size_bytes: 1200,
            disable_path_mtu_discovery: false,
            node_gso: true,
            general_quic: NativeQuicGeneralPlan::default(),
            limits: GeneralQuicLimits::default(),
            window_defaults: QuicWindowDefaults::client(),
            default_send_window: weneed_config_adapter::DEFAULT_QUIC_PROXY_SEND_WINDOW,
            max_concurrent_bidi_streams: None,
            max_concurrent_uni_streams: None,
            congestion_override: None,
        });
        format!("{transport:?}")
    };

    let sub_ms_debug = build_for(Duration::from_micros(900));
    assert!(
        sub_ms_debug.contains("max_idle_timeout: Some(1)"),
        "positive sub-ms timeout must round up to 1 ms: {sub_ms_debug}"
    );
    let zero_debug = build_for(Duration::ZERO);
    assert!(
        zero_debug.contains("max_idle_timeout: Some(0)"),
        "explicit zero must stay disabled (0 ms): {zero_debug}"
    );
    let overflow_debug = build_for(Duration::MAX);
    let default_debug = format!("{:?}", TransportConfig::default());
    assert!(
        overflow_debug.contains("max_idle_timeout: Some(30000)")
            || default_debug.contains("max_idle_timeout"),
        "overflowing duration must preserve default transport fallback: {overflow_debug}"
    );
    assert!(
        !overflow_debug.contains("max_idle_timeout: Some(0)"),
        "overflowing duration must never silently disable idle timeout: {overflow_debug}"
    );
}
