// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Deterministic CURRENT immediate-admission branch; no network, no retaining.
use super::*;
use crate::xhttp_packet_application::XhttpPacketApplicationOutcome;
use crate::xhttp_packet_up_server::PacketUpServerError;
use std::io::Read;
use weneed_transport_core::{PacketInboxError, PacketInboxLimits};

async fn submit(
    router: &XhttpH2ApplicationRouter,
    sequence: u64,
    payload: Vec<u8>,
) -> crate::xhttp_packet_application::XhttpPacketApplicationResponse {
    router
        .application
        .admit_packet_up(
            ExtractedMetadata {
                session_id: "c55-original-packet-inbox".to_owned(),
                sequence: sequence.to_string(),
            },
            payload,
            HeaderMap::new(),
            None,
        )
        .await
}
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end H2 packet budget cause test with full native JSON config"
)]
#[tokio::test(flavor = "current_thread")]
async fn original_h2_none_wait_retains_typed_ninth_packet_budget_cause_without_changing_response() {
    let core = weneed_config_adapter::parse_native_config_json(
        r#"{
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "server",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 443},
                "settings": {"users": [{"uuid": "00112233-4455-6677-8899-aabbccddeeff"}]},
                "transport": {
                    "type": "xhttp",
                    "settings": {
                        "path": "/xhttp/",
                        "mode": "packet-up",
                        "limits": {"maxEachPostBytes": 4096, "maxBufferedPosts": 8, "maxSessionBufferedBytes": 32768}
                    }
                },
                "security": {"type": "none"}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        }"#,
    )
    .unwrap();
    let plan = core.inbounds()[0]
        .stream()
        .unwrap()
        .xhttp()
        .unwrap()
        .clone();
    let (_, limits) = XhttpApplicationRequestPlan::from_config(&plan).unwrap();
    assert_eq!(limits, PacketInboxLimits::from_bounds(8, 4096).unwrap());
    let stop = CancellationToken::new();
    let router = XhttpH2ApplicationRouter::spawn(&plan, stop.clone()).unwrap();
    let registry = router.application.registry().clone();
    let mut binding = registry
        .claim_legacy_application("c55-original-packet-inbox")
        .unwrap();
    for sequence in 0..8_u64 {
        let mut response = submit(&router, sequence, vec![sequence.to_le_bytes()[0]; 4096]).await;
        assert!(response.take_rejection().is_none());
        let (status, _headers, outcome) = response.into_parts();
        assert_eq!(status, StatusCode::OK);
        assert!(matches!(
            outcome,
            XhttpPacketApplicationOutcome::Admitted(_)
        ));
    }
    let mut payload = Vec::with_capacity(8192);
    payload.resize(4096, 8);
    let actual_capacity = payload.capacity();
    let mut rejected = submit(&router, 8, payload).await;
    let fact = rejected
        .take_rejection()
        .expect("actual registry error must survive status mapping");
    let (status, _headers, outcome) = rejected.into_parts();
    assert_eq!(
        fact.packet_error,
        Some(PacketUpServerError::Inbox(
            PacketInboxError::PacketBudgetExceeded
        ))
    );
    assert_eq!(
        (fact.sequence, fact.payload_bytes, fact.payload_capacity),
        (8, 4096, actual_capacity)
    );
    assert!(fact.original_debug.contains("PacketBudgetExceeded"));
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(outcome, XhttpPacketApplicationOutcome::Rejected);
    // Duplicate and conflict rejections remain enforced even when this same inbox is full.
    let mut duplicate = submit(&router, 0, vec![0; 4096]).await;
    assert!(duplicate.take_rejection().is_none());
    assert_eq!(duplicate.into_parts().0, StatusCode::CONFLICT);
    let mut conflict = submit(&router, 0, vec![99; 4096]).await;
    assert_eq!(
        conflict.take_rejection().unwrap().packet_error,
        Some(PacketUpServerError::Inbox(
            PacketInboxError::DuplicatePayloadConflict
        ))
    );
    let mut bytes = vec![0; 8 * 4096];
    binding.upload.read_exact(&mut bytes).unwrap();
    for sequence in 0..8 {
        assert!(
            bytes[sequence * 4096..(sequence + 1) * 4096]
                .iter()
                .all(|byte| *byte == sequence.to_le_bytes()[0])
        );
    }
    let mut recovered = submit(&router, 8, vec![8; 4096]).await;
    assert!(recovered.take_rejection().is_none());
    assert_eq!(recovered.into_parts().0, StatusCode::OK);
    let mut tail = vec![0; 4096];
    binding.upload.read_exact(&mut tail).unwrap();
    assert!(tail.iter().all(|byte| *byte == 8));
    registry.close_all();
    stop.cancel();
    drop(binding);
    eprintln!(
        "C55_PACKET_INBOX_ORIGINAL|limits=8x4096|typed={fact:?}|ninth_http=500|ninth_ack=false|duplicate_still_200=true|conflict_preserved=true|original_data_then_ninth_read_exact=true|retaining_enabled=false|network=false"
    );
}
