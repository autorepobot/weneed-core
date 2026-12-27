// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

fn fresh_bus() -> EventBus {
    EventBus {
        boot_id: String::from("0123456789abcdef0123456789abcdef").into_boxed_str(),
        capacity: 16,
        state: std::sync::Mutex::new(EventBusState {
            ring: std::collections::VecDeque::new(),
            next_seq: 1,
            min_replay_seq: 1,
        }),
        notify: tokio::sync::Notify::new(),
    }
}

fn normalize_lf(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut after_cr = false;
    for ch in text.chars() {
        if ch == '\r' || (ch == '\n' && !after_cr) {
            out.push('\n');
        } else if ch != '\n' {
            out.push(ch);
        }
        after_cr = ch == '\r';
    }
    out
}

fn collect_sse_data(frame: &str) -> String {
    let mut values = Vec::new();
    for entry in frame.split('\n') {
        let line = entry.strip_suffix('\r').unwrap_or(entry);
        if line.is_empty() {
            break;
        }
        if let Some(suffix) = line.strip_prefix("data:") {
            let piece = suffix.strip_prefix(' ').unwrap_or(suffix);
            values.push(piece);
        }
    }
    values.join("\n")
}

fn build_payload(kind: u8) -> String {
    let mut text = String::new();
    text.push(char::from(0x7b_u8));
    if kind == 1 {
        text.push('\n');
        text.push_str("  \"alpha\": 1,");
        text.push('\n');
        text.push_str("  \"beta\": [true, null]");
        text.push('\n');
    } else if kind == 2 {
        text.push_str("\r\n");
        text.push_str("\"data:item\": \"value\",");
        text.push_str("\r\n");
        text.push_str("\"count\": 2");
        text.push_str("\r\n");
    } else {
        text.push('\r');
        text.push_str("\"bare\": true");
        text.push('\r');
    }
    text.push(char::from(0x7d_u8));
    text
}

#[test]
fn sse_multiline_json_payloads_survive_sse_framing() {
    let bus = fresh_bus();
    for source_json in [build_payload(1), build_payload(2), build_payload(3)] {
        let delivery = EventDelivery::Event(EventRecord {
            seq: 42,
            timestamp: String::from("2026-01-02T03:04:05Z").into_boxed_str(),
            kind: "modeChange",
            data_json: source_json.into_boxed_str(),
        });
        let expected_envelope = normalize_lf(&bus.format_delivery_json(&delivery));
        let encoded = bus.format_sse_frame(&delivery);
        let recovered = collect_sse_data(&encoded);
        assert!(
            recovered == expected_envelope,
            "sse-multiline-json-data-lines-must-roundtrip-intact"
        );
    }
}

#[test]
fn sse_single_line_and_gap_frames_keep_wire_shape() {
    let bus = fresh_bus();
    let compact_delivery = EventDelivery::Event(EventRecord {
        seq: 7,
        timestamp: String::from("2026-01-02T03:04:05Z").into_boxed_str(),
        kind: "audit",
        data_json: String::from("literal\\nbackslash").into_boxed_str(),
    });
    let compact_frame = bus.format_sse_frame(&compact_delivery);
    let compact_json = bus.format_delivery_json(&compact_delivery);
    let mut expected_compact = String::new();
    expected_compact.push_str("id: ");
    expected_compact.push_str(bus.boot_id());
    expected_compact.push_str(":7\nevent: audit\ndata: ");
    expected_compact.push_str(&compact_json);
    expected_compact.push_str("\n\n");
    assert!(
        compact_frame == expected_compact,
        "sse single-line and gap frames keep baseline wire shape"
    );

    let gap_delivery = EventDelivery::Gap {
        reason: "evicted",
        dropped_count: 2,
        from_seq: 3,
        next_seq: 5,
    };
    let gap_frame = bus.format_sse_frame(&gap_delivery);
    let mut expected_gap = String::new();
    expected_gap.push_str("event: gap\ndata: ");
    expected_gap.push_str(&bus.format_delivery_json(&gap_delivery));
    expected_gap.push_str("\n\n");
    assert!(
        gap_frame == expected_gap,
        "sse single-line and gap frames keep baseline wire shape"
    );
    assert!(
        collect_sse_data(&compact_frame).contains("literal\\nbackslash"),
        "sse single-line and gap frames keep baseline wire shape"
    );
}
