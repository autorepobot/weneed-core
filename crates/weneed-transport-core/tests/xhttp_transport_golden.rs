// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt::Write;

use weneed_transport_core::{PacketRetryPolicy, packet_payload_digest};

const ORACLE: &str = include_str!("../fixtures/golden-xhttp-transport.txt");

fn oracle_value(key: &str) -> &'static str {
    let prefix = format!("{key}|");
    let mut matches = ORACLE.lines().filter_map(|line| line.strip_prefix(&prefix));
    let value = matches
        .next()
        .unwrap_or_else(|| panic!("missing oracle key {key}"));
    assert!(matches.next().is_none(), "duplicate oracle key {key}");
    value
}

fn to_hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut output, "{byte:02x}").unwrap();
    }
    output
}

#[test]
fn packet_hash_and_retry_policy_match_golden_vectors() {
    for (name, payload) in [
        ("empty", &[][..]),
        ("abc", &b"abc"[..]),
        ("binary", &[0, 1, 2, 0xfe, 0xff][..]),
    ] {
        assert_eq!(
            oracle_value(&format!("packet|hash|{name}")),
            to_hex(&packet_payload_digest(payload))
        );
    }

    let policy = PacketRetryPolicy::standard();
    let actual = format!(
        "max_attempts={}|min_write_ms={}|max_write_ms={}|response_ms={}|retry_delay_ms={}",
        policy.max_attempts(),
        policy.write_timeout(0).as_millis(),
        policy.write_timeout(2 << 20).as_millis(),
        policy.response_timeout().as_millis(),
        policy.preflight_retry_delay(1).unwrap().as_millis(),
    );
    assert_eq!(oracle_value("packet|policy"), actual);

    for size in [0usize, 32_767, 32_768, 65_536, 2 << 20] {
        assert_eq!(
            oracle_value(&format!("packet|write_timeout|{size}")),
            policy.write_timeout(size).as_millis().to_string()
        );
    }
}
