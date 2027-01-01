// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Host event retention is independent from unrelated limits.

use serde_json::json;
use weneed_config_adapter::{GeneralLimits, parse_native_config_json};

#[test]
fn management_event_limit_accepts_only_bounded_unsigned_integers() {
    let mut config = json!({
        "general": {"schema":{"major":1,"minor":0},"limits":{"maxConnections":17}},
        "inbound": [{"tag":"entry","protocol":"socks","listen":{"address":"127.0.0.1","port":10451}}],
        "outbound": [{"tag":"exit","protocol":"direct"}],
        "route":{"final":"exit"}
    });
    let parse = |doc: &serde_json::Value| {
        parse_native_config_json(&doc.to_string()).map(|plan| plan.limits())
    };
    let initial = parse(&config).expect("omitted history");
    assert_eq!(initial.max_management_events, 0);
    assert_eq!(initial.management_event_limit(), 512);
    assert_eq!(GeneralLimits::MAX_MANAGEMENT_EVENTS, 32_768);
    for count in [0_u16, 1, 511, 512, 513, 8192, 32_768] {
        config["general"]["limits"]["maxManagementEvents"] = json!(count);
        let parsed = parse(&config).expect("bounded history count");
        assert_eq!(
            parsed,
            GeneralLimits {
                max_management_events: count,
                ..initial
            }
        );
        assert_eq!(
            parsed.management_event_limit(),
            if count == 0 { 512 } else { usize::from(count) }
        );
    }
    for bad in [
        json!(-1),
        json!(32_769),
        json!(65_536),
        json!(u64::MAX),
        json!(false),
        json!("4"),
        json!(1.25),
        json!({}),
        json!([]),
        json!(null),
    ] {
        config["general"]["limits"]["maxManagementEvents"] = bad;
        let error = parse(&config).expect_err("invalid history count");
        assert_eq!(error.path(), "$.general.limits.maxManagementEvents");
    }
    config["general"]["limits"] = json!({"maxManagementEvent":10});
    assert!(parse(&config).is_err());
}
