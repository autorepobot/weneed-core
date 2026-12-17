// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Host admission limits are independent of stream and connection budgets.

use serde_json::json;
use weneed_config_adapter::parse_native_config_json;

#[test]
fn draining_generation_limit_is_bounded_and_zero_uses_the_default() {
    let mut config = json!({
        "general": {"schema":{"major":1,"minor":0},"limits":{}},
        "inbound": [{"tag":"entry","protocol":"socks","listen":{"address":"127.0.0.1","port":10451}}],
        "outbound": [{"tag":"exit","protocol":"direct"}],
        "route":{"final":"exit"}
    });
    let limit = |config: &serde_json::Value| {
        parse_native_config_json(&config.to_string())
            .map(|plan| plan.limits().draining_generation_limit())
    };
    assert_eq!(limit(&config).expect("omitted limit"), 2);
    for n in 0_usize..=8 {
        config["general"]["limits"]["maxDrainingGenerations"] = json!(n);
        assert_eq!(
            limit(&config).expect("valid limit"),
            if n == 0 { 2 } else { n }
        );
    }
    for invalid in [
        json!(-1),
        json!(9),
        json!(false),
        json!("2"),
        json!(1.5),
        json!(null),
    ] {
        config["general"]["limits"]["maxDrainingGenerations"] = invalid;
        let err = limit(&config).expect_err("invalid generation count");
        assert_eq!(err.path(), "$.general.limits.maxDrainingGenerations");
    }
}
