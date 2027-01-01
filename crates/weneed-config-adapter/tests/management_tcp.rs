// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use serde_json::{Value, json};
use weneed_config_adapter::{
    CoreConfigPlan, TunHostPlatform, parse_native_config_json_for_platform,
};

fn configuration(listen: Value) -> Value {
    let mut value = json!({"general": {
        "schema":{"major":1,"minor":0},
        "api":{"enabled":true,"readOnly":true}
    }});
    value["general"]["api"]["listen"] = listen;
    value
}

fn load(value: &Value) -> CoreConfigPlan {
    parse_native_config_json_for_platform(&value.to_string(), None, TunHostPlatform::Linux)
        .expect("management TCP configuration")
}

#[test]
fn omitted_and_explicit_true_are_the_same_policy() {
    let mut value = configuration(json!({"address":"127.0.0.1","port":19010}));
    let omitted = load(&value);
    value["general"]["api"]["listen"]["tcpNoDelay"] = json!(true);
    let enabled = load(&value);
    assert_eq!(enabled.api(), omitted.api());
    value["general"]["api"]["listen"]["tcpNoDelay"] = json!(false);
    assert_ne!(load(&value).api(), omitted.api());
}

#[test]
fn rejects_non_boolean_values_at_the_indexed_path() {
    for bad in [json!(null), json!(0), json!("false"), json!([]), json!({})] {
        let value = configuration(json!([
            {"address":"127.0.0.1","port":19010},
            {"address":"::1","port":19011,"tcpNoDelay":bad}
        ]));
        let error =
            parse_native_config_json_for_platform(&value.to_string(), None, TunHostPlatform::Linux)
                .expect_err("only a boolean is accepted");
        let message = error.to_string();
        assert!(
            message.contains("$.general.api.listen[1].tcpNoDelay") && message.contains("boolean"),
            "{message}"
        );
    }
}

#[test]
fn a_stream_endpoint_cannot_mix_local_and_tcp_options() {
    for (platform, entry) in [
        (
            TunHostPlatform::Linux,
            json!({"unixPath":"/tmp/test-api.sock","tcpNoDelay":false}),
        ),
        (
            TunHostPlatform::Windows,
            json!({"pipeName":"local-api","tcpNoDelay":true}),
        ),
    ] {
        let error = parse_native_config_json_for_platform(
            &configuration(entry).to_string(),
            None,
            platform,
        )
        .expect_err("local IPC does not have TCP options");
        assert!(error.to_string().contains("exactly one"), "{error}");
    }
}

#[test]
fn management_and_proxy_tcp_defaults_are_independent_in_both_directions() {
    use weneed_config_adapter::NativeApiListenEndpoint;

    for proxy in [false, true] {
        let mut value = configuration(json!([
            {"address":"127.0.0.1","port":19010},
            {"address":"::1","port":19011,"tcpNoDelay":false,"protocols":["grpc"]},
            {"address":"127.0.0.1","port":19012,"tcpNoDelay":true}
        ]));
        value["general"]["defaults"] = json!({
            "inbound":{"tcpNoDelay":proxy},
            "outbound":{"tcpNoDelay":proxy}
        });
        value["inbound"] = json!([{
            "tag":"local","protocol":"socks",
            "listen":{"address":"127.0.0.1","port":19013},
            "settings":{"versions":["5"],"udpRelay":false}
        }]);
        value["outbound"] = json!([{"tag":"direct","protocol":"direct"}]);
        value["route"] = json!({"final":"direct"});
        for explicit in [false, true] {
            if explicit {
                value["inbound"][0]["listen"]["tcpNoDelay"] = json!(!proxy);
                value["outbound"][0]["dial"] = json!({"tcpNoDelay":!proxy});
            }
            let plan = load(&value);
            let actual: Vec<_> = plan
                .api()
                .listeners
                .iter()
                .map(|item| {
                    let NativeApiListenEndpoint::Tcp { tcp_no_delay, .. } = &item.endpoint else {
                        panic!("expected a management TCP listener");
                    };
                    *tcp_no_delay
                })
                .collect();
            assert_eq!(actual, [true, false, true]);
            let expected = Some(if explicit { !proxy } else { proxy });
            assert_eq!(plan.inbounds()[0].socket_options().tcp_no_delay, expected);
            assert_eq!(plan.outbounds()[0].dial_options().tcp_no_delay, expected);
        }
    }
}

#[test]
fn the_field_is_local_to_each_tcp_listener() {
    let mut value = configuration(json!({"address":"127.0.0.1","port":19010}));
    value["general"]["api"]["tcpNoDelay"] = json!(false);
    let error =
        parse_native_config_json_for_platform(&value.to_string(), None, TunHostPlatform::Linux)
            .expect_err("no API-wide override");
    assert!(
        error.to_string().contains("$.general.api.tcpNoDelay"),
        "{error}"
    );
    let disabled = json!({"general":{"schema":{"major":1,"minor":0},
        "api":{"enabled":false,"listen":{"tcpNoDelay":"ignored"}}},
        "inbound":[{"tag":"local","protocol":"socks","listen":{"address":"127.0.0.1","port":19013},
          "settings":{"versions":["5"],"udpRelay":false}}],
        "outbound":[{"tag":"direct","protocol":"direct"}],"route":{"final":"direct"}});
    let plan = load(&disabled);
    assert!(!plan.api().enabled);
    assert!(
        plan.warnings()
            .iter()
            .any(|w| w.to_string().contains("disabled"))
    );
}
