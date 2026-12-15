// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::parse_native_config_json;
use serde_json::json;

#[test]
fn authentication_exemptions_use_verified_ips_and_warn_on_union_covering_a_family() {
    let config = json!({
        "ruleSets": [{"tag": "upper-half", "type": "inline", "settings": {"rules": [{"ip": ["128.0.0.0/1"]}]}}],
        "inbound": [{"tag": "socks", "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 10880},
            "settings": {
                "udpRelay": false,
                "users": [{"username": "disabled", "password": "synthetic", "enabled": false}],
                "skipAuthIps": ["0.0.0.0/1", {"ruleSet": "upper-half"}]
            }
        }],
        "outbound": [{"tag": "exit", "protocol": "direct"}],
        "route": {"final": "exit"}
    });
    let plan = parse_native_config_json(&config.to_string()).unwrap();
    let socks = plan.inbounds()[0].socks().unwrap();
    assert_eq!(socks.account_count(), 0);
    assert!(socks.skips_auth(Some("::ffff:127.0.0.1".parse().unwrap())));
    assert!(!socks.skips_auth(Some("::1".parse().unwrap())));
    assert!(!socks.skips_auth(None));
    assert!(plan.warnings().iter().any(|warning| {
        warning
            .message
            .contains("covers an entire IP address family")
    }));
}

#[test]
fn listener_access_control_links_pure_ip_sets_and_overrides_defaults() {
    let mut config = json!({
        "general": {"defaults": {"inbound": {"accessControl": {
            "allowIps": [{"ruleSet": "clients"}],
            "denyIps": ["127.0.0.3-127.0.0.4"]
        }}}},
        "ruleSets": [{"tag": "clients", "type": "inline", "settings": {"rules": [
            {"all": [{"ip": ["127.0.0.*"]}, {"not": {"ip": ["127.0.0.1"]}}]}
        ]}}],
        "inbound": [
            {"tag": "inherited", "protocol": "socks", "settings": {"udpRelay": false},
             "listen": {"address": "127.0.0.1", "port": 10880}},
            {"tag": "open", "protocol": "socks", "settings": {"udpRelay": false},
             "listen": [{"address": "127.0.0.1", "port": 10881, "accessControl": {}}]}
        ],
        "outbound": [{"tag": "exit", "protocol": "direct"}],
        "route": {"final": "exit"}
    });
    let plan = parse_native_config_json(&config.to_string()).unwrap();
    let acl = plan.inbounds()[0].access_control().unwrap();
    for (ip, allowed) in [
        ("127.0.0.1", false),
        ("127.0.0.2", true),
        ("::ffff:127.0.0.2", true),
        ("::ffff:127.0.0.3", false),
        ("127.0.0.4", false),
        ("::1", false),
    ] {
        assert_eq!(acl.allows(ip.parse().unwrap()), allowed, "{ip}");
    }
    assert!(plan.inbounds()[1].access_control().is_none());

    config["ruleSets"][0]["settings"]["rules"] = json!([{"dstPort": [443]}]);
    let error = parse_native_config_json(&config.to_string()).unwrap_err();
    assert_eq!(
        error.path(),
        "$.general.defaults.inbound.accessControl.allowIps[0].ruleSet"
    );
    assert!(error.to_string().contains("pure IP rule set"));

    config["general"]["defaults"]["inbound"]["accessControl"]["allowIps"] = json!([]);
    let error = parse_native_config_json(&config.to_string()).unwrap_err();
    assert_eq!(
        error.path(),
        "$.general.defaults.inbound.accessControl.allowIps"
    );
}

#[test]
fn native_condition_depth_is_checked_on_a_small_host_stack() {
    std::thread::Builder::new()
        .stack_size(1024 * 1024)
        .spawn(|| {
            let mut when = r#"{"dstPort": [443]}"#.to_owned();
            for _ in 1..100 {
                when = format!(r#"{{"all":[{when}]}}"#);
            }
            let document = |condition: &str| {
                format!(
                    r#"{{
                    "general": {{"schema": {{"major": 1, "minor": 0}}}},
                    "inbound": [{{
                        "tag": "socks", "protocol": "socks",
                        "listen": {{"address": "127.0.0.1", "port": 10880}},
                        "settings": {{"versions": ["5"], "udpRelay": false}}
                    }}],
                    "outbound": [{{"tag": "exit", "protocol": "direct"}}],
                    "route": {{"final": "exit", "rules": [
                        {{"when": {condition}, "action": {{"type": "reject"}}}}
                    ]}}
                }}"#
                )
            };
            let accepted = document(&when);
            let rejected = document(&format!(r#"{{"not":{when}}}"#));
            assert!(parse_native_config_json(&accepted).is_ok());
            let error = parse_native_config_json(&rejected).unwrap_err();
            assert!(error.path().starts_with("$.route.rules[0].when"));
            assert!(error.to_string().contains("exceeds 100 levels"));
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn native_ipv6_access_control_canonicalizes_mapped_and_ipv6_cidrs() {
    let config = json!({
        "ruleSets": [{
            "tag": "v6-allow",
            "type": "inline",
            "settings": {"rules": [{"ip": ["2001:db8:1::/48", "::ffff:192.0.2.0/120"]}]}
        }],
        "inbound": [{
            "tag": "socks",
            "protocol": "socks",
            "listen": {
                "address": "127.0.0.1",
                "port": 10880,
                "accessControl": {
                    "allowIps": [{"ruleSet": "v6-allow"}, "::1"],
                    "denyIps": ["2001:db8:1::bad"]
                }
            },
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{"tag": "exit", "protocol": "direct"}],
        "route": {"final": "exit"}
    });
    let plan = parse_native_config_json(&config.to_string()).unwrap();
    let acl = plan.inbounds()[0].access_control().unwrap();
    assert!(acl.allows("::1".parse().unwrap()));
    assert!(acl.allows("2001:db8:1::1".parse().unwrap()));
    assert!(!acl.allows("2001:db8:1::bad".parse().unwrap()));
    assert!(acl.allows("192.0.2.5".parse().unwrap()));
    assert!(acl.allows("::ffff:192.0.2.5".parse().unwrap()));
    assert!(!acl.allows("2001:db8:2::1".parse().unwrap()));
}

fn minimal_remote_doc(rule_sets: serde_json::Value, extra_general: Option<serde_json::Value>) -> String {
    let mut general = json!({"schema": {"major": 1, "minor": 0}});
    if let Some(serde_json::Value::Object(map)) = extra_general {
        for (k, v) in map {
            general.as_object_mut().unwrap().insert(k, v);
        }
    }
    let mut doc = serde_json::Map::new();
    doc.insert("general".to_owned(), general);
    doc.insert("ruleSets".to_owned(), rule_sets);
    doc.insert(
        "inbound".to_owned(),
        json!([{
            "tag": "socks",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 10880},
            "settings": {"versions": ["5"], "udpRelay": false}
        }]),
    );
    doc.insert("outbound".to_owned(), json!([{"tag": "exit", "protocol": "direct"}]));
    doc.insert(
        "route".to_owned(),
        json!({"final": "exit", "rules": [
            {"when": {"ruleSet": ["r1"]}, "action": {"type": "route", "outbound": "exit"}}
        ]}),
    );
    serde_json::Value::Object(doc).to_string()
}

#[test]
fn remote_url_and_insecure_http_policies_match_contract() {
    // Fragment rejected.
    let err = parse_native_config_json(&minimal_remote_doc(
        json!([{"tag": "r1", "type": "remote", "settings": {"url": "https://example.com/a.json#frag", "format": "weneedJson"}}]),
        None,
    )).unwrap_err();
    assert!(err.to_string().contains("fragment"));

    // Userinfo rejected.
    let err = parse_native_config_json(&minimal_remote_doc(
        json!([{"tag": "r1", "type": "remote", "settings": {"url": "https://user:pass@example.com/a.json", "format": "weneedJson"}}]),
        None,
    )).unwrap_err();
    assert!(err.to_string().contains("userinfo"));

    // Non-loopback HTTP rejected without allowInsecureHttp.
    let err = parse_native_config_json(&minimal_remote_doc(
        json!([{"tag": "r1", "type": "remote", "settings": {"url": "http://example.com/a.json", "format": "weneedJson"}}]),
        None,
    )).unwrap_err();
    assert!(err.to_string().contains("allowInsecureHttp"));

    // Loopback HTTP allowed with mild warning.
    let plan = parse_native_config_json(&minimal_remote_doc(
        json!([{"tag": "r1", "type": "remote", "settings": {"url": "http://127.0.0.1:8080/a.json", "format": "weneedJson"}}]),
        None,
    )).unwrap();
    assert!(plan.warnings().iter().any(|w| w.message.contains("loopback")));
    assert!(!plan.warnings().iter().any(|w| w.message.contains("high severity")));

    // allowInsecureHttp: true on non-loopback HTTP allowed with high-severity warning.
    let plan = parse_native_config_json(&minimal_remote_doc(
        json!([{"tag": "r1", "type": "remote", "settings": {"url": "http://example.com/a.json", "allowInsecureHttp": true, "format": "weneedJson"}}]),
        None,
    )).unwrap();
    assert!(plan.warnings().iter().any(|w| w.message.contains("high severity")));

    // allowInsecureHttp on HTTPS emits ignored warning.
    let plan = parse_native_config_json(&minimal_remote_doc(
        json!([{"tag": "r1", "type": "remote", "settings": {"url": "https://example.com/a.json", "allowInsecureHttp": true, "format": "weneedJson"}}]),
        None,
    )).unwrap();
    assert!(plan.warnings().iter().any(|w| w.message.contains("ignored for https://")));
}

#[test]
fn remote_tags_cache_path_and_state_flag_rules_work() {
    let base = std::env::temp_dir().join(format!("weneed-native-remote-test-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&base);
    let state_dir = base.join("state");
    let init_a = base.join("init-a.txt");
    std::fs::write(&init_a, "1.2.3.4/32\n").unwrap();

    // Missing/disabled state rejects cachePath with guided message.
    let err = parse_native_config_json(&minimal_remote_doc(
        json!([{"tag": "r1", "type": "remote", "settings": {
            "url": "https://example.com/a.txt",
            "format": "textIp",
            "cachePath": base.join("cache-a.bin").to_string_lossy()
        }}]),
        Some(json!({"state": {"enabled": false, "dir": state_dir.to_string_lossy()}})),
    )).unwrap_err();
    assert!(err.to_string().contains("general.state.enabled"));

    // storeSelected/storeMode/storeFakeIp false accepted alongside cachePath.
    let plan = parse_native_config_json(&minimal_remote_doc(
        json!([{"tag": "r1", "type": "remote", "settings": {
            "url": "https://example.com/a.txt",
            "format": "textIp",
            "cachePath": base.join("cache-a.bin").to_string_lossy()
        }}]),
        Some(json!({"state": {
            "enabled": true,
            "dir": state_dir.to_string_lossy(),
            "storeDnsCache": false,
            "storeSelected": false,
            "storeMode": false,
            "storeFakeIp": false
        }})),
    )).unwrap();
    let runtime_rs = plan.rule_sets().unwrap();
    assert_eq!(runtime_rs.remote_groups.len(), 1);
    assert!(runtime_rs.state.as_ref().is_some_and(|s| !s.store_selected() && !s.store_mode() && !s.store_fake_ip()));

    // initialPath == cachePath collision rejected.
    let err = parse_native_config_json(&minimal_remote_doc(
        json!([{"tag": "r1", "type": "remote", "settings": {
            "url": "https://example.com/a.txt",
            "format": "textIp",
            "initialPath": init_a.to_string_lossy(),
            "cachePath": init_a.to_string_lossy()
        }}]),
        Some(json!({"state": {"enabled": true, "dir": state_dir.to_string_lossy()}})),
    )).unwrap_err();
    assert!(err.to_string().contains("collide with any initialPath"));

    // Distinct remote identities sharing cachePath rejected.
    let shared_cache = base.join("shared.bin");
    let err = parse_native_config_json(&minimal_remote_doc(
        json!([
            {"tag": "r1", "type": "remote", "settings": {"url": "https://example.com/a.txt", "format": "textIp", "cachePath": shared_cache.to_string_lossy()}},
            {"tag": "r2", "type": "remote", "settings": {"url": "https://example.com/b.txt", "format": "textIp", "cachePath": shared_cache.to_string_lossy()}}
        ]),
        Some(json!({"state": {"enabled": true, "dir": state_dir.to_string_lossy()}})),
    )).unwrap_err();
    assert!(err.to_string().contains("share the same explicit cachePath"));

    // Multi-tag template with identical URL + identity shares cachePath and groups into 1 NativeRemoteGroupPlan!
    let plan = parse_native_config_json(&minimal_remote_doc(
        json!([{
            "tags": ["r1", "r2"],
            "type": "remote",
            "settings": {
                "url": "https://example.com/bundle.mmdb",
                "format": "mmdb",
                "select": "{tag}",
                "cachePath": shared_cache.to_string_lossy()
            }
        }]),
        Some(json!({"state": {"enabled": true, "dir": state_dir.to_string_lossy()}})),
    )).unwrap();
    let rs = plan.rule_sets().unwrap();
    assert_eq!(rs.remote_groups.len(), 1);
    assert_eq!(rs.remote_groups[0].declarations.len(), 2);
    assert!(rs.remote_groups[0].declarations[0].referenced);
    assert!(!rs.remote_groups[0].declarations[1].referenced);
    assert!(plan.warnings().iter().any(|w| w.message.contains("rule set is declared but never referenced")));

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn remote_headers_redaction_and_tls_validation_match_contract() {
    for forbidden in ["Host", "Content-Length", "If-None-Match", "If-Modified-Since"] {
        let err = parse_native_config_json(&minimal_remote_doc(
            json!([{"tag": "r1", "type": "remote", "settings": {
                "url": "https://example.com/a.txt",
                "format": "textIp",
                "headers": { forbidden: "x" }
            }}]),
            None,
        )).unwrap_err();
        assert!(err.to_string().contains("Host, framing, hop-by-hop, or conditional headers"));
    }

    // Secret header value is redacted in Debug.
    let cert_dir = std::env::temp_dir().join(format!("weneed-native-cert-test-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&cert_dir);
    let cert_file = cert_dir.join("client.crt");
    let key_file = cert_dir.join("client.key");
    std::fs::write(&cert_file, "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n").unwrap();
    std::fs::write(&key_file, "-----BEGIN PRIVATE KEY-----\nBBBB\n-----END PRIVATE KEY-----\n").unwrap();

    let doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "certificates": [{
            "tag": "mtls-client",
            "type": "static",
            "settings": {
                "certFile": cert_file.to_string_lossy(),
                "keyFile": key_file.to_string_lossy(),
                "autoReload": false
            }
        }],
        "ruleSets": [{
            "tag": "r1",
            "type": "remote",
            "settings": {
                "url": "https://example.com/a.txt",
                "format": "textIp",
                "headers": {"Authorization": "Bearer super-secret-value"},
                "tls": {
                    "serverName": "rules.example.com",
                    "verifyServerNames": ["rules.example.com"],
                    "trust": {"systemRoots": true},
                    "clientCert": {"provider": "mtls-client"},
                    "fingerprint": "chrome"
                }
            }
        }],
        "inbound": [{
            "tag": "socks",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 10880},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{"tag": "exit", "protocol": "direct"}],
        "route": {"final": "exit", "rules": [
            {"when": {"ruleSet": ["r1"]}, "action": {"type": "route", "outbound": "exit"}}
        ]}
    });
    let plan = parse_native_config_json(&doc.to_string()).unwrap();
    let group = &plan.rule_sets().unwrap().remote_groups[0];
    assert!(!format!("{:?}", group.headers).contains("super-secret-value"));
    assert!(group.tls.as_ref().unwrap().client_cert.is_some());

    // TLS on HTTP rejected.
    let err = parse_native_config_json(&minimal_remote_doc(
        json!([{"tag": "r1", "type": "remote", "settings": {
            "url": "http://127.0.0.1:8080/a.txt",
            "format": "textIp",
            "tls": {"insecure": true}
        }}]),
        None,
    )).unwrap_err();
    assert!(err.to_string().contains("forbidden on plaintext http://"));

    // insecure + trust mutually exclusive.
    let err = parse_native_config_json(&minimal_remote_doc(
        json!([{"tag": "r1", "type": "remote", "settings": {
            "url": "https://example.com/a.txt",
            "format": "textIp",
            "tls": {"insecure": true, "trust": {"systemRoots": true}}
        }}]),
        None,
    )).unwrap_err();
    assert!(err.to_string().contains("cannot be used with insecure: true"));

    let _ = std::fs::remove_dir_all(&cert_dir);
}

#[test]
fn safety_gates_local_autoreload_and_bootstrap_cycle_checks_work() {
    let dir = std::env::temp_dir().join(format!("weneed-native-safety-test-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let local_file = dir.join("local.txt");
    std::fs::write(&local_file, "192.0.2.0/24\n").unwrap();

    // skipAuthIps rejects remote without allowRemote + bounded allowedIpBounds.
    let doc = |skip_entry: serde_json::Value| json!({
        "ruleSets": [{"tag": "rem", "type": "remote", "settings": {"url": "https://example.com/ip.txt", "format": "textIp"}}],
        "inbound": [{
            "tag": "socks",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 10880},
            "settings": {
                "versions": ["5"],
                "udpRelay": false,
                "users": [{"username": "u", "password": "p"}],
                "skipAuthIps": [skip_entry]
            }
        }],
        "outbound": [{"tag": "exit", "protocol": "direct"}],
        "route": {"final": "exit"}
    }).to_string();
    assert!(parse_native_config_json(&doc(json!("rem"))).is_err());
    assert!(parse_native_config_json(&doc(json!({"ruleSet": "rem", "allowRemote": true, "allowedIpBounds": ["0.0.0.0/0"]}))).is_err());
    assert!(parse_native_config_json(&doc(json!({"ruleSet": "rem", "allowRemote": true, "allowedIpBounds": ["10.0.0.0/8"]}))).is_ok());

    // allowIps requires bounds XOR allowUnboundedRemote; denyIps accepts shorthand string and rejects contradictory allowEmptyRemote.
    let err = parse_native_config_json(&json!({
        "ruleSets": [{"tag": "rem", "type": "remote", "settings": {"url": "https://example.com/ip.txt", "format": "textIp"}}],
        "inbound": [{
            "tag": "socks",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 10880, "accessControl": {
                "allowIps": [{"ruleSet": "rem", "allowedIpBounds": ["10.0.0.0/8"], "allowUnboundedRemote": true}]
            }},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{"tag": "exit", "protocol": "direct"}],
        "route": {"final": "exit"}
    }).to_string()).unwrap_err();
    assert!(err.to_string().contains("mutually exclusive"));

    let err = parse_native_config_json(&json!({
        "ruleSets": [{"tag": "rem", "type": "remote", "settings": {"url": "https://example.com/ip.txt", "format": "textIp"}}],
        "inbound": [{
            "tag": "socks",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 10880, "accessControl": {
                "denyIps": [{"ruleSet": "rem", "allowEmptyRemote": true}]
            }},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{"tag": "exit", "protocol": "direct"}],
        "route": {"final": "exit"}
    }).to_string()).unwrap_err();
    assert!(err.to_string().contains("allowRemoteShrink"));

    // denyIps shorthand + local autoReload + egressFilter bootstrap cycle rejection.
    let cycle_err = parse_native_config_json(&json!({
        "ruleSets": [
            {"tag": "rem", "type": "remote", "settings": {"url": "https://example.com/ip.txt", "format": "textIp", "detour": "exit"}},
            {"tag": "loc", "type": "local", "settings": {"path": local_file.to_string_lossy(), "format": "textIp", "autoReload": true}}
        ],
        "inbound": [{
            "tag": "socks",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 10880, "accessControl": {"denyIps": [{"ruleSet": "loc"}]}},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{
            "tag": "exit",
            "protocol": "direct",
            "settings": {"egressFilter": {"rules": [{"action": "deny", "ruleSets": [{"ruleSet": "rem"}]}]}}
        }],
        "route": {"final": "exit"}
    }).to_string()).unwrap_err();
    assert!(cycle_err.to_string().contains("bootstrap cycle"));

    // Non-cyclic local autoReload + remote unreferenced succeeds.
    let ok_plan = parse_native_config_json(&json!({
        "ruleSets": [
            {"tag": "rem", "type": "remote", "settings": {"url": "https://example.com/ip.txt", "format": "textIp"}},
            {"tag": "loc", "type": "local", "settings": {"path": local_file.to_string_lossy(), "format": "textIp", "autoReload": true}}
        ],
        "inbound": [{
            "tag": "socks",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 10880, "accessControl": {"denyIps": [{"ruleSet": "loc"}]}},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{"tag": "exit", "protocol": "direct"}],
        "route": {"final": "exit"}
    }).to_string()).unwrap();
    let rs = ok_plan.rule_sets().unwrap();
    assert_eq!(rs.local_reloads.len(), 1);
    assert!(!rs.remote_groups[0].any_referenced);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end stats validation matrix covering tags, warnings, and effective flags"
)]
fn native_general_stats_validates_tags_warnings_and_effective_flags() {
    let base_config = json!({
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 10880},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{"tag": "direct-out", "protocol": "direct"}],
        "route": {"final": "direct-out"}
    });

    // Defaults when general.stats is absent.
    let default_plan = parse_native_config_json(&base_config.to_string()).unwrap();
    let stats = default_plan.stats();
    assert!(!stats.enabled);
    assert!(!stats.effective_inbound_enabled());
    assert!(!stats.effective_outbound_enabled());
    assert!(!stats.effective_users_enabled());
    assert!(!stats.effective_connections_enabled());
    assert!(!stats.effective_connection_notes_enabled());

    // Disabled general.stats with sibling config warns and stays ineffective.
    let mut cfg = base_config.clone();
    cfg["general"] = json!({"stats": {
        "enabled": false,
        "inbound": {"enabled": true},
        "connections": true,
        "connectionNotes": true
    }});
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    assert!(!plan.stats().enabled);
    assert!(!plan.stats().effective_inbound_enabled());
    assert!(!plan.stats().effective_connections_enabled());
    assert!(!plan.stats().effective_connection_notes_enabled());
    assert!(plan.warnings().iter().any(|w| w.message.contains("general.stats")));

    // Unknown inbound.includeTags fails closed.
    cfg["general"] = json!({"stats": {"enabled": true, "inbound": {"includeTags": ["missing-in"]}}});
    let err = parse_native_config_json(&cfg.to_string()).unwrap_err();
    assert!(err.to_string().contains("includeTags"));

    // Unknown outbound.includeTags fails closed.
    cfg["general"] = json!({"stats": {"enabled": true, "outbound": {"includeTags": ["missing-out"]}}});
    let err = parse_native_config_json(&cfg.to_string()).unwrap_err();
    assert!(err.to_string().contains("includeTags"));

    // Empty includeTags warns and matches no tags (does not degrade to all).
    cfg["general"] = json!({"stats": {
        "enabled": true,
        "inbound": {"enabled": true, "includeTags": []},
        "outbound": {"enabled": true, "includeTags": []}
    }});
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    assert!(plan.warnings().iter().any(|w| w.message.contains("includeTags")));
    assert_eq!(plan.stats().inbound.include_tags.as_deref(), Some(&[][..]));

    // connections: false with connectionNotes: true warns and keeps effective_connection_notes_enabled false.
    cfg["general"] = json!({"stats": {
        "enabled": true,
        "connections": false,
        "connectionNotes": true
    }});
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    assert!(plan.stats().enabled);
    assert!(!plan.stats().effective_connections_enabled());
    assert!(!plan.stats().effective_connection_notes_enabled());
    assert!(plan.warnings().iter().any(|w| w.message.contains("connectionNotes")));

    // users: {enabled: false, trackOnlineIps: true} warns and ignores trackOnlineIps.
    cfg["general"] = json!({"stats": {
        "enabled": true,
        "users": {"enabled": false, "trackOnlineIps": true}
    }});
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    assert!(!plan.stats().effective_users_enabled());
    assert!(!plan.stats().users.track_online_ips);
    assert!(plan.warnings().iter().any(|w| w.message.contains("trackOnlineIps")));

    // Valid full configuration including DNS/TUN/outbound tags.
    let valid_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "stats": {
                "enabled": true,
                "inbound": {"enabled": true, "includeTags": ["socks-in", "dns-in"]},
                "outbound": {"enabled": true, "includeTags": ["direct-out"]},
                "users": {"enabled": true, "trackOnlineIps": true},
                "connections": true,
                "connectionNotes": true
            }
        },
        "dns": {
            "resolvers": [{"tag": "local", "type": "hosts", "settings": {"entries": {"example.com": ["127.0.0.1"]}}}],
            "final": "local"
        },
        "inbound": [
            {
                "tag": "socks-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 10880},
                "settings": {"versions": ["5"], "udpRelay": false}
            },
            {
                "tag": "dns-in",
                "protocol": "dns",
                "listen": {"address": "127.0.0.1", "port": 10853},
                "settings": {}
            }
        ],
        "outbound": [{"tag": "direct-out", "protocol": "direct"}],
        "route": {"final": "direct-out"}
    });
    let valid_plan = parse_native_config_json(&valid_cfg.to_string()).unwrap();
    assert!(valid_plan.warnings().is_empty(), "{:?}", valid_plan.warnings());
    let s = valid_plan.stats();
    assert!(s.enabled);
    assert!(s.effective_inbound_enabled());
    assert!(s.effective_outbound_enabled());
    assert!(s.effective_users_enabled());
    assert!(s.users.track_online_ips);
    assert!(s.effective_connections_enabled());
    assert!(s.effective_connection_notes_enabled());
    assert_eq!(s.inbound.include_tags.as_ref().map(|t| t.len()), Some(2));
    assert_eq!(s.outbound.include_tags.as_ref().map(|t| t.len()), Some(1));
}

#[test]
fn trust_hosts_and_tls_autoreload_plans() {
    let dir = std::env::temp_dir().join(format!(
        "weneed-adapter-172-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let hosts_file = dir.join("hosts.txt");
    std::fs::write(&hosts_file, "192.0.2.10 alpha.test\n").unwrap();
    let pem_cert = {
        use base64ct::{Base64, Encoding};
        // Minimal valid ASN.1 DER X.509 Certificate outer layout:
        // SEQUENCE { SEQUENCE(tbs), SEQUENCE(alg), BIT STRING(sig) }
        let der: &[u8] = &[
            0x30, 0x0e, 0x30, 0x03, 0x02, 0x01, 0x01, 0x30, 0x03, 0x06, 0x01, 0x00, 0x03, 0x02,
            0x00, 0x00,
        ];
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            Base64::encode_string(der)
        )
    };
    let ca_file = dir.join("ca.pem");
    std::fs::write(&ca_file, &pem_cert).unwrap();
    let cert_file = dir.join("srv.pem");
    let key_file = dir.join("srv.key");
    std::fs::write(&cert_file, &pem_cert).unwrap();
    std::fs::write(&key_file, "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n").unwrap();

    // store: "none" with zero certs fails closed.
    let zero_trust = json!({
        "general": {"schema": {"major": 1, "minor": 0}, "trust": {"store": "none"}},
        "outbound": [{"tag": "direct-out", "protocol": "direct"}]
    });
    assert!(parse_native_config_json(&zero_trust.to_string()).is_err());

    // autoReload: true with inline-only hosts/trust/cert rejects.
    let bad_hosts = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "dns": {
            "resolvers": [{"tag": "h", "type": "hosts", "settings": {"entries": {"a.test": "192.0.2.1"}, "autoReload": true}}],
            "final": "h"
        },
        "outbound": [{"tag": "direct-out", "protocol": "direct"}]
    });
    assert!(parse_native_config_json(&bad_hosts.to_string()).is_err());

    let bad_trust_reload = json!({
        "general": {"schema": {"major": 1, "minor": 0}, "trust": {"store": "mozilla", "autoReload": true}},
        "outbound": [{"tag": "direct-out", "protocol": "direct"}]
    });
    assert!(parse_native_config_json(&bad_trust_reload.to_string()).is_err());

    // Valid file-backed general.trust, hosts autoReload, shared provider with ocspStapling warning on clientCert.
    let ok_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "trust": {
                "store": "none",
                "caCertFiles": [ca_file.to_string_lossy()]
            }
        },
        "certificates": [
            {
                "tag": "shared-cert",
                "type": "static",
                "settings": {
                    "certFile": cert_file.to_string_lossy(),
                    "keyFile": key_file.to_string_lossy(),
                    "ocspStapling": true
                }
            }
        ],
        "dns": {
            "resolvers": [
                {"tag": "h", "type": "hosts", "settings": {"files": [hosts_file.to_string_lossy()]}},
                {
                    "tag": "doh",
                    "type": "https",
                    "server": {"address": "127.0.0.1", "port": 443},
                    "tls": {
                        "trust": {"caCertFiles": [ca_file.to_string_lossy()]},
                        "clientCert": {"provider": "shared-cert"}
                    }
                }
            ],
            "final": "doh"
        },
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 10881},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{"tag": "direct-out", "protocol": "direct"}],
        "route": {"final": "direct-out"}
    });
    let plan = parse_native_config_json(&ok_cfg.to_string()).unwrap();
    assert_eq!(plan.trust().store(), crate::NativeTrustStore::None);
    assert!(plan.trust().auto_reload());
    assert!(plan.warnings().iter().any(|w| w.message.contains("ocspStapling")));
    let native_dns = plan.dns().unwrap().native().unwrap();
    assert_eq!(native_dns.live_hosts_tables().len(), 1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn lifecycle_and_user_agent_plans() {
    let socks_in = json!([{
        "tag": "socks-in",
        "protocol": "socks",
        "listen": {"address": "127.0.0.1", "port": 10881},
        "settings": {"versions": ["5"], "udpRelay": false}
    }]);
    let base_doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": socks_in,
        "outbound": [{"tag": "direct-out", "protocol": "direct"}],
        "route": {"final": "direct-out"}
    });
    let plan = parse_native_config_json(&base_doc.to_string()).unwrap();
    assert_eq!(plan.lifecycle(), crate::NativeLifecyclePlan::default());
    assert_eq!(plan.user_agent(), "curl/8.12.1");

    // Custom lifecycle with zero drain times is valid; startupTimeoutSecs == 0 is rejected.
    let custom_lc = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "lifecycle": {"startupTimeoutSecs": 15, "shutdownDrainSecs": 0, "reloadDrainSecs": 0},
            "userAgent": "WeneedCustom/2.0"
        },
        "inbound": socks_in,
        "outbound": [{"tag": "direct-out", "protocol": "direct"}],
        "route": {"final": "direct-out"}
    });
    let plan2 = parse_native_config_json(&custom_lc.to_string()).unwrap();
    assert_eq!(
        plan2.lifecycle(),
        crate::NativeLifecyclePlan {
            startup_timeout_secs: 15,
            shutdown_drain_secs: 0,
            reload_drain_secs: 0,
        }
    );
    assert_eq!(plan2.user_agent(), "WeneedCustom/2.0");

    let zero_startup = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "lifecycle": {"startupTimeoutSecs": 0}
        },
        "inbound": socks_in,
        "outbound": [{"tag": "direct-out", "protocol": "direct"}],
        "route": {"final": "direct-out"}
    });
    assert!(parse_native_config_json(&zero_startup.to_string()).is_err());

    for bad_ua in ["", " bad", "bad ", "bad\r\nagent", "bad\0agent"] {
        let doc = json!({
            "general": {"schema": {"major": 1, "minor": 0}, "userAgent": bad_ua},
            "inbound": socks_in,
            "outbound": [{"tag": "direct-out", "protocol": "direct"}],
            "route": {"final": "direct-out"}
        });
        assert!(parse_native_config_json(&doc.to_string()).is_err(), "expected error for userAgent={bad_ua:?}");
    }

    // Remote ruleSets inherit general.userAgent in default_user_agent & fetch_identity unless overridden.
    let rs_doc = |ua: &str, headers: Option<serde_json::Value>| {
        let mut settings = serde_json::Map::new();
        settings.insert("url".into(), json!("https://example.com/list.txt"));
        settings.insert("format".into(), json!("textDomain"));
        if let Some(h) = headers {
            settings.insert("headers".into(), h);
        }
        json!({
            "general": {"schema": {"major": 1, "minor": 0}, "userAgent": ua},
            "ruleSets": [{"tag": "rem", "type": "remote", "settings": serde_json::Value::Object(settings)}],
            "inbound": socks_in,
            "outbound": [{"tag": "direct-out", "protocol": "direct"}],
            "route": {"final": "direct-out"}
        })
    };
    let p_a = parse_native_config_json(&rs_doc("UA-Alpha/1", None).to_string()).unwrap();
    let p_b = parse_native_config_json(&rs_doc("UA-Beta/2", None).to_string()).unwrap();
    let g_a = &p_a.rule_sets().unwrap().remote_groups[0];
    let g_b = &p_b.rule_sets().unwrap().remote_groups[0];
    assert_eq!(g_a.default_user_agent.as_ref(), "UA-Alpha/1");
    assert_ne!(g_a.fetch_identity_bytes, g_b.fetch_identity_bytes);

    let p_ov_a = parse_native_config_json(&rs_doc("UA-Alpha/1", Some(json!({"User-Agent": "Explicit/9"}))).to_string()).unwrap();
    let p_ov_b = parse_native_config_json(&rs_doc("UA-Beta/2", Some(json!({"User-Agent": "Explicit/9"}))).to_string()).unwrap();
    assert_eq!(
        p_ov_a.rule_sets().unwrap().remote_groups[0].fetch_identity_bytes,
        p_ov_b.rule_sets().unwrap().remote_groups[0].fetch_identity_bytes
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end outbound groups planning and validation matrix"
)]
fn outbound_groups_plan() {
    let socks_in = json!([{
        "tag": "socks-in",
        "protocol": "socks",
        "listen": {"address": "127.0.0.1", "port": 10882},
        "settings": {"versions": ["5"], "udpRelay": false}
    }]);

    // 1. Valid multi-group DAG: selector + urlTest + fallback + loadBalance + ui + state.
    let state_dir = std::env::temp_dir().join("weneed-merged-174-test-state");
    let valid_doc = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "state": {"enabled": true, "dir": state_dir.to_string_lossy(), "storeSelected": true}
        },
        "inbound": socks_in,
        "outbound": [
            {"tag": "direct-out", "protocol": "direct"},
            {
                "tag": "node-no-udp",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 14431},
                "settings": {
                    "uuid": "11111111-1111-4111-8111-111111111111",
                    "udpRelay": false
                },
                "transport": {"type": "tcp"}
            },
            {
                "tag": "fast-url",
                "group": "urlTest",
                "ui": {"icon": "https://example.com/fast.png"},
                "settings": {
                    "members": ["direct-out", "node-no-udp"],
                    "toleranceMs": 75,
                    "interruptExisting": true,
                    "fallbackOutbound": "direct-out",
                    "healthCheck": {
                        "url": "https://example.com/probe",
                        "method": "HEAD",
                        "unifiedDelay": true,
                        "intervalSecs": 60,
                        "timeoutSecs": 4,
                        "maxLatencyMs": 1200,
                        "idleTimeoutSecs": 120,
                        "expectedStatus": "200,204,301-302",
                        "maxFailedTimes": 2
                    }
                }
            },
            {
                "tag": "fb",
                "group": "fallback",
                "settings": {
                    "members": ["node-no-udp", "direct-out"],
                    "healthCheck": {"idleTimeoutSecs": 0}
                }
            },
            {
                "tag": "lb-sticky",
                "group": "loadBalance",
                "settings": {
                    "members": ["direct-out", "node-no-udp"],
                    "strategy": "stickySessions",
                    "hashKey": "",
                    "weights": {"direct-out": 3}
                }
            },
            {
                "tag": "auto-sel",
                "group": "selector",
                "ui": {"icon": "data:image/png;base64,iVBOR"},
                "settings": {
                    "members": ["fast-url", "fb", "lb-sticky", "node-no-udp"],
                    "default": "fb",
                    "interruptExisting": true
                }
            }
        ],
        "route": {"final": "auto-sel"}
    });
    let plan = parse_native_config_json(&valid_doc.to_string()).unwrap();
    assert!(plan.state().unwrap().store_selected());
    let sel = plan.outbounds().iter().find(|o| o.tag() == "auto-sel").unwrap().group().unwrap();
    assert_eq!(sel.kind(), crate::NativeOutboundGroupKind::Selector);
    assert!(sel.supports_tcp() && sel.supports_udp() && sel.interrupt_existing());
    let crate::NativeOutboundGroupVariant::Selector { default_member, default_index, .. } = sel.variant() else {
        panic!("expected selector");
    };
    assert_eq!(default_member, "fb");
    assert_eq!(plan.outbounds()[*default_index].tag(), "fb");

    let url_g = plan.outbounds().iter().find(|o| o.tag() == "fast-url").unwrap().group().unwrap();
    let hc = url_g.health_check().unwrap();
    assert_eq!(hc.method, crate::NativeHealthCheckMethod::Head);
    assert!(hc.unified_delay);
    assert!(!hc.status_matches(404));
    assert!(hc.status_matches(204) && hc.status_matches(301) && hc.status_matches(302));

    let lb_g = plan.outbounds().iter().find(|o| o.tag() == "lb-sticky").unwrap().group().unwrap();
    let crate::NativeOutboundGroupVariant::LoadBalance {
        hash_key,
        sticky_ttl_secs,
        sticky_idle_secs,
        member_weights,
        ..
    } = lb_g.variant() else {
        panic!("expected lb");
    };
    assert_eq!(*hash_key, Some(crate::NativeLoadBalanceHashKey::SrcAndDst));
    assert_eq!(*sticky_ttl_secs, Some(600));
    assert_eq!(*sticky_idle_secs, None);
    assert_eq!(member_weights.as_slice(), &[3, 1]);

    // 2. Check TCP/UDP capabilities, urlTest groups without TCP, and detour bootstrap.
    let udp_only_group_doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "ruleSets": [{"tag": "rem", "type": "remote", "settings": {"url": "https://example.com/r.txt", "format": "textIp", "detour": "udp-only"}}],
        "inbound": socks_in,
        "outbound": [
            {"tag": "direct-out", "protocol": "direct"},
            {"tag": "udp-only", "group": "selector", "settings": {"members": ["direct-out"], "tcpRelay": false, "udpRelay": true}}
        ],
        "route": {"final": "direct-out"}
    });
    assert!(parse_native_config_json(&udp_only_group_doc.to_string()).is_err());

    let url_zero_tcp = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": socks_in,
        "outbound": [
            {"tag": "direct-out", "protocol": "direct"},
            {"tag": "ut-no-tcp", "group": "urlTest", "settings": {"members": ["direct-out"], "tcpRelay": false, "udpRelay": true}}
        ],
        "route": {"final": "direct-out"}
    });
    let w_plan = parse_native_config_json(&url_zero_tcp.to_string()).unwrap();
    let ut_g = w_plan.outbounds()[1].group().unwrap();
    assert!(!ut_g.supports_tcp() && ut_g.supports_udp());
    assert!(w_plan.warnings().iter().any(|w| w.message.contains("TCP")));

    // 3. Cycle detection through members and fallbackOutbound + transitive egressFilter bootstrap cycle.
    let cycle_doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": socks_in,
        "outbound": [
            {"tag": "direct-out", "protocol": "direct"},
            {"tag": "g1", "group": "selector", "settings": {"members": ["g2"]}},
            {"tag": "g2", "group": "fallback", "settings": {"members": ["direct-out"], "fallbackOutbound": "g1"}}
        ],
        "route": {"final": "g1"}
    });
    assert!(parse_native_config_json(&cycle_doc.to_string()).is_err());

    let group_bootstrap_cycle = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "ruleSets": [{"tag": "rem", "type": "remote", "settings": {"url": "https://example.com/r.txt", "format": "textIp", "detour": "g"}}],
        "inbound": socks_in,
        "outbound": [
            {"tag": "d", "protocol": "direct", "settings": {"egressFilter": {"rules": [{"action": "deny", "ruleSets": [{"ruleSet": "rem"}]}]}}},
            {"tag": "g", "group": "selector", "settings": {"members": ["d"]}}
        ],
        "route": {"final": "g"}
    });
    assert!(parse_native_config_json(&group_bootstrap_cycle.to_string()).is_err());

    // 4. Reject invalid group fields, healthCheck bounds, and loadBalance option conflicts.
    let invalid_cases = [
        json!({"tag": "x", "protocol": "direct", "ui": {"icon": "https://example.com/a.png"}}),
        json!({"tag": "x", "protocol": "direct", "group": "selector", "settings": {"members": ["d"]}}),
        json!({"tag": "x", "group": "selector", "dial": {}, "settings": {"members": ["d"]}}),
        json!({"tag": "x", "group": "selector", "settings": {"members": ["d"], "tcpRelay": false, "udpRelay": false}}),
        json!({"tag": "x", "group": "selector", "ui": {"icon": "ftp://example.com/x"}, "settings": {"members": ["d"]}}),
        json!({"tag": "x", "group": "urlTest", "settings": {"members": ["d"], "healthCheck": {"timeoutSecs": 10, "intervalSecs": 5}}}),
        json!({"tag": "x", "group": "urlTest", "settings": {"members": ["d"], "healthCheck": {"idleTimeoutSecs": 10, "intervalSecs": 300}}}),
        json!({"tag": "x", "group": "urlTest", "settings": {"members": ["d"], "healthCheck": {"expectedStatus": "302-301"}}}),
        json!({"tag": "x", "group": "urlTest", "settings": {"members": ["d"], "healthCheck": {"maxFailedTimes": 0}}}),
        json!({"tag": "x", "group": "loadBalance", "settings": {"members": ["d"], "strategy": "roundRobin", "hashKey": "dst"}}),
        json!({"tag": "x", "group": "loadBalance", "settings": {"members": ["d"], "strategy": "stickySessions", "stickyTtlSecs": 60, "stickyIdleSecs": 60}}),
        json!({"tag": "x", "group": "loadBalance", "settings": {"members": ["d"], "weights": {"missing": 2}}}),
    ];
    for bad in invalid_cases {
        let doc = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": socks_in,
            "outbound": [{"tag": "d", "protocol": "direct"}, bad],
            "route": {"final": "d"}
        });
        assert!(parse_native_config_json(&doc.to_string()).is_err(), "expected error for {doc}");
    }
    let _ = std::fs::remove_dir_all(&state_dir);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end NTP and connectionPolicy profile validation matrix"
)]
fn ntp_and_connection_policy_plans() {
    // 1. Valid NTP + connectionPolicy + profiles + minNonZero + account validity.
    let doc = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "ntp": {
                "enabled": true,
                "server": "time.cloudflare.com",
                "port": 123,
                "timeoutSecs": 4,
                "intervalSecs": 120,
                "writeToSystem": true,
                "detour": "vless-tls",
                "domainResolver": "hosts"
            },
            "connectionPolicy": {
                "connectTimeoutSecs": 12,
                "handshakeTimeoutSecs": 8,
                "connIdleTimeoutSecs": 180,
                "uplinkOnlySecs": 5,
                "downlinkOnlySecs": 10,
                "udpIdleTimeoutSecs": 120,
                "bindWaitTimeoutSecs": 45,
                "bufferBytes": 32768,
                "maxUserConnections": 8,
                "ipLimit": {
                    "maxIps": 3,
                    "action": "evictOldest",
                    "graceSecs": 15,
                    "ipv6PrefixLen": 64
                },
                "rateLimit": {
                    "uploadBytesPerSec": 100_000,
                    "downloadBytesPerSec": 200_000,
                    "uploadBurstBytes": 1024,
                    "downloadBurstBytes": 0
                },
                "profiles": {
                    "tight": {
                        "connIdleTimeoutSecs": 60,
                        "uplinkOnlySecs": 2,
                        "udpIdleTimeoutSecs": 0
                    },
                    "relaxed-out": {
                        "connectTimeoutSecs": 20,
                        "handshakeTimeoutSecs": 15,
                        "connIdleTimeoutSecs": 0,
                        "uplinkOnlySecs": 3
                    },
                    "unused": {
                        "maxUserConnections": 1
                    }
                }
            }
        },
        "dns": {
            "resolvers": [{"tag": "hosts", "type": "hosts", "settings": {"entries": {"time.cloudflare.com": "127.0.0.1"}}}],
            "final": "hosts"
        },
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "policy": "tight",
            "listen": {"address": "127.0.0.1", "port": 10915},
            "security": {
                "type": "tls",
                "handshakeTimeoutSecs": 6,
                "settings": {
                    "certificates": [{
                        "cert": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
                        "key": "-----BEGIN PRIVATE KEY-----\nBBBB\n-----END PRIVATE KEY-----\n"
                    }]
                }
            },
            "settings": {
                "versions": ["5"],
                "udpRelay": false,
                "users": [
                    {
                        "username": "alice",
                        "password": "secret",
                        "policy": "tight",
                        "enabled": true,
                        "notBefore": "2026-01-01T00:00:00Z",
                        "expiresAt": "2030-01-01T00:00:00+08:00"
                    },
                    {
                        "username": "old",
                        "password": "secret",
                        "enabled": true,
                        "expiresAt": "2020-01-01T00:00:00Z"
                    },
                    {
                        "username": "off",
                        "password": "secret",
                        "enabled": false
                    }
                ]
            }
        }],
        "outbound": [
            {
                "tag": "direct-out",
                "protocol": "direct",
                "policy": "relaxed-out",
                "dial": {"connectTimeoutSecs": 3}
            },
            {
                "tag": "vless-tls",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 10443},
                "settings": {"uuid": "6dec0654-6382-4dfd-a88c-99a21af56925"},
                "transport": {"type": "tcp"},
                "security": {
                    "type": "tls",
                    "handshakeTimeoutSecs": 7,
                    "settings": {"serverName": "localhost"}
                }
            }
        ],
        "route": {"final": "direct-out"}
    });
    let plan = parse_native_config_json(&doc.to_string()).unwrap();
    assert!(plan.ntp().enabled);
    assert_eq!(plan.ntp().server.as_ref(), "time.cloudflare.com");
    assert_eq!(plan.ntp().detour_index, Some(1));
    assert!(plan.ntp().domain_resolver.is_some());

    // TLS detour warning, unused profile warning, <1500 burst warning, past/disabled account warning
    let msgs: Vec<&str> = plan.warnings().iter().map(|w| w.message.as_ref()).collect();
    assert!(msgs.iter().any(|m| m.contains("TLS/REALITY")), "{msgs:?}");
    assert!(msgs.iter().any(|m| m.contains("unused")), "{msgs:?}");
    assert!(msgs.iter().any(|m| m.contains("1500")), "{msgs:?}");
    assert!(msgs.iter().any(|m| m.contains("disabled")), "{msgs:?}");
    assert!(msgs.iter().any(|m| m.contains("past")), "{msgs:?}");

    let cp = plan.connection_policy();
    assert_eq!(cp.global.rate_limit.effective_upload_burst(), 1024);
    assert_eq!(cp.global.rate_limit.effective_download_burst(), 200_000);
    // Outbound connect/handshake override precedence: dial/security > outbound policy > global.
    assert_eq!(
        cp.outbound_connect_timeout(plan.outbounds()[0].policy(), plan.outbounds()[0].connect_timeout_secs()),
        std::time::Duration::from_secs(3)
    );
    assert_eq!(
        cp.outbound_connect_timeout(Some("relaxed-out"), None),
        std::time::Duration::from_secs(20)
    );
    assert_eq!(
        cp.inbound_handshake_timeout(plan.inbounds()[0].policy(), plan.inbounds()[0].handshake_timeout_secs()),
        std::time::Duration::from_secs(6)
    );
    // minNonZero: relaxed-out has explicit connIdleTimeoutSecs=0 (omitted for tightening -> keeps baseline 60),
    // uplinkOnlySecs=3 vs tight baseline 2 -> keeps min(2, 3) = 2;
    // against global baseline uplinkOnlySecs=5 -> tightens to 3; udpIdleTimeoutSecs=0 in tight stays 0!
    let merged = cp.merge_session_policy(Some("tight"), Some("tight"), Some("relaxed-out"));
    assert_eq!(merged.conn_idle_timeout_secs, 60);
    assert_eq!(merged.uplink_only_secs, 2);
    assert_eq!(merged.udp_idle_timeout_secs, 0);
    let merged_global = cp.merge_session_policy(None, None, Some("relaxed-out"));
    assert_eq!(merged_global.uplink_only_secs, 3);

    let socks = plan.inbounds()[0].socks().unwrap();
    let t_before = crate::parse_rfc3339_unix_ms("2025-12-31T23:59:59Z").unwrap();
    let t_valid = crate::parse_rfc3339_unix_ms("2027-01-01T00:00:00Z").unwrap();
    let t_expired = crate::parse_rfc3339_unix_ms("2030-01-01T00:00:00+08:00").unwrap();
    assert!(socks.authenticate_at(b"alice", b"secret", t_before).is_none());
    assert!(socks.authenticate_at(b"alice", b"secret", t_valid).is_some());
    assert!(socks.authenticate_at(b"alice", b"secret", t_expired).is_none());
    assert!(socks.authenticate_at(b"old", b"secret", t_valid).is_none());
    assert!(socks.authenticate_at(b"off", b"secret", t_valid).is_none());

    let aid = crate::vless_account_id(&[0x6d; 16]);
    assert!(aid.starts_with("vless:") && aid.len() == 18, "{aid}");

    // 2. Reject invalid NTP, invalid connectionPolicy, unknown profile, policy on group, and bad timestamps.
    let bad_configs = [
        json!({"general": {"schema": {"major": 1, "minor": 0}, "ntp": {"enabled": true, "intervalSecs": 30}}, "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 10916}, "settings": {"versions": ["5"], "udpRelay": false}}], "outbound": [{"tag": "d", "protocol": "direct"}], "route": {"final": "d"}}),
        json!({"general": {"schema": {"major": 1, "minor": 0}, "ntp": {"enabled": true, "timeoutSecs": 60, "intervalSecs": 60}}, "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 10916}, "settings": {"versions": ["5"], "udpRelay": false}}], "outbound": [{"tag": "d", "protocol": "direct"}], "route": {"final": "d"}}),
        json!({"general": {"schema": {"major": 1, "minor": 0}, "ntp": {"enabled": true, "server": "0.0.0.0"}}, "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 10916}, "settings": {"versions": ["5"], "udpRelay": false}}], "outbound": [{"tag": "d", "protocol": "direct"}], "route": {"final": "d"}}),
        json!({"general": {"schema": {"major": 1, "minor": 0}, "ntp": {"enabled": true, "detour": "vless-no-udp"}}, "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 10916}, "settings": {"versions": ["5"], "udpRelay": false}}], "outbound": [{"tag": "d", "protocol": "direct"}, {"tag": "vless-no-udp", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 10443}, "settings": {"uuid": "6dec0654-6382-4dfd-a88c-99a21af56925", "udpRelay": false}, "transport": {"type": "tcp"}}], "route": {"final": "d"}}),
        json!({"general": {"schema": {"major": 1, "minor": 0}, "connectionPolicy": {"ipLimit": {"ipv6PrefixLen": 129}}}, "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 10916}, "settings": {"versions": ["5"], "udpRelay": false}}], "outbound": [{"tag": "d", "protocol": "direct"}], "route": {"final": "d"}}),
        json!({"general": {"schema": {"major": 1, "minor": 0}, "connectionPolicy": {"profiles": {"a": {"profiles": {}}}}}, "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 10916}, "settings": {"versions": ["5"], "udpRelay": false}}], "outbound": [{"tag": "d", "protocol": "direct"}], "route": {"final": "d"}}),
        json!({"general": {"schema": {"major": 1, "minor": 0}}, "inbound": [{"tag": "s", "protocol": "socks", "policy": "missing", "listen": {"address": "127.0.0.1", "port": 10916}, "settings": {"versions": ["5"], "udpRelay": false}}], "outbound": [{"tag": "d", "protocol": "direct"}], "route": {"final": "d"}}),
        json!({"general": {"schema": {"major": 1, "minor": 0}, "connectionPolicy": {"profiles": {"p": {}}}}, "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 10916}, "settings": {"versions": ["5"], "udpRelay": false}}], "outbound": [{"tag": "d", "protocol": "direct"}, {"tag": "g", "group": "selector", "policy": "p", "settings": {"members": ["d"]}}], "route": {"final": "g"}}),
        json!({"general": {"schema": {"major": 1, "minor": 0}}, "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 10916}, "settings": {"versions": ["5"], "udpRelay": false, "users": [{"username": "u", "password": "p", "notBefore": "2026-01-01T00:00:00"}]}}], "outbound": [{"tag": "d", "protocol": "direct"}], "route": {"final": "d"}}),
        json!({"general": {"schema": {"major": 1, "minor": 0}}, "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 10916}, "settings": {"versions": ["5"], "udpRelay": false, "users": [{"username": "u", "password": "p", "notBefore": "2026-02-01T00:00:00Z", "expiresAt": "2026-02-01T00:00:00Z"}]}}], "outbound": [{"tag": "d", "protocol": "direct"}], "route": {"final": "d"}}),
    ];
    for bad in bad_configs {
        assert!(parse_native_config_json(&bad.to_string()).is_err(), "expected error for {bad}");
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end general log rotation, defaults, warnings, and conflict validation matrix"
)]
fn general_log_defaults_rotation_warnings_and_conflicts() {
    use std::path::Path;
    use std::time::{SystemTime, UNIX_EPOCH};
    use crate::{
        NativeDomainMask, NativeIpMask, NativeLogFormat, NativeLogLevel, NativeLogOutputTarget,
        load_core_config_json_at,
    };

    // 1. Omitted general.log yields expected defaults across all three channels.
    let minimal = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 10917}, "settings": {"versions": ["5"], "udpRelay": false}}],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    let default_plan = parse_native_config_json(&minimal.to_string()).unwrap();
    let log = default_plan.log();
    assert_eq!(log.runtime.level, NativeLogLevel::Info);
    assert_eq!(log.runtime.ip_mask, NativeIpMask::None);
    assert_eq!(log.runtime.outputs.len(), 1);
    assert_eq!(log.runtime.outputs[0].target, NativeLogOutputTarget::Stderr);
    assert_eq!(log.runtime.outputs[0].format, NativeLogFormat::Text);
    assert!(log.runtime.outputs[0].timestamp);
    assert!(!log.access.enabled);
    assert_eq!(log.access.ip_mask, NativeIpMask::None);
    assert!(!log.dns_query.enabled);
    assert_eq!(log.dns_query.ip_mask, NativeIpMask::None);
    assert_eq!(log.dns_query.domain_mask, NativeDomainMask::None);

    // 2. Rotation empty-object defaults vs partial explicit rotation vs shared canonical path + warnings, side-effect-free on load.
    let uniq = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let base_dir = std::env::temp_dir().join(format!("weneed-log-adapter-{uniq}"));
    let shared_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "log": {
                "runtime": {
                    "level": "warn",
                    "ipMask": "partial",
                    "modules": {
                        "outbound": "debug",
                        "custom.mod": "trace"
                    },
                    "outputs": [
                        {"type": "stdout", "format": "text", "timestamp": false},
                        {"type": "file", "path": "logs/app.log", "format": "json", "rotation": {"maxBytes": 2048, "maxFiles": 2}}
                    ]
                },
                "access": {
                    "enabled": true,
                    "ipMask": "full",
                    "outputs": [
                        {"type": "file", "path": "./logs/../logs/app.log", "format": "json", "timestamp": false, "rotation": {"maxBytes": 2048, "maxFiles": 2}}
                    ]
                },
                "dnsQuery": {
                    "enabled": true,
                    "ipMask": "partial",
                    "domainMask": "full",
                    "outputs": [
                        {"type": "file", "path": "logs/dns-default-rot.log", "format": "json", "rotation": {}}
                    ]
                }
            }
        },
        "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 10917}, "settings": {"versions": ["5"], "udpRelay": false}}],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    let plan = load_core_config_json_at(&shared_cfg.to_string(), &base_dir).unwrap();
    assert!(!base_dir.exists(), "loading config must not create log directory on disk");
    let log = plan.log();
    assert_eq!(log.runtime.effective_level_for("outbound.vless"), NativeLogLevel::Debug);
    assert_eq!(log.runtime.effective_level_for("inbound.socks"), NativeLogLevel::Warn);
    assert_eq!(log.runtime.outputs[0].target, NativeLogOutputTarget::Stdout);
    assert!(!log.runtime.outputs[0].timestamp);
    match &log.runtime.outputs[1].target {
        NativeLogOutputTarget::File { path, canonical_key, rotation } => {
            assert!(Path::new(path).ends_with(Path::new("logs").join("app.log")));
            let rot = rotation.expect("rotation present");
            assert_eq!(rot.max_bytes.map(std::num::NonZero::get), Some(2048));
            assert_eq!(rot.interval_secs, None);
            assert_eq!(rot.max_files.get(), 2);
            match &log.access.outputs[0].target {
                NativeLogOutputTarget::File { canonical_key: acc_key, .. } => {
                    assert_eq!(canonical_key, acc_key);
                }
                other => panic!("expected file, got {other:?}"),
            }
        }
        other => panic!("expected file output, got {other:?}"),
    }
    match &log.dns_query.outputs[0].target {
        NativeLogOutputTarget::File { rotation, .. } => {
            let rot = rotation.expect("defaulted rotation");
            assert_eq!(rot.max_bytes.map(std::num::NonZero::get), Some(10 * 1024 * 1024));
            assert_eq!(rot.interval_secs.map(std::num::NonZero::get), Some(86_400));
            assert_eq!(rot.max_files.get(), 3);
        }
        other => panic!("expected file output, got {other:?}"),
    }
    assert!(plan.warnings().iter().any(|w| w.message.contains("unknown runtime log module")));

    // 3. Disabled channel sibling warnings + level "off" override.
    let warn_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "log": {
                "runtime": {"level": "off", "ipMask": "full", "modules": {"route": "trace"},
                    "outputs": [{"type": "file", "path": "logs/disabled.log", "format": "text"}]},
                "access": {"enabled": false,
                    "outputs": [{"type": "file", "path": "logs/disabled.log", "format": "json"}]},
                "dnsQuery": {"enabled": false, "domainMask": "full",
                    "outputs": [{"type": "file", "path": "logs/disabled.log", "rotation": {"maxBytes": 128}}]}
            }
        },
        "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 10917}, "settings": {"versions": ["5"], "udpRelay": false}}],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    let warn_plan = parse_native_config_json(&warn_cfg.to_string()).unwrap();
    assert_eq!(warn_plan.log().runtime.effective_level_for("route"), NativeLogLevel::Off);
    assert_eq!(warn_plan.warnings().len(), 3, "{:?}", warn_plan.warnings());

    // A disabled sink does not conflict with the single active writer of the same path.
    for (channel, flag, value) in [
        ("runtime", "level", json!("info")),
        ("access", "enabled", json!(true)),
        ("dnsQuery", "enabled", json!(true)),
    ] {
        let mut single_active_cfg = warn_cfg.clone();
        single_active_cfg["general"]["log"][channel][flag] = value;
        let plan = load_core_config_json_at(&single_active_cfg.to_string(), &base_dir).unwrap();
        assert_eq!(plan.warnings().len(), 2, "{:?}", plan.warnings());
    }

    // 4. Rejections: empty outputs, stderr with path/rotation, mismatched same-file format/rotation, zero rotation bounds.
    let base_inbound = json!([{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 10917}, "settings": {"versions": ["5"], "udpRelay": false}}]);
    let base_outbound = json!([{"tag": "d", "protocol": "direct"}]);
    let bad_logs = [
        json!({"runtime": {"outputs": []}}),
        json!({"runtime": {"outputs": [{"type": "stderr", "path": "a.log"}]}}),
        json!({"runtime": {"outputs": [{"type": "stdout", "rotation": {}}]}}),
        json!({"runtime": {"outputs": [{"type": "file", "path": "logs/"}]}}),
        json!({"runtime": {"outputs": [{"type": "file", "path": "a.log", "rotation": {"maxBytes": 0}}]}}),
        json!({"runtime": {"outputs": [{"type": "file", "path": "a.log", "rotation": {"maxFiles": 0}}]}}),
        json!({"runtime": {"outputs": [{"type": "file", "path": "a.log", "format": "text"}]}, "access": {"enabled": true, "outputs": [{"type": "file", "path": "./a.log", "format": "json"}]}}),
        json!({"runtime": {"outputs": [{"type": "file", "path": "a.log", "rotation": {"maxBytes": 100}}]}, "access": {"enabled": true, "outputs": [{"type": "file", "path": "./a.log", "rotation": {"maxBytes": 200}}]}}),
        json!({"dnsQuery": {"domainMask": "partial"}}),
        json!({"access": {"enabled": false, "outputs": [{"type": "file", "path": "a.log", "format": "invalid"}]}}),
    ];
    for log_obj in bad_logs {
        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}, "log": log_obj},
            "inbound": base_inbound,
            "outbound": base_outbound,
            "route": {"final": "d"}
        });
        assert!(
            load_core_config_json_at(&cfg.to_string(), &base_dir).is_err(),
            "expected error for {cfg}"
        );
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end route modes, audit tags, and DNS-only zero-business-route test matrix"
)]
fn route_modes_local_os_audit_tag_and_zero_business_routes() {
    use weneed_routing_core::{
        Destination, DomainName, Host, IngressContext, Network, ResolveError, ResolveQuery,
        Resolver,
    };

    struct NoDns;
    impl Resolver for NoDns {
        fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<std::net::IpAddr>, ResolveError> {
            Err(ResolveError::EmptyResponse)
        }
    }

    let current_os = std::env::consts::OS;
    let other_os = if current_os == "windows" { "linux" } else { "windows" };

    // 1. Route modes + when.mode + when.localOs + deduplicated auditTag accumulation + dead-rule warning.
    let config = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{"tag": "socks-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 10918}, "settings": {"versions": ["5"], "udpRelay": false}}],
        "outbound": [
            {"tag": "direct", "protocol": "direct"},
            {"tag": "proxy", "protocol": "direct"}
        ],
        "route": {
            "modes": ["Rule", "Global", "Direct"],
            "defaultMode": "rule",
            "subRules": {
                "os-sub": [
                    {
                        "when": {"localOs": [other_os]},
                        "auditTag": "wrong-os",
                        "action": {"type": "route", "outbound": "proxy"}
                    },
                    {
                        "when": {"localOs": [current_os]},
                        "auditTag": "sub-audit",
                        "action": {"type": "route", "outbound": "direct"}
                    }
                ]
            },
            "rules": [
                {
                    "when": {"mode": ["global"]},
                    "auditTag": "global-audit",
                    "action": {"type": "route", "outbound": "proxy"}
                },
                {
                    "when": {"all": [{"mode": ["Rule"]}, {"localOs": [current_os]}]},
                    "auditTag": "rule-audit",
                    "action": {"type": "setOptions", "overridePort": 8443}
                },
                {
                    "when": {"mode": ["Rule"]},
                    "auditTag": "rule-audit",
                    "action": {"type": "subRule", "target": "os-sub"}
                },
                {
                    "auditTag": "dead-catchall",
                    "action": {"type": "route", "outbound": "direct"}
                },
                {
                    "action": {"type": "route", "outbound": "proxy"}
                }
            ],
            "final": "direct"
        }
    });
    let plan = parse_native_config_json(&config.to_string()).unwrap();
    let mode_state = plan.route_modes().expect("route_modes");
    assert_eq!(mode_state.default_mode(), "Rule");
    assert_eq!(mode_state.active_mode(), "Rule");
    assert!(plan.warnings().iter().any(|w| w.message.contains("unreachable")));

    let router = plan.routing().unwrap().build_router(NoDns);
    let dest = Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("example.com").unwrap()),
        443,
    );

    let d1 = router
        .pick_route_with_ingress(&dest, &NoDns, IngressContext::default())
        .unwrap()
        .unwrap();
    assert_eq!(d1.outbound_tag(), "direct");
    assert_eq!(d1.dial_target().port(), 8443);
    assert_eq!(
        d1.audit_tags().iter().map(AsRef::<str>::as_ref).collect::<Vec<_>>(),
        vec!["rule-audit", "sub-audit"]
    );

    assert_eq!(mode_state.select_by_name("GLOBAL"), Some((1, true)));
    let d2 = router
        .pick_route_with_ingress(&dest, &NoDns, IngressContext::default())
        .unwrap()
        .unwrap();
    assert_eq!(d2.outbound_tag(), "proxy");
    assert_eq!(
        d2.audit_tags().iter().map(AsRef::<str>::as_ref).collect::<Vec<_>>(),
        vec!["global-audit"]
    );

    // 2. Zero-business-route DNS-only config permits omitting route.final while preserving route.modes.
    let dns_only = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "dns-in",
            "protocol": "dns",
            "listen": {"address": "127.0.0.1", "port": 10553},
            "settings": {}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {
            "modes": ["rule", "direct"],
            "defaultMode": "direct",
            "rules": [
                {"when": {"mode": ["direct"]}, "action": {"type": "route", "outbound": "direct"}}
            ]
        }
    });
    let dns_only_plan = parse_native_config_json(&dns_only.to_string()).unwrap();
    assert_eq!(dns_only_plan.route_modes().unwrap().default_mode(), "direct");
    assert!(dns_only_plan.routing().unwrap().final_outbound().is_none());

    // 3. Rejections: empty/duplicate modes, unknown defaultMode, when.mode without modes, invalid localOs, empty auditTag.
    let bad_route_configs = [
        json!({"modes": [], "final": "direct"}),
        json!({"modes": ["Rule", "rule"], "defaultMode": "rule", "final": "direct"}),
        json!({"modes": ["rule"], "defaultMode": "missing", "final": "direct"}),
        json!({"rules": [{"when": {"mode": ["rule"]}, "action": {"type": "route", "outbound": "direct"}}], "final": "direct"}),
        json!({"rules": [{"when": {"localOs": ["plan9"]}, "action": {"type": "route", "outbound": "direct"}}], "final": "direct"}),
        json!({"rules": [{"auditTag": "", "action": {"type": "route", "outbound": "direct"}}], "final": "direct"}),
    ];
    for bad_route in bad_route_configs {
        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 10918}, "settings": {"versions": ["5"], "udpRelay": false}}],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": bad_route
        });
        assert!(parse_native_config_json(&cfg.to_string()).is_err(), "expected error for {cfg}");
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end API auth, CORS, plaintext, and listener collision validation matrix"
)]
fn api_validation_auth_cors_plaintext_and_collisions() {
    use crate::native::{
        NativeApiListenEndpoint, NativeApiProtocol, parse_api_group_select_request,
        parse_api_mode_request, parse_api_reload_request, parse_api_ws_ticket_request,
        parse_clash_configs_patch_request, parse_clash_proxy_select_request,
    };

    // 1. Valid API-only config (no inbound, no outbound, no route), multi-listener + redacted secret + short secret warning.
    let api_only = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "api": {
                "enabled": true,
                "secret": "short-sec",
                "protocols": ["weneedHttp", "clashCompat"],
                "cors": {"allowOrigins": ["HTTPS://Panel.Example:8443", "http://127.0.0.1:3000"], "allowPrivateNetwork": true},
                "listen": [
                    {"address": "127.0.0.1", "port": 19090},
                    {"address": "::1", "port": 19091, "readOnly": true, "protocols": ["prometheus"]}
                ]
            }
        }
    });
    let plan = parse_native_config_json(&api_only.to_string()).unwrap();
    assert!(plan.is_native());
    assert!(plan.inbounds().is_empty());
    let api = plan.api();
    assert!(api.enabled);
    assert_eq!(format!("{:?}", api.secret.as_ref().unwrap()), "[REDACTED]");
    assert_eq!(api.listeners.len(), 2);
    assert!(!api.listeners[0].read_only);
    assert!(api.listeners[1].read_only);
    assert_eq!(api.listeners[1].protocols.as_ref(), &[NativeApiProtocol::Prometheus]);
    assert_eq!(
        api.cors.allow_origins.as_ref(),
        &[
            "https://panel.example:8443".to_owned(),
            "http://127.0.0.1:3000".to_owned()
        ]
    );
    assert!(api.cors.allow_private_network);
    assert!(plan.warnings().iter().any(|w| w.path == "$.general.api.secret"));

    // 2. Valid loopback readOnly: true without secret, plus Windows pipeName (or unixPath).
    let ro_pipe = if cfg!(windows) {
        json!([
            {"address": "127.0.0.1", "port": 19092, "readOnly": true, "protocols": ["prometheus"]},
            {"pipeName": "weneed-test-api-177", "readOnly": true}
        ])
    } else {
        json!([
            {"address": "127.0.0.1", "port": 19092, "readOnly": true, "protocols": ["prometheus"]},
            {"unixPath": "/tmp/weneed-test-api-177.sock", "unixMode": "0600", "readOnly": true}
        ])
    };
    let ro_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "api": {"enabled": true, "listen": ro_pipe}
        }
    });
    let ro_plan = parse_native_config_json(&ro_cfg.to_string()).unwrap();
    assert_eq!(ro_plan.api().listeners.len(), 2);
    if cfg!(windows) {
        assert!(matches!(
            ro_plan.api().listeners[1].endpoint,
            NativeApiListenEndpoint::Pipe { .. }
        ));
    }

    // 3. Disabled general.api emits warning when sibling fields are provided and ignores bad auth rules.
    let disabled_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "api": {"enabled": false, "listen": {"address": "0.0.0.0", "port": 9090}}
        },
        "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 19093}, "settings": {"versions": ["5"], "udpRelay": false}}],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    let disabled_plan = parse_native_config_json(&disabled_cfg.to_string()).unwrap();
    assert!(!disabled_plan.api().enabled);
    assert!(disabled_plan.warnings().iter().any(|w| w.path == "$.general.api"));

    // 4. Rejections: whitespace/non-ASCII secret, loopback writable without auth, non-loopback readOnly without auth,
    //    non-loopback plaintext without allowInsecurePlaintext, inbound collision, mTLS-only writable with '*', invalid CORS/pipe.
    let cert_pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".to_owned();
    let key_pem = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n".to_owned();
    let ca_pem = "-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n".to_owned();

    let bad_configs = [
        // Whitespace in the API secret
        json!({
            "general": {"schema": {"major": 1, "minor": 0}, "api": {"enabled": true, "secret": "bad secret", "listen": {"address": "127.0.0.1", "port": 19100}}}
        }),
        // Non-ASCII characters in the API secret
        json!({
            "general": {"schema": {"major": 1, "minor": 0}, "api": {"enabled": true, "secret": "密码1234567890", "listen": {"address": "127.0.0.1", "port": 19100}}}
        }),
        // Loopback writable without secret or mTLS
        json!({
            "general": {"schema": {"major": 1, "minor": 0}, "api": {"enabled": true, "listen": {"address": "127.0.0.1", "port": 19100}}}
        }),
        // Non-loopback readOnly: true without strong auth
        json!({
            "general": {"schema": {"major": 1, "minor": 0}, "api": {"enabled": true, "readOnly": true, "listen": {"address": "0.0.0.0", "port": 19100}}}
        }),
        // Non-loopback plaintext with secret but without allowInsecurePlaintext
        json!({
            "general": {"schema": {"major": 1, "minor": 0}, "api": {"enabled": true, "secret": "0123456789abcdef", "listen": {"address": "192.0.2.10", "port": 19100}}}
        }),
        // An mTLS-only writable HTTP listener with cors.allowOrigins: ["*"]
        json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "api": {
                    "enabled": true,
                    "cors": {"allowOrigins": ["*"]},
                    "listen": {
                        "address": "127.0.0.1",
                        "port": 19100,
                        "tls": {
                            "certificates": [{"cert": cert_pem, "key": key_pem}],
                            "clientAuth": {"enabled": true, "required": true, "verify": true, "trust": {"caCerts": [ca_pem]}}
                        }
                    }
                }
            }
        }),
        // Collision with inbound TCP listener
        json!({
            "general": {"schema": {"major": 1, "minor": 0}, "api": {"enabled": true, "secret": "0123456789abcdef", "listen": {"address": "127.0.0.1", "port": 19100}}},
            "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "0.0.0.0", "port": 19100}, "settings": {"versions": ["5"], "udpRelay": false}}],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        }),
        // Invalid CORS origin with trailing slash
        json!({
            "general": {"schema": {"major": 1, "minor": 0}, "api": {"enabled": true, "secret": "0123456789abcdef", "cors": {"allowOrigins": ["https://a.example/"]}, "listen": {"address": "127.0.0.1", "port": 19100}}}
        }),
    ];
    for cfg in bad_configs {
        let err = parse_native_config_json(&cfg.to_string()).unwrap_err();
        let rendered = err.to_string();
        assert!(!rendered.contains("bad secret"), "secret leaked: {rendered}");
    }

    // 5. Wire JSON request helpers.
    assert_eq!(parse_api_mode_request(br#"{"mode":"global"}"#).unwrap(), "global");
    assert!(parse_api_mode_request(br#"{"mode":"global","mode":"rule"}"#).is_err());
    assert_eq!(parse_api_group_select_request(br#"{"selected":"proxy-a"}"#).unwrap(), "proxy-a");
    assert_eq!(parse_clash_proxy_select_request(br#"{"name":"proxy-b"}"#).unwrap(), "proxy-b");
    assert_eq!(parse_clash_configs_patch_request(br#"{"mode":"direct"}"#).unwrap().as_deref(), Some("direct"));
    let reload = parse_api_reload_request(br#"{"expectedConfigGen":7,"discardRuntimeMutations":true,"config":{"a":1}}"#).unwrap();
    assert_eq!(reload.expected_config_gen, Some(7));
    assert!(reload.discard_runtime_mutations);
    assert_eq!(reload.inline_config_json.as_deref(), Some(r#"{"a":1}"#));
    parse_api_ws_ticket_request(b"{}").unwrap();
    parse_api_ws_ticket_request(b"").unwrap();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end HTTP/mixed inbound TLS ALPN, CONNECT reply, and user CRUD validation matrix"
)]
fn http_mixed_inbound_tls_alpn_connect_reply_and_user_validation() {
    use crate::native::{
        NativeAccountControl, VlessLiveUserInput, parse_api_inbound_auth_mode_request,
        parse_api_user_create_request, parse_api_user_delete_request, parse_api_user_kick_request,
        parse_api_user_patch_request, validate_vless_live_user,
    };
    use crate::{ConnectReplyMode, ProxyAccountError, StreamSecurityPlan};

    let cert_pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".to_owned();
    let key_pem = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n".to_owned();

    // 1. Valid HTTP + Mixed + TLS SOCKS with connectReply, allowTransparent, TLS ALPN rules, and open-proxy warnings.
    let doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "http-in",
                "protocol": "http",
                "listen": {"address": "127.0.0.1", "port": 18080},
                "security": {"type": "tls", "handshakeTimeoutSecs": 15, "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                "settings": {
                    "allowTransparent": true,
                    "connectReply": "onRoute",
                    "users": [{"username": "alice-中文", "password": "pw"}]
                }
            },
            {
                "tag": "mixed-in",
                "protocol": "mixed",
                "listen": {"address": "127.0.0.1", "port": 18081},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                "settings": {
                    "versions": ["4a", "5"],
                    "udpRelay": false,
                    "allowTransparent": false,
                    "connectReply": "onDial",
                    "users": [
                        {"username": "u5", "password": "p5"},
                        {"username": "u4", "password": ""}
                    ]
                }
            },
            {
                "tag": "socks-open",
                "protocol": "socks",
                "listen": {"address": "192.0.2.5", "port": 18082},
                "settings": {"versions": ["5"], "udpRelay": false, "connectReply": "onRoute"}
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json(&doc.to_string()).unwrap();
    let http_in = &plan.inbounds()[0];
    assert_eq!(http_in.handshake_timeout_secs(), Some(15));
    let http_tls = match http_in.stream().unwrap().security() {
        StreamSecurityPlan::Tls(t) => t.raw_server().unwrap(),
        other => panic!("expected tls, got {other:?}"),
    };
    assert_eq!(
        http_tls.alpn().iter().map(AsRef::<str>::as_ref).collect::<Vec<_>>(),
        vec!["http/1.1"]
    );
    let http_plan = http_in.http().unwrap();
    assert!(http_plan.allow_transparent());
    assert_eq!(http_plan.connect_reply(), ConnectReplyMode::OnRoute);
    assert!(http_plan.auth_required());
    assert!(http_plan.authenticate_basic_at("alice-中文", "pw", 0).is_some());

    let mixed_in = &plan.inbounds()[1];
    let mixed_tls = match mixed_in.stream().unwrap().security() {
        StreamSecurityPlan::Tls(t) => t.raw_server().unwrap(),
        other => panic!("expected tls, got {other:?}"),
    };
    assert!(mixed_tls.alpn().is_empty(), "mixed omitted alpn defaults empty");
    let mixed_plan = mixed_in.mixed().unwrap();
    assert!(!mixed_plan.allow_transparent());
    assert!(mixed_plan.authenticate_basic_at("u5", "p5", 0).is_some());
    // SOCKS4 empty-password account never matches HTTP Basic auth on mixed:
    assert!(mixed_plan.authenticate_basic_at("u4", "", 0).is_none());
    assert!(mixed_plan.socks().authenticate_at(b"u4", b"", 0).is_some());

    assert_eq!(plan.inbounds()[2].socks().unwrap().connect_reply(), ConnectReplyMode::OnRoute);
    assert!(
        plan.warnings()
            .iter()
            .any(|w| w.message.contains("unauthenticated SOCKS proxy")),
        "expected open proxy warning"
    );

    // 2. Rejections: h2 ALPN on http/mixed TLS, transport/multiplex on http/socks/mixed,
    //    http empty password, http username with ':', mixed only-empty password, unreachable socks5 empty password, http udpRelay: true.
    let bad_inbounds = [
        json!({
            "tag": "h", "protocol": "http", "listen": {"address": "127.0.0.1", "port": 18090},
            "security": {"type": "tls", "settings": {"alpn": ["h2"], "certificates": [{"cert": cert_pem, "key": key_pem}]}}
        }),
        json!({
            "tag": "m", "protocol": "mixed", "listen": {"address": "127.0.0.1", "port": 18090},
            "security": {"type": "tls", "settings": {"alpn": ["http/1.1", "h2"], "certificates": [{"cert": cert_pem, "key": key_pem}]}},
            "settings": {"udpRelay": false}
        }),
        json!({
            "tag": "h", "protocol": "http", "listen": {"address": "127.0.0.1", "port": 18090},
            "transport": {"type": "tcp"}
        }),
        json!({
            "tag": "m", "protocol": "mixed", "listen": {"address": "127.0.0.1", "port": 18090},
            "multiplex": {"enabled": false}, "settings": {"udpRelay": false}
        }),
        json!({
            "tag": "h", "protocol": "http", "listen": {"address": "127.0.0.1", "port": 18090},
            "settings": {"users": [{"username": "bad:user", "password": "pw"}]}
        }),
        json!({
            "tag": "h", "protocol": "http", "listen": {"address": "127.0.0.1", "port": 18090},
            "settings": {"users": [{"username": "u", "password": ""}]}
        }),
        json!({
            "tag": "m", "protocol": "mixed", "listen": {"address": "127.0.0.1", "port": 18090},
            "settings": {"versions": ["4a"], "udpRelay": false, "users": [{"username": "u4", "password": ""}]}
        }),
        json!({
            "tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 18090},
            "settings": {"versions": ["5"], "udpRelay": false, "users": [{"username": "u4", "password": ""}]}
        }),
    ];
    for inb in bad_inbounds {
        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [inb],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        assert!(parse_native_config_json(&cfg.to_string()).is_err(), "expected error for {cfg}");
    }

    // 3. Deleting the last user keeps auth_required=true unless allowAnonymous=true.
    let store = http_plan.user_store();
    let del_locked = store.delete_user("http:alice-中文", false).unwrap();
    assert_eq!(del_locked.remaining_users, 0);
    assert!(!del_locked.became_anonymous);
    assert!(store.auth_required(), "must never silently degrade to anonymous");
    assert_eq!(
        store.set_auth_mode(false, false),
        Err(ProxyAccountError::Validation(
            "disabling inbound authentication requires allowAnonymous: true".to_owned()
        ))
    );
    assert!(!store.set_auth_mode(false, true).unwrap());
    assert!(!store.auth_required());

    store
        .add_user("bob".to_owned().into(), "pw2".to_owned().into(), NativeAccountControl::default())
        .unwrap();
    assert!(store.auth_required());
    let del_anon = store.delete_user("bob", true).unwrap();
    assert!(del_anon.became_anonymous);
    assert!(!store.auth_required());

    // 4. VLESS live user validation & API request parsers.
    let existing_id = [0x11u8; 16];
    let other_uuid_str = "22222222-2222-4222-8222-222222222222";
    assert!(
        validate_vless_live_user(
            &VlessLiveUserInput {
                raw_uuid: other_uuid_str,
                name: "11111111-1111-1111-1111-111111111111",
                flow: None,
                enabled: true,
                not_before_unix_ms: None,
                expires_at_unix_ms: None,
                policy: None,
            },
            &[existing_id],
            false,
            false,
            None,
            plan.connection_policy(),
        )
        .is_err()
    );

    let create_req = parse_api_user_create_request(
        br#"{"expectedConfigGen":3,"username":"u1","password":"p1","enabled":true}"#,
    )
    .unwrap();
    assert_eq!(create_req.expected_config_gen, Some(3));
    let patch_req = parse_api_user_patch_request(br#"{"enabled":false,"notBefore":null}"#).unwrap();
    assert_eq!(patch_req.enabled, Some(false));
    let del_req = parse_api_user_delete_request(br#"{"allowAnonymous":true,"cascade":true}"#).unwrap();
    assert!(del_req.allow_anonymous && del_req.cascade);
    let auth_req = parse_api_inbound_auth_mode_request(br#"{"authRequired":false,"allowAnonymous":true}"#).unwrap();
    assert!(!auth_req.auth_required && auth_req.allow_anonymous);
    assert_eq!(parse_api_user_kick_request(b"").unwrap().expected_config_gen, None);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end general QUIC, network namespaces, and systemProxy reachability matrix"
)]
fn general_quic_network_namespaces_and_system_proxy() {
    use crate::{
        NativeQuicGeneralPlan, NativeSystemProxyTargetKind, TunHostPlatform,
        config_declares_unshare_netns, parse_native_config_json_for_platform,
        parse_network_namespaces_for_os,
    };
    use serde_json::json;

    // 1. Default general.quic & explicit false.
    let base = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "quic": {"gso": false, "ecn": false},
            "networkNamespaces": []
        },
        "inbound": [{"tag": "in", "protocol": "http", "listen": {"address": "0.0.0.0", "port": 18180}}],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json(&base.to_string()).unwrap();
    assert_eq!(plan.quic(), NativeQuicGeneralPlan { gso: false, ecn: false });
    assert!(plan.system_proxy().is_none());

    // 2. Linux networkNamespaces schema validation via parse_network_namespaces_for_os; fail-closed on non-Linux.
    let ns_json = json!([
        {"tag": "wan2", "type": "existing", "settings": {"path": "/run/netns/wan2"}},
        {"tag": "sandbox", "type": "unshare", "settings": {"pidFile": "/tmp/sb.pid"}}
    ]);
    let mut ns_warnings = Vec::new();
    let tags = parse_network_namespaces_for_os(ns_json.clone(), "$.general.networkNamespaces", true, &mut ns_warnings).unwrap();
    assert_eq!(tags, vec!["wan2", "sandbox"]);
    assert_eq!(ns_warnings.len(), 2);
    assert!(parse_network_namespaces_for_os(ns_json, "$.general.networkNamespaces", false, &mut Vec::new()).is_err());
    assert!(parse_network_namespaces_for_os(json!([{"tag": "bad/tag", "type": "unshare"}]), "$.general.networkNamespaces", true, &mut Vec::new()).is_err());

    // 3. systemProxy enabled + disabled warnings + mixed Windows/non-Windows selection.
    let sys_doc = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "systemProxy": {
                "enabled": true,
                "inbound": "mix-in",
                "protocol": "auto",
                "bypass": ["localhost", "127.0.0.1"]
            }
        },
        "inbound": [{
            "tag": "mix-in",
            "protocol": "mixed",
            "listen": {"address": "0.0.0.0", "port": 18181},
            "settings": {"udpRelay": false, "users": [{"username": "u1", "password": "p1"}]}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let sp_plan = parse_native_config_json(&sys_doc.to_string()).unwrap();
    let sp = sp_plan.system_proxy().unwrap();
    assert_eq!(sp.inbound_tag(), "mix-in");
    assert_eq!(sp.endpoint(), "127.0.0.1:18181".parse().unwrap());
    assert_eq!(sp.target_kind(), NativeSystemProxyTargetKind::Http);
    assert_eq!(sp.bypass(), Some(&["localhost".to_owned(), "127.0.0.1".to_owned()][..]));
    assert!(sp.auth_configured());
    assert!(sp_plan.warnings().iter().any(|w| w.message.contains("authentication")));

    // 4. Reject conflict with tun.settings.platform.httpProxy & Windows pure socks rejection.
    let tun_conflict = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "systemProxy": {"enabled": true, "inbound": "http-in"}
        },
        "inbound": [
            {"tag": "http-in", "protocol": "http", "listen": {"address": "127.0.0.1", "port": 18182}},
            {
                "tag": "tun-in", "protocol": "tun",
                "settings": {
                    "address": "172.19.0.1", "prefix": 30,
                    "icmp": {"forwarding": false},
                    "platform": {"httpProxy": {"enabled": true, "address": "127.0.0.1", "port": 18182}}
                }
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    assert!(parse_native_config_json(&tun_conflict.to_string()).is_err());

    #[cfg(windows)]
    {
        let win_socks = json!({
            "general": {"schema": {"major": 1, "minor": 0}, "systemProxy": {"enabled": true, "inbound": "s"}},
            "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 18183}, "settings": {}}],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        assert!(parse_native_config_json(&win_socks.to_string()).is_err());
    }

    // 5. systemProxy target inbound must expose at least one host-reachable TCP listener outside isolated netns.
    let netns_only = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "networkNamespaces": [{"tag": "isolated", "type": "unshare"}],
            "systemProxy": {"enabled": true, "inbound": "http-ns"}
        },
        "inbound": [{
            "tag": "http-ns",
            "protocol": "http",
            "listen": {"address": "127.0.0.1", "port": 18184, "netns": "isolated"}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    assert!(config_declares_unshare_netns(&netns_only.to_string()));
    assert!(!config_declares_unshare_netns(&sys_doc.to_string()));
    let err = parse_native_config_json_for_platform(&netns_only.to_string(), None, TunHostPlatform::Linux).unwrap_err();
    assert!(err.to_string().contains("netns"), "unexpected error: {err}");

    let host_outside_netns = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "networkNamespaces": [{"tag": "isolated", "type": "unshare"}],
            "systemProxy": {"enabled": true, "inbound": "http-host"}
        },
        "inbound": [{
            "tag": "http-host",
            "protocol": "http",
            "listen": {"address": "127.0.0.1", "port": 18186}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct", "dial": {"netns": "isolated"}}],
        "route": {"final": "direct"}
    });
    let host_plan = parse_native_config_json_for_platform(&host_outside_netns.to_string(), None, TunHostPlatform::Linux).unwrap();
    assert_eq!(
        host_plan.system_proxy().unwrap().endpoint(),
        "127.0.0.1:18186".parse().unwrap()
    );
}

#[test]
fn direct_proxy_protocol_and_http_socks_outbounds() {
    use crate::{
        HttpProxyVersion, OutboundProtocolPlan, outbound_supports_tcp, outbound_supports_udp,
    };
    use serde_json::json;

    let doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{"tag": "local", "protocol": "mixed", "listen": {"address": "127.0.0.1", "port": 18200}, "settings": {"udpRelay": false}}],
        "outbound": [
            {"tag": "d2", "protocol": "direct", "settings": {"proxyProtocol": 2}},
            {
                "tag": "h1-out", "protocol": "http",
                "server": {"address": "proxy.example", "port": 8080},
                "settings": {"username": "utf8-用户", "password": "", "headers": {"X-Custom": ["a", "b"]}}
            },
            {
                "tag": "h2-tls-out", "protocol": "http",
                "server": {"address": "127.0.0.1", "port": 8443},
                "settings": {"httpVersion": "h2"},
                "security": {"type": "tls", "settings": {"serverName": "h2.example"}}
            },
            {
                "tag": "s4a", "protocol": "socks",
                "server": {"address": "127.0.0.1", "port": 1081},
                "settings": {"version": "4a", "username": "alice"}
            },
            {
                "tag": "s5-uot", "protocol": "socks",
                "server": {"address": "127.0.0.1", "port": 1082},
                "settings": {"version": "5", "tcpRelay": false, "udpRelay": true, "udpEncoding": "sing-UoTv2"},
                "security": {"type": "tls", "settings": {"serverName": "socks.example"}}
            },
            {
                "tag": "grp-tcp-only", "group": "selector",
                "settings": {"members": ["h1-out"]}
            },
            {
                "tag": "grp-udp-only", "group": "selector",
                "settings": {"members": ["s5-uot"]}
            }
        ],
        "route": {"final": "d2"}
    });
    let plan = parse_native_config_json(&doc.to_string()).unwrap();
    let OutboundProtocolPlan::Freedom(f) = plan.outbounds()[0].protocol() else { panic!() };
    assert_eq!(f.proxy_protocol(), 2);
    let h1 = plan.outbounds()[1].http().unwrap();
    assert_eq!(h1.http_version(), HttpProxyVersion::H1);
    assert_eq!(h1.auth().unwrap().username(), "utf8-用户");
    assert_eq!(h1.auth().unwrap().password(), "");
    assert_eq!(h1.headers().len(), 2);
    assert!(!outbound_supports_udp(1, plan.outbounds()));
    assert!(outbound_supports_tcp(1, plan.outbounds()));
    assert!(!outbound_supports_tcp(4, plan.outbounds()));
    assert!(outbound_supports_udp(4, plan.outbounds()));
    assert!(outbound_supports_tcp(5, plan.outbounds()) && !outbound_supports_udp(5, plan.outbounds()));
    assert!(!outbound_supports_tcp(6, plan.outbounds()) && outbound_supports_udp(6, plan.outbounds()));

    // Encrypted SOCKS5 udpRelay without udpEncoding must error; native warns high severity.
    let s5_tls_missing_enc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{"tag": "in", "protocol": "mixed", "listen": {"address": "127.0.0.1", "port": 18201}, "settings": {"udpRelay": false}}],
        "outbound": [{
            "tag": "s5", "protocol": "socks",
            "server": {"address": "127.0.0.1", "port": 1082},
            "security": {"type": "tls", "settings": {"serverName": "socks.example"}}
        }],
        "route": {"final": "s5"}
    });
    assert!(parse_native_config_json(&s5_tls_missing_enc.to_string()).is_err());

    let s5_tls_native_enc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{"tag": "in", "protocol": "mixed", "listen": {"address": "127.0.0.1", "port": 18202}, "settings": {"udpRelay": false}}],
        "outbound": [{
            "tag": "s5", "protocol": "socks",
            "server": {"address": "127.0.0.1", "port": 1082},
            "settings": {"udpEncoding": "native"},
            "security": {"type": "tls", "settings": {"serverName": "socks.example"}}
        }],
        "route": {"final": "s5"}
    });
    let native_warn_plan = parse_native_config_json(&s5_tls_native_enc.to_string()).unwrap();
    assert!(native_warn_plan.warnings().iter().any(|w| w.message.contains("high severity")));

    // Reject reserved HTTP headers and both-empty Basic auth and h2 alpn [].
    for bad_outbound in [
        json!({"tag": "x", "protocol": "http", "server": {"address": "127.0.0.1", "port": 8080}, "settings": {"username": "", "password": ""}}),
        json!({"tag": "x", "protocol": "http", "server": {"address": "127.0.0.1", "port": 8080}, "settings": {"username": "a:b", "password": "pw"}}),
        json!({"tag": "x", "protocol": "http", "server": {"address": "127.0.0.1", "port": 8080}, "settings": {"headers": {"Proxy-Authorization": "Basic eA=="}}}),
        json!({"tag": "x", "protocol": "http", "server": {"address": "127.0.0.1", "port": 8080}, "settings": {"httpVersion": "h2"}, "security": {"type": "tls", "settings": {"serverName": "a.test", "alpn": []}}}),
        json!({"tag": "x", "protocol": "socks", "server": {"address": "127.0.0.1", "port": 1080}, "settings": {"version": "4", "udpRelay": true}}),
        json!({"tag": "x", "protocol": "socks", "server": {"address": "127.0.0.1", "port": 1080}, "settings": {"tcpRelay": false, "udpRelay": false}}),
        json!({"tag": "x", "protocol": "direct", "settings": {"proxyProtocol": 3}}),
    ] {
        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "outbound": [bad_outbound],
            "route": {"final": "x"}
        });
        assert!(parse_native_config_json(&cfg.to_string()).is_err(), "expected error for {cfg}");
    }
}

#[test]
fn direct_sni_router_and_transparent_inbounds() {
    use crate::SniRouterTarget;
    use serde_json::json;

    let cert_pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".to_owned();
    let key_pem = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n".to_owned();

    // 1. Pure external sniRouter without route.final & listenerless direct + TLS http injection.
    let pure_ext = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "sni-front",
            "protocol": "sniRouter",
            "listen": {"address": "127.0.0.1", "port": 18443},
            "settings": {
                "sniffTimeoutMs": 2000,
                "rules": [
                    {"sni": ["*.Example.com."], "dest": "127.0.0.1:9443", "proxyProtocol": 1},
                    {"sni": ["exact.example.com"], "dest": "[::1]:9444"}
                ],
                "default": {"dest": "127.0.0.1:9000", "proxyProtocol": 2}
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}]
    });
    let ext_plan = parse_native_config_json(&pure_ext.to_string()).unwrap();
    let sr = ext_plan.inbounds()[0].sni_router().unwrap();
    assert_eq!(sr.sniff_timeout_ms(), 2000);
    assert!(matches!(sr.match_sni("exact.example.com."), Some(SniRouterTarget::Dest(d)) if matches!(&d.target, crate::SniRouterDestTarget::Tcp(t) if t.port == 9444)));
    assert!(matches!(sr.match_sni("sub.example.com"), Some(SniRouterTarget::Dest(d)) if matches!(&d.target, crate::SniRouterDestTarget::Tcp(t) if t.port == 9443) && d.proxy_protocol == 1));
    // Bare example.com and two-label a.b.example.com must NOT match *.example.com -> fall back to default.
    assert!(matches!(sr.match_sni("example.com"), Some(SniRouterTarget::Dest(d)) if matches!(&d.target, crate::SniRouterDestTarget::Tcp(t) if t.port == 9000)));
    assert!(matches!(sr.match_sni("a.b.example.com"), Some(SniRouterTarget::Dest(d)) if matches!(&d.target, crate::SniRouterDestTarget::Tcp(t) if t.port == 9000)));

    // 2. Listenerless direct + TLS http injected by sniRouter; listener direct with overrideTargets + portMap.
    let multi = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "sni-router",
                "protocol": "sniRouter",
                "listen": {"address": "127.0.0.1", "port": 18444},
                "settings": {
                    "rules": [
                        {"sni": ["tls.example"], "inbound": "https-in"},
                        {"sni": ["raw.example"], "inbound": "direct-inj"}
                    ]
                }
            },
            {
                "tag": "https-in",
                "protocol": "http",
                "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}}
            },
            {
                "tag": "direct-inj",
                "protocol": "direct",
                "settings": {"overrideTargets": ["127.0.0.1:8080", "127.0.0.1:8081"]}
            },
            {
                "tag": "dns-port",
                "protocol": "direct",
                "listen": {"address": "127.0.0.1", "port": 15353, "networks": ["udp"]},
                "settings": {"portMap": {"53": "1.1.1.1:53"}, "udpTimeoutSecs": 15}
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let multi_plan = parse_native_config_json(&multi.to_string()).unwrap();
    assert!(!multi_plan.inbounds()[1].has_listener());
    assert!(!multi_plan.inbounds()[2].has_listener());
    assert_eq!(multi_plan.inbounds()[3].direct().unwrap().udp_timeout_secs(), Some(15));

    // 3. Reject leading zero portMap keys and plaintext target; redirect/tproxy accept on Linux and reject elsewhere.
    for bad in [
        json!({"tag": "d", "protocol": "direct", "listen": {"address": "127.0.0.1", "port": 18000}, "settings": {"portMap": {"053": "1.1.1.1:53"}}}),
        json!({"tag": "d", "protocol": "direct", "listen": {"address": "127.0.0.1", "port": 18000}, "settings": {"overrideTargets": ["127.0.0.1:80"], "overridePort": 80}}),
    ] {
        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [bad],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        assert!(parse_native_config_json(&cfg.to_string()).is_err(), "expected error for {cfg}");
    }
    for (proto, transparent, expected_ok) in [
        (
            "redirect",
            json!({"tag": "r", "protocol": "redirect", "listen": {"address": "127.0.0.1", "port": 18001}}),
            cfg!(any(target_os = "linux", target_os = "android", target_os = "freebsd", target_os = "macos")),
        ),
        (
            "tproxy",
            json!({"tag": "t", "protocol": "tproxy", "listen": {"address": "127.0.0.1", "port": 18002}, "settings": {"udpTimeoutSecs": 30}}),
            cfg!(any(target_os = "linux", target_os = "android")),
        ),
    ] {
        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [transparent],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let res = parse_native_config_json(&cfg.to_string());
        assert_eq!(res.is_ok(), expected_ok, "unexpected outcome for {proto} ({cfg}): {res:?}");
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end certificate providers, multi-cert SNI routing, and reachability matrix"
)]
fn certificate_providers_multi_cert_and_reachability() {
    use crate::{
        AcmeCaPlan, AcmeChallengePlan, AcmeDns01ProviderPlan, AcmeIdentifierPlan, CertKeyType,
        CloudflareAuthPlan, NativeCertificateProviderKind, ServerCertEntryPlan, SniRouterTarget,
        ip_to_acme_arpa,
    };
    use serde_json::json;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    let cert_pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".to_owned();
    let key_pem = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n".to_owned();
    let dir = std::env::temp_dir().join(format!(
        "wn-native-cfg-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // 1. Valid multi-cert + all 4 providers (static, localCa, cloudflareOriginCa, acme tlsAlpn01+http01+dns01)
    let ok = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "state": {"enabled": true, "dir": dir.to_string_lossy(), "profileId": "p1"}
        },
        "certificates": [
            {
                "tag": "shared-static",
                "type": "static",
                "settings": {"cert": cert_pem, "key": key_pem, "ocspStapling": true}
            },
            {
                "tag": "corp-ca",
                "type": "localCa",
                "settings": {
                    "caCert": cert_pem,
                    "caKey": key_pem,
                    "includeCaInChain": true,
                    "validitySecs": 3600,
                    "allowedDomains": ["*.corp.lan", "exact.lan"],
                    "maxCachedCerts": 64
                }
            },
            {
                "tag": "cf-origin",
                "type": "cloudflareOriginCa",
                "settings": {
                    "domains": ["*.origin.example", "origin.example"],
                    "originCaKey": "v1.0-secret-cf-key",
                    "keyType": "rsa2048",
                    "validityDays": 90,
                    "detour": "direct-out",
                    "domainResolver": "sys"
                }
            },
            {
                "tag": "acme-alpn-ip",
                "type": "acme",
                "settings": {
                    "domains": ["app.acme.example", "127.0.0.1"],
                    "defaultServerName": "app.acme.example",
                    "ca": "letsEncryptStaging",
                    "ocspStapling": true,
                    "challenge": {"type": "tlsAlpn01"}
                }
            },
            {
                "tag": "acme-http",
                "type": "acme",
                "settings": {
                    "domains": ["http-a.example"],
                    "ca": "https://127.0.0.1:14000/dir",
                    "challenge": {"type": "http01", "settings": {"listen": {"address": "127.0.0.1", "port": 18080}}}
                }
            },
            {
                "tag": "acme-http-2",
                "type": "acme",
                "settings": {
                    "domains": ["http-b.example"],
                    "ca": "http://127.0.0.1:14001/dir",
                    "challenge": {"type": "http01", "settings": {"listen": [{"address": "127.0.0.1", "port": 18080}]}}
                }
            },
            {
                "tag": "acme-dns",
                "type": "acme",
                "settings": {
                    "domains": ["*.wild.example"],
                    "ca": "zeroSsl",
                    "email": "ops@example.com",
                    "keyType": "ed25519",
                    "challenge": {
                        "type": "dns01",
                        "settings": {
                            "provider": "alidns",
                            "accessKeyId": "ak-id",
                            "accessKeySecret": "super-secret-ali-key",
                            "securityToken": "sts-tok",
                            "ttlSecs": 60,
                            "propagationDelaySecs": 1,
                            "propagationTimeoutSecs": 0,
                            "resolvers": ["127.0.0.1:15353"],
                            "overrideDomain": "delegated.auth.example."
                        }
                    }
                }
            }
        ],
        "dns": {
            "resolvers": [{"tag": "sys", "type": "system"}],
            "final": "sys"
        },
        "inbound": [
            {
                "tag": "sni-front",
                "protocol": "sniRouter",
                "listen": {"address": "127.0.0.1", "port": 18443},
                "settings": {
                    "rules": [{"sni": ["app.acme.example"], "inbound": "https-in"}],
                    "default": {"dest": "127.0.0.1:9443"}
                }
            },
            {
                "tag": "https-in",
                "protocol": "http",
                "security": {
                    "type": "tls",
                    "settings": {
                        "rejectUnknownSni": true,
                        "certificates": [
                            {"provider": "shared-static"},
                            {"cert": cert_pem, "key": key_pem, "ocspStapling": true},
                            {"provider": "corp-ca"},
                            {"provider": "cf-origin"},
                            {"provider": "acme-alpn-ip"},
                            {"provider": "acme-http"},
                            {"provider": "acme-http-2"},
                            {"provider": "acme-dns"}
                        ]
                    }
                }
            }
        ],
        "outbound": [{"tag": "direct-out", "protocol": "direct"}],
        "route": {"final": "direct-out"}
    });
    let ok_str = ok.to_string();
    let plan = parse_native_config_json(&ok_str).unwrap();
    assert_eq!(plan.certificate_providers().len(), 7);
    assert!(plan.warnings().iter().all(|w| !w.message.contains("never referenced")));
    let https_tls = plan.inbounds()[1].stream().unwrap().security();
    let crate::StreamSecurityPlan::Tls(tls_plan) = https_tls else { panic!() };
    let raw_srv = tls_plan.raw_server().unwrap();
    assert_eq!(raw_srv.entries().len(), 8);
    assert!(matches!(
        &raw_srv.entries()[1],
        ServerCertEntryPlan::Static { ocsp_stapling: true, .. }
    ));
    assert_eq!(raw_srv.inplace_acme_tags().len(), 1);
    assert_eq!(raw_srv.inplace_acme_tags()[0].as_ref(), "acme-alpn-ip");

    // Verify transparent RFC 8738 reverse IP SNI mapping on sniRouter!
    let sr = plan.inbounds()[0].sni_router().unwrap();
    assert!(matches!(
        sr.match_sni(&ip_to_acme_arpa(IpAddr::V4(Ipv4Addr::LOCALHOST))),
        Some(SniRouterTarget::Inbound { tag, .. }) if tag == "https-in"
    ));
    assert_eq!(
        ip_to_acme_arpa(IpAddr::V6(Ipv6Addr::LOCALHOST)),
        "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa"
    );

    // Inspect parsed provider fields + secret redaction in Debug
    let find_prov = |t: &str| plan.certificate_providers().iter().find(|p| p.tag.as_ref() == t).unwrap();
    let NativeCertificateProviderKind::CloudflareOriginCa(cf) = &find_prov("cf-origin").kind else { panic!() };
    assert!(matches!(cf.auth, CloudflareAuthPlan::OriginCaKey(_)));
    assert_eq!(cf.key_type, CertKeyType::Rsa2048);
    assert_eq!(cf.validity_days, 90);
    assert!(!format!("{cf:?}").contains("v1.0-secret-cf-key"));

    let NativeCertificateProviderKind::Acme(alpn_p) = &find_prov("acme-alpn-ip").kind else { panic!() };
    assert_eq!(alpn_p.ca, AcmeCaPlan::LetsEncryptStaging);
    assert_eq!(alpn_p.profile.as_ref(), "shortlived");
    assert!(alpn_p.ocsp_stapling);
    assert_eq!(alpn_p.domains[1], AcmeIdentifierPlan::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));

    let NativeCertificateProviderKind::Acme(dns_p) = &find_prov("acme-dns").kind else { panic!() };
    assert!(!format!("{dns_p:?}").contains("super-secret-ali-key"));
    assert!(!format!("{dns_p:?}").contains("sts-tok"));
    let AcmeChallengePlan::Dns01(d01) = &dns_p.challenge else { panic!() };
    assert!(matches!(d01.provider, AcmeDns01ProviderPlan::AliDns { .. }));
    assert_eq!(d01.propagation_timeout_secs, 0);
    assert_eq!(d01.override_domain.as_deref(), Some("delegated.auth.example"));

    // 2. localCa without allowedDomains emits high-severity warning; TLD wildcard *.com rejected
    let lca_warn = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "certificates": [{"tag": "lca", "type": "localCa", "settings": {"caCert": cert_pem, "caKey": key_pem}}],
        "inbound": [{"tag": "in", "protocol": "http", "listen": {"address": "127.0.0.1", "port": 18445}, "security": {"type": "tls", "settings": {"certificates": [{"provider": "lca"}]}}}],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    let warn_plan = parse_native_config_json(&lca_warn.to_string()).unwrap();
    assert!(warn_plan.warnings().iter().any(|w| w.message.contains("high severity")));

    // 3. Reject an unrouted in-place tlsAlpn01 name and report the offending domain.
    let unrouted_l16 = json!({
        "general": {"schema": {"major": 1, "minor": 0}, "state": {"enabled": true, "dir": dir.to_string_lossy()}},
        "certificates": [{"tag": "a", "type": "acme", "settings": {"domains": ["one.example", "missing.example"]}}],
        "inbound": [
            {"tag": "sr", "protocol": "sniRouter", "listen": {"address": "127.0.0.1", "port": 18446}, "settings": {"rules": [{"sni": ["one.example"], "inbound": "h"}]}},
            {"tag": "h", "protocol": "http", "security": {"type": "tls", "settings": {"certificates": [{"provider": "a"}]}}}
        ],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    let err_l16 = parse_native_config_json(&unrouted_l16.to_string()).unwrap_err();
    assert!(err_l16.to_string().contains("missing.example"), "got {err_l16}");

    // 4. Rejections: clientCert non-static, secret non-leakage on bad eab/url, TLD wildcard, port collision, overlapping http01 domains, wildcard+alpn, ip+dns01, cf invalid validityDays, cold-start deadlock
    for (label, cfg_val, secret_needle) in [
        (
            "non-static clientCert",
            json!({
                "general": {"schema": {"major": 1, "minor": 0}, "state": {"enabled": true, "dir": dir.to_string_lossy()}},
                "certificates": [{"tag": "ca", "type": "localCa", "settings": {"caCert": cert_pem, "caKey": key_pem, "allowedDomains": ["a.example"]}}],
                "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 18447}, "settings": {"udpRelay": false}}],
                "outbound": [{"tag": "h", "protocol": "http", "server": {"address": "127.0.0.1", "port": 8443}, "security": {"type": "tls", "settings": {"clientCert": {"provider": "ca"}}}}],
                "route": {"final": "h"}
            }),
            "",
        ),
        (
            "TLD wildcard",
            json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "certificates": [{"tag": "ca", "type": "localCa", "settings": {"caCert": cert_pem, "caKey": key_pem, "allowedDomains": ["*.com"]}}],
                "outbound": [{"tag": "d", "protocol": "direct"}]
            }),
            "",
        ),
        (
            "invalid EAB macKey without leaking secret",
            json!({
                "general": {"schema": {"major": 1, "minor": 0}, "state": {"enabled": true, "dir": dir.to_string_lossy()}},
                "certificates": [{"tag": "g", "type": "acme", "settings": {"domains": ["g.example"], "ca": "google", "externalAccount": {"keyId": "k1", "macKey": "not!valid!secret-leak"}}}],
                "outbound": [{"tag": "d", "protocol": "direct"}]
            }),
            "not!valid!secret-leak",
        ),
        (
            "overlapping http01 listen port with same domain",
            json!({
                "general": {"schema": {"major": 1, "minor": 0}, "state": {"enabled": true, "dir": dir.to_string_lossy()}},
                "certificates": [
                    {"tag": "a1", "type": "acme", "settings": {"domains": ["dup.example"], "challenge": {"type": "http01", "settings": {"listen": {"address": "127.0.0.1", "port": 18088}}}}},
                    {"tag": "a2", "type": "acme", "settings": {"domains": ["dup.example"], "challenge": {"type": "http01", "settings": {"listen": {"address": "127.0.0.1", "port": 18088}}}}}
                ],
                "inbound": [{"tag": "h", "protocol": "http", "listen": {"address": "127.0.0.1", "port": 18448}, "security": {"type": "tls", "settings": {"certificates": [{"provider": "a1"}, {"provider": "a2"}]}}}],
                "outbound": [{"tag": "d", "protocol": "direct"}],
                "route": {"final": "d"}
            }),
            "",
        ),
        (
            "cf bad validityDays",
            json!({
                "general": {"schema": {"major": 1, "minor": 0}, "state": {"enabled": true, "dir": dir.to_string_lossy()}},
                "certificates": [{"tag": "cf", "type": "cloudflareOriginCa", "settings": {"domains": ["a.example"], "apiToken": "secret-tok-abc", "validityDays": 15}}],
                "outbound": [{"tag": "d", "protocol": "direct"}]
            }),
            "secret-tok-abc",
        ),
        (
            "uncached detour self-deadlock",
            json!({
                "general": {"schema": {"major": 1, "minor": 0}, "state": {"enabled": true, "dir": dir.to_string_lossy()}},
                "certificates": [{"tag": "self-acme", "type": "acme", "settings": {"domains": ["a.example"], "detour": "loop-out"}}],
                "inbound": [{"tag": "h", "protocol": "http", "listen": {"address": "127.0.0.1", "port": 18449}, "security": {"type": "tls", "settings": {"certificates": [{"provider": "self-acme"}]}}}],
                "outbound": [{"tag": "loop-out", "protocol": "socks", "server": {"address": "127.0.0.1", "port": 18449}, "security": {"type": "tls", "settings": {"serverName": "a.example"}}}],
                "route": {"final": "loop-out"}
            }),
            "",
        ),
    ] {
        let err = parse_native_config_json(&cfg_val.to_string())
            .expect_err(&format!("{label} must fail"));
        if !secret_needle.is_empty() {
            assert!(!err.to_string().contains(secret_needle), "secret leaked in {err}");
        }
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end VLESS reverse bridge and portal schema validation matrix"
)]
fn vless_reverse_bridge_portal_schema_and_defaults() {
    let rev_uuid = "9a3420a3-f126-4a7e-a8b0-c1c05f2d1111";
    let fwd_uuid = "1b7e5c31-9811-40d4-94a3-702c27622222";

    // Valid Bridge defaults & minWorkers > 32 auto-raising maxWorkers/maxDrainingWorkers
    let bridge_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "bridge-in",
            "name": "Internal Bridge",
            "protocol": "vlessReverse",
            "settings": {"outbound": "vless-out", "minWorkers": 40}
        }],
        "outbound": [
            {
                "tag": "vless-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 10443},
                "settings": {"uuid": rev_uuid}
            },
            {
                "tag": "direct-out",
                "protocol": "direct",
                "settings": {"egressFilter": {"rules": [{"action": "deny", "privateIp": true}]}}
            }
        ],
        "route": {"final": "direct-out"}
    });
    let plan = parse_native_config_json(&bridge_cfg.to_string()).unwrap();
    let rev_in = plan.inbounds()[0].vless_reverse().unwrap();
    assert_eq!(plan.inbounds()[0].name(), Some("Internal Bridge"));
    assert_eq!(rev_in.min_workers(), 40);
    assert_eq!(rev_in.max_workers(), 40);
    assert_eq!(rev_in.max_draining_workers(), 40);
    assert_eq!(rev_in.drain_timeout_secs(), 0);
    assert_eq!(rev_in.scale_up_streams(), 16);
    assert_eq!(rev_in.reconnect_interval_secs(), 3);

    // Explicit maxWorkers: 0 yields default maxDrainingWorkers: 0
    let bridge_unlimited = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "bridge-in",
            "protocol": "vlessReverse",
            "settings": {"outbound": "vless-out", "maxWorkers": 0}
        }],
        "outbound": [
            {"tag": "vless-out", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 10443}, "settings": {"uuid": rev_uuid}},
            {"tag": "direct-out", "protocol": "direct", "settings": {"egressFilter": {"rules": [{"action": "deny", "privateIp": true}]}}}
        ],
        "route": {"final": "direct-out"}
    });
    let plan_u = parse_native_config_json(&bridge_unlimited.to_string()).unwrap();
    assert_eq!(plan_u.inbounds()[0].vless_reverse().unwrap().max_workers(), 0);
    assert_eq!(plan_u.inbounds()[0].vless_reverse().unwrap().max_draining_workers(), 0);

    // Valid Portal + 14-byte routeIdFromUuid deduplication check
    let mut portal_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {"tag": "socks-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 10880}, "settings": {"udpRelay": false}},
            {
                "tag": "vless-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 10443},
                "settings": {
                    "routeIdFromUuid": true,
                    "users": [{"uuid": rev_uuid, "name": "bridge-u"}, {"uuid": fwd_uuid, "name": "fwd-u"}]
                }
            }
        ],
        "outbound": [
            {"tag": "rev-out", "name": "Shared Portal", "protocol": "vlessReverse", "settings": {"inbound": "vless-in", "users": [rev_uuid]}},
            {"tag": "direct-out", "protocol": "direct"}
        ],
        "route": {"final": "rev-out"}
    });
    let portal_plan = parse_native_config_json(&portal_cfg.to_string()).unwrap();
    let rev_out = portal_plan.outbounds()[0].vless_reverse().unwrap();
    assert_eq!(portal_plan.outbounds()[0].name(), Some("Shared Portal"));
    assert_eq!(rev_out.user_keys().len(), 1);
    assert_eq!(portal_plan.inbounds()[1].vless().unwrap().reverse_user_keys(), rev_out.user_keys());
    assert_eq!(rev_out.max_workers(), 32);
    assert_eq!(rev_out.max_draining_workers(), 32);

    // Second Portal outbound binding same user with different bytes[6..8] under routeIdFromUuid=true must fail!
    portal_cfg["route"] = json!({"final": "rev-1"});
    portal_cfg["outbound"] = json!([
        {"tag": "rev-1", "protocol": "vlessReverse", "settings": {"inbound": "vless-in", "users": [rev_uuid]}},
        {"tag": "rev-2", "protocol": "vlessReverse", "settings": {"inbound": "vless-in", "users": ["9a3420a3-f126-4a7e-a8b0-c1c05f2d1111".replacen("4a7e", "9999", 1)]}}
    ]);
    let err = parse_native_config_json(&portal_cfg.to_string()).unwrap_err();
    assert!(err.to_string().contains("already bound"), "{err}");

    // Negative schema checks
    for bad in [
        json!({
            "inbound": [{"tag": "b", "protocol": "vlessReverse", "listen": {"address": "127.0.0.1", "port": 1}, "settings": {"outbound": "v"}}],
            "outbound": [{"tag": "v", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 10443}, "settings": {"uuid": rev_uuid}}],
            "route": {"rules": [], "final": "blackhole"}
        }),
        json!({
            "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 10880}, "settings": {"udpRelay": false}}],
            "outbound": [{"tag": "r", "protocol": "vlessReverse", "settings": {"inbound": "s", "users": [rev_uuid], "tcpRelay": false, "udpRelay": false}}],
            "route": {"final": "r"}
        }),
        json!({
            "inbound": [{"tag": "v", "protocol": "vless", "listen": {"address": "127.0.0.1", "port": 10443}, "settings": {"users": [{"uuid": rev_uuid}]}}],
            "outbound": [{"tag": "r", "protocol": "vlessReverse", "dial": {}, "settings": {"inbound": "v", "users": [rev_uuid]}}],
            "route": {"final": "r"}
        }),
        json!({
            "inbound": [{"tag": "b", "protocol": "vlessReverse", "settings": {"outbound": "v", "minWorkers": 4, "maxWorkers": 2}}],
            "outbound": [{"tag": "v", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 10443}, "settings": {"uuid": rev_uuid}}, {"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        }),
    ] {
        assert!(parse_native_config_json(&bad.to_string()).is_err(), "{bad}");
    }
}

#[test]
fn min_workers_3stage_solver_errors_warnings_and_h3_dedup() {
    let rev_uuid = "9a3420a3-f126-4a7e-a8b0-c1c05f2d1111";

    // Case 1: sum(minWorkers) > maxStreams errors; == maxStreams warns
    let global_limit_cfg = |max_streams: u32| {
        json!({
            "general": {"schema": {"major": 1, "minor": 0}, "limits": {"maxStreams": max_streams}},
            "inbound": [
                {"tag": "b1", "protocol": "vlessReverse", "settings": {"outbound": "v1", "minWorkers": 2}},
                {"tag": "b2", "protocol": "vlessReverse", "settings": {"outbound": "v2", "minWorkers": 3}}
            ],
            "outbound": [
                {"tag": "v1", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 10443}, "settings": {"uuid": rev_uuid}},
                {"tag": "v2", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 10444}, "settings": {"uuid": rev_uuid}},
                {"tag": "d", "protocol": "direct", "settings": {"egressFilter": {"rules": [{"action": "deny", "privateIp": true}]}}}
            ],
            "route": {"final": "d"}
        })
    };
    let err1 = parse_native_config_json(&global_limit_cfg(4).to_string()).unwrap_err();
    assert_eq!(err1.path(), "$.general.limits.maxStreams");
    let warn1 = parse_native_config_json(&global_limit_cfg(5).to_string()).unwrap();
    assert!(warn1.warnings().iter().any(|w| w.path == "$.general.limits.maxStreams"));

    // Case 2: Local H2 XHTTP stream-up maxConnections conflict (even with global limits = 0) & range clamp
    let local_xmux_cfg = |max_conns: serde_json::Value| {
        json!({
            "general": {"schema": {"major": 1, "minor": 0}, "limits": {"maxStreams": 0, "maxOutboundConnections": 0}},
            "inbound": [
                {"tag": "b", "protocol": "vlessReverse", "settings": {"outbound": "v", "minWorkers": 2}}
            ],
            "outbound": [
                {
                    "tag": "v", "protocol": "vless",
                    "server": {"address": "127.0.0.1", "port": 10443},
                    "settings": {"uuid": rev_uuid},
                    "security": {"type": "tls", "settings": {"serverName": "reverse.test"}},
                    "transport": {"type": "xhttp", "settings": {
                        "mode": "stream-up", "httpVersion": "h2",
                        "xmux": {"maxConnections": max_conns, "maxStreamsPerConnection": 2}
                    }}
                },
                {"tag": "d", "protocol": "direct", "settings": {"egressFilter": {"rules": [{"action": "deny", "privateIp": true}]}}}
            ],
            "route": {"final": "d"}
        })
    };
    let err2 = parse_native_config_json(&local_xmux_cfg(json!(1)).to_string()).unwrap_err();
    assert_eq!(err2.path(), "$.outbound[0].transport.settings.xmux.maxConnections");
    let clamped = parse_native_config_json(&local_xmux_cfg(json!({"min": 1, "max": 4})).to_string()).unwrap();
    assert!(clamped.warnings().iter().any(|w| w.path == "$.outbound[0].transport.settings.xmux.maxConnections"));
    let xmux = clamped.outbounds()[0].stream().unwrap().xhttp().unwrap().native().unwrap().xmux_for(crate::XhttpHttpVersion::H2).unwrap();
    let crate::NativeXmuxCapacity::Multiplexed { max_connections, .. } = xmux.capacity else { panic!() };
    assert_eq!(max_connections.bounds(), (2, 4));

    // Case 3: Two direct H3 Bridges sharing identical dial profile dedup to k = 1 UDP socket!
    let h3_dual_bridges = json!({
        "general": {"schema": {"major": 1, "minor": 0}, "limits": {"maxOutboundConnections": 1}},
        "inbound": [
            {"tag": "b1", "protocol": "vlessReverse", "settings": {"outbound": "v1", "minWorkers": 2}},
            {"tag": "b2", "protocol": "vlessReverse", "settings": {"outbound": "v2", "minWorkers": 2}}
        ],
        "outbound": [
            {
                "tag": "v1", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 10443},
                "settings": {"uuid": rev_uuid},
                "security": {"type": "tls", "settings": {"serverName": "reverse.test"}},
                "transport": {"type": "xhttp", "settings": {"mode": "stream-up", "httpVersion": "h3", "xmux": {"maxConnections": 2, "maxStreamsPerConnection": 2}}}
            },
            {
                "tag": "v2", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 10444},
                "settings": {"uuid": rev_uuid},
                "security": {"type": "tls", "settings": {"serverName": "reverse.test"}},
                "transport": {"type": "xhttp", "settings": {"mode": "stream-up", "httpVersion": "h3", "xmux": {"maxConnections": 2, "maxStreamsPerConnection": 2}}}
            },
            {"tag": "d", "protocol": "direct", "settings": {"egressFilter": {"rules": [{"action": "deny", "privateIp": true}]}}}
        ],
        "route": {"final": "d"}
    });
    let h3_plan = parse_native_config_json(&h3_dual_bridges.to_string()).unwrap();
    assert!(h3_plan.warnings().iter().any(|w| w.path == "$.general.limits.maxOutboundConnections"));

    // Contrast: H2 requires physical TCP sockets per connection (2 * 2 = 4 > maxOutboundConnections=1 -> error)
    let h2_err_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}, "limits": {"maxOutboundConnections": 1}},
        "inbound": [{"tag": "b1", "protocol": "vlessReverse", "settings": {"outbound": "v1", "minWorkers": 2}}],
        "outbound": [
            {
                "tag": "v1", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 10443},
                "settings": {"uuid": rev_uuid},
                "security": {"type": "tls", "settings": {"serverName": "reverse.test"}},
                "transport": {"type": "xhttp", "settings": {"mode": "stream-up", "httpVersion": "h2", "xmux": {"maxConnections": 2, "maxStreamsPerConnection": 2}}}
            },
            {"tag": "d", "protocol": "direct", "settings": {"egressFilter": {"rules": [{"action": "deny", "privateIp": true}]}}}
        ],
        "route": {"final": "d"}
    });
    let err3 = parse_native_config_json(&h2_err_cfg.to_string()).unwrap_err();
    assert_eq!(err3.path(), "$.general.limits.maxOutboundConnections");
}

#[test]
fn reverse_isolation_warnings_and_detour() {
    let rev_uuid = "9a3420a3-f126-4a7e-a8b0-c1c05f2d1111";

    // Bound vless outbound cannot appear in route.final, route.rules, group, or multiplex.enabled: true
    for route_part in [
        json!({"final": "vless-out"}),
        json!({"final": "d", "rules": [{"when": {"dstPort": [80]}, "action": {"type": "outbound", "outbound": "vless-out"}}]}),
    ] {
        let cfg = json!({
            "inbound": [{"tag": "b", "protocol": "vlessReverse", "settings": {"outbound": "vless-out"}}],
            "outbound": [
                {"tag": "vless-out", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 10443}, "settings": {"uuid": rev_uuid}},
                {"tag": "d", "protocol": "direct"}
            ],
            "route": route_part
        });
        assert!(parse_native_config_json(&cfg.to_string()).is_err());
    }

    let group_leak = json!({
        "inbound": [{"tag": "b", "protocol": "vlessReverse", "settings": {"outbound": "vless-out"}}],
        "outbound": [
            {"tag": "vless-out", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 10443}, "settings": {"uuid": rev_uuid}},
            {"tag": "g", "group": "selector", "settings": {"members": ["vless-out"]}},
            {"tag": "d", "protocol": "direct"}
        ],
        "route": {"final": "d"}
    });
    assert!(parse_native_config_json(&group_leak.to_string()).is_err());

    let mpx_on = json!({
        "inbound": [{"tag": "b", "protocol": "vlessReverse", "settings": {"outbound": "vless-out"}}],
        "outbound": [
            {"tag": "vless-out", "protocol": "vless", "multiplex": {"enabled": true}, "server": {"address": "127.0.0.1", "port": 10443}, "settings": {"uuid": rev_uuid}},
            {"tag": "d", "protocol": "direct"}
        ],
        "route": {"final": "d"}
    });
    assert!(parse_native_config_json(&mpx_on.to_string()).is_err());

    // Forward-only fields warn & ignore on reverse-bound vless outbound; unfiltered direct warns on Bridge without detour; detour to listenerless direct works
    let warn_cfg = json!({
        "inbound": [
            {"tag": "b", "protocol": "vlessReverse", "settings": {"outbound": "vless-out"}}
        ],
        "outbound": [
            {
                "tag": "vless-out", "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 10443},
                "settings": {"uuid": rev_uuid, "routeId": 9, "tcpRelay": false, "udpRelay": false, "udpEncoding": "native", "xudpMux": {"enabled": true}}
            },
            {"tag": "d", "protocol": "direct"}
        ],
        "route": {"final": "d"}
    });
    let wplan = parse_native_config_json(&warn_cfg.to_string()).unwrap();
    let msgs: Vec<&str> = wplan.warnings().iter().map(|w| w.message.as_ref()).collect();
    assert!(msgs.iter().any(|m| m.contains("routeId")), "{msgs:?}");
    assert!(msgs.iter().any(|m| m.contains("tcpRelay")), "{msgs:?}");
    assert!(msgs.iter().any(|m| m.contains("udpRelay")), "{msgs:?}");
    assert!(msgs.iter().any(|m| m.contains("udpEncoding")), "{msgs:?}");
    assert!(msgs.iter().any(|m| m.contains("xudpMux")), "{msgs:?}");
    assert!(msgs.iter().any(|m| m.contains("egressFilter")), "{msgs:?}");
    let crate::OutboundProtocolPlan::Vless(vo) = wplan.outbounds()[0].protocol() else { panic!() };
    assert!(vo.udp_relay());
    assert_eq!(vo.user().id()[6..8], [0x4a, 0x7e]);

    // Bridge with detour -> listenerless direct inbound
    let detour_cfg = json!({
        "inbound": [
            {"tag": "b", "protocol": "vlessReverse", "detour": "dir-in", "settings": {"outbound": "vless-out"}},
            {"tag": "dir-in", "protocol": "direct", "settings": {"overrideAddress": "127.0.0.1", "overridePort": 8080}}
        ],
        "outbound": [
            {"tag": "vless-out", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 10443}, "settings": {"uuid": rev_uuid}},
            {"tag": "d", "protocol": "direct"}
        ],
        "route": {"final": "d"}
    });
    let dplan = parse_native_config_json(&detour_cfg.to_string()).unwrap();
    assert_eq!(dplan.inbounds()[0].vless_reverse().unwrap().detour_inbound_index(), Some(1));
}

#[test]
fn final_native_json_v10_schema_and_name_audit() {
    let rev_uuid = "9a3420a3-f126-4a7e-a8b0-c1c05f2d1111";
    let cfg = json!({
        "$schema": "https://example.com/weneed-native-v1.0.schema.json",
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {"tag": "socks-1", "name": "Dup Display Name", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 10880}, "settings": {"udpRelay": false}},
            {"tag": "vless-1", "name": "Dup Display Name", "protocol": "vless", "listen": {"address": "127.0.0.1", "port": 10443}, "settings": {"users": [{"uuid": rev_uuid}]}}
        ],
        "outbound": [
            {"tag": "rev-portal", "name": "Portal Label", "protocol": "vlessReverse", "settings": {"inbound": "vless-1", "users": [rev_uuid]}},
            {"tag": "grp", "name": "Portal Label", "group": "fallback", "settings": {"members": ["rev-portal", "direct-1"]}},
            {"tag": "direct-1", "name": "Direct Label", "protocol": "direct"}
        ],
        "route": {"final": "grp"}
    });
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    assert_eq!(plan.inbounds()[0].name(), Some("Dup Display Name"));
    assert_eq!(plan.inbounds()[1].name(), Some("Dup Display Name"));
    assert_eq!(plan.outbounds()[0].name(), Some("Portal Label"));
    assert_eq!(plan.outbounds()[1].name(), Some("Portal Label"));
    assert_eq!(plan.outbounds()[2].name(), Some("Direct Label"));
    let grp = plan.outbounds()[1].group().unwrap();
    assert!(grp.supports_tcp() && grp.supports_udp());

    // Empty name must error
    let mut bad_name = cfg;
    bad_name["outbound"][1]["name"] = json!("");
    let err = parse_native_config_json(&bad_name.to_string()).unwrap_err();
    assert_eq!(err.path(), "$.outbound[1].name");
}

#[test]
fn fakeip_dhcp_mdns_and_resolved_validation() {
    use std::net::IpAddr;
    use crate::{NativeDnsQueryOptions, NativeDnsSelection};
    use weneed_routing_core::{DomainName, MatchTarget, Network, ResolveQuery};

    // 1. fakeIp 4-state CIDR defaults & rules filtering
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "dns-in",
            "protocol": "dns",
            "listen": {"address": "127.0.0.1", "port": 15353}
        }],
        "dns": {
            "resolvers": [
                {"tag": "fake-default", "type": "fakeIp"},
                {"tag": "fake-v6-only", "type": "fakeIp", "settings": {"ipv6Range": "fc00::/120"}},
                {"tag": "dhcp-main", "type": "dhcp", "settings": {"interface": "Ethernet"}},
                {"tag": "mdns-lan", "type": "mdns", "settings": {"interfaces": ["Ethernet", "Wi-Fi"]}},
                {"tag": "real", "type": "udp", "server": {"address": "127.0.0.1", "port": 15354}}
            ],
            "rules": [
                {"when": {"domainSuffix": ["local"]}, "action": {"type": "route", "resolver": "mdns-lan"}},
                {"when": {"domainSuffix": ["fake"]}, "action": {"type": "route", "resolver": "fake-default"}}
            ],
            "final": "real"
        },
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    let dns = plan.dns().unwrap().native().unwrap();
    assert_eq!(dns.local_dns_ingress_endpoints(), &["127.0.0.1:15353".parse().unwrap()]);
    let fake_pools: Vec<_> = dns.fake_ip_resolvers().collect();
    assert_eq!(fake_pools.len(), 2);
    assert_eq!(fake_pools[0].1.ipv4_range.unwrap().network(), "198.18.0.0".parse::<IpAddr>().unwrap());
    assert!(fake_pools[0].1.ipv6_range.is_none());
    assert!(fake_pools[1].1.ipv4_range.is_none());
    assert_eq!(fake_pools[1].1.ipv6_range.unwrap().network(), "fc00::".parse::<IpAddr>().unwrap());
    assert!(plan.warnings().iter().any(|w| w.path.contains("fake-v6-only") || w.message.contains("fewer than 256")));

    // External IN A query matches fakeIp; internal or non-IN or non-A/AAAA skips to final ("real")
    let dom = DomainName::new("app.fake").unwrap();
    let mt = MatchTarget::query_on(&dom, Network::Udp, Some(53));
    let sel_ext_a = dns.select_query(&mt, NativeDnsQueryOptions::default(), true, 1, Some(1));
    assert!(matches!(sel_ext_a, NativeDnsSelection::Resolver(p) if p.index() == Some(0)));
    let sel_int = dns.select_query(&mt, NativeDnsQueryOptions::default(), false, 1, Some(1));
    assert!(matches!(sel_int, NativeDnsSelection::Resolver(p) if p.index() == Some(4)));
    let sel_https = dns.select_query(&mt, NativeDnsQueryOptions::default(), true, 1, Some(65));
    assert!(matches!(sel_https, NativeDnsSelection::Resolver(p) if p.index() == Some(4)));
    let sel_ch = dns.select_query(&mt, NativeDnsQueryOptions::default(), true, 3, Some(1));
    assert!(matches!(sel_ch, NativeDnsSelection::Resolver(p) if p.index() == Some(4)));

    // 2. fakeIp overlap, small prefix, empty string, final/group/outbound ref rejections
    let mut bad = cfg.clone();
    bad["dns"]["resolvers"][1]["settings"] = json!({"ipv4Range": "198.19.0.0/24"});
    assert!(parse_native_config_json(&bad.to_string()).is_err());

    let mut bad_empty = cfg.clone();
    bad_empty["dns"]["resolvers"][0]["settings"] = json!({"ipv4Range": ""});
    assert!(parse_native_config_json(&bad_empty.to_string()).is_err());

    let mut bad_final = cfg.clone();
    bad_final["dns"]["final"] = json!("fake-default");
    assert!(parse_native_config_json(&bad_final.to_string()).is_err());

    let mut bad_outbound = cfg.clone();
    bad_outbound["outbound"][0]["dial"] = json!({"domainResolver": "fake-default"});
    assert!(parse_native_config_json(&bad_outbound.to_string()).is_err());

    // 3. fakeIp vs tun overlap
    let mut bad_tun = cfg.clone();
    bad_tun["inbound"].as_array_mut().unwrap().push(json!({
        "tag": "tun-in",
        "protocol": "tun",
        "settings": {"address": ["198.18.10.1/24"], "stack": "weneed"}
    }));
    assert!(parse_native_config_json(&bad_tun.to_string()).is_err());

    // 4. dhcp interface vs dial.bindInterface mutual exclusion + mdns clientSubnet ban + resolved on Windows
    let mut bad_dhcp = cfg.clone();
    bad_dhcp["dns"]["resolvers"][2]["dial"] = json!({"bindInterface": "Ethernet"});
    assert!(parse_native_config_json(&bad_dhcp.to_string()).is_err());

    let mut bad_mdns = cfg.clone();
    bad_mdns["dns"]["resolvers"][3]["clientSubnet"] = json!("1.2.3.0/24");
    assert!(parse_native_config_json(&bad_mdns.to_string()).is_err());

    let mut bad_resolved = cfg;
    bad_resolved["dns"]["resolvers"][2] = json!({"tag": "systemd-dns", "type": "resolved"});
    let resolved_res = parse_native_config_json(&bad_resolved.to_string());
    #[cfg(not(target_os = "linux"))]
    assert!(resolved_res.is_err());
    let _ = (ResolveQuery::BOTH, resolved_res);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end multiplex and SOCKS bind validation matrix"
)]
fn multiplex_and_socks_bind_validation() {
    use crate::{NativeMultiplexProtocol, OutboundProtocolPlan};
    use serde_json::json;

    let uuid_plain = "a3482e88-686a-4a58-8126-99c9034e4b09";
    let uuid_vision = "b4593f99-797b-4b69-9237-aac9145f5c1a";
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "vless-mux-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 18301},
                "multiplex": {
                    "enabled": true,
                    "requirePadding": true,
                    "brutal": {"enabled": true, "upMbps": 100, "downMbps": 200}
                },
                "settings": {"users": [{"uuid": uuid_plain}]}
            },
            {
                "tag": "socks-bind-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 18302},
                "settings": {
                    "udpRelay": false,
                    "bind": {
                        "enabled": true,
                        "listenAddress": "127.0.0.1",
                        "advertiseAddress": "127.0.0.1",
                        "port": "19000,19002-19004",
                        "allowAnyPeer": true
                    }
                }
            },
            {
                "tag": "mixed-bind-in",
                "protocol": "mixed",
                "listen": {"address": "127.0.0.1", "port": 18303},
                "settings": {
                    "udpRelay": false,
                    "bind": {"enabled": true, "port": 19100}
                }
            }
        ],
        "outbound": [
            {
                "tag": "out-h2mux-default",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 18301},
                "multiplex": {
                    "enabled": true,
                    "protocol": "h2mux",
                    "padding": true,
                    "brutal": {"enabled": true, "upMbps": 50, "downMbps": 100}
                },
                "settings": {"uuid": uuid_plain}
            },
            {
                "tag": "out-smux-spc",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 18301},
                "multiplex": {
                    "enabled": true,
                    "protocol": "smux",
                    "maxStreamsPerConnection": 6
                },
                "settings": {
                    "uuid": uuid_plain,
                    "xudpMux": {"enabled": true}
                }
            },
            {
                "tag": "out-yamux-onlytcp",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 18301},
                "security": {"type": "tls", "settings": {"serverName": "example.com", "minVersion": "1.3", "sessionTickets": false}},
                "transport": {"type": "grpc"},
                "multiplex": {
                    "enabled": true,
                    "protocol": "yamux",
                    "onlyTcp": true
                },
                "settings": {
                    "uuid": uuid_plain,
                    "xudpMux": {"enabled": true}
                }
            },
            {
                "tag": "out-muxcool",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 18301},
                "multiplex": {
                    "enabled": true,
                    "protocol": "muxCool"
                },
                "settings": {"uuid": uuid_plain}
            },
            {
                "tag": "out-smux-native-udp-warn",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 18301},
                "multiplex": {
                    "enabled": true,
                    "protocol": "smux"
                },
                "settings": {
                    "uuid": uuid_plain,
                    "udpEncoding": "native"
                }
            }
        ],
        "route": {"final": "out-h2mux-default"}
    });
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();

    // Check inbound multiplex + SOCKS/Mixed bind
    let crate::InboundProtocolPlan::Vless(vless_in) = plan.inbounds()[0].protocol() else {
        panic!("expected vless");
    };
    let in_mux = vless_in.multiplex().unwrap();
    assert!(in_mux.enabled);
    assert!(in_mux.require_padding);
    assert_eq!(in_mux.brutal.is_some(), cfg!(target_os = "linux"));
    let linux_plan = crate::parse_native_config_json_for_platform(
        &cfg.to_string(),
        None,
        crate::TunHostPlatform::Linux,
    )
    .unwrap();
    let crate::InboundProtocolPlan::Vless(linux_vless_in) = linux_plan.inbounds()[0].protocol()
    else {
        panic!("expected vless");
    };
    assert!(linux_vless_in.multiplex().unwrap().brutal.is_some());

    let socks_in = plan.inbounds()[1].socks().unwrap();
    assert!(socks_in.bind().enabled);
    assert_eq!(socks_in.bind().port_ranges.as_ref(), &[(19000, 19000), (19002, 19004)]);
    assert!(socks_in.bind().allow_any_peer);

    let mixed_in = plan.inbounds()[2].mixed().unwrap();
    assert!(mixed_in.bind().enabled);
    assert_eq!(mixed_in.bind().port_ranges.as_ref(), &[(19100, 19100)]);

    // Check multiplex pool watermarks & xudpMux deactivation
    let OutboundProtocolPlan::Vless(o0) = plan.outbounds()[0].protocol() else { panic!() };
    let m0 = o0.multiplex().unwrap();
    assert_eq!(m0.protocol, NativeMultiplexProtocol::H2Mux);
    assert_eq!((m0.max_connections, m0.scale_up_streams, m0.max_streams_per_connection), (4, 4, 0));
    assert!(m0.padding);

    let OutboundProtocolPlan::Vless(o1) = plan.outbounds()[1].protocol() else { panic!() };
    let m1 = o1.multiplex().unwrap();
    assert_eq!(m1.protocol, NativeMultiplexProtocol::SMux);
    assert_eq!((m1.max_connections, m1.scale_up_streams, m1.max_streams_per_connection), (4, 6, 6));
    assert!(o1.xudp_mux().is_none(), "xudpMux must become inactive when !onlyTcp multiplex is enabled");

    let OutboundProtocolPlan::Vless(o2) = plan.outbounds()[2].protocol() else { panic!() };
    let m2 = o2.multiplex().unwrap();
    assert_eq!(m2.protocol, NativeMultiplexProtocol::YaMux);
    assert!(m2.only_tcp);
    assert!(o2.xudp_mux().is_some(), "onlyTcp preserves xudpMux");

    let OutboundProtocolPlan::Vless(o3) = plan.outbounds()[3].protocol() else { panic!() };
    let m3 = o3.multiplex().unwrap();
    assert_eq!(m3.protocol, NativeMultiplexProtocol::MuxCool);
    assert_eq!(m3.max_streams_per_connection, 8);

    // Brutal non-Linux, xudpMux/udpEncoding ignored, gRPC+multiplex warnings
    assert!(plan.warnings().iter().any(|w| w.message.contains("xudpMux is ignored")));
    assert!(plan.warnings().iter().any(|w| w.message.contains("udpEncoding is ignored")));
    assert!(plan.warnings().iter().any(|w| w.message.contains("already multiplexes")));
    #[cfg(not(target_os = "linux"))]
    assert!(plan.warnings().iter().any(|w| w.message.contains("Linux-only")));

    // Vision-only inbound + multiplex -> warning (allowed)
    let mut vision_in = cfg.clone();
    vision_in["inbound"][0]["security"] = json!({"type": "reality", "settings": {"dest": "127.0.0.1:443", "serverNames": ["example.com"], "privateKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "shortIds": ["0102030405060708"]}});
    vision_in["inbound"][0]["settings"]["users"][0] = json!({"uuid": uuid_vision, "flow": "vision"});
    let vp = parse_native_config_json(&vision_in.to_string()).unwrap();
    assert!(vp.warnings().iter().any(|w| w.message.contains("vision")));

    // Non-loopback allowAnyPeer without auth+ACL -> high-severity warning
    let public_bind = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "s-pub",
            "protocol": "socks",
            "listen": {"address": "0.0.0.0", "port": 18304},
            "settings": {"udpRelay": false, "bind": {"enabled": true, "allowAnyPeer": true}}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let pub_plan = parse_native_config_json(&public_bind.to_string()).unwrap();
    assert!(pub_plan.warnings().iter().any(|w| w.message.contains("high severity") && w.message.contains("allowAnyPeer")));

    let v4_weak_bind = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "s-v4-pub",
            "protocol": "socks",
            "listen": {"address": "0.0.0.0", "port": 18304, "accessControl": {"allowIps": ["127.0.0.0/8"]}},
            "settings": {
                "versions": ["4a"],
                "udpRelay": false,
                "bind": {"enabled": true, "allowAnyPeer": true}
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let v4_plan = parse_native_config_json(&v4_weak_bind.to_string()).unwrap();
    assert!(v4_plan.warnings().iter().any(|w| w.message.contains("high severity") && w.message.contains("allowAnyPeer")));

    // Rejection matrix
    for bad in [
        // non-vless multiplex on dns / tun / socks
        json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"d","protocol":"dns","listen":{"address":"127.0.0.1","port":18305},"multiplex":{"enabled":true}}],"outbound":[{"tag":"direct","protocol":"direct"}]}),
        json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"t","protocol":"tun","multiplex":{"enabled":true},"settings":{"address":"10.0.0.1/24","stack":"weneed"}}],"outbound":[{"tag":"direct","protocol":"direct"}],"route":{"final":"direct"}}),
        // outbound vision + multiplex
        json!({"general":{"schema":{"major":1,"minor":0}},"outbound":[{"tag":"v","protocol":"vless","server":{"address":"127.0.0.1","port":443},"multiplex":{"enabled":true},"security":{"type":"tls","settings":{"serverName":"a.test"}},"settings":{"uuid":uuid_plain,"flow":"vision"}}],"route":{"final":"v"}}),
        // muxCool forbidden fields & bounds
        json!({"general":{"schema":{"major":1,"minor":0}},"outbound":[{"tag":"v","protocol":"vless","server":{"address":"127.0.0.1","port":443},"multiplex":{"enabled":true,"protocol":"muxCool","padding":true},"settings":{"uuid":uuid_plain}}],"route":{"final":"v"}}),
        json!({"general":{"schema":{"major":1,"minor":0}},"outbound":[{"tag":"v","protocol":"vless","server":{"address":"127.0.0.1","port":443},"multiplex":{"enabled":true,"protocol":"muxCool","maxConnections":2},"settings":{"uuid":uuid_plain}}],"route":{"final":"v"}}),
        json!({"general":{"schema":{"major":1,"minor":0}},"outbound":[{"tag":"v","protocol":"vless","server":{"address":"127.0.0.1","port":443},"multiplex":{"enabled":true,"protocol":"muxCool","maxStreamsPerConnection":1025},"settings":{"uuid":uuid_plain}}],"route":{"final":"v"}}),
        // scaleUpStreams > maxStreamsPerConnection
        json!({"general":{"schema":{"major":1,"minor":0}},"outbound":[{"tag":"v","protocol":"vless","server":{"address":"127.0.0.1","port":443},"multiplex":{"enabled":true,"scaleUpStreams":5,"maxStreamsPerConnection":4},"settings":{"uuid":uuid_plain}}],"route":{"final":"v"}}),
        // zero scaleUpStreams
        json!({"general":{"schema":{"major":1,"minor":0}},"outbound":[{"tag":"v","protocol":"vless","server":{"address":"127.0.0.1","port":443},"multiplex":{"enabled":true,"scaleUpStreams":0},"settings":{"uuid":uuid_plain}}],"route":{"final":"v"}}),
        // SOCKS bind IPv6 without v5
        json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"s","protocol":"socks","listen":{"address":"127.0.0.1","port":18306},"settings":{"versions":["4a"],"bind":{"enabled":true,"listenAddress":"::1"}}}],"outbound":[{"tag":"direct","protocol":"direct"}],"route":{"final":"direct"}}),
        // SOCKS bind unspecified / bad port range
        json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"s","protocol":"socks","listen":{"address":"127.0.0.1","port":18307},"settings":{"udpRelay":false,"bind":{"enabled":true,"listenAddress":"0.0.0.0"}}}],"outbound":[{"tag":"direct","protocol":"direct"}],"route":{"final":"direct"}}),
        json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"s","protocol":"socks","listen":{"address":"127.0.0.1","port":18308},"settings":{"udpRelay":false,"bind":{"enabled":true,"port":"2000-1000"}}}],"outbound":[{"tag":"direct","protocol":"direct"}],"route":{"final":"direct"}}),
    ] {
        assert!(parse_native_config_json(&bad.to_string()).is_err(), "expected error for {bad}");
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end client ECH configuration and DoT outerAlpn validation matrix"
)]
fn client_ech_validation() {
    use base64ct::{Base64, Encoding};
    use crate::{ClientEchOuterAlpn, ClientEchSource, OutboundProtocolPlan, StreamSecurityPlan};

    fn build_test_ech_config_list(public_name: &str) -> Vec<u8> {
        let mut cfg = Vec::new();
        cfg.push(1); // config_id
        cfg.extend_from_slice(&0x0020u16.to_be_bytes()); // DHKEM(X25519)
        cfg.extend_from_slice(&32u16.to_be_bytes());
        cfg.extend_from_slice(&[7u8; 32]); // public_key
        cfg.extend_from_slice(&4u16.to_be_bytes()); // cipher_suites len
        cfg.extend_from_slice(&0x0001u16.to_be_bytes()); // HKDF-SHA256
        cfg.extend_from_slice(&0x0001u16.to_be_bytes()); // AES-128-GCM
        cfg.push(16); // maximum_name_length
        cfg.push(u8::try_from(public_name.len()).unwrap());
        cfg.extend_from_slice(public_name.as_bytes());
        cfg.extend_from_slice(&0u16.to_be_bytes()); // extensions len

        let mut entry = Vec::new();
        entry.extend_from_slice(&0xfe0du16.to_be_bytes()); // v18
        entry.extend_from_slice(&u16::try_from(cfg.len()).unwrap().to_be_bytes());
        entry.extend_from_slice(&cfg);

        let mut list = Vec::new();
        list.extend_from_slice(&u16::try_from(entry.len()).unwrap().to_be_bytes());
        list.extend_from_slice(&entry);
        list
    }

    let b64_a = Base64::encode_string(&build_test_ech_config_list("Outer-A.Example"));
    let pem_rfc9934 = format!("-----BEGIN ECHCONFIG-----\n{b64_a}\n-----END ECHCONFIG-----\n");
    let pem_singbox = format!("-----BEGIN ECH CONFIGS-----\n{b64_a}\n-----END ECH CONFIGS-----\n");

    let ech_dir = std::env::temp_dir().join(format!("weneed-184-ech-{}", std::process::id()));
    std::fs::create_dir_all(&ech_dir).unwrap();
    let cfg_path = ech_dir.join("client.ech");
    std::fs::write(&cfg_path, &pem_rfc9934).unwrap();
    let ech_file_uri = cfg_path.to_string_lossy().into_owned();

    let uuid = "11111111-1111-4111-8111-111111111111";
    let dummy_in = json!([{"tag": "s-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 18400}, "settings": {"udpRelay": false}}]);
    let valid_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_in,
        "dns": {
            "resolvers": [
                {"tag": "bootstrap", "type": "udp", "server": {"address": "127.0.0.1", "port": 53}},
                {"tag": "hosts-res", "type": "hosts", "settings": {"entries": {"a.test": ["127.0.0.1"]}}},
                {"tag": "fake-res", "type": "fakeIp", "settings": {"ipv4Range": "198.18.0.0/16"}},
                {
                    "tag": "dot-ech",
                    "type": "tls",
                    "server": {"address": "127.0.0.1", "port": 853},
                    "tls": {
                        "serverName": "dns.example",
                        "ech": {"enabled": true, "config": b64_a, "outerAlpn": []}
                    }
                },
                {
                    "tag": "doh-ech",
                    "type": "https",
                    "server": {"address": "127.0.0.1", "port": 443},
                    "tls": {
                        "serverName": "doh.example",
                        "ech": {"enabled": true, "queryServerName": "doh.example", "domainResolver": "bootstrap"}
                    }
                },
                {
                    "tag": "doq-ech",
                    "type": "quic",
                    "server": {"address": "127.0.0.1", "port": 853},
                    "tls": {"serverName": "doq.example", "ech": {"enabled": true, "config": pem_singbox}}
                }
            ],
            "final": "doh-ech"
        },
        "ruleSets": [
            {
                "tag": "remote-ech",
                "type": "remote",
                "settings": {
                    "url": "https://rules.example/list.json",
                    "format": "textIp",
                    "tls": {
                        "ech": {"enabled": true, "domainResolver": "bootstrap", "allowNoRecordFallback": true}
                    }
                }
            }
        ],
        "outbound": [
            {
                "tag": "vless-static-pem",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {
                    "type": "tls",
                    "settings": {
                        "serverName": "secret.example",
                        "maxVersion": "1.3",
                        "ech": {"enabled": true, "config": pem_rfc9934, "outerAlpn": ["h3", "http/1.1"]}
                    }
                },
                "settings": {"uuid": uuid}
            },
            {
                "tag": "vless-file-autoreload",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {
                    "type": "tls",
                    "settings": {
                        "serverName": "file.example",
                        "ech": {"enabled": true, "configFile": ech_file_uri}
                    }
                },
                "settings": {"uuid": uuid}
            },
            {
                "tag": "vless-quic-default",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "transport": {"type": "quic"},
                "security": {"type": "tls", "settings": {"serverName": "q.example", "ech": {"enabled": true, "config": b64_a}}},
                "settings": {"uuid": uuid}
            },
            {
                "tag": "xhttp-ech-inherit-ip",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "transport": {
                    "type": "xhttp",
                    "settings": {
                        "path": "/x",
                        "headers": {"X-Auth": "secret"},
                        "download": {
                            "host": "inner.example",
                            "server": {"address": "127.0.0.2", "port": 443}
                        }
                    }
                },
                "security": {
                    "type": "tls",
                    "settings": {
                        "serverName": "inner.example",
                        "ech": {"enabled": true, "config": pem_rfc9934}
                    }
                },
                "settings": {"uuid": uuid}
            },
            {
                "tag": "socks-ech-disabled-warn",
                "protocol": "socks",
                "server": {"address": "127.0.0.1", "port": 1080},
                "security": {
                    "type": "tls",
                    "settings": {"serverName": "s.example", "ech": {"enabled": false, "queryServerName": "unused.example"}}
                },
                "settings": {"udpRelay": false}
            }
        ],
        "route": {
            "rules": [{"when": {"ruleSet": ["remote-ech"]}, "action": {"type": "route", "outbound": "vless-static-pem"}}],
            "final": "vless-static-pem"
        }
    });
    let plan = parse_native_config_json(&valid_cfg.to_string()).unwrap();

    // Verify outerAlpn 3-state matrix + normalized public_names + file autoReload default true
    let OutboundProtocolPlan::Vless(_) = plan.outbounds()[0].protocol() else { panic!() };
    let StreamSecurityPlan::Tls(t0) = plan.outbounds()[0].stream().unwrap().security() else { panic!() };
    let e0 = t0.raw_client().unwrap().ech().unwrap();
    assert_eq!(e0.static_public_names().unwrap()[0].as_ref(), "outer-a.example");
    assert_eq!(
        e0.outer_alpn.outer_override_wire(),
        Some(vec![b"h3".to_vec(), b"http/1.1".to_vec()])
    );

    let StreamSecurityPlan::Tls(t1) = plan.outbounds()[1].stream().unwrap().security() else { panic!() };
    let e1 = t1.raw_client().unwrap().ech().unwrap();
    assert!(matches!(e1.source, ClientEchSource::StaticFile { auto_reload: true, .. }));
    assert_eq!(e1.outer_alpn, ClientEchOuterAlpn::DefaultCarrier);
    // Route B: an omitted outerAlpn never overrides ClientHelloOuter; the outer follows
    // the inner ALPN on every carrier (stream h2/http1.1, QUIC h3, DoQ doq).
    assert_eq!(e1.outer_alpn.outer_override_wire(), None);

    // Verify download inherits flags
    let xhttp_dl = plan.outbounds()[3].stream().unwrap().xhttp_download().unwrap();
    assert!(xhttp_dl.inherits_main_headers);
    assert!(!xhttp_dl.inherits_main_client_cert);

    // Warnings for disabled ECH with extra keys + allowNoRecordFallback
    assert!(plan.warnings().iter().any(|w| w.message.contains("ech.enabled is false")));
    assert!(plan.warnings().iter().any(|w| w.message.contains("allowNoRecordFallback")));

    // DoT with omitted outerAlpn on DNS resolver works
    let crate::NativeDnsResolverKind::Tls { tls: dns_dot, .. } =
        plan.dns().unwrap().native().unwrap().resolver(3)
    else {
        panic!();
    };
    assert_eq!(dns_dot.ech().unwrap().outer_alpn, ClientEchOuterAlpn::Omit);
    assert_eq!(dns_dot.ech().unwrap().outer_alpn.outer_override_wire(), Some(Vec::new()));

    // Dynamic DNS ECH with detour warning on remote rule set without ech.domainResolver
    let detour_warn = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_in,
        "dns": {"resolvers": [{"tag": "udp", "type": "udp", "server": {"address": "127.0.0.1", "port": 53}}], "final": "udp"},
        "ruleSets": [{
            "tag": "rs", "type": "remote",
            "settings": {
                "url": "https://rules.example/a.json",
                "format": "textIp",
                "detour": "direct",
                "tls": {"ech": {"enabled": true}}
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let dw_plan = parse_native_config_json(&detour_warn.to_string()).unwrap();
    assert!(dw_plan.warnings().iter().any(|w| w.message.contains("ech.domainResolver")));

    // Error matrix
    let b64_b = Base64::encode_string(&build_test_ech_config_list("outer-b.example"));
    for mut bad in [
        // maxVersion 1.2 + ECH
        json!({"general":{"schema":{"major":1,"minor":0}},"outbound":[{"tag":"v","protocol":"vless","server":{"address":"127.0.0.1","port":443},"security":{"type":"tls","settings":{"serverName":"a.test","maxVersion":"1.2","ech":{"enabled":true,"config":b64_a}}},"settings":{"uuid":uuid}}],"route":{"final":"v"}}),
        // safari fingerprint + ECH (safari stays fail-closed; chrome/firefox/golang/randomized are allowed)
        json!({"general":{"schema":{"major":1,"minor":0}},"outbound":[{"tag":"v","protocol":"vless","server":{"address":"127.0.0.1","port":443},"security":{"type":"tls","settings":{"serverName":"a.test","fingerprint":"safari","ech":{"enabled":true,"config":b64_a}}},"settings":{"uuid":uuid}}],"route":{"final":"v"}}),
        // QUIC + empty outerAlpn []
        json!({"general":{"schema":{"major":1,"minor":0}},"outbound":[{"tag":"v","protocol":"vless","server":{"address":"127.0.0.1","port":443},"transport":{"type":"quic"},"security":{"type":"tls","settings":{"serverName":"a.test","ech":{"enabled":true,"config":b64_a,"outerAlpn":[]}}},"settings":{"uuid":uuid}}],"route":{"final":"v"}}),
        // static + allowNoRecordFallback: true
        json!({"general":{"schema":{"major":1,"minor":0}},"outbound":[{"tag":"v","protocol":"vless","server":{"address":"127.0.0.1","port":443},"security":{"type":"tls","settings":{"serverName":"a.test","ech":{"enabled":true,"config":b64_a,"allowNoRecordFallback":true}}},"settings":{"uuid":uuid}}],"route":{"final":"v"}}),
        // static + queryServerName
        json!({"general":{"schema":{"major":1,"minor":0}},"outbound":[{"tag":"v","protocol":"vless","server":{"address":"127.0.0.1","port":443},"security":{"type":"tls","settings":{"serverName":"a.test","ech":{"enabled":true,"config":b64_a,"queryServerName":"b.test"}}},"settings":{"uuid":uuid}}],"route":{"final":"v"}}),
        // inline config + autoReload: true
        json!({"general":{"schema":{"major":1,"minor":0}},"outbound":[{"tag":"v","protocol":"vless","server":{"address":"127.0.0.1","port":443},"security":{"type":"tls","settings":{"serverName":"a.test","ech":{"enabled":true,"config":b64_a,"autoReload":true}}},"settings":{"uuid":uuid}}],"route":{"final":"v"}}),
        // dynamic ECH on IP server without serverName or queryServerName
        json!({"general":{"schema":{"major":1,"minor":0}},"outbound":[{"tag":"v","protocol":"vless","server":{"address":"127.0.0.1","port":443},"security":{"type":"tls","settings":{"ech":{"enabled":true}}},"settings":{"uuid":uuid}}],"route":{"final":"v"}}),
        // domainResolver referencing fakeIp or hosts
        json!({"general":{"schema":{"major":1,"minor":0}},"dns":{"resolvers":[{"tag":"f","type":"fakeIp","settings":{"ipv4Range":"198.18.0.0/16"}}],"final":"f"},"outbound":[{"tag":"v","protocol":"vless","server":{"address":"127.0.0.1","port":443},"security":{"type":"tls","settings":{"serverName":"a.test","ech":{"enabled":true,"domainResolver":"f"}}},"settings":{"uuid":uuid}}],"route":{"final":"v"}}),
        json!({"general":{"schema":{"major":1,"minor":0}},"dns":{"resolvers":[{"tag":"h","type":"hosts","settings":{"entries":{"a.test":["127.0.0.1"]}}},{"tag":"u","type":"udp","server":{"address":"127.0.0.1","port":53}}],"final":"u"},"outbound":[{"tag":"v","protocol":"vless","server":{"address":"127.0.0.1","port":443},"security":{"type":"tls","settings":{"serverName":"a.test","ech":{"enabled":true,"domainResolver":"h"}}},"settings":{"uuid":uuid}}],"route":{"final":"v"}}),
        // DNS resolver explicit ech.domainResolver cycle
        json!({"general":{"schema":{"major":1,"minor":0}},"dns":{"resolvers":[{"tag":"d1","type":"tls","server":{"address":"127.0.0.1","port":853},"tls":{"serverName":"a.test","ech":{"enabled":true,"domainResolver":"d2"}}},{"tag":"d2","type":"tls","server":{"address":"127.0.0.1","port":853},"tls":{"serverName":"b.test","ech":{"enabled":true,"domainResolver":"d1"}}}],"final":"d1"},"outbound":[{"tag":"direct","protocol":"direct"}],"route":{"final":"direct"}}),
        // DNS resolver implicit dns.final ECH cycle
        json!({"general":{"schema":{"major":1,"minor":0}},"dns":{"resolvers":[{"tag":"d1","type":"tls","server":{"address":"127.0.0.1","port":853},"tls":{"serverName":"a.test","ech":{"enabled":true}}}],"final":"d1"},"outbound":[{"tag":"direct","protocol":"direct"}],"route":{"final":"direct"}}),
        // XHTTP download differing ECH public_name without explicit download.headers
        json!({
            "general":{"schema":{"major":1,"minor":0}},
            "outbound":[{
                "tag":"x","protocol":"vless","server":{"address":"127.0.0.1","port":443},
                "transport":{"type":"xhttp","settings":{"path":"/x","headers":{"X-A":"1"},"download":{"security":{"type":"tls","settings":{"serverName":"inner.example","ech":{"enabled":true,"config":b64_b}}}}}},
                "security":{"type":"tls","settings":{"serverName":"inner.example","ech":{"enabled":true,"config":b64_a}}},
                "settings":{"uuid":uuid}
            }],
            "route":{"final":"x"}
        }),
    ] {
        if bad.get("inbound").is_none() {
            bad["inbound"] = dummy_in.clone();
        }
        let err = parse_native_config_json(&bad.to_string()).unwrap_err();
        assert_ne!(err.path(), "$.inbound", "unexpected inbound failure for {bad}: {err}");
    }
    let _ = std::fs::remove_dir_all(&ech_dir);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end TUN platform schema and parameter validation matrix"
)]
fn tun_schema_matrix() {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;
    use crate::{
        NativeTunDnsMode, NativeTunDnsPlan, NativeTunFreeBsdEscapeMode, NativeTunStack,
        TunHostPlatform, WfpBlockLeakProtocol, parse_native_config_json_for_platform,
    };

    // 1. Windows managed TUN: conditional defaults (stack=weneed, dns.mode=systemAndHijack, +1 virtual DNS, httpProxy, route fields).
    let win_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "ruleSets": [
            {"tag": "ip-bypass", "type": "inline", "settings": {"rules": [{"ip": ["10.0.0.0/8"]}]}}
        ],
        "inbound": [{
            "tag": "tun-win",
            "protocol": "tun",
            "settings": {
                "interfaceName": "WeneedTunTest",
                "address": ["172.19.0.1/30"],
                "mtu": 1500,
                "udpTimeoutSecs": 60,
                "udpNat": {"mapping": "addressDependent", "filtering": "endpointIndependent", "maxSessions": 128},
                "route": {
                    "autoRoute": true,
                    "strictRoute": true,
                    "includeAddresses": ["0.0.0.0/0"],
                    "excludeAddresses": ["192.168.0.0/16"],
                    "excludeRuleSets": ["ip-bypass"]
                },
                "platform": {
                    "httpProxy": {
                        "enabled": true,
                        "address": "127.0.0.1",
                        "port": 18080,
                        "bypassDomains": ["localhost", "127.0.0.1"]
                    },
                    "windows": {
                        "wfpBlockLeak": ["winDnsClient", "udp/53", "[2001:db8::/32]:tcp/53", "198.51.100.0/24:853", "allExceptLan"]
                    }
                }
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json_for_platform(
        &win_cfg.to_string(),
        None,
        TunHostPlatform::Windows,
    )
    .unwrap();
    let tun = plan.tun().unwrap();
    assert_eq!(plan.tuns().len(), 1);
    assert_eq!(tun.stack(), NativeTunStack::Weneed);
    assert!(tun.route().auto_route());
    assert!(tun.route().auto_detect_interface());
    assert!(tun.route().strict_route());
    assert_eq!(tun.dns_mode(), NativeTunDnsMode::SystemAndHijack);
    assert_eq!(tun.dns(), &NativeTunDnsPlan::HijackAll);
    assert_eq!(
        tun.virtual_dns_ips(),
        &[IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2))]
    );
    assert_eq!(tun.published_dns_ips(), tun.virtual_dns_ips());
    assert!(tun.platform_http_proxy_enabled());
    assert_eq!(
        tun.platform_http_proxy().unwrap().endpoint().to_string(),
        "127.0.0.1:18080"
    );
    assert_eq!(tun.wfp_block_leak().len(), 5);
    assert_eq!(tun.wfp_block_leak()[0].protocol, WfpBlockLeakProtocol::WinDnsClient);
    assert_eq!(tun.wfp_block_leak()[2].port_range, Some((53, 53)));
    assert_eq!(tun.udp_nat().unwrap().max_sessions, Some(128));
    assert!(tun.validate_embedded_packet_channel().is_err());

    // 2. Native DNS classification: in-subnet virtual vs external real DNS + disabled explicit hijackDns L4 check.
    let native_split = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "tun-split",
            "protocol": "tun",
            "settings": {
                "address": ["172.20.0.1/30"],
                "route": {"autoRoute": true},
                "dns": {"mode": "native", "addresses": ["172.20.0.2", "8.8.8.8"]}
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let split_plan = parse_native_config_json_for_platform(
        &native_split.to_string(),
        None,
        TunHostPlatform::Windows,
    )
    .unwrap();
    let split_tun = split_plan.tun().unwrap();
    assert_eq!(
        split_tun.virtual_dns_ips(),
        &[IpAddr::V4(Ipv4Addr::new(172, 20, 0, 2))]
    );
    assert_eq!(
        split_tun.external_dns_ips(),
        &[IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))]
    );
    assert_eq!(
        split_tun.dns(),
        &NativeTunDnsPlan::HijackAddresses(Arc::from([IpAddr::V4(Ipv4Addr::new(172, 20, 0, 2))]))
    );

    // Disabled DNS with udpEnabled=false succeeds ONLY when hijackDns restricts to network=["tcp"].
    let split_l4_ok = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "tun-tcp",
            "protocol": "tun",
            "settings": {
                "address": ["172.21.0.1/30"],
                "udpEnabled": false,
                "dns": {"mode": "disabled"}
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {
            "rules": [{"when": {"all": [{"network": ["tcp"]}, {"dstPort": [53]}]}, "action": {"type": "hijackDns"}}],
            "final": "direct"
        }
    });
    assert!(parse_native_config_json_for_platform(&split_l4_ok.to_string(), None, TunHostPlatform::Windows).is_ok());

    // 3. FreeBSD defaults weneed + escapeRoutingTable; Linux netns + autoRedirect + filter tier 3; Android fd + filter tier 1.
    let fbsd_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "tun-fbsd",
            "protocol": "tun",
            "settings": {
                "externalDevice": true,
                "interfaceName": "tun0",
                "platform": {"freebsd": {"escapeRoutingTable": 2, "escapeMode": "readOnly"}}
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let fbsd_plan = parse_native_config_json_for_platform(
        &fbsd_cfg.to_string(),
        None,
        TunHostPlatform::FreeBsd,
    )
    .unwrap();
    let fbsd_tun = fbsd_plan.tun().unwrap();
    assert_eq!(fbsd_tun.stack(), NativeTunStack::Weneed);
    assert_eq!(
        fbsd_tun.freebsd().unwrap().escape_mode,
        NativeTunFreeBsdEscapeMode::ReadOnly
    );

    let linux_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "networkNamespaces": [{"tag": "ns-tun", "type": "existing", "settings": {"path": "/var/run/netns/tun"}}]
        },
        "inbound": [{
            "tag": "tun-linux",
            "protocol": "tun",
            "settings": {
                "address": ["172.22.0.1/30", "fd00::1/126"],
                "mtu": 1500,
                "netns": "ns-tun",
                "route": {"autoRoute": true, "tableIndex": 200, "ruleIndex": 100},
                "autoRedirect": {"enabled": true, "inputMark": 9001, "outputMark": 9002, "resetMark": 9003},
                "filter": {"includeInterfaces": ["eth0"], "includeUids": ["1000-2000"], "includeMacAddresses": ["00:11:22:33:44:55"], "excludeDstPorts": [443], "excludeMptcp": true}
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let linux_plan = parse_native_config_json_for_platform(
        &linux_cfg.to_string(),
        None,
        TunHostPlatform::Linux,
    )
    .unwrap();
    assert!(!linux_plan.tun().unwrap().route().auto_detect_interface());
    assert!(linux_plan.tun().unwrap().auto_redirect().enabled);

    let android_fd_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "tun-android",
            "protocol": "tun",
            "settings": {
                "fileDescriptor": 7,
                "address": ["172.23.0.1/30"],
                "dns": {"mode": "native"},
                "filter": {"excludePackages": ["com.example.bypass"]}
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    assert!(
        parse_native_config_json_for_platform(
            &android_fd_cfg.to_string(),
            None,
            TunHostPlatform::Android
        )
        .is_ok()
    );

    // 4. Exhaustive rejection matrix across platforms & cross-field invariants.
    for (plat, bad) in [
        // Windows forbids externalDevice, fileDescriptor, netns, filter
        (TunHostPlatform::Windows, json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"t","protocol":"tun","settings":{"externalDevice":true,"interfaceName":"tun0"}}],"outbound":[{"tag":"d","protocol":"direct"}],"route":{"final":"d"}})),
        (TunHostPlatform::Windows, json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"t","protocol":"tun","settings":{"fileDescriptor":3,"address":["172.19.0.1/30"]}}],"outbound":[{"tag":"d","protocol":"direct"}],"route":{"final":"d"}})),
        (TunHostPlatform::Windows, json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"t","protocol":"tun","settings":{"address":["172.19.0.1/30"],"netns":"ns1"}}],"outbound":[{"tag":"d","protocol":"direct"}],"route":{"final":"d"}})),
        (TunHostPlatform::Windows, json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"t","protocol":"tun","settings":{"address":["172.19.0.1/30"],"filter":{"excludeDstPorts":[80]}}}],"outbound":[{"tag":"d","protocol":"direct"}],"route":{"final":"d"}})),
        // IPv6 requires mtu >= 1280
        (TunHostPlatform::Windows, json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"t","protocol":"tun","settings":{"address":["fd00::1/126"],"mtu":1200}}],"outbound":[{"tag":"d","protocol":"direct"}],"route":{"final":"d"}})),
        // tcpEnabled=false, udpEnabled=false, icmp.forwarding=false rejected
        (TunHostPlatform::Windows, json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"t","protocol":"tun","settings":{"address":["172.19.0.1/30"],"tcpEnabled":false,"udpEnabled":false,"icmp":{"forwarding":false}}}],"outbound":[{"tag":"d","protocol":"direct"}],"route":{"final":"d"}})),
        // Retired stacks ("mixed", "system", "gvisor") and FreeBSD strictRoute are rejected fail-closed
        (TunHostPlatform::FreeBsd, json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"t","protocol":"tun","settings":{"address":["172.19.0.1/30"],"stack":"mixed"}}],"outbound":[{"tag":"d","protocol":"direct"}],"route":{"final":"d"}})),
        (TunHostPlatform::Windows, json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"t","protocol":"tun","settings":{"address":["172.19.0.1/30"],"stack":"system"}}],"outbound":[{"tag":"d","protocol":"direct"}],"route":{"final":"d"}})),
        (TunHostPlatform::Linux, json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"t","protocol":"tun","settings":{"address":["172.19.0.1/30"],"stack":"gvisor"}}],"outbound":[{"tag":"d","protocol":"direct"}],"route":{"final":"d"}})),
        (TunHostPlatform::FreeBsd, json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"t","protocol":"tun","settings":{"address":["172.19.0.1/30"],"route":{"autoRoute":true,"strictRoute":true}}}],"outbound":[{"tag":"d","protocol":"direct"}],"route":{"final":"d"}})),
        // +1 DNS synthesis broadcast collision (172.19.0.254/24 + 1 == 172.19.0.255 broadcast)
        (TunHostPlatform::Windows, json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"t","protocol":"tun","settings":{"address":["172.19.0.254/24"],"route":{"autoRoute":true},"dns":{"mode":"native"}}}],"outbound":[{"tag":"d","protocol":"direct"}],"route":{"final":"d"}})),
        // published DNS excluded by excludeAddresses / excludeRuleSets / excludeDstPorts(53)
        (TunHostPlatform::Windows, json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"t","protocol":"tun","settings":{"address":["172.19.0.1/30"],"route":{"autoRoute":true,"excludeAddresses":["172.19.0.2/32"]},"dns":{"mode":"native"}}}],"outbound":[{"tag":"d","protocol":"direct"}],"route":{"final":"d"}})),
        (TunHostPlatform::Linux, json!({"general":{"schema":{"major":1,"minor":0}},"ruleSets":[{"tag":"ex","type":"inline","settings":{"rules":[{"ip":["172.19.0.2/32"]}]}}],"inbound":[{"tag":"t","protocol":"tun","settings":{"address":["172.19.0.1/30"],"route":{"autoRoute":true,"excludeRuleSets":["ex"]},"dns":{"mode":"native"}}}],"outbound":[{"tag":"d","protocol":"direct"}],"route":{"final":"d"}})),
        (TunHostPlatform::Linux, json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"t","protocol":"tun","settings":{"address":["172.19.0.1/30"],"route":{"autoRoute":true},"dns":{"mode":"native"},"filter":{"excludeDstPorts":[53]}}}],"outbound":[{"tag":"d","protocol":"direct"}],"route":{"final":"d"}})),
        // ruleSets invert / domain rejected in route.{include,exclude}RuleSets
        (TunHostPlatform::Windows, json!({"general":{"schema":{"major":1,"minor":0}},"ruleSets":[{"tag":"dom","type":"inline","settings":{"rules":[{"domainSuffix":["example.com"]}]}}],"inbound":[{"tag":"t","protocol":"tun","settings":{"address":["172.19.0.1/30"],"route":{"includeRuleSets":["dom"]}}}],"outbound":[{"tag":"d","protocol":"direct"}],"route":{"final":"d"}})),
        (TunHostPlatform::Windows, json!({"general":{"schema":{"major":1,"minor":0}},"ruleSets":[{"tag":"inv","type":"inline","settings":{"rules":[{"not":{"ip":["1.1.1.0/24"]}}]}}],"inbound":[{"tag":"t","protocol":"tun","settings":{"address":["172.19.0.1/30"],"route":{"includeRuleSets":["inv"]}}}],"outbound":[{"tag":"d","protocol":"direct"}],"route":{"final":"d"}})),
        // subRule hijackDns reaches TUN with udpEnabled=false
        (TunHostPlatform::Windows, json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"t","protocol":"tun","settings":{"address":["172.19.0.1/30"],"udpEnabled":false,"dns":{"mode":"disabled"}}}],"outbound":[{"tag":"d","protocol":"direct"}],"route":{"subRules":{"dnsSub":[{"when":{"dstPort":[53]},"action":{"type":"hijackDns"}}]},"rules":[{"action":{"type":"subRule","target":"dnsSub"}}],"final":"d"}})),
        // Windows wfpBlockLeak DNS mode & L4 gate & invalid / on dns & ::ffff: IPv6
        (TunHostPlatform::Windows, json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"t","protocol":"tun","settings":{"address":["172.19.0.1/30"],"route":{"autoRoute":true},"dns":{"mode":"hijackOnly"},"platform":{"windows":{"wfpBlockLeak":["dns"]}}}}],"outbound":[{"tag":"d","protocol":"direct"}],"route":{"final":"d"}})),
        (TunHostPlatform::Windows, json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"t","protocol":"tun","settings":{"address":["172.19.0.1/30"],"route":{"autoRoute":true},"platform":{"windows":{"wfpBlockLeak":["dns/53"]}}}}],"outbound":[{"tag":"d","protocol":"direct"}],"route":{"final":"d"}})),
        (TunHostPlatform::Windows, json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"t","protocol":"tun","settings":{"address":["172.19.0.1/30"],"route":{"autoRoute":true},"platform":{"windows":{"wfpBlockLeak":["[::ffff:192.0.2.0/120]:udp/53"]}}}}],"outbound":[{"tag":"d","protocol":"direct"}],"route":{"final":"d"}})),
        // Multi-TUN conflict: duplicate platform.httpProxy / system DNS in same netns
        (TunHostPlatform::Windows, json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"t1","protocol":"tun","settings":{"address":["172.19.0.1/30"],"platform":{"httpProxy":{"enabled":true,"address":"127.0.0.1","port":18080}}}},{"tag":"t2","protocol":"tun","settings":{"address":["172.20.0.1/30"],"platform":{"httpProxy":{"enabled":true,"address":"127.0.0.1","port":18081}}}}],"outbound":[{"tag":"d","protocol":"direct"}],"route":{"final":"d"}})),
        (TunHostPlatform::Windows, json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"t1","protocol":"tun","settings":{"address":["172.19.0.1/30"],"route":{"autoRoute":true}}},{"tag":"t2","protocol":"tun","settings":{"address":["172.20.0.1/30"],"route":{"autoRoute":true}}}],"outbound":[{"tag":"d","protocol":"direct"}],"route":{"final":"d"}})),
        // TUN listen rejected
        (TunHostPlatform::Windows, json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"t","protocol":"tun","listen":{"address":"127.0.0.1","port":1},"settings":{"address":["172.19.0.1/30"]}}],"outbound":[{"tag":"d","protocol":"direct"}],"route":{"final":"d"}})),
        // Android fileDescriptor forbids uids
        (TunHostPlatform::Android, json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"t","protocol":"tun","settings":{"fileDescriptor":7,"address":["172.23.0.1/30"],"filter":{"includeUids":[1000]}}}],"outbound":[{"tag":"d","protocol":"direct"}],"route":{"final":"d"}})),
    ] {
        assert!(
            parse_native_config_json_for_platform(&bad.to_string(), None, plat).is_err(),
            "expected error for platform {plat:?}: {bad}"
        );
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end Linux native JSON config wiring and redirect/tproxy validation matrix"
)]
fn linux_native_json_config_wiring_and_validation() {
    use crate::{
        InboundProtocolPlan, NativeNetworkNamespaceKind, TunHostPlatform,
        parse_native_config_json_for_platform,
    };
    use serde_json::json;

    // 1. networkNamespaces reference tracking + defaults.outbound dial inheritance + non-TUN hijackDns + preferredBy.
    let cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "networkNamespaces": [
                {"tag": "wan2", "type": "existing", "settings": {"path": "wan2"}},
                {"tag": "unused-ns", "type": "unshare"}
            ],
            "defaults": {
                "outbound": {
                    "bindInterface": "eth0",
                    "routingMark": 77,
                    "autoDetectInterface": false
                }
            }
        },
        "dns": {
            "resolvers": [
                {"tag": "hosts-res", "type": "hosts", "settings": {"entries": {"corp.lan": ["10.0.0.2"]}}},
                {"tag": "sys-res", "type": "system"},
                {"tag": "pub-udp", "type": "udp", "server": {"address": "1.1.1.1"}}
            ],
            "rules": [
                {"when": {"preferredBy": ["hosts-res", "sys-res"]}, "action": {"type": "route", "resolver": "hosts-res"}}
            ],
            "final": "pub-udp"
        },
        "inbound": [{
            "tag": "direct-dns",
            "protocol": "direct",
            "listen": {"address": "127.0.0.53", "port": 15353, "networks": ["udp", "tcp"]},
            "settings": {"overrideTargets": ["127.0.0.53:53"]}
        }],
        "outbound": [
            {
                "tag": "d-ns",
                "protocol": "direct",
                "dial": {"netns": "wan2", "routingMark": 0}
            },
            {"tag": "d-inh", "protocol": "direct"}
        ],
        "route": {
            "rules": [{"when": {"dstPort": [53]}, "action": {"type": "hijackDns"}}],
            "final": "d-ns"
        }
    });
    let plan = parse_native_config_json_for_platform(
        &cfg.to_string(),
        None,
        TunHostPlatform::Linux,
    )
    .unwrap();
    assert_eq!(plan.network_namespaces().len(), 2);
    assert_eq!(
        plan.network_namespaces()[0].kind,
        NativeNetworkNamespaceKind::Existing {
            path: "/run/netns/wan2".into()
        }
    );
    assert!(plan.warnings().iter().any(|w| w.message.contains("unused-ns")));
    assert!(!plan.warnings().iter().any(|w| w.message.contains("\"wan2\"")));
    assert_eq!(plan.outbounds()[0].dial_options().netns.as_deref(), Some("wan2"));
    assert_eq!(plan.outbounds()[0].dial_options().routing_mark, 0);
    assert_eq!(plan.outbounds()[0].dial_options().bind_interface.as_deref(), Some("eth0"));
    assert_eq!(plan.outbounds()[1].dial_options().routing_mark, 77);
    assert_eq!(plan.outbounds()[1].dial_options().auto_detect_interface, Some(false));
    assert!(plan.routing().unwrap().hijacks_dns());
    let native_dns = plan.dns().unwrap().native().unwrap();
    assert!(native_dns.uses_dns_preferred_by());
    assert!(native_dns.local_dns_ingress_endpoints().contains(&"127.0.0.53:15353".parse().unwrap()));

    // 2. preferredBy validation rejects unsupported/unknown/duplicate tags.
    let mut bad_pref = cfg.clone();
    bad_pref["dns"]["rules"][0]["when"] = json!({"preferredBy": ["pub-udp"]});
    assert!(parse_native_config_json_for_platform(&bad_pref.to_string(), None, TunHostPlatform::Linux).is_err());

    let mut dup_pref = cfg.clone();
    dup_pref["dns"]["rules"][0]["when"] = json!({"preferredBy": ["hosts-res", "hosts-res"]});
    assert!(parse_native_config_json_for_platform(&dup_pref.to_string(), None, TunHostPlatform::Linux).is_err());

    let mut unk_pref = cfg;
    unk_pref["dns"]["rules"][0]["when"] = json!({"preferredBy": ["missing"]});
    assert!(parse_native_config_json_for_platform(&unk_pref.to_string(), None, TunHostPlatform::Linux).is_err());

    // 3. redirect, tproxy, and resolved accept on Linux and reject on non-Linux.
    let linux_tp = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "dns": {
            "resolvers": [
                {"tag": "systemd", "type": "resolved", "settings": {"acceptDefaultResolvers": true}},
                {"tag": "pub", "type": "udp", "server": {"address": "8.8.8.8"}}
            ],
            "rules": [
                {"when": {"preferredBy": ["systemd"]}, "action": {"type": "route", "resolver": "systemd"}}
            ],
            "final": "pub"
        },
        "inbound": [
            {"tag": "redir", "protocol": "redirect", "listen": {"address": "127.0.0.1", "port": 18440, "routingMark": 11}},
            {"tag": "tp", "protocol": "tproxy", "listen": {"address": "127.0.0.1", "port": 18441}, "settings": {"udpTimeoutSecs": 0, "udpNat": {"mapping": "addressDependent", "maxSessions": 64}}}
        ],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    let res = parse_native_config_json(&linux_tp.to_string());
    #[cfg(target_os = "linux")]
    {
        let compiled = res.unwrap();
        assert!(matches!(compiled.inbounds()[0].protocol(), InboundProtocolPlan::Redirect(_)));
        assert_eq!(compiled.inbounds()[0].socket_options().routing_mark, 11);
        assert!(matches!(compiled.inbounds()[1].protocol(), InboundProtocolPlan::Tproxy(tp) if tp.udp_timeout_secs() == Some(0) && tp.udp_nat().max_sessions == Some(64)));
        assert!(matches!(
            compiled.dns().unwrap().native().unwrap().resolver(0),
            crate::NativeDnsResolverKind::Resolved(r) if r.accept_default_resolvers
        ));
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (res.unwrap_err(), InboundProtocolPlan::Redirect(crate::RedirectInboundPlan::default()));
    }

    // Transparent redirect accepts Linux, Android, FreeBSD, and macOS; tproxy accepts Linux and Android.
    for platform in [
        TunHostPlatform::Linux,
        TunHostPlatform::Android,
        TunHostPlatform::FreeBsd,
        TunHostPlatform::MacOs,
    ] {
        let redir_only = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "redir", "protocol": "redirect", "listen": {"address": "127.0.0.1", "port": 18440}}],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        let parsed = parse_native_config_json_for_platform(&redir_only.to_string(), None, platform)
            .expect("redirect must be accepted on Linux, Android, FreeBSD, and macOS");
        assert!(matches!(parsed.inbounds()[0].protocol(), InboundProtocolPlan::Redirect(_)));
    }
    for platform in [TunHostPlatform::Linux, TunHostPlatform::Android] {
        let tp_only = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "tp", "protocol": "tproxy", "listen": {"address": "127.0.0.1", "port": 18441}}],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        let parsed = parse_native_config_json_for_platform(&tp_only.to_string(), None, platform)
            .expect("tproxy must be accepted on Linux and Android");
        assert!(matches!(parsed.inbounds()[0].protocol(), InboundProtocolPlan::Tproxy(_)));
    }
    for platform in [
        TunHostPlatform::FreeBsd,
        TunHostPlatform::MacOs,
        TunHostPlatform::Windows,
        TunHostPlatform::Ios,
    ] {
        let tp_only = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "tp", "protocol": "tproxy", "listen": {"address": "127.0.0.1", "port": 18441}}],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        assert!(
            parse_native_config_json_for_platform(&tp_only.to_string(), None, platform).is_err(),
            "tproxy must stay Linux/Android-only on {platform:?}"
        );
    }
    for platform in [TunHostPlatform::Windows, TunHostPlatform::Ios] {
        assert!(
            parse_native_config_json_for_platform(
                &json!({
                    "general": {"schema": {"major": 1, "minor": 0}},
                    "inbound": [{"tag": "redir", "protocol": "redirect", "listen": {"address": "127.0.0.1", "port": 18440}}],
                    "outbound": [{"tag": "d", "protocol": "direct"}],
                    "route": {"final": "d"}
                })
                .to_string(),
                None,
                platform,
            )
            .is_err(),
            "redirect must be rejected on {platform:?}"
        );
    }
}

#[test]
fn android_root_tproxy_redirect_and_routing_mark_accepted() {
    use crate::{InboundProtocolPlan, TunHostPlatform, parse_native_config_json_for_platform};
    use serde_json::json;

    let android_root_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "api": {
                "enabled": true,
                "secret": "api-test-secret",
                "protocols": ["weneedHttp"],
                "listen": [{"address": "127.0.0.1", "port": 19190, "routingMark": 255}]
            }
        },
        "dns": {
            "resolvers": [
                {
                    "tag": "pub",
                    "type": "udp",
                    "server": {"address": "1.1.1.1", "port": 53},
                    "dial": {"routingMark": 255}
                }
            ],
            "final": "pub"
        },
        "inbound": [
            {
                "tag": "redir",
                "protocol": "redirect",
                "listen": {"address": "127.0.0.1", "port": 18440, "routingMark": 255}
            },
            {
                "tag": "tp",
                "protocol": "tproxy",
                "listen": {"address": "127.0.0.1", "port": 18441, "networks": ["tcp", "udp"], "routingMark": 255},
                "settings": {"udpTimeoutSecs": 45, "udpNat": {"mapping": "endpointIndependent", "maxSessions": 128}}
            }
        ],
        "outbound": [
            {"tag": "d", "protocol": "direct", "dial": {"routingMark": 255}}
        ],
        "route": {"final": "d"}
    });
    let plan = parse_native_config_json_for_platform(
        &android_root_cfg.to_string(),
        None,
        TunHostPlatform::Android,
    )
    .expect("Android Root redirect + tproxy + routingMark must parse cleanly");
    assert!(matches!(plan.inbounds()[0].protocol(), InboundProtocolPlan::Redirect(_)));
    assert_eq!(plan.inbounds()[0].socket_options().routing_mark, 255);
    assert!(matches!(
        plan.inbounds()[1].protocol(),
        InboundProtocolPlan::Tproxy(tp) if tp.owns_tcp() && tp.owns_udp() && tp.udp_timeout_secs() == Some(45) && tp.udp_nat().max_sessions == Some(128)
    ));
    assert_eq!(plan.outbounds()[0].dial_options().routing_mark, 255);
    assert!(
        !plan.warnings().iter().any(|w| w.message.contains("routingMark")),
        "Android must not emit non-Linux routingMark warning: {:?}",
        plan.warnings()
    );

    let mark_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}}],
        "outbound": [{"tag": "d", "protocol": "direct", "dial": {"routingMark": 255}}],
        "route": {"final": "d"}
    });
    for plat in [TunHostPlatform::Windows, TunHostPlatform::MacOs, TunHostPlatform::FreeBsd] {
        let parsed = parse_native_config_json_for_platform(&mark_cfg.to_string(), None, plat)
            .expect("routingMark on non-Linux/Android warns rather than fails");
        assert!(
            parsed.warnings().iter().any(|w| w.message.contains("routingMark > 0 is ignored")),
            "expected routingMark warning on {plat:?}: {:?}",
            parsed.warnings()
        );
    }
}

#[test]
fn tls_spoof_platform_errors_distinguish_wrong_timestamp_and_windows_driver() {
    use crate::{TunHostPlatform, parse_native_config_json_for_platform};
    use serde_json::json;

    let spoof_cfg = |enabled: bool, method: &str| {
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}}],
            "outbound": [{
                "tag": "d",
                "protocol": "direct",
                "dial": {"tlsSpoof": {"enabled": enabled, "serverName": "decoy.example", "method": method}}
            }],
            "route": {"final": "d"}
        })
        .to_string()
    };
    for plat in [TunHostPlatform::Linux, TunHostPlatform::Android] {
        parse_native_config_json_for_platform(&spoof_cfg(true, "wrongSequence"), None, plat)
            .expect("Linux/Android accept tlsSpoof wrongSequence");
        parse_native_config_json_for_platform(&spoof_cfg(true, "wrongTimestamp"), None, plat)
            .expect("Linux/Android accept tlsSpoof wrongTimestamp");
    }
    for plat in [TunHostPlatform::MacOs, TunHostPlatform::FreeBsd, TunHostPlatform::Ios] {
        let ts_err = parse_native_config_json_for_platform(&spoof_cfg(true, "wrongTimestamp"), None, plat)
            .unwrap_err()
            .to_string();
        assert!(ts_err.contains("wrongTimestamp"), "expected wrongTimestamp error on {plat:?}, got: {ts_err}");
        let seq_err = parse_native_config_json_for_platform(&spoof_cfg(true, "wrongSequence"), None, plat)
            .unwrap_err()
            .to_string();
        assert!(
            seq_err.contains("currently supported only on Linux and Android"),
            "expected clear Linux/Android-only error on {plat:?}, got: {seq_err}"
        );
    }
    let win_err = parse_native_config_json_for_platform(
        &spoof_cfg(true, "wrongSequence"),
        None,
        TunHostPlatform::Windows,
    )
    .unwrap_err()
    .to_string();
    assert!(
        win_err.contains("without a privileged kernel driver"),
        "expected explicit Windows driverless error, got: {win_err}"
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end dual-stack hijack DNS, embedded channel, and protectPath validation matrix"
)]
fn dual_stack_hijack_dns_embedded_channel_routing_table_and_protect_path() {
    use super::{NativeTunDnsPlan, TunHostPlatform, parse_native_config_json_for_platform};
    use std::net::IpAddr;
    use std::sync::Arc;

    // 1. Dual-stack TUN virtual + external DNS preserves both IPv4 & IPv6 HijackAddresses and FFI check.
    let dual_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "tun-dual",
            "protocol": "tun",
            "settings": {
                "address": ["172.24.0.1/30", "fd00:24::1/126"],
                "mtu": 1400,
                "route": {"autoRoute": false},
                "dns": {"mode": "hijackOnly", "addresses": ["172.24.0.2", "fd00:24::2"]}
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let dual_plan = parse_native_config_json_for_platform(
        &dual_cfg.to_string(),
        None,
        TunHostPlatform::Windows,
    )
    .unwrap();
    let tun = dual_plan.tun().unwrap();
    tun.validate_embedded_packet_channel().unwrap();
    assert_eq!(
        tun.dns(),
        &NativeTunDnsPlan::HijackAddresses(Arc::from([
            "172.24.0.2".parse::<IpAddr>().unwrap(),
            "fd00:24::2".parse::<IpAddr>().unwrap(),
        ]))
    );

    // 2. FreeBSD routingTable inheritance, explicit 0 override, brain-split check, and non-FreeBSD/bindInterface rejections.
    let fbsd_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "defaults": {
                "inbound": {"routingTable": 1},
                "outbound": {"routingTable": 2}
            },
            "api": {
                "enabled": true,
                "listen": {"address": "127.0.0.1", "port": 18090, "routingTable": 0, "readOnly": true, "allowInsecurePlaintext": true}
            }
        },
        "dns": {
            "resolvers": [
                {"tag": "cf", "type": "udp", "server": {"address": "1.1.1.1"}, "dial": {"routingTable": 0}}
            ],
            "final": "cf"
        },
        "inbound": [
            {"tag": "socks-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 11080}, "settings": {"udpRelay": false}},
            {"tag": "socks-override", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 11081, "routingTable": 0}, "settings": {"udpRelay": false}}
        ],
        "outbound": [
            {"tag": "direct-inh", "protocol": "direct"},
            {"tag": "direct-zero", "protocol": "direct", "dial": {"routingTable": 0}}
        ],
        "route": {"final": "direct-inh"}
    });
    let fbsd_plan = parse_native_config_json_for_platform(
        &fbsd_cfg.to_string(),
        None,
        TunHostPlatform::FreeBsd,
    )
    .unwrap();
    assert_eq!(fbsd_plan.inbounds()[0].socket_options().routing_table, Some(1));
    assert_eq!(fbsd_plan.inbounds()[1].socket_options().routing_table, Some(0));
    assert_eq!(fbsd_plan.outbounds()[0].dial_options().routing_table, Some(2));
    assert_eq!(fbsd_plan.outbounds()[1].dial_options().routing_table, Some(0));
    assert_eq!(
        fbsd_plan.dns().unwrap().native().unwrap().resolver(0).server().unwrap().routing_table,
        Some(0)
    );
    assert!(parse_native_config_json_for_platform(&fbsd_cfg.to_string(), None, TunHostPlatform::Windows).is_err());

    let brain_split = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "defaults": {"outbound": {"routingTable": 2}}
        },
        "inbound": [{
            "tag": "tun-f",
            "protocol": "tun",
            "settings": {
                "address": ["172.25.0.1/30"],
                "route": {"autoRoute": true, "autoDetectInterface": true},
                "platform": {"freebsd": {"escapeRoutingTable": 1}}
            }
        }],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    assert!(parse_native_config_json_for_platform(&brain_split.to_string(), None, TunHostPlatform::FreeBsd).is_err());

    let fbsd_bind = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "outbound": [{"tag": "d", "protocol": "direct", "dial": {"bindInterface": "em0"}}],
        "route": {"final": "d"}
    });
    assert!(parse_native_config_json_for_platform(&fbsd_bind.to_string(), None, TunHostPlatform::FreeBsd).is_err());

    let same_layer_conflict = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "outbound": [{"tag": "d", "protocol": "direct", "dial": {"routingTable": 1, "autoDetectInterface": true}}],
        "route": {"final": "d"}
    });
    assert!(parse_native_config_json_for_platform(&same_layer_conflict.to_string(), None, TunHostPlatform::FreeBsd).is_err());

    // 3. protectPath inheritance, "" clearing, and non-Android warning.
    let protect_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "defaults": {"outbound": {"protectPath": "/data/local/protect.sock"}}
        },
        "inbound": [
            {"tag": "socks-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 11082}, "settings": {"udpRelay": false}}
        ],
        "outbound": [
            {"tag": "d-inh", "protocol": "direct"},
            {"tag": "d-clear", "protocol": "direct", "dial": {"protectPath": ""}}
        ],
        "route": {"final": "d-inh"}
    });
    let android_plan = parse_native_config_json_for_platform(
        &protect_cfg.to_string(),
        None,
        TunHostPlatform::Android,
    )
    .unwrap();
    assert_eq!(android_plan.outbounds()[0].dial_options().protect_path.as_deref(), Some("/data/local/protect.sock"));
    assert_eq!(android_plan.outbounds()[1].dial_options().protect_path.as_deref(), None);
    let linux_warn = parse_native_config_json_for_platform(
        &protect_cfg.to_string(),
        None,
        TunHostPlatform::Linux,
    )
    .unwrap();
    assert!(linux_warn.warnings().iter().any(|w| w.message.contains("protectPath")));
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end AnyTLS inbound, outbound, fallback, and live user validation matrix"
)]
fn anytls_inbound_outbound_validation_and_linkage() {
    use super::anytls::{
        AnyTlsLiveUserInput, anytls_account_id, anytls_password_sha256, match_fallback,
        validate_anytls_live_user,
    };
    use crate::{
        ANYTLS_DEFAULT_PADDING_SCHEME, AnyTlsServerEndpoint, AnyTlsUdpEncoding,
        InboundProtocolPlan, OutboundProtocolPlan, StreamSecurityPlan, TunHostPlatform,
        parse_native_config_json_for_platform,
    };

    let cert_pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    let key_pem = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";

    // 1. Valid inbound (TLS + REALITY) & outbound (TLS + REALITY + none) + route/group/sniRouter linkage.
    let valid_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "anytls-in-tls",
                "protocol": "anytls",
                "listen": {"address": "127.0.0.1", "port": 18443},
                "security": {
                    "type": "tls",
                    "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}
                },
                "settings": {
                    "users": [
                        {"password": "  pw with spaces  ", "name": "alice"},
                        {"password": "pw2", "name": "alice"},
                        {"password": "pw3"}
                    ],
                    "fallbacks": [
                        {"dest": "127.0.0.1:8080"},
                        {"sni": "A.Example.COM.", "alpn": "HTTP/1.1", "dest": "127.0.0.1:8081", "proxyProtocol": 1},
                        {"sni": "a.example.com", "alpn": "http/1.1", "path": "/App", "dest": "127.0.0.1:8082", "proxyProtocol": 2}
                    ]
                }
            },
            {
                "tag": "anytls-in-reality",
                "protocol": "anytls",
                "security": {
                    "type": "reality",
                    "settings": {
                        "dest": "127.0.0.1:443",
                        "serverNames": ["example.com"],
                        "privateKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                        "shortIds": [""]
                    }
                }
            },
            {
                "tag": "sni-front",
                "protocol": "sniRouter",
                "listen": {"address": "127.0.0.1", "port": 18444},
                "settings": {
                    "rules": [{"sni": ["example.com"], "inbound": "anytls-in-reality"}]
                }
            }
        ],
        "outbound": [
            {
                "tag": "anytls-out-tls",
                "protocol": "anytls",
                "server": {"address": "proxy.example", "port": 443},
                "security": {
                    "type": "tls",
                    "settings": {"trust": {"systemRoots": true}}
                },
                "settings": {
                    "password": "  pw with spaces  ",
                    "sessionPool": {"checkIntervalSecs": 3, "idleTimeoutSecs": 2, "minIdleSessions": 1, "maxIdleSessions": 4},
                    "clientMetadata": "custom-client"
                }
            },
            {
                "tag": "anytls-out-udp-only",
                "protocol": "anytls",
                "server": {"address": "127.0.0.1", "port": 18443},
                "security": {"type": "tls", "settings": {"serverName": "proxy.example", "alpn": [], "trust": {"systemRoots": true}}},
                "settings": {
                    "password": "pw2",
                    "tcpRelay": false,
                    "udpRelay": true,
                    "udpEncoding": "sing-UoTv1"
                }
            },
            {
                "tag": "anytls-out-tcp-only",
                "protocol": "anytls",
                "server": {"address": "127.0.0.1", "port": 18443},
                "security": {"type": "none"},
                "settings": {
                    "password": "pw3",
                    "udpRelay": false,
                    "acceptServerPaddingUpdate": false
                }
            },
            {
                "tag": "grp",
                "group": "selector",
                "settings": {"members": ["anytls-out-udp-only", "anytls-out-tcp-only"]}
            }
        ],
        "route": {
            "rules": [{
                "when": {
                    "all": [
                        {"inboundProtocol": ["anytls"]},
                        {"inboundUser": ["alice"]}
                    ]
                },
                "action": {"type": "route", "outbound": "anytls-out-tls"}
            }],
            "final": "grp"
        }
    });
    let plan = parse_native_config_json(&valid_cfg.to_string()).unwrap();

    // Verify inbound plan, password preservation, domain-separated accountId, fallbacks, & Debug redaction.
    let InboundProtocolPlan::AnyTls(in_tls) = plan.inbounds()[0].protocol() else { panic!() };
    assert_eq!(in_tls.users().len(), 3);
    assert_eq!(in_tls.users()[0].password(), "  pw with spaces  ");
    assert_eq!(in_tls.users()[0].account_id(), &*anytls_account_id("  pw with spaces  "));
    assert!(in_tls.users()[0].account_id().starts_with("anytls:"));
    assert_eq!(in_tls.users()[0].account_id().len(), "anytls:".len() + 12);
    assert!(!format!("{:?}", in_tls.users()[0]).contains("pw with spaces"));
    assert_eq!(in_tls.users()[2].name(), "");
    assert_eq!(
        in_tls.padding_scheme().iter().map(AsRef::<str>::as_ref).collect::<Vec<_>>(),
        ANYTLS_DEFAULT_PADDING_SCHEME.to_vec()
    );
    assert!(in_tls.push_padding_scheme());
    assert!(in_tls.udp_relay());
    // Omitted inbound TLS ALPN defaults to empty [].
    let StreamSecurityPlan::Tls(srv_tls) = plan.inbounds()[0].stream().unwrap().security() else { panic!() };
    assert!(matches!(srv_tls.raw_server().unwrap().alpn(), []));
    // Fallbacks specificity backtracking: /app exact wins, /other backtracks to (sni,alpn), other sni hits global default.
    assert_eq!(match_fallback(in_tls.fallbacks(), "a.example.com.", "HTTP/1.1", Some(b"/App")).unwrap().proxy_protocol, 2);
    assert_eq!(match_fallback(in_tls.fallbacks(), "a.example.com", "http/1.1", Some(b"/app")).unwrap().proxy_protocol, 1);
    assert_eq!(match_fallback(in_tls.fallbacks(), "other.test", "h2", None).unwrap().proxy_protocol, 0);
    // Outbound TLS ALPN default is ["h2", "http/1.1"]; explicit [] allowed; no <=5s clamping on sessionPool.
    let OutboundProtocolPlan::AnyTls(out0) = plan.outbounds()[0].protocol() else { panic!() };
    let n0 = out0.native().unwrap();
    assert_eq!(n0.session_pool().check_interval_secs, 3);
    assert_eq!(n0.session_pool().idle_timeout_secs, 2);
    assert_eq!(n0.udp_encoding(), Some(AnyTlsUdpEncoding::SingUotV2));
    assert_eq!(n0.client_metadata(), "custom-client");
    assert!(!format!("{n0:?}").contains("pw with spaces"));
    let StreamSecurityPlan::Tls(cli_tls0) = plan.outbounds()[0].stream().unwrap().security() else { panic!() };
    assert_eq!(
        cli_tls0.raw_client().unwrap().alpn().iter().map(AsRef::<str>::as_ref).collect::<Vec<_>>(),
        vec!["h2", "http/1.1"]
    );
    let OutboundProtocolPlan::AnyTls(out1) = plan.outbounds()[1].protocol() else { panic!() };
    assert!(!out1.tcp_relay());
    assert!(out1.udp_relay());
    assert_eq!(out1.native().unwrap().udp_encoding(), Some(AnyTlsUdpEncoding::SingUotV1));
    let OutboundProtocolPlan::AnyTls(out2) = plan.outbounds()[2].protocol() else { panic!() };
    assert!(out2.tcp_relay());
    assert!(!out2.udp_relay());
    assert!(!out2.native().unwrap().accept_server_padding_update());
    // Group projection supports both TCP and UDP from its two members.
    let OutboundProtocolPlan::Group(grp) = plan.outbounds()[3].protocol() else { panic!() };
    assert!(grp.supports_tcp());
    assert!(grp.supports_udp());

    // 2. Empty inbound users warning, pushPaddingScheme: false warning, public none exposure warning, external inbound none warning.
    let warn_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "in-none",
            "protocol": "anytls",
            "listen": {"address": "0.0.0.0", "port": 18445},
            "settings": {
                "pushPaddingScheme": false,
                "paddingScheme": ["stop=1", "0=30-30"]
            }
        }],
        "outbound": [{
            "tag": "out-none",
            "protocol": "anytls",
            "server": {"address": "1.1.1.1", "port": 443},
            "security": {"type": "none"},
            "settings": {
                "password": "pw",
                "sessionPool": {"enabled": false, "idleTimeoutSecs": 15}
            }
        }],
        "route": {"final": "out-none"}
    });
    let warn_plan = parse_native_config_json(&warn_cfg.to_string()).unwrap();
    assert!(warn_plan.warnings().iter().any(|w| w.message.contains("no configured users")));
    assert!(warn_plan.warnings().iter().any(|w| w.message.contains("pushPaddingScheme is false")));
    assert!(warn_plan.warnings().iter().any(|w| w.message.contains("security \"none\" is externally reachable")));
    assert!(warn_plan.warnings().iter().any(|w| w.message.contains("AnyTLS has no encryption")));
    assert!(warn_plan.warnings().iter().any(|w| w.message.contains("sessionPool.enabled is false")));

    // 3. Rejections: missing security/type, sniRouter->none, paddingScheme errors, passwords, clientMetadata, fallback conflicts, etc.
    let min_in = json!([{"tag": "s-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 18080}, "settings": {"versions": ["5"], "udpRelay": false}}]);
    let bad_cases = [
        (
            // Outbound missing security object
            json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": min_in,
                "outbound": [{"tag": "a", "protocol": "anytls", "server": {"address": "127.0.0.1", "port": 443}, "settings": {"password": "pw"}}],
                "route": {"final": "a"}
            }),
            "security",
        ),
        (
            // Outbound missing security.type
            json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": min_in,
                "outbound": [{"tag": "a", "protocol": "anytls", "server": {"address": "127.0.0.1", "port": 443}, "security": {}, "settings": {"password": "pw"}}],
                "route": {"final": "a"}
            }),
            "type",
        ),
        (
            // Outbound none with handshakeTimeoutSecs
            json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": min_in,
                "outbound": [{"tag": "a", "protocol": "anytls", "server": {"address": "127.0.0.1", "port": 443}, "security": {"type": "none", "handshakeTimeoutSecs": 5}, "settings": {"password": "pw"}}],
                "route": {"final": "a"}
            }),
            "handshakeTimeoutSecs",
        ),
        (
            // Outbound udpRelay: false with udpEncoding
            json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": min_in,
                "outbound": [{"tag": "a", "protocol": "anytls", "server": {"address": "127.0.0.1", "port": 443}, "security": {"type": "none"}, "settings": {"password": "pw", "udpRelay": false, "udpEncoding": "sing-UoTv2"}}],
                "route": {"final": "a"}
            }),
            "udpEncoding requires udpRelay enabled",
        ),
        (
            // Outbound clientMetadata newline CTL
            json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": min_in,
                "outbound": [{"tag": "a", "protocol": "anytls", "server": {"address": "127.0.0.1", "port": 443}, "security": {"type": "none"}, "settings": {"password": "pw", "clientMetadata": "bad\nline=1"}}],
                "route": {"final": "a"}
            }),
            "ASCII control",
        ),
        (
            // Outbound transport forbidden
            json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": min_in,
                "outbound": [{"tag": "a", "protocol": "anytls", "server": {"address": "127.0.0.1", "port": 443}, "security": {"type": "none"}, "transport": {"type": "tcp"}, "settings": {"password": "pw"}}],
                "route": {"final": "a"}
            }),
            "transport is forbidden on anytls outbound",
        ),
        (
            // Outbound whitespace-only password
            json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": min_in,
                "outbound": [{"tag": "a", "protocol": "anytls", "server": {"address": "127.0.0.1", "port": 443}, "security": {"type": "none"}, "settings": {"password": " \t "}}],
                "route": {"final": "a"}
            }),
            "whitespace",
        ),
        (
            // Outbound strict paddingScheme: empty []
            json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": min_in,
                "outbound": [{"tag": "a", "protocol": "anytls", "server": {"address": "127.0.0.1", "port": 443}, "security": {"type": "none"}, "settings": {"password": "pw", "paddingScheme": []}}],
                "route": {"final": "a"}
            }),
            "paddingScheme cannot be empty",
        ),
        (
            // Outbound strict paddingScheme: pkt 0 with 'c'
            json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": min_in,
                "outbound": [{"tag": "a", "protocol": "anytls", "server": {"address": "127.0.0.1", "port": 443}, "security": {"type": "none"}, "settings": {"password": "pw", "paddingScheme": ["stop=2", "0=10-20,c", "1=10-20"]}}],
                "route": {"final": "a"}
            }),
            "packet 0 paddingScheme",
        ),
        (
            // Inbound duplicate password hash
            json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{"tag": "a", "protocol": "anytls", "listen": {"address": "127.0.0.1", "port": 18446}, "settings": {"users": [{"password": "dup", "name": "u1"}, {"password": "dup", "name": "u2"}]}}],
                "outbound": [{"tag": "d", "protocol": "direct"}],
                "route": {"final": "d"}
            }),
            "duplicate AnyTLS password hash",
        ),
        (
            // Inbound duplicate normalized fallback matcher
            json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{"tag": "a", "protocol": "anytls", "listen": {"address": "127.0.0.1", "port": 18446}, "settings": {"fallbacks": [{"sni": "A.Test.", "alpn": "H2", "path": "/x", "dest": "127.0.0.1:80"}, {"sni": "a.test", "alpn": "h2", "path": "/x", "dest": "127.0.0.1:81"}]}}],
                "outbound": [{"tag": "d", "protocol": "direct"}],
                "route": {"final": "d"}
            }),
            "duplicate AnyTLS fallback",
        ),
        (
            // Inbound fallback path containing '?'
            json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{"tag": "a", "protocol": "anytls", "listen": {"address": "127.0.0.1", "port": 18446}, "settings": {"fallbacks": [{"path": "/a?b=1", "dest": "127.0.0.1:80"}]}}],
                "outbound": [{"tag": "d", "protocol": "direct"}],
                "route": {"final": "d"}
            }),
            "query strings",
        ),
        (
            // sniRouter targeting AnyTLS inbound with security none
            json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [
                    {"tag": "a-none", "protocol": "anytls", "security": {"type": "none"}},
                    {"tag": "sni", "protocol": "sniRouter", "listen": {"address": "127.0.0.1", "port": 18447}, "settings": {"rules": [{"sni": ["x.test"], "inbound": "a-none"}]}}
                ],
                "outbound": [{"tag": "d", "protocol": "direct"}],
                "route": {"final": "d"}
            }),
            "sniRouter target inbound must use TCP TLS/REALITY",
        ),
    ];
    for (case, needle) in &bad_cases {
        let err = parse_native_config_json(&case.to_string()).unwrap_err();
        assert!(
            err.to_string().contains(needle),
            "expected '{needle}' in error '{err}' for {case}"
        );
    }

    // 4. Unix socket listen/server/fallback succeeds on Linux and fails on Windows.
    let unix_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "anytls-unix-in",
            "protocol": "anytls",
            "listen": {"unixPath": "/tmp/anytls-in.sock", "unixMode": "0660"},
            "settings": {"users": [{"password": "u1"}], "fallbacks": [{"dest": "@fb-abs"}]}
        }],
        "outbound": [{
            "tag": "anytls-unix-out",
            "protocol": "anytls",
            "server": {"unixPath": "/tmp/anytls-out.sock"},
            "security": {"type": "tls", "settings": {"serverName": "unix.example", "trust": {"systemRoots": true}}},
            "settings": {"password": "u1"}
        }],
        "route": {"final": "anytls-unix-out"}
    });
    let linux_unix = parse_native_config_json_for_platform(
        &unix_cfg.to_string(),
        None,
        TunHostPlatform::Linux,
    )
    .unwrap();
    assert_eq!(linux_unix.inbounds()[0].anytls().unwrap().unix_listen(), Some(("/tmp/anytls-in.sock", Some(0o660))));
    let OutboundProtocolPlan::AnyTls(unix_out) = linux_unix.outbounds()[0].protocol() else { panic!() };
    assert!(matches!(unix_out.native().unwrap().endpoint(), AnyTlsServerEndpoint::Unix { path } if &**path == "/tmp/anytls-out.sock"));
    assert!(parse_native_config_json_for_platform(&unix_cfg.to_string(), None, TunHostPlatform::Windows).is_err());

    // Live user validator test.
    let existing = [anytls_password_sha256("pw1")];
    let live_ok = validate_anytls_live_user(
        &AnyTlsLiveUserInput {
            password: "pw2",
            name: "bob",
            enabled: true,
            not_before_unix_ms: None,
            expires_at_unix_ms: None,
            policy: None,
        },
        &existing,
        plan.connection_policy(),
    )
    .unwrap();
    assert_eq!(live_ok.name.as_ref(), "bob");
    assert!(validate_anytls_live_user(
        &AnyTlsLiveUserInput {
            password: "pw1",
            name: "dup",
            enabled: true,
            not_before_unix_ms: None,
            expires_at_unix_ms: None,
            policy: None,
        },
        &existing,
        plan.connection_policy(),
    ).is_err());
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end REALITY clientVer validation and defaults matrix"
)]
fn native_reality_client_ver_validation_and_defaults() {
    use crate::{RealityPlan, StreamSecurityPlan};

    let base_outbound = |sec_settings: serde_json::Value| {
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}, "settings": {"versions": ["5"], "udpRelay": false}}],
            "outbound": [{
                "tag": "v-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {"type": "reality", "settings": sec_settings},
                "settings": {"uuid": "1b7e5c31-9811-40d4-94a3-702c27622222"}
            }],
            "route": {"final": "v-out"}
        })
        .to_string()
    };

    // Omitted clientVer defaults strictly to [1, 8, 1] (sing-box 1.14.4 baseline).
    let def_plan = parse_native_config_json(&base_outbound(json!({
        "serverName": "example.com",
        "publicKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "shortId": ""
    })))
    .unwrap();
    let StreamSecurityPlan::Reality(RealityPlan::Client(cli)) = def_plan.outbounds()[0].stream().unwrap().security() else {
        panic!("expected reality client");
    };
    assert_eq!(cli.client_version(), Some([1, 8, 1]));

    // Valid edge cases: 0.0.0, 26.3.27, 255.255.255 (shared across all REALITY-capable outbounds).
    for (ver_str, expected) in [
        ("0.0.0", [0_u8, 0, 0]),
        ("26.3.27", [26, 3, 27]),
        ("255.255.255", [255, 255, 255]),
    ] {
        let p = parse_native_config_json(&base_outbound(json!({
            "serverName": "example.com",
            "publicKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "clientVer": ver_str
        })))
        .unwrap();
        let StreamSecurityPlan::Reality(RealityPlan::Client(c)) = p.outbounds()[0].stream().unwrap().security() else { panic!() };
        assert_eq!(c.client_version(), Some(expected));
    }

    // Also verify anytls outbound REALITY receives clientVer.
    let any_p = parse_native_config_json(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}, "settings": {"versions": ["5"], "udpRelay": false}}],
            "outbound": [{
                "tag": "a-out",
                "protocol": "anytls",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {"type": "reality", "settings": {
                    "serverName": "example.com",
                    "publicKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    "clientVer": "26.3.27"
                }},
                "settings": {"password": "pw"}
            }],
            "route": {"final": "a-out"}
        })
        .to_string(),
    )
    .unwrap();
    let StreamSecurityPlan::Reality(RealityPlan::Client(ac)) = any_p.outbounds()[0].stream().unwrap().security() else { panic!() };
    assert_eq!(ac.client_version(), Some([26, 3, 27]));

    // Rejected outbound formats & cross-role fields.
    for bad in [
        json!(""),
        json!("1"),
        json!("1.8"),
        json!("1.8.1.0"),
        json!("01.8.1"),
        json!("1.08.1"),
        json!("1.256.0"),
        json!(" 1.8.1"),
        json!("1.8.1 "),
        json!("+1.8.1"),
        json!("-1.8.1"),
        json!(181),
        json!(null),
    ] {
        let err = parse_native_config_json(&base_outbound(json!({
            "serverName": "example.com",
            "publicKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "clientVer": bad
        })))
        .unwrap_err();
        assert_eq!(err.path(), "$.outbound[0].security.settings.clientVer");
    }

    for wrong_key in ["minClientVer", "maxClientVer"] {
        let mut settings = serde_json::Map::new();
        settings.insert("serverName".into(), json!("example.com"));
        settings.insert(
            "publicKey".into(),
            json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        );
        settings.insert(wrong_key.into(), json!("26.3.27"));
        let err = parse_native_config_json(&base_outbound(serde_json::Value::Object(settings))).unwrap_err();
        assert_eq!(
            err.path(),
            format!("$.outbound[0].security.settings.{wrong_key}")
        );
    }

    // Inbound server rejects clientVer and invalid minClientVer/maxClientVer formats.
    let inbound_err = parse_native_config_json(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "v-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 443},
                "security": {"type": "reality", "settings": {
                    "dest": "127.0.0.1:443",
                    "serverNames": ["example.com"],
                    "privateKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    "shortIds": [""],
                    "clientVer": "1.8.1"
                }},
                "settings": {"users": [{"uuid": "1b7e5c31-9811-40d4-94a3-702c27622222"}]}
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        })
        .to_string(),
    )
    .unwrap_err();
    assert_eq!(
        inbound_err.path(),
        "$.inbound[0].security.settings.clientVer"
    );

    for bad_in in ["26.3", "01.8.1", "26.300.1"] {
        let err = parse_native_config_json(
            &json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "v-in",
                    "protocol": "vless",
                    "listen": {"address": "127.0.0.1", "port": 443},
                    "security": {"type": "reality", "settings": {
                        "dest": "127.0.0.1:443",
                        "serverNames": ["example.com"],
                        "privateKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                        "shortIds": [""],
                        "minClientVer": bad_in
                    }},
                    "settings": {"users": [{"uuid": "1b7e5c31-9811-40d4-94a3-702c27622222"}]}
                }],
                "outbound": [{"tag": "d", "protocol": "direct"}],
                "route": {"final": "d"}
            })
            .to_string(),
        )
        .unwrap_err();
        assert_eq!(err.path(), "$.inbound[0].security.settings.minClientVer");
    }
}

#[cfg(feature = "transport-xhttp-h3")]
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end XHTTP QUIC and general QUIC limits validation matrix"
)]
fn xhttp_quic_and_general_quic_limits_validation() {
    use crate::{
        DEFAULT_XHTTP_H3_CONN_RECEIVE_WINDOW, DEFAULT_XHTTP_H3_STREAM_RECEIVE_WINDOW,
        NativeBbrProfile, NativeQuicCongestion, NativeQuicHoppingTargetIp, OutboundProtocolPlan,
    };
    use serde_json::json;
    use std::net::{IpAddr, Ipv4Addr};

    // Valid XHTTP/H3 inbound + outbound with general.limits.quic, BBR/Brutal, hopping, download, multi-port listen.
    let cert_pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    let key_pem = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
    let valid_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "quic": {"gso": true, "ecn": false},
            "limits": {
                "quic": {
                    "maxMemoryBytes": 67_108_864_u64,
                    "receiveWindowBytes": 8_388_608_u64,
                    "sendWindowBytes": 8_388_608_u64,
                    "streamReceiveWindowBytes": 2_097_152_u64
                }
            }
        },
        "inbound": [{
            "tag": "xh-h3-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": "20001,20002-20003"},
            "transport": {
                "type": "xhttp",
                "settings": {
                    "path": "/xh",
                    "httpVersions": ["h3"],
                    "quic": {
                        "congestion": {"type": "bbr", "bbrProfile": "aggressive", "initialCwndPackets": 48},
                        "maxIdleTimeoutSecs": 45,
                        "initStreamReceiveWindowBytes": 65536,
                        "maxStreamReceiveWindowBytes": 1_048_576,
                        "initConnReceiveWindowBytes": 131_072,
                        "maxConnReceiveWindowBytes": 4_194_304,
                        "initialPacketSizeBytes": 1350,
                        "disablePathMtuDiscovery": true,
                        "disableStatelessReset": true,
                        "gso": false
                    }
                }
            },
            "security": {
                "type": "tls",
                "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}
            },
            "settings": {"users": [{"uuid": "1b7e5c31-9811-40d4-94a3-702c27622222"}]}
        }],
        "outbound": [
            {
                "tag": "xh-h3-out",
                "protocol": "vless",
                "transport": {
                    "type": "xhttp",
                    "settings": {
                        "path": "/xh",
                        "mode": "packet-up",
                        "httpVersion": "h3",
                        "xmux": {"keepAliveSecs": 12},
                        "quic": {
                            "congestion": {"type": "brutal", "upMbps": 50, "disableLossCompensation": true},
                            "hopping": {"ports": ["20001", "20002-20003"], "ips": ["127.0.0.1/32"], "intervalSecs": 5}
                        },
                        "download": {
                            "server": {"address": "127.0.0.1", "port": 20001},
                            "httpVersion": "h3",
                            "quic": {"congestion": {"type": "cubic"}}
                        }
                    }
                },
                "security": {
                    "type": "tls",
                    "settings": {"serverName": "h3.example.test", "trust": {"systemRoots": true}}
                },
                "settings": {"uuid": "1b7e5c31-9811-40d4-94a3-702c27622222"}
            }
        ],
        "route": {"final": "xh-h3-out"}
    });
    let plan = parse_native_config_json(&valid_cfg.to_string()).unwrap();
    assert_eq!(plan.quic_limits().max_memory_bytes, 67_108_864);
    assert_eq!(plan.quic_limits().receive_window_bytes, 8_388_608);
    assert!(!plan.quic().ecn);

    let inbound = &plan.inbounds()[0];
    assert_eq!(inbound.ports()[0].from(), 20001);
    assert_eq!(inbound.additional_udp_listeners().len(), 2);
    let in_quic = inbound.stream().unwrap().xhttp().unwrap().native_quic().unwrap();
    assert_eq!(
        in_quic.congestion,
        NativeQuicCongestion::Bbr {
            profile: NativeBbrProfile::Aggressive,
            initial_cwnd_packets: std::num::NonZeroU32::new(48).unwrap(),
        }
    );
    assert!(in_quic.disable_stateless_reset);
    assert!(!in_quic.gso);
    assert_eq!(in_quic.initial_packet_size_bytes, 1350);

    let outbound = &plan.outbounds()[0];
    assert_eq!(outbound.stream().unwrap().xhttp().unwrap().native().unwrap().xmux_for(crate::XhttpHttpVersion::H3).unwrap().keep_alive_secs, 12);
    let out_quic = outbound.stream().unwrap().xhttp().unwrap().native_quic().unwrap();
    assert_eq!(
        out_quic.congestion,
        NativeQuicCongestion::Brutal {
            up_mbps: std::num::NonZeroU64::new(50).unwrap(),
            disable_loss_compensation: true,
        }
    );
    let hop = out_quic.hopping.as_ref().unwrap();
    assert_eq!(hop.ports.as_ref(), &[(20001, 20001), (20002, 20003)]);
    assert_eq!(
        hop.ips.as_ref(),
        &[NativeQuicHoppingTargetIp::Cidr {
            network: IpAddr::V4(Ipv4Addr::LOCALHOST),
            prefix: 32,
        }]
    );
    let dl_quic = outbound.stream().unwrap().xhttp_download().unwrap().transport.native_quic().unwrap();
    assert_eq!(dl_quic.congestion, NativeQuicCongestion::Cubic);
    // Download overrode server, so main hopping MUST NOT be inherited silently.
    assert!(dl_quic.hopping.is_none());
    let (eff_stream, eff_conn, _) = dl_quic.windows.effective_windows(
        DEFAULT_XHTTP_H3_STREAM_RECEIVE_WINDOW,
        DEFAULT_XHTTP_H3_CONN_RECEIVE_WINDOW,
        10_000_000,
        plan.quic_limits(),
    );
    assert_eq!(eff_stream, 2_097_152);
    assert_eq!(eff_conn, 8_388_608);
    assert!(matches!(outbound.protocol(), OutboundProtocolPlan::Vless(_)));

    // Negative validations:
    // 1) Global receiveWindowBytes < 65536
    let mut bad = valid_cfg.clone();
    bad["general"]["limits"]["quic"]["receiveWindowBytes"] = json!(32768);
    assert_eq!(
        parse_native_config_json(&bad.to_string()).unwrap_err().path(),
        "$.general.limits.quic.receiveWindowBytes"
    );

    // 2) Global false gso blocks node true gso
    let mut bad = valid_cfg.clone();
    bad["general"]["quic"]["gso"] = json!(false);
    bad["inbound"][0]["transport"]["settings"]["quic"]["gso"] = json!(true);
    assert_eq!(
        parse_native_config_json(&bad.to_string()).unwrap_err().path(),
        "$.inbound[0].transport.settings.quic.gso"
    );

    // 3) Node stream window > global streamReceiveWindowBytes
    let mut bad = valid_cfg.clone();
    bad["inbound"][0]["transport"]["settings"]["quic"]["maxStreamReceiveWindowBytes"] = json!(4_194_304);
    assert_eq!(
        parse_native_config_json(&bad.to_string()).unwrap_err().path(),
        "$.inbound[0].transport.settings.quic.maxStreamReceiveWindowBytes"
    );

    // 4) Non-H3 XHTTP rejects quic block
    let mut bad = valid_cfg.clone();
    bad["outbound"][0]["server"] = json!({"address": "127.0.0.1", "port": 20001});
    bad["outbound"][0]["transport"]["settings"] = json!({"httpVersion": "h2", "quic": {}});
    assert_eq!(
        parse_native_config_json(&bad.to_string()).unwrap_err().path(),
        "$.outbound[0].transport.settings.quic"
    );

    // 5) Brutal without upMbps or on Cubic with upMbps rejected
    let mut bad = valid_cfg.clone();
    bad["outbound"][0]["transport"]["settings"]["quic"]["congestion"] = json!({"type": "brutal"});
    assert_eq!(
        parse_native_config_json(&bad.to_string()).unwrap_err().path(),
        "$.outbound[0].transport.settings.quic.congestion.upMbps"
    );

    // 6) hopping.intervalSecs 1..=4 rejected; server.port conflicts with hopping.ports
    let mut bad = valid_cfg.clone();
    bad["outbound"][0]["transport"]["settings"]["quic"]["hopping"]["intervalSecs"] = json!(4);
    assert!(parse_native_config_json(&bad.to_string()).is_err());

    let mut bad = valid_cfg.clone();
    bad["outbound"][0]["server"] = json!({"port": 20001});
    assert!(parse_native_config_json(&bad.to_string()).is_err());

    // 7) H2 and H1 accept xmux.keepAliveSecs
    let mut h2_ka = valid_cfg.clone();
    h2_ka["outbound"][0]["server"] = json!({"address": "127.0.0.1", "port": 20001});
    h2_ka["outbound"][0]["transport"]["settings"] = json!({"httpVersion": "h2", "xmux": {"keepAliveSecs": 5}});
    let parsed_h2_ka = parse_native_config_json(&h2_ka.to_string()).unwrap();
    assert_eq!(
        parsed_h2_ka.outbounds()[0]
            .stream()
            .unwrap()
            .xhttp()
            .unwrap()
            .native()
            .unwrap()
            .xmux_for(crate::XhttpHttpVersion::H2)
            .unwrap()
            .keep_alive_secs,
        5
    );
    let mut h1_ka = valid_cfg.clone();
    h1_ka["outbound"][0]["server"] = json!({"address": "127.0.0.1", "port": 20001});
    h1_ka["outbound"][0]["security"] = json!({"type": "none"});
    h1_ka["outbound"][0]["transport"]["settings"] = json!({"httpVersion": "h1", "xmux": {"keepAliveSecs": 10}});
    let parsed_h1_ka = parse_native_config_json(&h1_ka.to_string()).unwrap();
    assert_eq!(
        parsed_h1_ka.outbounds()[0]
            .stream()
            .unwrap()
            .xhttp()
            .unwrap()
            .native()
            .unwrap()
            .xmux_for(crate::XhttpHttpVersion::H1)
            .unwrap()
            .keep_alive_secs,
        10
    );

    // 8) download with own server rejects download.quic.hopping conflicting with download.server
    let mut bad = valid_cfg.clone();
    bad["outbound"][0]["transport"]["settings"]["download"]["quic"]["hopping"] =
        json!({"ports": ["20001-20002"], "intervalSecs": 5});
    assert!(parse_native_config_json(&bad.to_string()).is_err());

    // 9) download omitting server inherits parent hopping
    let mut inherited_dl = valid_cfg.clone();
    inherited_dl["outbound"][0]["transport"]["settings"]["download"] = json!({
        "httpVersion": "h3",
        "quic": {"congestion": {"type": "cubic"}}
    });
    let inherited_plan = parse_native_config_json(&inherited_dl.to_string()).unwrap();
    let inherited_dl_quic = inherited_plan.outbounds()[0]
        .stream()
        .unwrap()
        .xhttp_download()
        .unwrap()
        .transport
        .native_quic()
        .unwrap();
    assert!(inherited_dl_quic.hopping.is_some());
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end Hysteria2 inbound, outbound, hopping, and redaction contract matrix"
)]
fn hysteria2_config_contract_tests() {
    use crate::{OutboundProtocolPlan, hysteria2_account_id};
    use std::time::{SystemTime, UNIX_EPOCH};

    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let masq_dir = std::env::temp_dir().join(format!("weneed-hy2-masq-test-{uniq}"));
    std::fs::create_dir_all(&masq_dir).unwrap();
    let masq_dir_str = masq_dir.to_string_lossy().into_owned();

    let cert_pair = json!([{"cert": "-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----", "key": "-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----"}]);

    // 1. Valid multi-variant configuration: inbound + outbound + group + routing
    let valid_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "quic": {"gso": true},
            "limits": {
                "maxStreamsPerConnection": 64,
                "quic": {
                    "maxMemoryBytes": 33_554_432,
                    "streamReceiveWindowBytes": 8_388_608,
                    "receiveWindowBytes": 16_777_216
                }
            }
        },
        "inbound": [
            {
                "tag": "hy2-main",
                "protocol": "hysteria2",
                "listen": [
                    {"address": "127.0.0.1", "port": "24000-24001", "networks": ["udp"]},
                    {"address": "127.0.0.1", "port": 24005, "networks": ["udp"]}
                ],
                "security": {
                    "type": "tls",
                    "handshakeTimeoutSecs": 7,
                    "settings": {
                        "certificates": cert_pair
                    }
                },
                "settings": {
                    "users": [
                        {"name": "alice", "password": "alice-secret-password"},
                        {"name": "legacy", "password": "bob:pass-word!"}
                    ],
                    "upMbps": 100,
                    "downMbps": 200,
                    "disableLossCompensation": true,
                    "congestion": {"type": "bbr", "bbrProfile": "conservative", "initialCwndPackets": 24},
                    "obfs": {"type": "gecko", "password": "gecko-secret-password", "packetSizeBytes": {"min": 400, "max": 900}},
                    "udpRelay": true,
                    "udpIdleTimeoutSecs": 120,
                    "masquerade": {
                        "type": "string",
                        "settings": {
                            "statusCode": 418,
                            "headers": {"Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store"},
                            "content": "teapot"
                        }
                    },
                    "quic": {
                        "maxIdleTimeoutSecs": 45,
                        "maxIncomingStreams": 128,
                        "initStreamReceiveWindowBytes": 1_048_576,
                        "maxStreamReceiveWindowBytes": 4_194_304,
                        "initConnReceiveWindowBytes": 2_097_152,
                        "maxConnReceiveWindowBytes": 8_388_608,
                        "initialPacketSizeBytes": 1350,
                        "disablePathMtuDiscovery": true,
                        "disableStatelessReset": true,
                        "gso": false
                    }
                }
            },
            {
                "tag": "hy2-file",
                "protocol": "hysteria2",
                "listen": {"address": "127.0.0.1", "port": 24010},
                "security": {"type": "tls", "settings": {"alpn": ["h3"], "maxVersion": "1.3", "certificates": cert_pair}},
                "settings": {
                    "users": [{"name": "u1", "password": "pw1-secret"}],
                    "ignoreClientBandwidth": true,
                    "congestion": {"type": "cubic"},
                    "obfs": {"type": "salamander", "password": "sala-secret"},
                    "masquerade": {"type": "file", "settings": {"directory": masq_dir_str}}
                }
            },
            {
                "tag": "hy2-proxy",
                "protocol": "hysteria2",
                "listen": {"address": "127.0.0.1", "port": 24011},
                "security": {"type": "tls", "settings": {"certificates": cert_pair}},
                "settings": {
                    "users": [{"name": "u2", "password": "pw2-secret"}],
                    "masquerade": {
                        "type": "proxy",
                        "settings": {
                            "url": "https://decoy.example:8443/root",
                            "rewriteHost": true,
                            "xForwarded": true,
                            "tls": {"verifyServerNames": ["decoy.example"], "trust": {"systemRoots": true}}
                        }
                    }
                }
            }
        ],
        "outbound": [
            {
                "tag": "hy2-out-direct",
                "protocol": "hysteria2",
                "server": {"address": "edge.example", "port": 24000},
                "security": {"type": "tls", "settings": {"fingerprint": "rustls", "trust": {"systemRoots": true}}},
                "settings": {
                    "password": "alice-secret-password",
                    "upMbps": 50,
                    "downMbps": 150,
                    "obfs": {"type": "gecko", "password": "gecko-secret-password"},
                    "fastOpen": true,
                    "maxUdpPayloadBytes": 1197,
                    "quic": {"keepAliveSecs": 15, "maxIdleTimeoutSecs": 60}
                }
            },
            {
                "tag": "hy2-out-hop",
                "protocol": "hysteria2",
                "security": {
                    "type": "tls",
                    "settings": {"disableSni": true, "verifyServerNames": ["edge.example"], "trust": {"systemRoots": true}}
                },
                "settings": {
                    "password": "alice-secret-password",
                    "tcpRelay": false,
                    "udpRelay": true,
                    "hopping": {"ports": ["24000-24002"], "ips": ["127.0.0.1"], "intervalSecs": 10}
                }
            },
            {
                "tag": "hy2-grp",
                "group": "fallback",
                "settings": {"members": ["hy2-out-direct", "hy2-out-hop"]}
            }
        ],
        "route": {
            "rules": [
                {
                    "when": {"all": [{"inboundProtocol": ["hysteria2"]}, {"inboundUser": ["alice"]}]},
                    "action": {"type": "route", "outbound": "hy2-out-direct"}
                }
            ],
            "final": "hy2-grp"
        }
    });
    let plan = parse_native_config_json(&valid_cfg.to_string()).unwrap();

    let hy2_in = plan.inbounds()[0].hysteria2().unwrap();
    assert_eq!(plan.inbounds()[0].additional_udp_listeners().len(), 2);
    assert_eq!(hy2_in.tls().alpn().iter().map(AsRef::<str>::as_ref).collect::<Vec<_>>(), vec!["h3"]);
    assert_eq!(hy2_in.users().len(), 2);
    assert_eq!(hy2_in.users()[0].account_id(), &*hysteria2_account_id("alice-secret-password"));
    assert!(hy2_in.users()[0].account_id().starts_with("hysteria2:"));
    assert!(!format!("{hy2_in:?}").contains("alice-secret-password"));
    assert!(!format!("{hy2_in:?}").contains("gecko-secret-password"));
    assert_eq!(hy2_in.up_mbps(), 100);
    assert_eq!(hy2_in.down_mbps(), 200);
    assert!(hy2_in.disable_loss_compensation());
    assert!(hy2_in.quic().disable_stateless_reset);
    assert!(!hy2_in.quic().gso);

    let OutboundProtocolPlan::Hysteria2(hy2_out) = plan.outbounds()[0].protocol() else { panic!() };
    assert!(hy2_out.fast_open());
    assert_eq!(hy2_out.max_udp_payload_bytes(), Some(1197));
    assert_eq!(hy2_out.tls().server_name.as_deref(), Some("edge.example"));
    assert!(!format!("{hy2_out:?}").contains("alice-secret-password"));
    assert!(!format!("{hy2_out:?}").contains("gecko-secret-password"));

    let OutboundProtocolPlan::Hysteria2(hy2_hop) = plan.outbounds()[1].protocol() else { panic!() };
    assert!(hy2_hop.disable_sni());
    assert!(hy2_hop.tls().server_name.is_none());
    assert!(hy2_hop.hopping().is_some());
    assert!(!hy2_hop.tcp_relay() && hy2_hop.udp_relay());
    let OutboundProtocolPlan::Group(grp) = plan.outbounds()[2].protocol() else { panic!() };
    assert!(grp.supports_tcp() && grp.supports_udp());

    // Cleanup temp directory
    let _ = std::fs::remove_dir_all(&masq_dir);

    // 2. Warnings: empty users, insecure: true, disableLossCompensation while upMbps == 0, udpRelay: false + udpIdleTimeoutSecs
    let warn_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "hy2-empty",
            "protocol": "hysteria2",
            "listen": {"address": "127.0.0.1", "port": 24020},
            "security": {"type": "tls", "settings": {"certificates": cert_pair}},
            "settings": {"udpRelay": false, "udpIdleTimeoutSecs": 120}
        }],
        "outbound": [{
            "tag": "hy2-insec",
            "protocol": "hysteria2",
            "server": {"address": "127.0.0.1", "port": 24020},
            "security": {"type": "tls", "settings": {"insecure": true}},
            "settings": {"password": "pw", "disableLossCompensation": true, "udpRelay": false, "maxUdpPayloadBytes": 1100}
        }],
        "route": {"final": "hy2-insec"}
    });
    let warn_plan = parse_native_config_json(&warn_cfg.to_string()).unwrap();
    assert!(warn_plan.warnings().iter().any(|w| w.message.contains("no configured users")));
    assert!(warn_plan.warnings().iter().any(|w| w.message.contains("udpIdleTimeoutSecs is ignored")));
    assert!(warn_plan.warnings().iter().any(|w| w.message.contains("disables TLS certificate verification")));
    assert!(warn_plan.warnings().iter().any(|w| w.message.contains("disableLossCompensation is ignored")));
    assert!(warn_plan.warnings().iter().any(|w| w.message.contains("maxUdpPayloadBytes is ignored")));

    // 3. Rejections
    let base_in = json!({
        "tag": "hy2-in",
        "protocol": "hysteria2",
        "listen": {"address": "127.0.0.1", "port": 24030},
        "security": {"type": "tls", "settings": {"certificates": cert_pair}},
        "settings": {"users": [{"name": "a", "password": "pw"}]}
    });
    let base_out = json!({
        "tag": "hy2-out",
        "protocol": "hysteria2",
        "server": {"address": "127.0.0.1", "port": 24030},
        "security": {"type": "tls", "settings": {"insecure": true}},
        "settings": {"password": "pw"}
    });
    let make_doc = |inb: serde_json::Value, outb: serde_json::Value| {
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [inb],
            "outbound": [outb],
            "route": {"final": outb["tag"].as_str().unwrap()}
        })
    };

    let bad_docs = [
        // Inbound: masquerade string statusCode 233 forbidden
        {
            let mut inb = base_in.clone();
            inb["settings"]["masquerade"] = json!({"type": "string", "settings": {"content": "nope", "statusCode": 233}});
            make_doc(inb, base_out.clone())
        },
        // Inbound: ignoreClientBandwidth + upMbps
        {
            let mut inb = base_in.clone();
            inb["settings"]["ignoreClientBandwidth"] = json!(true);
            inb["settings"]["upMbps"] = json!(10);
            make_doc(inb, base_out.clone())
        },
        // Inbound: ALPN non-h3
        {
            let mut inb = base_in.clone();
            inb["security"]["settings"]["alpn"] = json!(["h2"]);
            make_doc(inb, base_out.clone())
        },
        // Inbound: security none forbidden
        {
            let mut inb = base_in.clone();
            inb["security"] = json!({"type": "none"});
            make_doc(inb, base_out.clone())
        },
        // Inbound: keepAliveSecs forbidden on inbound quic
        {
            let mut inb = base_in.clone();
            inb["settings"]["quic"] = json!({"keepAliveSecs": 10});
            make_doc(inb, base_out.clone())
        },
        // Inbound: obfs password too short
        {
            let mut inb = base_in.clone();
            inb["settings"]["obfs"] = json!({"type": "salamander", "password": "abc"});
            make_doc(inb, base_out.clone())
        },
        // Inbound: password contains space
        {
            let mut inb = base_in.clone();
            inb["settings"]["users"][0]["password"] = json!("bad pass");
            make_doc(inb, base_out.clone())
        },
        // Inbound: unixPath forbidden
        {
            let mut inb = base_in.clone();
            inb["listen"] = json!({"unixPath": "/tmp/hy2.sock"});
            make_doc(inb, base_out.clone())
        },
        // Inbound: acceptProxyProtocol forbidden
        {
            let mut inb = base_in.clone();
            inb["listen"]["acceptProxyProtocol"] = json!(true);
            make_doc(inb, base_out.clone())
        },
        // Outbound: non-Chrome fingerprint (firefox / safari / golang / randomized) fail-closed
        {
            let mut outb = base_out.clone();
            outb["security"]["settings"] = json!({"fingerprint": "firefox", "insecure": true});
            make_doc(base_in.clone(), outb)
        },
        {
            let mut outb = base_out.clone();
            outb["security"]["settings"] = json!({"fingerprint": "safari", "insecure": true});
            make_doc(base_in.clone(), outb)
        },
        // Outbound: tcpRelay & udpRelay both false
        {
            let mut outb = base_out.clone();
            outb["settings"]["tcpRelay"] = json!(false);
            outb["settings"]["udpRelay"] = json!(false);
            make_doc(base_in.clone(), outb)
        },
        // Outbound: server.port + hopping.ports conflict
        {
            let mut outb = base_out.clone();
            outb["settings"]["hopping"] = json!({"ports": ["24000"], "intervalSecs": 10});
            make_doc(base_in.clone(), outb)
        },
        // Outbound: maxVersion 1.2 forbidden
        {
            let mut outb = base_out.clone();
            outb["security"]["settings"] = json!({"maxVersion": "1.2", "insecure": true});
            make_doc(base_in.clone(), outb)
        },
        // Outbound: ALPN [] forbidden
        {
            let mut outb = base_out.clone();
            outb["security"]["settings"] = json!({"alpn": [], "insecure": true});
            make_doc(base_in.clone(), outb)
        },
    ];
    for (idx, doc) in bad_docs.iter().enumerate() {
        assert!(
            parse_native_config_json(&doc.to_string()).is_err(),
            "bad case #{idx} unexpectedly parsed"
        );
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end Hysteria Realm coordinator and settings contract matrix"
)]
fn hysteria_realm_coordinator_and_settings_realm_contract() {
    use std::time::{SystemTime, UNIX_EPOCH};
    use crate::native::{parse_api_user_create_request, parse_api_user_patch_request};

    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("weneed-c215-realm-test-{uniq}"));
    std::fs::create_dir_all(&dir).unwrap();
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    let cert_pem = "-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----\n";
    let key_pem = "-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----\n";
    std::fs::write(&cert_path, cert_pem).unwrap();
    std::fs::write(&key_path, key_pem).unwrap();
    let cert_pair = json!([{"certFile": cert_path, "keyFile": key_path}]);

    // 1. Standalone hysteriaRealm coordinator without route or outbound (zero-route exemption)
    let standalone_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "realm-srv",
            "protocol": "hysteriaRealm",
            "listen": {"address": "127.0.0.1", "port": 24400},
            "security": {"type": "tls", "settings": {"certificates": cert_pair}},
            "settings": {
                "users": [{"name": "alice", "token": "secret-tok-1", "maxRealms": 2}],
                "sessionTtlSecs": 90,
                "maxPendingAttemptsPerRealm": 8
            }
        }]
    });
    let standalone = parse_native_config_json(&standalone_cfg.to_string()).unwrap();
    assert!(standalone.outbounds().is_empty());
    assert!(standalone.routing().is_none());
    let realm_in = standalone.inbounds()[0].hysteria_realm().unwrap();
    assert_eq!(realm_in.users().len(), 1);
    assert_eq!(realm_in.users()[0].max_realms, 2);
    assert!(realm_in.users()[0].account_id.starts_with("hysteriaRealm:"));
    assert!(!format!("{realm_in:?}").contains("secret-tok-1"));
    assert_eq!(realm_in.session_ttl_secs(), 90);
    assert_eq!(realm_in.max_pending_attempts_per_realm(), 8);

    // 2. sniRouter targeting only hysteriaRealm TLS also exempt from route/outbound
    let sni_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "sni-in",
                "protocol": "sniRouter",
                "listen": {"address": "127.0.0.1", "port": 24401},
                "settings": {"rules": [{"sni": ["realm.example.test"], "inbound": "realm-inner"}]}
            },
            {
                "tag": "realm-inner",
                "protocol": "hysteriaRealm",
                "security": {"type": "tls", "settings": {"certificates": cert_pair}},
                "settings": {"users": [{"name": "bob", "token": "bob-tok"}]}
            }
        ]
    });
    let sni_plan = parse_native_config_json(&sni_cfg.to_string()).unwrap();
    assert!(sni_plan.routing().is_none());

    // 3. hysteria2 inbound + outbound with settings.realm, SNI fallback from serverUrl, detour resolution & warnings
    let full_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "dns": {
            "resolvers": [
                {"tag": "sys", "type": "system"},
                {"tag": "fake", "type": "fakeIp", "settings": {"ipv4Range": "198.18.0.0/16"}}
            ],
            "final": "sys"
        },
        "inbound": [
            {
                "tag": "socks-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 24410},
                "settings": {"versions": ["5"], "udpRelay": false}
            },
            {
                "tag": "hy2-realm-in",
                "protocol": "hysteria2",
                "listen": {"address": "127.0.0.1", "port": 24411},
                "security": {"type": "tls", "settings": {"certificates": cert_pair}},
                "settings": {
                    "users": [{"name": "u1", "password": "pw1"}],
                    "realm": {
                        "serverUrl": "https://realm.example.test:24400",
                        "token": "in-realm-tok",
                        "realmId": "home_node-1",
                        "stunServers": ["127.0.0.1"],
                        "ipMode": "v4",
                        "portMapping": {"enabled": false, "lifetimeSecs": 300},
                        "heartbeatIntervalSecs": 20,
                        "detour": "direct-out",
                        "domainResolver": "sys"
                    }
                }
            }
        ],
        "outbound": [
            {"tag": "direct-out", "protocol": "direct"},
            {
                "tag": "hy2-realm-out",
                "protocol": "hysteria2",
                "security": {"type": "tls", "settings": {"trust": {"caCertFiles": [cert_path]}}},
                "settings": {
                    "password": "pw1",
                    "realm": {
                        "serverUrl": "http://198.51.100.10:8080/relay",
                        "token": "out-realm-tok",
                        "realmId": "home_node-1",
                        "stunServers": ["stun.example.test:19302"],
                        "detour": "direct-out",
                        "domainResolver": "sys"
                    }
                }
            }
        ],
        "route": {"final": "hy2-realm-out"}
    });
    let parsed_full = parse_native_config_json(&full_cfg.to_string()).unwrap();
    let hy2_in = parsed_full.inbounds()[1].hysteria2().unwrap();
    let in_realm = hy2_in.realm().unwrap();
    assert_eq!(in_realm.stun_servers()[0].port, 3478);
    assert_eq!(in_realm.heartbeat_interval_secs(), Some(20));
    assert_eq!(in_realm.detour_index(), Some(0));
    assert!(!format!("{in_realm:?}").contains("in-realm-tok"));
    assert!(parsed_full.warnings().iter().any(|w| w.message.contains("portMapping.enabled is false")));
    assert!(parsed_full.warnings().iter().any(|w| w.message.contains("plaintext http:// outside loopback")));

    let crate::OutboundProtocolPlan::Hysteria2(hy2_out) = parsed_full.outbounds()[1].protocol() else {
        panic!("expected hysteria2 outbound")
    };
    assert!(hy2_out.direct_endpoint().is_none());
    assert_eq!(hy2_out.tls().server_name.as_deref(), Some("198.51.100.10"));
    assert_eq!(hy2_out.realm().unwrap().base_path(), "/relay");

    // 4. Rejections
    let bad_realm_docs = [
        // hysteriaRealm UDP listen rejected
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "r", "protocol": "hysteriaRealm", "listen": {"address": "127.0.0.1", "port": 24420, "networks": ["udp"]}}]
        }),
        // hysteriaRealm reality rejected
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "r", "protocol": "hysteriaRealm", "listen": {"address": "127.0.0.1", "port": 24420}, "security": {"type": "reality", "settings": {"privateKey": "aa", "shortIds": ["aa"], "dest": "127.0.0.1:443"}}}]
        }),
        // hysteria2 outbound realm + server conflict
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 24421}}],
            "outbound": [{
                "tag": "h",
                "protocol": "hysteria2",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {"type": "tls", "settings": {"insecure": true}},
                "settings": {"password": "pw", "realm": {"serverUrl": "http://127.0.0.1:8080", "token": "t", "realmId": "r1", "stunServers": ["127.0.0.1:3478"]}}
            }],
            "route": {"final": "h"}
        }),
        // outbound realm heartbeatIntervalSecs rejected
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 24421}}],
            "outbound": [{
                "tag": "h",
                "protocol": "hysteria2",
                "security": {"type": "tls", "settings": {"insecure": true}},
                "settings": {"password": "pw", "realm": {"serverUrl": "http://127.0.0.1:8080", "token": "t", "realmId": "r1", "stunServers": ["127.0.0.1:3478"], "heartbeatIntervalSecs": 10}}
            }],
            "route": {"final": "h"}
        }),
        // outbound realm.detour -> group -> hy2 cycle rejected
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 24421}}],
            "outbound": [
                {
                    "tag": "h",
                    "protocol": "hysteria2",
                    "security": {"type": "tls", "settings": {"insecure": true}},
                    "settings": {"password": "pw", "realm": {"serverUrl": "http://127.0.0.1:8080", "token": "t", "realmId": "r1", "stunServers": ["127.0.0.1:3478"], "detour": "grp"}}
                },
                {"tag": "grp", "group": "selector", "settings": {"members": ["h"], "default": "h"}}
            ],
            "route": {"final": "grp"}
        }),
        // fakeIp domainResolver rejected
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "dns": {"resolvers": [{"tag": "fake", "type": "fakeIp", "settings": {"ipv4Range": "198.18.0.0/16"}}], "final": "fake"},
            "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 24421}}],
            "outbound": [{
                "tag": "h",
                "protocol": "hysteria2",
                "security": {"type": "tls", "settings": {"insecure": true}},
                "settings": {"password": "pw", "realm": {"serverUrl": "http://127.0.0.1:8080", "token": "t", "realmId": "r1", "stunServers": ["127.0.0.1:3478"], "domainResolver": "fake"}}
            }],
            "route": {"final": "h"}
        }),
        // multi-port inbound + realm rejected
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "hi",
                "protocol": "hysteria2",
                "listen": {"address": "127.0.0.1", "port": "24430-24431"},
                "security": {"type": "tls", "settings": {"certificates": cert_pair}},
                "settings": {"users": [{"name": "a", "password": "pw"}], "realm": {"serverUrl": "http://127.0.0.1:8080", "token": "t", "realmId": "r1", "stunServers": ["127.0.0.1"]}}
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        }),
    ];
    for (idx, doc) in bad_realm_docs.iter().enumerate() {
        assert!(
            parse_native_config_json(&doc.to_string()).is_err(),
            "bad realm case #{idx} unexpectedly parsed"
        );
    }

    // 5. API token & maxRealms parsing
    let api_create = parse_api_user_create_request(
        br#"{"name":"ruser","token":"tok-123","maxRealms":3,"enabled":true}"#,
    )
    .unwrap();
    assert_eq!(api_create.token.as_ref().map(|v| v.as_str()), Some("tok-123"));
    assert_eq!(api_create.max_realms, Some(3));
    let api_patch = parse_api_user_patch_request(br#"{"maxRealms":5,"enabled":false}"#).unwrap();
    assert_eq!(api_patch.max_realms, Some(5));
    assert_eq!(api_patch.enabled, Some(false));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end Trojan inbound/outbound, carriers, mux, shadowsocks, and live CRUD matrix"
)]
fn trojan_inbound_outbound_validation_security_carriers_mux_ss_and_warnings() {
    use crate::native::{
        TrojanLiveUserInput, TrojanShadowsocksCipher, trojan_account_id, trojan_password_sha224_hex,
        validate_trojan_live_password, validate_trojan_live_user,
    };
    use crate::{VisionPaddingPlan, VlessFlow};
    use crate::{
        OutboundProtocolPlan, StreamSecurityPlan, TunHostPlatform,
        parse_native_config_json_for_platform,
    };

    let cert_pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    let key_pem = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
    let cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "connectionPolicy": {
                "profiles": {
                    "strict": {"handshakeTimeoutSecs": 4}
                }
            }
        },
        "inbound": [{
            "tag": "trojan-in-tcp",
            "protocol": "trojan",
            "listen": {"address": "127.0.0.1", "port": 18443},
            "security": {
                "type": "tls",
                "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}
            },
            "multiplex": {"enabled": true, "requirePadding": true},
            "settings": {
                "users": [
                    {"password": "  pw with spaces  ", "name": "alice"},
                    {"password": "pw2", "name": "alice", "policy": "strict"},
                    {"password": "pw3"}
                ],
                "fallbacks": [
                    {"dest": "127.0.0.1:8080"},
                    {"sni": "A.Example.COM.", "alpn": "HTTP/1.1", "dest": "127.0.0.1:8081", "proxyProtocol": 1},
                    {"sni": "a.example.com", "alpn": "http/1.1", "path": "/App", "dest": "127.0.0.1:8082", "proxyProtocol": 2}
                ]
            }
        }],
        "outbound": [
            {
                "tag": "trojan-out-tls",
                "protocol": "trojan",
                "server": {"address": "127.0.0.1", "port": 18443},
                "security": {
                    "type": "tls",
                    "settings": {"serverName": "proxy.example", "trust": {"systemRoots": true}}
                },
                "multiplex": {"enabled": true, "protocol": "h2mux", "onlyTcp": true},
                "settings": {"password": "  pw with spaces  "}
            },
            {
                "tag": "trojan-out-udp-only",
                "protocol": "trojan",
                "server": {"address": "127.0.0.1", "port": 18443},
                "security": {
                    "type": "tls",
                    "settings": {"serverName": "proxy.example", "alpn": [], "trust": {"systemRoots": true}}
                },
                "settings": {"password": "pw2", "tcpRelay": false, "udpRelay": true}
            },
            {
                "tag": "trojan-out-tcp-only-muxcool",
                "protocol": "trojan",
                "server": {"address": "127.0.0.1", "port": 18443},
                "security": {"type": "none"},
                "multiplex": {"enabled": true, "protocol": "muxCool", "maxStreamsPerConnection": 4},
                "settings": {
                    "password": "pw3",
                    "udpRelay": false,
                    "shadowsocks": {"method": "chacha20-ietf-poly1305", "password": "ss-secret"}
                }
            },
            {
                "tag": "trojan-grp",
                "group": "selector",
                "settings": {"members": ["trojan-out-udp-only", "trojan-out-tcp-only-muxcool"]}
            }
        ],
        "route": {
            "rules": [{
                "when": {
                    "all": [
                        {"inboundProtocol": ["trojan"]},
                        {"inboundUser": ["alice"]}
                    ]
                },
                "action": {"type": "route", "outbound": "trojan-out-tls"}
            }],
            "final": "trojan-grp"
        }
    });

    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    let in_trj = plan.inbounds()[0].trojan().unwrap();
    assert_eq!(in_trj.users().len(), 3);
    assert_eq!(in_trj.users()[0].password(), "  pw with spaces  ");
    assert_eq!(
        in_trj.users()[0].password_sha224_hex(),
        &trojan_password_sha224_hex("  pw with spaces  ")
    );
    assert_eq!(in_trj.users()[0].account_id(), &*trojan_account_id("  pw with spaces  "));
    assert!(in_trj.users()[0].account_id().starts_with("trojan:"));
    assert_eq!(in_trj.users()[0].account_id().len(), "trojan:".len() + 12);
    assert!(in_trj.trojan_go_mux());
    assert!(in_trj.udp_relay());
    assert!(in_trj.multiplex().is_some_and(|m| m.require_padding));
    let hash_hex0 = std::str::from_utf8(in_trj.users()[0].password_sha224_hex()).unwrap();
    let dbg_u0 = format!("{:?}", in_trj.users()[0]);
    assert!(!dbg_u0.contains("pw with spaces") && !dbg_u0.contains(hash_hex0));

    // Omitted inbound ALPN stays []; omitted outbound bare TCP TLS ALPN defaults to ["h2", "http/1.1"].
    let StreamSecurityPlan::Tls(srv_tls) = plan.inbounds()[0].stream().unwrap().security() else {
        panic!()
    };
    assert!(matches!(srv_tls.raw_server().unwrap().alpn(), []));
    let StreamSecurityPlan::Tls(cli_tls0) = plan.outbounds()[0].stream().unwrap().security() else {
        panic!()
    };
    assert_eq!(
        cli_tls0
            .raw_client()
            .unwrap()
            .alpn()
            .iter()
            .map(AsRef::<str>::as_ref)
            .collect::<Vec<_>>(),
        vec!["h2", "http/1.1"]
    );
    let StreamSecurityPlan::Tls(cli_tls1) = plan.outbounds()[1].stream().unwrap().security() else {
        panic!()
    };
    assert!(matches!(cli_tls1.raw_client().unwrap().alpn(), []));

    // Outbound SS + MuxCool + Debug redaction + group relay projection.
    let OutboundProtocolPlan::Trojan(out0) = plan.outbounds()[0].protocol() else { panic!() };
    assert!(out0.native().unwrap().multiplex().is_some_and(|m| m.only_tcp));
    let OutboundProtocolPlan::Trojan(out2) = plan.outbounds()[2].protocol() else { panic!() };
    let n2 = out2.native().unwrap();
    assert_eq!(
        n2.shadowsocks().unwrap().method(),
        TrojanShadowsocksCipher::ChaCha20Poly1305
    );
    assert_eq!(n2.multiplex().unwrap().max_streams_per_connection, 4);
    assert!(!out2.udp_relay());
    let trojan_debug = format!("{n2:?}");
    assert!(!trojan_debug.contains("pw3") && !trojan_debug.contains("ss-secret"));
    let OutboundProtocolPlan::Group(grp) = plan.outbounds()[3].protocol() else { panic!() };
    assert!(grp.supports_tcp());
    assert!(grp.supports_udp());

    // Multi-carrier + H3 hopping + SS cipher default (aes-128-gcm) + REALITY.
    let carriers_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "in-ws", "protocol": "trojan",
            "listen": {"address": "127.0.0.1", "port": 18444},
            "transport": {"type": "ws", "settings": {"path": "/ws"}},
            "security": {"type": "tls", "settings": {"minVersion": "1.3", "sessionTickets": false, "certificates": [{"cert": cert_pem, "key": key_pem}]}},
            "settings": {"users": [{"password": "p1"}], "shadowsocks": {"password": "ss1"}, "trojanGoMux": false}
        }],
        "outbound": [
            {
                "tag": "out-h3", "protocol": "trojan",
                "security": {"type": "tls", "settings": {"serverName": "h3.example", "trust": {"systemRoots": true}}},
                "transport": {
                    "type": "xhttp",
                    "settings": {
                        "httpVersion": "h3",
                        "quic": {"hopping": {"ips": ["127.0.0.1"], "ports": ["20001-20002"], "intervalSecs": 5}}
                    }
                },
                "settings": {"password": "p1", "shadowsocks": {"password": "ss1"}}
            },
            {
                "tag": "out-mkcp", "protocol": "trojan",
                "server": {"address": "127.0.0.1", "port": 18445},
                "security": {"type": "none"},
                "transport": {"type": "mkcp"},
                "settings": {"password": "p1"}
            },
            {
                "tag": "out-grpc", "protocol": "trojan",
                "server": {"address": "127.0.0.1", "port": 18446},
                "security": {"type": "tls", "settings": {"minVersion": "1.3", "sessionTickets": false, "serverName": "g.example", "trust": {"systemRoots": true}}},
                "transport": {"type": "grpc", "settings": {"multiMode": true}},
                "settings": {"password": "p1"}
            },
            {
                "tag": "out-quic", "protocol": "trojan",
                "server": {"address": "127.0.0.1", "port": 18447},
                "security": {"type": "tls", "settings": {"serverName": "q.example", "trust": {"systemRoots": true}}},
                "transport": {"type": "quic"},
                "settings": {"password": "p1"}
            }
        ],
        "route": {"final": "out-h3"}
    });
    let cplan = parse_native_config_json(&carriers_cfg.to_string()).unwrap();
    let cin = cplan.inbounds()[0].trojan().unwrap();
    assert!(!cin.trojan_go_mux());
    assert_eq!(cin.shadowsocks().unwrap().method(), TrojanShadowsocksCipher::Aes128Gcm);

    // Warn about empty users and grade inbound and outbound exposure as high for plaintext and medium for SS without PFS.
    let warn_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {"tag": "in-plain", "protocol": "trojan", "listen": {"address": "0.0.0.0", "port": 18501}},
            {"tag": "in-ss", "protocol": "trojan", "listen": {"address": "0.0.0.0", "port": 18502}, "settings": {"users": [{"password": "p"}], "shadowsocks": {"password": "sp"}}}
        ],
        "outbound": [
            {"tag": "out-plain", "protocol": "trojan", "server": {"address": "1.1.1.1", "port": 443}, "security": {"type": "none"}, "settings": {"password": "p"}},
            {"tag": "out-ss", "protocol": "trojan", "server": {"address": "1.1.1.1", "port": 443}, "security": {"type": "none"}, "settings": {"password": "p", "shadowsocks": {"method": "aes-256-gcm", "password": "sp"}}}
        ],
        "route": {"final": "out-plain"}
    });
    let wplan = parse_native_config_json(&warn_cfg.to_string()).unwrap();
    assert!(wplan.warnings().iter().any(|w| w.message.contains("no configured users")));
    assert!(wplan.warnings().iter().any(|w| w.message.contains("high severity:") && w.message.contains("trojan inbound")));
    assert!(wplan.warnings().iter().any(|w| w.message.contains("medium severity") && w.message.contains("trojan inbound")));
    assert!(wplan.warnings().iter().any(|w| w.message.contains("high severity:") && w.message.contains("trojan outbound")));
    assert!(wplan.warnings().iter().any(|w| w.message.contains("medium severity") && w.message.contains("trojan outbound")));

    // Rejections (missing security/type, none extras, SS-2022/enabled, fallbacks+ws, fallbacks+ss, dup pw, forbidden fields, both relays false).
    let min_in = json!([{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 18080}, "settings": {"versions": ["5"], "udpRelay": false}}]);
    let min_out = json!([{"tag": "d", "protocol": "direct"}]);
    for (label, bad_cfg) in [
        ("missing security", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":min_in,"outbound":[{"tag":"t","protocol":"trojan","server":{"address":"127.0.0.1","port":443},"settings":{"password":"p"}}],"route":{"final":"t"}})),
        ("missing security.type", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":min_in,"outbound":[{"tag":"t","protocol":"trojan","server":{"address":"127.0.0.1","port":443},"security":{},"settings":{"password":"p"}}],"route":{"final":"t"}})),
        ("none with settings", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":min_in,"outbound":[{"tag":"t","protocol":"trojan","server":{"address":"127.0.0.1","port":443},"security":{"type":"none","settings":{}},"settings":{"password":"p"}}],"route":{"final":"t"}})),
        ("none with timeout", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":min_in,"outbound":[{"tag":"t","protocol":"trojan","server":{"address":"127.0.0.1","port":443},"security":{"type":"none","handshakeTimeoutSecs":5},"settings":{"password":"p"}}],"route":{"final":"t"}})),
        ("ss-2022 rejected", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":min_in,"outbound":[{"tag":"t","protocol":"trojan","server":{"address":"127.0.0.1","port":443},"security":{"type":"none"},"settings":{"password":"p","shadowsocks":{"method":"2022-blake3-aes-128-gcm","password":"sp"}}}],"route":{"final":"t"}})),
        ("ss short chacha20-poly1305 outbound rejected", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":min_in,"outbound":[{"tag":"t","protocol":"trojan","server":{"address":"127.0.0.1","port":443},"security":{"type":"none"},"settings":{"password":"p","shadowsocks":{"method":"chacha20-poly1305","password":"sp"}}}],"route":{"final":"t"}})),
        ("ss short chacha20-poly1305 inbound rejected", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"t","protocol":"trojan","listen":{"address":"127.0.0.1","port":18451},"settings":{"shadowsocks":{"method":"chacha20-poly1305","password":"sp"}}}],"outbound":min_out,"route":{"final":"d"}})),
        ("ss unknown enabled", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":min_in,"outbound":[{"tag":"t","protocol":"trojan","server":{"address":"127.0.0.1","port":443},"security":{"type":"none"},"settings":{"password":"p","shadowsocks":{"enabled":true,"password":"sp"}}}],"route":{"final":"t"}})),
        ("passwordHash rejected", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":min_in,"outbound":[{"tag":"t","protocol":"trojan","server":{"address":"127.0.0.1","port":443},"security":{"type":"none"},"settings":{"passwordHash":"0123"}}],"route":{"final":"t"}})),
        ("flow rejected", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":min_in,"outbound":[{"tag":"t","protocol":"trojan","server":{"address":"127.0.0.1","port":443},"security":{"type":"none"},"settings":{"password":"p","flow":"xtls-rprx-vision"}}],"route":{"final":"t"}})),
        ("both relays false", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":min_in,"outbound":[{"tag":"t","protocol":"trojan","server":{"address":"127.0.0.1","port":443},"security":{"type":"none"},"settings":{"password":"p","tcpRelay":false,"udpRelay":false}}],"route":{"final":"t"}})),
        ("whitespace password", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":min_in,"outbound":[{"tag":"t","protocol":"trojan","server":{"address":"127.0.0.1","port":443},"security":{"type":"none"},"settings":{"password":" \t "}}],"route":{"final":"t"}})),
        ("inbound fallbacks+ws", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"t","protocol":"trojan","listen":{"address":"127.0.0.1","port":18450},"transport":{"type":"ws"},"settings":{"fallbacks":[{"dest":"127.0.0.1:80"}]}}],"outbound":min_out,"route":{"final":"d"}})),
        ("inbound fallbacks+ss", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"t","protocol":"trojan","listen":{"address":"127.0.0.1","port":18450},"settings":{"shadowsocks":{"password":"sp"},"fallbacks":[{"dest":"127.0.0.1:80"}]}}],"outbound":min_out,"route":{"final":"d"}})),
        ("inbound dup hash", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"t","protocol":"trojan","listen":{"address":"127.0.0.1","port":18450},"settings":{"users":[{"password":"dup","name":"a"},{"password":"dup","name":"b"}]}}],"outbound":min_out,"route":{"final":"d"}})),
    ] {
        assert!(parse_native_config_json(&bad_cfg.to_string()).is_err(), "expected error for {label}");
    }

    // Unix listen/outbound on Linux + live user CRUD validator.
    let unix_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "trj-unix-in", "protocol": "trojan",
            "listen": {"unixPath": "/tmp/trojan-in.sock", "unixMode": "0660"},
            "settings": {"users": [{"password": "u1"}], "fallbacks": [{"dest": "@fb"}]}
        }],
        "outbound": [{
            "tag": "trj-unix-out", "protocol": "trojan",
            "server": {"unixPath": "/tmp/trojan-out.sock"},
            "security": {"type": "tls", "settings": {"serverName": "unix.example", "trust": {"systemRoots": true}}},
            "settings": {"password": "u1"}
        }],
        "route": {"final": "trj-unix-out"}
    });
    let linux_plan = parse_native_config_json_for_platform(
        &unix_cfg.to_string(),
        None,
        TunHostPlatform::Linux,
    )
    .unwrap();
    assert_eq!(
        linux_plan.inbounds()[0].trojan().unwrap().unix_listen(),
        Some(("/tmp/trojan-in.sock", Some(0o660)))
    );

    let existing = [trojan_password_sha224_hex("pw1")];
    let live_ok = validate_trojan_live_user(
        &TrojanLiveUserInput {
            password: "pw2",
            name: "bob",
            flow: None,
            vision_padding: None,
            enabled: true,
            not_before_unix_ms: None,
            expires_at_unix_ms: None,
            policy: None,
        },
        &existing,
        true,
        None,
        VisionPaddingPlan::default(),
        plan.connection_policy(),
    )
    .unwrap();
    assert_eq!(live_ok.flow, VlessFlow::None);
    assert!(live_ok.account_id.starts_with("trojan:"));
    assert!(validate_trojan_live_password("pw1", None, &existing).is_err());
    assert!(validate_trojan_live_password("pw1", Some(existing[0]), &existing).is_ok());
    assert_eq!(TrojanShadowsocksCipher::ChaCha20Poly1305.as_str(), "chacha20-ietf-poly1305");
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end Trojan Vision validation, redaction, and live CRUD matrix"
)]
fn trojan_vision_validation_and_redaction() {
    use crate::native::{
        TrojanLiveUserInput, trojan_password_sha224_hex, trojan_vision_sync_marker,
        validate_trojan_live_flow, validate_trojan_live_user,
    };
    use crate::{
        OutboundProtocolPlan, StreamSecurityPlan, TlsVersions, VisionPaddingPlan, VlessFlow,
        parse_native_config_json,
    };

    let cert_pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    let key_pem = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
    let reality_priv = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let reality_pub = "BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB";

    // Positive: mixed inbound (vision + plain fallback user + fallbacks), auto TLS 1.3 outbound + xudpMux.
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "trj-vision-mixed",
                "protocol": "trojan",
                "listen": {"address": "127.0.0.1", "port": 18460},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                "multiplex": {"enabled": true},
                "settings": {
                    "flow": "vision",
                    "visionPadding": {"longThresholdBytes": 700, "longMaxBytes": 1200},
                    "trojanGoMux": true,
                    "users": [
                        {"password": "VisPassword", "name": "vuser", "visionPadding": {"shortMaxBytes": 128}},
                        {"password": "PlainPassword", "name": "puser", "flow": ""}
                    ],
                    "fallbacks": [{"dest": "127.0.0.1:8080"}]
                }
            },
            {
                "tag": "trj-vision-all",
                "protocol": "trojan",
                "listen": {"address": "127.0.0.1", "port": 18461},
                "security": {
                    "type": "reality",
                    "settings": {
                        "dest": "127.0.0.1:443",
                        "serverNames": ["vision.example"],
                        "privateKey": reality_priv,
                        "shortIds": ["0102030405060708"]
                    }
                },
                "multiplex": {"enabled": true},
                "settings": {
                    "trojanGoMux": true,
                    "users": [
                        {"password": "OnlyVis", "flow": "vision"}
                    ]
                }
            }
        ],
        "outbound": [
            {
                "tag": "trj-out-vis-tls",
                "protocol": "trojan",
                "server": {"address": "127.0.0.1", "port": 18460},
                "security": {"type": "tls", "settings": {"serverName": "v.example", "trust": {"systemRoots": true}}},
                "settings": {
                    "password": "VisPassword",
                    "flow": "vision",
                    "visionPadding": {"longThresholdBytes": 800, "longMinBytes": 950, "longMaxBytes": 1300, "shortMaxBytes": 64},
                    "xudpMux": {"enabled": true, "maxConnections": 2, "maxSessionsPerConnection": 8}
                }
            },
            {
                "tag": "trj-out-vis-reality",
                "protocol": "trojan",
                "server": {"address": "127.0.0.1", "port": 18461},
                "security": {"type": "reality", "settings": {"serverName": "vision.example", "publicKey": reality_pub, "shortId": "0102030405060708"}},
                "settings": {
                    "password": "OnlyVis",
                    "flow": "vision",
                    "xudpMux": {"enabled": false, "maxConnections": 3}
                }
            }
        ],
        "route": {"final": "trj-out-vis-tls"}
    });

    let plan = parse_native_config_json(&cfg.to_string()).unwrap();

    // Mixed inbound: inheritance and no all-vision mux warning because plain user is active.
    let mixed_in = plan.inbounds()[0].trojan().unwrap();
    assert!(mixed_in.allows_vision());
    assert_eq!(mixed_in.default_flow(), Some(VlessFlow::Vision));
    assert_eq!(mixed_in.users()[0].flow(), VlessFlow::Vision);
    assert_eq!(
        mixed_in.users()[0].vision_padding(),
        VisionPaddingPlan {
            long_threshold_bytes: 700,
            long_min_bytes: 900,
            long_max_bytes: 1200,
            short_max_bytes: 128,
        }
    );
    assert_eq!(mixed_in.users()[1].flow(), VlessFlow::None);
    assert_eq!(mixed_in.users()[1].vision_padding(), VisionPaddingPlan::default());
    assert!(!plan.warnings().iter().any(|w| w.path.contains("inbound[0]") && w.message.contains("all active accounts use flow \"vision\"")));

    // All-vision inbound emits warnings for multiplex and explicit trojanGoMux: true.
    assert!(plan.warnings().iter().any(|w| w.path.contains("inbound[1].multiplex") && w.message.contains("flow \"vision\"")));
    assert!(plan.warnings().iter().any(|w| w.path.contains("inbound[1].settings.trojanGoMux") && w.message.contains("flow \"vision\"")));

    // Outbound TLS 1.3 auto-derivation + xudpMux + Debug redaction.
    let OutboundProtocolPlan::Trojan(out0) = plan.outbounds()[0].protocol() else { panic!() };
    let out0 = out0.native().unwrap();
    assert_eq!(out0.flow(), VlessFlow::Vision);
    assert_eq!(
        out0.vision_padding(),
        VisionPaddingPlan {
            long_threshold_bytes: 800,
            long_min_bytes: 950,
            long_max_bytes: 1300,
            short_max_bytes: 64,
        }
    );
    let xm = out0.xudp_mux().unwrap();
    assert!(xm.enabled);
    assert_eq!((xm.max_connections, xm.max_sessions_per_connection), (2, 8));
    let StreamSecurityPlan::Tls(out0_tls) = plan.outbounds()[0].stream().unwrap().security() else { panic!() };
    assert_eq!(out0_tls.raw_client().unwrap().options().versions, TlsVersions::Tls13);

    // Inactive xudpMux warning on out1.
    let OutboundProtocolPlan::Trojan(out1) = plan.outbounds()[1].protocol() else { panic!() };
    assert!(out1.native().unwrap().xudp_mux().is_none());
    assert!(plan.warnings().iter().any(|w| w.path.contains("outbound[1].settings.xudpMux")));

    // Neutral sync marker domain separation & case sensitivity + Debug redaction.
    let m_vis = trojan_vision_sync_marker("VisPassword");
    let m_lower = trojan_vision_sync_marker("vispassword");
    assert_ne!(m_vis, m_lower);
    assert_eq!(out0.vision_sync_marker(), &m_vis);
    assert_eq!(mixed_in.users()[0].vision_sync_marker(), &m_vis);
    let debug_dump = format!("{plan:?}");
    let hex_marker: String = m_vis
        .iter()
        .fold(String::with_capacity(m_vis.len() * 2), |mut acc, b| {
            std::fmt::Write::write_fmt(&mut acc, format_args!("{b:02x}")).unwrap();
            acc
        });
    assert!(!debug_dump.contains("VisPassword"));
    assert!(!debug_dump.contains("OnlyVis"));
    assert!(!debug_dump.contains(&hex_marker));

    // Live CRUD Vision validation.
    let live_vis = validate_trojan_live_user(
        &TrojanLiveUserInput {
            password: "LiveVis",
            name: "lv",
            flow: Some("vision"),
            vision_padding: Some(VisionPaddingPlan::default()),
            enabled: true,
            not_before_unix_ms: None,
            expires_at_unix_ms: None,
            policy: None,
        },
        &[trojan_password_sha224_hex("VisPassword")],
        true,
        None,
        VisionPaddingPlan::default(),
        plan.connection_policy(),
    )
    .unwrap();
    assert_eq!(live_vis.flow, VlessFlow::Vision);
    assert_eq!(live_vis.vision_sync_marker, trojan_vision_sync_marker("LiveVis"));
    assert!(validate_trojan_live_user(
        &TrojanLiveUserInput {
            password: "LiveVisBad",
            name: "lv2",
            flow: Some("vision"),
            vision_padding: None,
            enabled: true,
            not_before_unix_ms: None,
            expires_at_unix_ms: None,
            policy: None,
        },
        &[],
        false,
        None,
        VisionPaddingPlan::default(),
        plan.connection_policy(),
    ).is_err());
    assert!(validate_trojan_live_flow(Some("vision"), false).is_err());
    assert_eq!(validate_trojan_live_flow(Some("vision"), true).unwrap(), Some(VlessFlow::Vision));

    // Rejection matrix for Trojan Vision.
    let ok_out_tls = json!([{"tag":"t","protocol":"trojan","server":{"address":"127.0.0.1","port":18460},"security":{"type":"tls","settings":{"serverName":"v.example","trust":{"systemRoots":true}}},"settings":{"password":"p"}}]);
    let ok_in_tls = json!([{"tag":"ti","protocol":"trojan","listen":{"address":"127.0.0.1","port":18465},"security":{"type":"tls","settings":{"certificates":[{"cert":cert_pem,"key":key_pem}]}},"settings":{"users":[{"password":"p"}]}}]);
    for (label, bad_cfg) in [
        ("in bad flow", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"ti","protocol":"trojan","listen":{"address":"127.0.0.1","port":18465},"security":{"type":"tls","settings":{"certificates":[{"cert":cert_pem,"key":key_pem}]}},"settings":{"flow":"xtls-rprx-vision","users":[{"password":"p"}]}}],"outbound":ok_out_tls,"route":{"final":"t"}})),
        ("in settings.visionPadding without vision", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"ti","protocol":"trojan","listen":{"address":"127.0.0.1","port":18465},"security":{"type":"tls","settings":{"certificates":[{"cert":cert_pem,"key":key_pem}]}},"settings":{"visionPadding":{},"users":[{"password":"p"}]}}],"outbound":ok_out_tls,"route":{"final":"t"}})),
        ("in user visionPadding with flow override empty", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"ti","protocol":"trojan","listen":{"address":"127.0.0.1","port":18465},"security":{"type":"tls","settings":{"certificates":[{"cert":cert_pem,"key":key_pem}]}},"settings":{"flow":"vision","users":[{"password":"p","flow":"","visionPadding":{}}]}}],"outbound":ok_out_tls,"route":{"final":"t"}})),
        ("in invalid padding order min<thresh", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"ti","protocol":"trojan","listen":{"address":"127.0.0.1","port":18465},"security":{"type":"tls","settings":{"certificates":[{"cert":cert_pem,"key":key_pem}]}},"settings":{"flow":"vision","visionPadding":{"longThresholdBytes":950,"longMinBytes":900},"users":[{"password":"p"}]}}],"outbound":ok_out_tls,"route":{"final":"t"}})),
        ("in zero shortMaxBytes", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"ti","protocol":"trojan","listen":{"address":"127.0.0.1","port":18465},"security":{"type":"tls","settings":{"certificates":[{"cert":cert_pem,"key":key_pem}]}},"settings":{"flow":"vision","visionPadding":{"shortMaxBytes":0},"users":[{"password":"p"}]}}],"outbound":ok_out_tls,"route":{"final":"t"}})),
        ("in vision + shadowsocks", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"ti","protocol":"trojan","listen":{"address":"127.0.0.1","port":18465},"security":{"type":"tls","settings":{"certificates":[{"cert":cert_pem,"key":key_pem}]}},"settings":{"shadowsocks":{"password":"sp"},"users":[{"password":"p","flow":"vision"}]}}],"outbound":ok_out_tls,"route":{"final":"t"}})),
        ("in vision + ws", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"ti","protocol":"trojan","listen":{"address":"127.0.0.1","port":18465},"transport":{"type":"ws"},"security":{"type":"tls","settings":{"certificates":[{"cert":cert_pem,"key":key_pem}]}},"settings":{"users":[{"password":"p","flow":"vision"}]}}],"outbound":ok_out_tls,"route":{"final":"t"}})),
        ("in vision + none", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"ti","protocol":"trojan","listen":{"address":"127.0.0.1","port":18465},"settings":{"users":[{"password":"p","flow":"vision"}]}}],"outbound":ok_out_tls,"route":{"final":"t"}})),
        ("in vision + maxVersion 1.2", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"ti","protocol":"trojan","listen":{"address":"127.0.0.1","port":18465},"security":{"type":"tls","settings":{"maxVersion":"1.2","certificates":[{"cert":cert_pem,"key":key_pem}]}},"settings":{"users":[{"password":"p","flow":"vision"}]}}],"outbound":ok_out_tls,"route":{"final":"t"}})),
        ("out vision + shadowsocks", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":ok_in_tls,"outbound":[{"tag":"t","protocol":"trojan","server":{"address":"127.0.0.1","port":18465},"security":{"type":"tls","settings":{"serverName":"v.example","trust":{"systemRoots":true}}},"settings":{"password":"p","flow":"vision","shadowsocks":{"password":"sp"}}}],"route":{"final":"t"}})),
        ("out vision + multiplex", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":ok_in_tls,"outbound":[{"tag":"t","protocol":"trojan","server":{"address":"127.0.0.1","port":18465},"multiplex":{"enabled":true},"security":{"type":"tls","settings":{"serverName":"v.example","trust":{"systemRoots":true}}},"settings":{"password":"p","flow":"vision"}}],"route":{"final":"t"}})),
        ("out vision + ws", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":ok_in_tls,"outbound":[{"tag":"t","protocol":"trojan","server":{"address":"127.0.0.1","port":18465},"transport":{"type":"ws"},"security":{"type":"tls","settings":{"serverName":"v.example","trust":{"systemRoots":true}}},"settings":{"password":"p","flow":"vision"}}],"route":{"final":"t"}})),
        ("out vision + none", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":ok_in_tls,"outbound":[{"tag":"t","protocol":"trojan","server":{"address":"127.0.0.1","port":18465},"security":{"type":"none"},"settings":{"password":"p","flow":"vision"}}],"route":{"final":"t"}})),
        ("out vision + minVersion 1.2", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":ok_in_tls,"outbound":[{"tag":"t","protocol":"trojan","server":{"address":"127.0.0.1","port":18465},"security":{"type":"tls","settings":{"minVersion":"1.2","serverName":"v.example","trust":{"systemRoots":true}}},"settings":{"password":"p","flow":"vision"}}],"route":{"final":"t"}})),
        ("out vision + maxVersion 1.2", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":ok_in_tls,"outbound":[{"tag":"t","protocol":"trojan","server":{"address":"127.0.0.1","port":18465},"security":{"type":"tls","settings":{"maxVersion":"1.2","serverName":"v.example","trust":{"systemRoots":true}}},"settings":{"password":"p","flow":"vision"}}],"route":{"final":"t"}})),
        ("out plain + visionPadding", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":ok_in_tls,"outbound":[{"tag":"t","protocol":"trojan","server":{"address":"127.0.0.1","port":18465},"security":{"type":"tls","settings":{"serverName":"v.example","trust":{"systemRoots":true}}},"settings":{"password":"p","visionPadding":{}}}],"route":{"final":"t"}})),
        ("out plain + xudpMux enabled", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":ok_in_tls,"outbound":[{"tag":"t","protocol":"trojan","server":{"address":"127.0.0.1","port":18465},"security":{"type":"tls","settings":{"serverName":"v.example","trust":{"systemRoots":true}}},"settings":{"password":"p","xudpMux":{"enabled":true}}}],"route":{"final":"t"}})),
        ("out plain + xudpMux disabled", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":ok_in_tls,"outbound":[{"tag":"t","protocol":"trojan","server":{"address":"127.0.0.1","port":18465},"security":{"type":"tls","settings":{"serverName":"v.example","trust":{"systemRoots":true}}},"settings":{"password":"p","xudpMux":{"enabled":false}}}],"route":{"final":"t"}})),
        ("out vision + udpRelay false + xudpMux enabled", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":ok_in_tls,"outbound":[{"tag":"t","protocol":"trojan","server":{"address":"127.0.0.1","port":18465},"security":{"type":"tls","settings":{"serverName":"v.example","trust":{"systemRoots":true}}},"settings":{"password":"p","flow":"vision","udpRelay":false,"xudpMux":{"enabled":true}}}],"route":{"final":"t"}})),
    ] {
        assert!(parse_native_config_json(&bad_cfg.to_string()).is_err(), "expected error for {label}");
    }
}

#[test]
fn os_user_uid_process_rules_rule_sets_and_find_process() {
    let dir = std::env::temp_dir().join(format!("weneed-c219-adapter-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // 1. Write local weneedJson, singboxJson, singboxSrs (v5 with items 11,12,13,17,23), and mihomoClassical ruleSets.
    let weneed_json_path = dir.join("weneed-proc.json");
    std::fs::write(
        &weneed_json_path,
        serde_json::to_string(&json!({
            "version": 1,
            "rules": [
                {"osUser": ["alice"]},
                {"osUid": [0, "1010000-1019999"]},
                {"all": [{"processName": ["curl"]}, {"packageNameRegex": ["^com\\.example\\."]}]}
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    let sb_json_path = dir.join("singbox-proc.json");
    std::fs::write(
        &sb_json_path,
        serde_json::to_string(&json!({
            "version": 5,
            "rules": [{
                "process_name": ["curl"],
                "process_path": ["/usr/bin/curl"],
                "process_path_regex": ["/usr/bin/.*"],
                "package_name": ["com.example.app"],
                "package_name_regex": ["^com\\.example\\."]
            }]
        }))
        .unwrap(),
    )
    .unwrap();

    let mihomo_path = dir.join("mihomo-proc.txt");
    std::fs::write(
        &mihomo_path,
        concat!(
            "PROCESS-NAME,curl\n",
            "PROCESS-PATH,/usr/bin/curl\n",
            "PROCESS-NAME-REGEX,^curl$\n",
            "PROCESS-PATH-REGEX,^/usr/bin/\n",
            "PROCESS-NAME-WILDCARD,cu?l*\n",
            "PROCESS-PATH-WILDCARD,/usr/*/curl\n",
            "UID,0/1010000-1019999\n",
        ),
    )
    .unwrap();

    // Build minimal zlib-compressed SRS v5 containing items 11, 12, 13, 17, 23 and invert=0, 0xff rule end, 0 ruleSets? (1 rule!)
    let mut srs_body = Vec::new();
    let push_uvarint = |out: &mut Vec<u8>, mut val: u64| {
        loop {
            let mut b = (val & 0x7f) as u8;
            val >>= 7;
            if val != 0 {
                b |= 0x80;
            }
            out.push(b);
            if val == 0 {
                break;
            }
        }
    };
    let push_strs = |out: &mut Vec<u8>, item: u8, list: &[&str]| {
        out.push(item);
        push_uvarint(out, list.len() as u64);
        for s in list {
            push_uvarint(out, s.len() as u64);
            out.extend_from_slice(s.as_bytes());
        }
    };
    push_uvarint(&mut srs_body, 1); // 1 rule
    srs_body.push(0); // rule type: default
    push_strs(&mut srs_body, 11, &["curl"]);
    push_strs(&mut srs_body, 12, &["/usr/bin/curl"]);
    push_strs(&mut srs_body, 13, &["com.example.app"]);
    push_strs(&mut srs_body, 17, &[r"^/usr/bin/curl$"]);
    push_strs(&mut srs_body, 23, &[r"^com\.example\."]);
    srs_body.push(255); // final
    srs_body.push(0); // invert = false
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut encoder, &srs_body).unwrap();
    let compressed = encoder.finish().unwrap();
    let mut srs_bytes = Vec::from(*b"SRS\x05");
    srs_bytes.extend_from_slice(&compressed);
    let srs_path = dir.join("singbox-proc.srs");
    std::fs::write(&srs_path, &srs_bytes).unwrap();

    let live_dyn_path = dir.join("dyn-proc.json");
    std::fs::write(
        &live_dyn_path,
        serde_json::to_string(&json!({"version": 1, "rules": [{"domain": ["example.com"]}]})).unwrap(),
    )
    .unwrap();

    let doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "ruleSets": [
            {
                "tag": "inline-proc",
                "type": "inline",
                "settings": {"rules": [{"all": [{"osUser": ["root"]}, {"osUid": [0, "1000-2000"]}, {"processName": ["sshd"]}, {"processNameRegex": ["^ssh"]}, {"processPath": ["/usr/sbin/sshd"]}, {"processPathRegex": ["/sshd$"]}, {"packageName": ["com.example"]}, {"packageNameRegex": ["^com\\."]}]}]}
            },
            {"tag": "weneed-proc", "type": "local", "settings": {"format": "weneedJson", "path": weneed_json_path}},
            {"tag": "sb-json-proc", "type": "local", "settings": {"format": "singboxJson", "path": sb_json_path}},
            {"tag": "sb-srs-proc", "type": "local", "settings": {"format": "singboxSrs", "path": srs_path}},
            {"tag": "mh-proc", "type": "local", "settings": {"format": "mihomoText", "behavior": "classical", "path": mihomo_path}},
            {"tag": "dyn-proc", "type": "local", "settings": {"format": "weneedJson", "path": live_dyn_path, "autoReload": true}}
        ],
        "dns": {
            "resolvers": [{"tag": "sys", "type": "system"}],
            "rules": [
                {"when": {"all": [{"osUser": ["alice"]}, {"osUid": [0, "1010000-1019999"]}, {"ruleSet": ["weneed-proc", "sb-json-proc", "sb-srs-proc", "mh-proc"]}]}, "action": {"type": "route", "resolver": "sys"}}
            ],
            "final": "sys"
        },
        "inbound": [{"tag": "socks-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 10808}, "settings": {"udpRelay": false}}],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {
            "findProcess": "auto",
            "subRules": {
                "sub-proc": [{"when": {"processNameRegex": ["^curl$"]}, "action": {"type": "route", "outbound": "direct"}}]
            },
            "rules": [
                {"when": {"ruleSet": ["inline-proc"]}, "action": {"type": "subRule", "target": "sub-proc"}},
                {"when": {"ruleSet": ["dyn-proc"]}, "action": {"type": "route", "outbound": "direct"}}
            ],
            "final": "direct"
        }
    });
    let plan = parse_native_config_json(&doc.to_string()).expect("valid process-matching document");
    let routing = plan.routing().expect("routing");
    assert_eq!(routing.find_process(), crate::FindProcessMode::Auto);
    assert!(routing.should_collect_process());
    assert!(plan.dns().unwrap().native().expect("dns").should_collect_process());
    assert!(plan.warnings().is_empty(), "unexpected warnings: {:?}", plan.warnings());

    // Live autoReload transition when static rules have NO process predicate and only dyn-proc is checked:
    let auto_dyn_doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "ruleSets": [
            {"tag": "dyn-proc", "type": "local", "settings": {"format": "weneedJson", "path": live_dyn_path, "autoReload": true}}
        ],
        "dns": {"resolvers": [{"tag": "sys", "type": "system"}], "final": "sys"},
        "inbound": [{"tag": "socks-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 10809}, "settings": {"udpRelay": false}}],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {
            "findProcess": "auto",
            "rules": [{"when": {"ruleSet": ["dyn-proc"]}, "action": {"type": "route", "outbound": "direct"}}],
            "final": "direct"
        }
    });
    let dyn_plan = parse_native_config_json(&auto_dyn_doc.to_string()).expect("dyn doc");
    let dyn_routing = dyn_plan.routing().unwrap();
    let dyn_dns = dyn_plan.dns().unwrap().native().unwrap();
    assert!(!dyn_routing.should_collect_process());
    assert!(!dyn_dns.should_collect_process());
    let live_handle = &dyn_routing.live_rule_sets()[0];
    live_handle.commit(std::sync::Arc::new(weneed_routing_core::Condition::OsUser(Box::new(["bob".into()]))));
    assert!(dyn_routing.should_collect_process());
    assert!(dyn_dns.should_collect_process());
    live_handle.commit(std::sync::Arc::new(weneed_routing_core::Condition::Constant(true)));
    assert!(!dyn_routing.should_collect_process());

    // findProcess: "always" without predicates -> true; "off" with predicate in route/subRules/dns/ruleSets -> false + warning!
    let always_doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 10810}, "settings": {"udpRelay": false}}],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"findProcess": "always", "rules": [], "final": "direct"}
    });
    let always_plan = parse_native_config_json(&always_doc.to_string()).unwrap();
    assert_eq!(always_plan.routing().unwrap().find_process(), crate::FindProcessMode::Always);
    assert!(always_plan.routing().unwrap().should_collect_process());

    for (label, off_doc) in [
        ("route rule", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"s","protocol":"socks","listen":{"address":"127.0.0.1","port":10810},"settings":{"udpRelay":false}}],"outbound":[{"tag":"direct","protocol":"direct"}],"route":{"findProcess":"off","rules":[{"when":{"osUser":["alice"]},"action":{"type":"route","outbound":"direct"}}],"final":"direct"}})),
        ("subRule", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"s","protocol":"socks","listen":{"address":"127.0.0.1","port":10810},"settings":{"udpRelay":false}}],"outbound":[{"tag":"direct","protocol":"direct"}],"route":{"findProcess":"off","subRules":{"sr":[{"when":{"osUid":[0]},"action":{"type":"route","outbound":"direct"}}]},"rules":[{"action":{"type":"subRule","target":"sr"}}],"final":"direct"}})),
        ("dns rule", json!({"general":{"schema":{"major":1,"minor":0}},"dns":{"resolvers":[{"tag":"sys","type":"system"}],"rules":[{"when":{"processName":["curl"]},"action":{"type":"route","resolver":"sys"}}],"final":"sys"},"inbound":[{"tag":"s","protocol":"socks","listen":{"address":"127.0.0.1","port":10810},"settings":{"udpRelay":false}}],"outbound":[{"tag":"direct","protocol":"direct"}],"route":{"findProcess":"off","rules":[],"final":"direct"}})),
        ("referenced ruleSet", json!({"general":{"schema":{"major":1,"minor":0}},"ruleSets":[{"tag":"p","type":"inline","settings":{"rules":[{"osUser":["alice"]}]}}],"inbound":[{"tag":"s","protocol":"socks","listen":{"address":"127.0.0.1","port":10810},"settings":{"udpRelay":false}}],"outbound":[{"tag":"direct","protocol":"direct"}],"route":{"findProcess":"off","rules":[{"when":{"ruleSet":["p"]},"action":{"type":"route","outbound":"direct"}}],"final":"direct"}})),
    ] {
        let p = parse_native_config_json(&off_doc.to_string()).expect(label);
        assert!(!p.routing().unwrap().should_collect_process(), "{label}");
        assert!(
            p.warnings().iter().any(|w| w.path == "$.route.findProcess"),
            "expected findProcess off warning for {label}, got {:?}",
            p.warnings()
        );
    }

    // Invalid configs must be rejected.
    for (label, bad_doc) in [
        ("invalid findProcess", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"s","protocol":"socks","listen":{"address":"127.0.0.1","port":10810},"settings":{"udpRelay":false}}],"outbound":[{"tag":"direct","protocol":"direct"}],"route":{"findProcess":"strict","rules":[],"final":"direct"}})),
        ("negative osUid", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"s","protocol":"socks","listen":{"address":"127.0.0.1","port":10810},"settings":{"udpRelay":false}}],"outbound":[{"tag":"direct","protocol":"direct"}],"route":{"rules":[{"when":{"osUid":[-1]},"action":{"type":"route","outbound":"direct"}}],"final":"direct"}})),
        ("reversed osUid", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"s","protocol":"socks","listen":{"address":"127.0.0.1","port":10810},"settings":{"udpRelay":false}}],"outbound":[{"tag":"direct","protocol":"direct"}],"route":{"rules":[{"when":{"osUid":["2000-1000"]},"action":{"type":"route","outbound":"direct"}}],"final":"direct"}})),
        ("overflow osUid", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"s","protocol":"socks","listen":{"address":"127.0.0.1","port":10810},"settings":{"udpRelay":false}}],"outbound":[{"tag":"direct","protocol":"direct"}],"route":{"rules":[{"when":{"osUid":[4_294_967_296_u64]},"action":{"type":"route","outbound":"direct"}}],"final":"direct"}})),
        ("empty osUser array", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"s","protocol":"socks","listen":{"address":"127.0.0.1","port":10810},"settings":{"udpRelay":false}}],"outbound":[{"tag":"direct","protocol":"direct"}],"route":{"rules":[{"when":{"osUser":[]},"action":{"type":"route","outbound":"direct"}}],"final":"direct"}})),
        ("empty osUser string", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"s","protocol":"socks","listen":{"address":"127.0.0.1","port":10810},"settings":{"udpRelay":false}}],"outbound":[{"tag":"direct","protocol":"direct"}],"route":{"rules":[{"when":{"osUser":[""]},"action":{"type":"route","outbound":"direct"}}],"final":"direct"}})),
        ("invalid processNameRegex", json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"s","protocol":"socks","listen":{"address":"127.0.0.1","port":10810},"settings":{"udpRelay":false}}],"outbound":[{"tag":"direct","protocol":"direct"}],"route":{"rules":[{"when":{"processNameRegex":["["]},"action":{"type":"route","outbound":"direct"}}],"final":"direct"}})),
    ] {
        assert!(parse_native_config_json(&bad_doc.to_string()).is_err(), "expected error for {label}");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end API abstract unix listener and TLS ALPN validation matrix"
)]
fn api_abstract_unix_and_tls_alpn_validation() {
    use crate::{TunHostPlatform, parse_native_config_json_for_platform};

    let cert_pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    let key_pem = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";

    // @foo and @@foo do NOT collide on Linux/Android because abstract sun_path is tight vs 108-byte NUL-padded.
    let distinct_abstract = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "api": {
                "enabled": true,
                "secret": "0123456789abcdef",
                "listen": [
                    {"unixPath": "@weneed-api-test"},
                    {"unixPath": "@@weneed-api-test"}
                ]
            }
        }
    });
    for plat in [TunHostPlatform::Linux, TunHostPlatform::Android] {
        let plan =
            parse_native_config_json_for_platform(&distinct_abstract.to_string(), None, plat)
                .expect("abstract sockets should succeed on Linux/Android");
        assert_eq!(plan.api().listeners.len(), 2);
    }
    for plat in [
        TunHostPlatform::MacOs,
        TunHostPlatform::FreeBsd,
        TunHostPlatform::Ios,
        TunHostPlatform::Windows,
    ] {
        assert!(
            parse_native_config_json_for_platform(&distinct_abstract.to_string(), None, plat)
                .is_err(),
            "abstract sockets must be rejected on {plat:?}"
        );
    }

    // 107-byte @ and @@ produce identical 108-byte sun_path and MUST collide.
    let max_name = "a".repeat(107);
    let collision_abstract = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "api": {
                "enabled": true,
                "secret": "0123456789abcdef",
                "listen": [
                    {"unixPath": format!("@{max_name}")},
                    {"unixPath": format!("@@{max_name}")}
                ]
            }
        }
    });
    assert!(
        parse_native_config_json_for_platform(
            &collision_abstract.to_string(),
            None,
            TunHostPlatform::Linux
        )
        .is_err()
    );

    // Invalid abstract lengths ("@", "@@", 108 bytes), NUL byte, and unixMode on abstract must fail.
    let too_long = "b".repeat(108);
    for bad_unix in [
        json!({"unixPath": ""}),
        json!({"unixPath": "@"}),
        json!({"unixPath": "@@"}),
        json!({"unixPath": format!("@{too_long}")}),
        json!({"unixPath": format!("@@{too_long}")}),
        json!({"unixPath": "@valid", "unixMode": "0600"}),
    ] {
        let doc = json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "api": {"enabled": true, "secret": "0123456789abcdef", "listen": bad_unix}
            }
        });
        assert!(
            parse_native_config_json_for_platform(
                &doc.to_string(),
                None,
                TunHostPlatform::Linux
            )
            .is_err()
        );
    }

    // ReadOnly abstract unix without secret succeeds; writable abstract without secret fails.
    let ro_abs = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "api": {"enabled": true, "listen": {"unixPath": "@ro-abs", "readOnly": true}}
        }
    });
    assert!(
        parse_native_config_json_for_platform(&ro_abs.to_string(), None, TunHostPlatform::Linux)
            .is_ok()
    );
    let rw_abs_no_secret = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "api": {"enabled": true, "listen": {"unixPath": "@rw-abs"}}
        }
    });
    assert!(
        parse_native_config_json_for_platform(
            &rw_abs_no_secret.to_string(),
            None,
            TunHostPlatform::Linux
        )
        .is_err()
    );

    // ALPN validation on API TLS listeners.
    let grpc_default_alpn = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "api": {
                "enabled": true,
                "secret": "0123456789abcdef",
                "protocols": ["grpc", "weneedHttp"],
                "listen": {
                    "address": "127.0.0.1",
                    "port": 19098,
                    "tls": {"certificates": [{"cert": cert_pem, "key": key_pem}]}
                }
            }
        }
    });
    assert!(parse_native_config_json(&grpc_default_alpn.to_string()).is_ok());

    for bad_tls in [
        // gRPC without "h2"
        json!({"protocols": ["grpc"], "alpn": ["http/1.1"]}),
        json!({"protocols": ["grpc"], "alpn": []}),
        // Unknown ALPN token
        json!({"protocols": ["weneedHttp"], "alpn": ["h3"]}),
        // Only "h2" without "grpc"
        json!({"protocols": ["weneedHttp"], "alpn": ["h2"]}),
    ] {
        let doc = json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "api": {
                    "enabled": true,
                    "secret": "0123456789abcdef",
                    "protocols": bad_tls["protocols"].clone(),
                    "listen": {
                        "address": "127.0.0.1",
                        "port": 19099,
                        "tls": {
                            "alpn": bad_tls["alpn"].clone(),
                            "certificates": [{"cert": cert_pem, "key": key_pem}]
                        }
                    }
                }
            }
        });
        assert!(
            parse_native_config_json(&doc.to_string()).is_err(),
            "expected ALPN error for {bad_tls}"
        );
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end certificate provider cert/key and VLESS reverse validation matrix"
)]
fn certificates_cert_key_and_vless_reverse() {
    use std::time::{SystemTime, UNIX_EPOCH};
    use crate::native::NativeCertificateProviderKind;

    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("weneed-acme-cache-{uniq}"));
    let _ = std::fs::remove_dir_all(&dir);
    let data_dir = dir.join("acme-data");
    std::fs::create_dir_all(&data_dir).unwrap();

    // 1. Legacy `key.pem` does NOT count as warm cache; only `cert.pem` + `cert.key` does.
    std::fs::write(data_dir.join("cert.pem"), "DUMMY-CERT").unwrap();
    std::fs::write(data_dir.join("key.pem"), "DUMMY-KEY").unwrap();
    let cfg_self_tls = |dd: &std::path::Path| {
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "certificates": [{
                "tag": "acme-self",
                "type": "acme",
                "settings": {
                    "domains": ["self.example.test"],
                    "ca": "https://127.0.0.1:18443/dir",
                    "dataDir": dd,
                    "detour": "self-socks",
                    "challenge": {"type": "http01", "settings": {"listen": {"address": "127.0.0.1", "port": 18081}}}
                }
            }],
            "inbound": [{
                "tag": "tls-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 18444},
                "settings": {"udpRelay": false},
                "security": {"type": "tls", "settings": {"certificates": [{"provider": "acme-self"}]}}
            }],
            "outbound": [{
                "tag": "self-socks",
                "protocol": "socks",
                "server": {"address": "127.0.0.1", "port": 18444},
                "settings": {"udpRelay": false},
                "security": {"type": "tls", "settings": {"serverName": "self.example.test"}}
            }],
            "route": {"final": "self-socks"}
        })
    };
    let err_legacy = parse_native_config_json(&cfg_self_tls(&data_dir).to_string())
        .unwrap_err()
        .to_string();
    assert!(
        err_legacy.contains("cold-start certificate bootstrap deadlock"),
        "expected uncached ACME rejection when only key.pem exists: {err_legacy}"
    );

    // Writing `cert.key` satisfies warm-cache check (setting `detour_solely_self_dependent = true` + warning).
    std::fs::write(data_dir.join("cert.key"), "DUMMY-KEY").unwrap();
    let warm_plan = parse_native_config_json(&cfg_self_tls(&data_dir).to_string()).unwrap();
    assert!(
        warm_plan
            .warnings()
            .iter()
            .any(|w| w.message.contains("depending on its own local TLS listener")),
        "expected ACME warm-cache warning with cert.key"
    );
    let NativeCertificateProviderKind::Acme(acme_plan) = &warm_plan.certificate_providers()[0].kind
    else {
        panic!("expected acme provider");
    };
    assert!(acme_plan.detour_solely_self_dependent);

    // 2. `vlessReverse` Portal detour pointing at a VLESS inbound using this ACME provider -> cold-start deadlock when uncached.
    let rev_dd = dir.join("acme-rev");
    std::fs::create_dir_all(&rev_dd).unwrap();
    let rev_uuid = "11111111-1111-4111-8111-111111111111";
    let cfg_rev = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "certificates": [{
            "tag": "acme-rev",
            "type": "acme",
            "settings": {
                "domains": ["rev.example.test"],
                "ca": "https://127.0.0.1:18443/dir",
                "dataDir": rev_dd,
                "detour": "rev-portal",
                "challenge": {"type": "http01", "settings": {"listen": {"address": "127.0.0.1", "port": 18082}}}
            }
        }],
        "inbound": [
            {
                "tag": "vless-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 18445},
                "settings": {"users": [{"uuid": rev_uuid}]},
                "security": {"type": "tls", "settings": {"certificates": [{"provider": "acme-rev"}]}}
            },
            {
                "tag": "local-socks",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 18446},
                "settings": {"udpRelay": false}
            }
        ],
        "outbound": [
            {
                "tag": "rev-portal",
                "protocol": "vlessReverse",
                "settings": {"inbound": "vless-in", "users": [rev_uuid]}
            },
            {"tag": "direct", "protocol": "direct"}
        ],
        "route": {
            "rules": [{"inbound": ["local-socks"], "action": "route", "outbound": "rev-portal"}],
            "final": "direct"
        }
    });
    let err_rev = parse_native_config_json(&cfg_rev.to_string())
        .unwrap_err()
        .to_string();
    assert!(
        err_rev.contains("cold-start certificate bootstrap deadlock"),
        "expected vlessReverse Portal uncached ACME rejection: {err_rev}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn inbound_listen_multi_port_range_and_detour_cycle_guard() {
    let multi_port_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "socks-entry",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": "10080,10082-10083"},
                "settings": {"udpRelay": false},
                "detour": "socks-hop"
            },
            {
                "tag": "socks-hop",
                "protocol": "socks",
                "settings": {"udpRelay": false}
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json(&multi_port_cfg.to_string()).unwrap();
    assert_eq!(plan.inbounds()[0].additional_tcp_listeners().len(), 2);
    assert_eq!(
        plan.inbounds()[0].detour().map(|d| d.inbound_index),
        Some(1)
    );

    let cycle_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "in-a",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 10090},
                "settings": {"udpRelay": false},
                "detour": "in-b"
            },
            {
                "tag": "in-b",
                "protocol": "socks",
                "settings": {"udpRelay": false},
                "detour": "in-a"
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let err = parse_native_config_json(&cycle_cfg.to_string())
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("cycle"),
        "expected inbound detour cycle rejection, got: {err}"
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end outbound server unix path platform and conflict validation matrix"
)]
fn outbound_server_unix_path_platform_and_conflict_validation() {
    use crate::{TunHostPlatform, parse_native_config_json_for_platform};

    let uuid = "11111111-1111-4111-8111-111111111111";
    let base_inbound = json!([{
        "tag": "s",
        "protocol": "socks",
        "listen": {"address": "127.0.0.1", "port": 10881},
        "settings": {"udpRelay": false}
    }]);
    let unix_fs = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": base_inbound,
        "outbound": [{
            "tag": "vless-unix",
            "protocol": "vless",
            "server": {"unixPath": "/tmp/weneed-vless.sock"},
            "settings": {"uuid": uuid, "udpRelay": false},
            "transport": {"type": "tcp"}
        }, {"tag": "d", "protocol": "direct"}],
        "route": {"final": "vless-unix"}
    });
    let fs_plan =
        parse_native_config_json_for_platform(&unix_fs.to_string(), None, TunHostPlatform::Linux)
            .expect("Linux must accept filesystem server.unixPath");
    let crate::OutboundProtocolPlan::Vless(fs_vless) = fs_plan.outbounds()[0].protocol() else {
        panic!("expected vless outbound");
    };
    assert_eq!(fs_vless.unix_path(), Some("/tmp/weneed-vless.sock"));

    let win_err = parse_native_config_json_for_platform(
        &unix_fs.to_string(),
        None,
        TunHostPlatform::Windows,
    )
    .unwrap_err()
    .to_string();
    assert!(
        win_err.contains("Unix"),
        "expected Windows rejection for server.unixPath, got: {win_err}"
    );

    let unix_abstract = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": base_inbound,
        "outbound": [{
            "tag": "vless-abs",
            "protocol": "vless",
            "server": {"unixPath": "@weneed-vless-abs"},
            "settings": {"uuid": uuid, "udpRelay": false},
            "transport": {"type": "tcp"}
        }, {"tag": "d", "protocol": "direct"}],
        "route": {"final": "vless-abs"}
    });
    let abs_plan = parse_native_config_json_for_platform(
        &unix_abstract.to_string(),
        None,
        TunHostPlatform::Linux,
    )
    .expect("Linux must accept abstract @ server.unixPath");
    let crate::OutboundProtocolPlan::Vless(abs_vless) = abs_plan.outbounds()[0].protocol() else {
        panic!("expected vless outbound");
    };
    assert_eq!(abs_vless.unix_path(), Some("@weneed-vless-abs"));

    let conflict_port = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": base_inbound,
        "outbound": [{
            "tag": "bad-unix",
            "protocol": "vless",
            "server": {"unixPath": "/tmp/vless.sock", "port": 443},
            "settings": {"uuid": uuid, "udpRelay": false},
            "transport": {"type": "tcp"}
        }, {"tag": "d", "protocol": "direct"}],
        "route": {"final": "bad-unix"}
    });
    let conflict_err = parse_native_config_json_for_platform(
        &conflict_port.to_string(),
        None,
        TunHostPlatform::Linux,
    )
    .unwrap_err()
    .to_string();
    assert!(
        conflict_err.contains("cannot be combined"),
        "expected server.unixPath + port conflict error, got: {conflict_err}"
    );

    let quic_unix = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": base_inbound,
        "outbound": [{
            "tag": "bad-hy2",
            "protocol": "hysteria2",
            "server": {"unixPath": "/tmp/hy2.sock"},
            "settings": {"password": "pw"},
            "security": {"type": "tls", "settings": {"serverName": "example.test"}}
        }, {"tag": "d", "protocol": "direct"}],
        "route": {"final": "bad-hy2"}
    });
    let quic_err =
        parse_native_config_json_for_platform(&quic_unix.to_string(), None, TunHostPlatform::Linux)
            .unwrap_err()
            .to_string();
    assert!(
        quic_err.contains("unixPath") || quic_err.contains("QUIC") || quic_err.contains("hysteria2"),
        "expected hysteria2 unixPath rejection, got: {quic_err}"
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end fallback and Hysteria2 masquerade abstract unix platform matrix"
)]
fn fallback_and_hysteria2_masquerade_abstract_unix_rejected_outside_linux_android() {
    use crate::{TunHostPlatform, parse_native_config_json_for_platform};

    let cert_pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    let key_pem = "-----BEGIN PRIVATE KEY-----\nBBBB\n-----END PRIVATE KEY-----\n";

    let anytls_cfg = |dest: &str| {
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "anytls-in",
                "protocol": "anytls",
                "listen": {"address": "127.0.0.1", "port": 18443},
                "settings": {
                    "users": [{"password": "pw"}],
                    "fallbacks": [{"dest": dest}]
                },
                "security": {
                    "type": "tls",
                    "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}
                }
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        })
        .to_string()
    };

    let hy2_cfg = |unix_path: &str| {
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "hy2-in",
                "protocol": "hysteria2",
                "listen": {"address": "127.0.0.1", "port": 18444},
                "settings": {
                    "users": [{"name": "u1", "password": "pw"}],
                    "masquerade": {
                        "type": "proxy",
                        "settings": {"unixPath": unix_path}
                    }
                },
                "security": {
                    "type": "tls",
                    "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}
                }
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        })
        .to_string()
    };

    for path in ["@weneed-abs-sock", "@@weneed-padded-sock"] {
        for ok_plat in [TunHostPlatform::Linux, TunHostPlatform::Android] {
            parse_native_config_json_for_platform(&anytls_cfg(path), None, ok_plat)
                .unwrap_or_else(|e| panic!("anytls {path} on {ok_plat:?} failed: {e}"));
            parse_native_config_json_for_platform(&hy2_cfg(path), None, ok_plat)
                .unwrap_or_else(|e| panic!("hy2 {path} on {ok_plat:?} failed: {e}"));
        }
        for bad_plat in [
            TunHostPlatform::MacOs,
            TunHostPlatform::FreeBsd,
            TunHostPlatform::Windows,
        ] {
            assert!(
                parse_native_config_json_for_platform(&anytls_cfg(path), None, bad_plat).is_err(),
                "anytls fallback {path} must be rejected on {bad_plat:?}"
            );
            assert!(
                parse_native_config_json_for_platform(&hy2_cfg(path), None, bad_plat).is_err(),
                "hy2 masquerade {path} must be rejected on {bad_plat:?}"
            );
        }
    }

    // Empty or >107-byte abstract names must also be rejected on Linux.
    let too_long = format!("@{}", "a".repeat(108));
    for invalid_abs in ["@", "@@", too_long.as_str()] {
        assert!(
            parse_native_config_json_for_platform(
                &anytls_cfg(invalid_abs),
                None,
                TunHostPlatform::Linux
            )
            .is_err(),
            "invalid anytls abstract {invalid_abs} must fail"
        );
        assert!(
            parse_native_config_json_for_platform(
                &hy2_cfg(invalid_abs),
                None,
                TunHostPlatform::Linux
            )
            .is_err(),
            "invalid hy2 abstract {invalid_abs} must fail"
        );
    }

    // Regular filesystem Unix paths remain accepted on macOS/FreeBSD and rejected on Windows.
    for unix_plat in [TunHostPlatform::MacOs, TunHostPlatform::FreeBsd] {
        parse_native_config_json_for_platform(&anytls_cfg("/tmp/fb.sock"), None, unix_plat)
            .unwrap();
        parse_native_config_json_for_platform(&hy2_cfg("/tmp/masq.sock"), None, unix_plat)
            .unwrap();
    }
    assert!(
        parse_native_config_json_for_platform(
            &anytls_cfg("/tmp/fb.sock"),
            None,
            TunHostPlatform::Windows
        )
        .is_err()
    );
    assert!(
        parse_native_config_json_for_platform(
            &hy2_cfg("/tmp/masq.sock"),
            None,
            TunHostPlatform::Windows
        )
        .is_err()
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end VLESS inbound/outbound Vision padding inheritance and validation matrix"
)]
fn vless_inbound_and_outbound_vision_padding_inheritance_and_validation() {
    use crate::{OutboundProtocolPlan, VisionPaddingPlan, VlessFlow, parse_native_config_json};

    let cert_pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    let key_pem = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
    let u1 = "11111111-1111-4111-8111-111111111111";
    let u2 = "22222222-2222-4222-8222-222222222222";
    let u3 = "33333333-3333-4333-8333-333333333333";
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "vless-in-mixed",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 18510},
                "transport": {"type": "tcp"},
                "security": {
                    "type": "tls",
                    "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}
                },
                "settings": {
                    "flow": "vision",
                    "visionPadding": {
                        "longThresholdBytes": 700,
                        "longMinBytes": 900,
                        "longMaxBytes": 1200,
                        "shortMaxBytes": 128
                    },
                    "users": [
                        {
                            "uuid": u1,
                            "name": "partial-override",
                            "visionPadding": {"longMaxBytes": 1350, "shortMaxBytes": 64}
                        },
                        {
                            "uuid": u2,
                            "name": "inherit-all"
                        },
                        {
                            "uuid": u3,
                            "name": "explicit-plain",
                            "flow": ""
                        }
                    ]
                }
            },
            {
                "tag": "vless-in-user-only-vision",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 18511},
                "transport": {"type": "tcp"},
                "security": {
                    "type": "tls",
                    "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}
                },
                "settings": {
                    "users": [
                        {
                            "uuid": u1,
                            "flow": "vision",
                            "visionPadding": {
                                "longThresholdBytes": 500,
                                "longMinBytes": 500,
                                "longMaxBytes": 500,
                                "shortMaxBytes": 16
                            }
                        }
                    ]
                }
            }
        ],
        "outbound": [
            {
                "tag": "vless-out-vis",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 18510},
                "transport": {"type": "tcp"},
                "security": {
                    "type": "tls",
                    "settings": {"serverName": "vless-vp.example", "trust": {"systemRoots": true}}
                },
                "settings": {
                    "uuid": u1,
                    "flow": "vision",
                    "visionPadding": {
                        "longThresholdBytes": 800,
                        "longMinBytes": 950,
                        "longMaxBytes": 1300,
                        "shortMaxBytes": 64
                    }
                }
            }
        ],
        "route": {"final": "vless-out-vis"}
    });

    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    let mixed = plan.inbounds()[0].vless().unwrap();
    assert_eq!(
        mixed.default_vision_padding(),
        VisionPaddingPlan {
            long_threshold_bytes: 700,
            long_min_bytes: 900,
            long_max_bytes: 1200,
            short_max_bytes: 128,
        }
    );
    assert_eq!(
        mixed.users()[0].vision_padding(),
        VisionPaddingPlan {
            long_threshold_bytes: 700,
            long_min_bytes: 900,
            long_max_bytes: 1350,
            short_max_bytes: 64,
        }
    );
    assert_eq!(mixed.users()[1].vision_padding(), mixed.default_vision_padding());
    assert_eq!(mixed.users()[2].flow(), VlessFlow::None);
    assert_eq!(mixed.users()[2].vision_padding(), VisionPaddingPlan::default());

    let user_only = plan.inbounds()[1].vless().unwrap();
    assert_eq!(
        user_only.users()[0].vision_padding(),
        VisionPaddingPlan {
            long_threshold_bytes: 500,
            long_min_bytes: 500,
            long_max_bytes: 500,
            short_max_bytes: 16,
        }
    );

    let OutboundProtocolPlan::Vless(out) = plan.outbounds()[0].protocol() else {
        panic!("expected vless outbound");
    };
    assert_eq!(
        out.vision_padding(),
        VisionPaddingPlan {
            long_threshold_bytes: 800,
            long_min_bytes: 950,
            long_max_bytes: 1300,
            short_max_bytes: 64,
        }
    );

    // Negative validation matrix for VLESS inbound & outbound visionPadding.
    let ok_out = json!([{
        "tag": "vo",
        "protocol": "vless",
        "server": {"address": "127.0.0.1", "port": 18520},
        "security": {"type": "tls", "settings": {"serverName": "vless-vp.example", "trust": {"systemRoots": true}}},
        "settings": {"uuid": u1, "flow": "vision"}
    }]);
    let ok_in = json!([{
        "tag": "vi",
        "protocol": "vless",
        "listen": {"address": "127.0.0.1", "port": 18521},
        "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
        "settings": {"flow": "vision", "users": [{"uuid": u1}]}
    }]);
    for (label, bad_cfg) in [
        (
            "inbound settings.visionPadding without settings.flow=vision",
            json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "vi",
                    "protocol": "vless",
                    "listen": {"address": "127.0.0.1", "port": 18521},
                    "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                    "settings": {"visionPadding": {"shortMaxBytes": 64}, "users": [{"uuid": u1, "flow": "vision"}]}
                }],
                "outbound": ok_out,
                "route": {"final": "vo"}
            }),
        ),
        (
            "inbound user visionPadding with explicit flow empty",
            json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "vi",
                    "protocol": "vless",
                    "listen": {"address": "127.0.0.1", "port": 18521},
                    "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                    "settings": {"flow": "vision", "users": [{"uuid": u1, "flow": "", "visionPadding": {"shortMaxBytes": 64}}]}
                }],
                "outbound": ok_out,
                "route": {"final": "vo"}
            }),
        ),
        (
            "inbound merged longMinBytes < longThresholdBytes",
            json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "vi",
                    "protocol": "vless",
                    "listen": {"address": "127.0.0.1", "port": 18521},
                    "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                    "settings": {
                        "flow": "vision",
                        "visionPadding": {"longThresholdBytes": 1000, "longMinBytes": 1100, "longMaxBytes": 1200},
                        "users": [{"uuid": u1, "visionPadding": {"longMinBytes": 950}}]
                    }
                }],
                "outbound": ok_out,
                "route": {"final": "vo"}
            }),
        ),
        (
            "inbound merged longMaxBytes < longMinBytes",
            json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "vi",
                    "protocol": "vless",
                    "listen": {"address": "127.0.0.1", "port": 18521},
                    "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                    "settings": {
                        "flow": "vision",
                        "visionPadding": {"longThresholdBytes": 900, "longMinBytes": 1100, "longMaxBytes": 1200},
                        "users": [{"uuid": u1, "visionPadding": {"longMaxBytes": 1050}}]
                    }
                }],
                "outbound": ok_out,
                "route": {"final": "vo"}
            }),
        ),
        (
            "outbound visionPadding without flow=vision",
            json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": ok_in,
                "outbound": [{
                    "tag": "vo",
                    "protocol": "vless",
                    "server": {"address": "127.0.0.1", "port": 18520},
                    "security": {"type": "tls", "settings": {"serverName": "vless-vp.example", "trust": {"systemRoots": true}}},
                    "settings": {"uuid": u1, "visionPadding": {"shortMaxBytes": 64}}
                }],
                "route": {"final": "vo"}
            }),
        ),
        (
            "outbound visionPadding non-positive shortMaxBytes",
            json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": ok_in,
                "outbound": [{
                    "tag": "vo",
                    "protocol": "vless",
                    "server": {"address": "127.0.0.1", "port": 18520},
                    "security": {"type": "tls", "settings": {"serverName": "vless-vp.example", "trust": {"systemRoots": true}}},
                    "settings": {"uuid": u1, "flow": "vision", "visionPadding": {"shortMaxBytes": 0}}
                }],
                "route": {"final": "vo"}
            }),
        ),
    ] {
        assert!(
            parse_native_config_json(&bad_cfg.to_string()).is_err(),
            "expected VLESS visionPadding rejection for case: {label}"
        );
    }
}

#[test]
fn sni_router_external_dest_supports_unix_and_abstract_sockets_per_platform() {
    use crate::{
        InboundProtocolPlan, SniRouterDestTarget, SniRouterTarget, TunHostPlatform,
        parse_native_config_json_for_platform,
    };

    let make_cfg = |rule_dest: &str, default_dest: &str| {
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "sr-unix",
                "protocol": "sniRouter",
                "listen": {"address": "127.0.0.1", "port": 18461},
                "settings": {
                    "rules": [{
                        "sni": ["unix.example"],
                        "dest": rule_dest,
                        "proxyProtocol": 2
                    }],
                    "default": {
                        "dest": default_dest
                    }
                }
            }]
        })
        .to_string()
    };

    // Linux & Android accept filesystem Unix sockets AND @/@@ abstract Unix sockets.
    let abstract_cfg = make_cfg("@weneed-sni-app", "@@weneed-sni-default");
    for plat in [TunHostPlatform::Linux, TunHostPlatform::Android] {
        let plan = parse_native_config_json_for_platform(&abstract_cfg, None, plat)
            .expect("Linux/Android must accept @/@@ abstract sniRouter dest");
        let InboundProtocolPlan::SniRouter(sr) = plan.inbounds()[0].protocol() else {
            panic!("expected sniRouter");
        };
        match sr.match_sni("unix.example") {
            Some(SniRouterTarget::Dest(d)) => {
                assert_eq!(
                    d.target,
                    SniRouterDestTarget::Unix("@weneed-sni-app".into())
                );
                assert_eq!(d.proxy_protocol, 2);
            }
            other => panic!("unexpected rule target: {other:?}"),
        }
        match sr.match_sni("fallback.example") {
            Some(SniRouterTarget::Dest(d)) => {
                assert_eq!(
                    d.target,
                    SniRouterDestTarget::Unix("@@weneed-sni-default".into())
                );
                assert_eq!(d.proxy_protocol, 0);
            }
            other => panic!("unexpected default target: {other:?}"),
        }
    }

    // Non-Linux/Android platforms MUST Fail-Closed reject @/@@ abstract Unix sockets.
    for plat in [
        TunHostPlatform::MacOs,
        TunHostPlatform::FreeBsd,
        TunHostPlatform::Ios,
        TunHostPlatform::Windows,
    ] {
        assert!(
            parse_native_config_json_for_platform(&abstract_cfg, None, plat).is_err(),
            "{plat:?} must fail closed on @/@@ abstract sniRouter dest"
        );
    }

    // Filesystem Unix socket dest is allowed on all Unix platforms and Fail-Closed on Windows.
    let fs_cfg = make_cfg("/var/run/sni-app.sock", "127.0.0.1:8443");
    for plat in [
        TunHostPlatform::Linux,
        TunHostPlatform::Android,
        TunHostPlatform::MacOs,
        TunHostPlatform::FreeBsd,
        TunHostPlatform::Ios,
    ] {
        let plan = parse_native_config_json_for_platform(&fs_cfg, None, plat)
            .expect("Unix platforms must accept filesystem Unix sniRouter dest");
        let InboundProtocolPlan::SniRouter(sr) = plan.inbounds()[0].protocol() else {
            panic!("expected sniRouter");
        };
        assert!(matches!(
            sr.match_sni("unix.example"),
            Some(SniRouterTarget::Dest(d)) if matches!(&d.target, SniRouterDestTarget::Unix(p) if p.as_ref() == "/var/run/sni-app.sock")
        ));
    }
    assert!(
        parse_native_config_json_for_platform(&fs_cfg, None, TunHostPlatform::Windows).is_err(),
        "Windows must fail closed on filesystem Unix sniRouter dest"
    );

    // Control characters in dest are rejected on all platforms.
    let ctrl_cfg = make_cfg("/tmp/bad\nsock", "127.0.0.1:8443");
    assert!(
        parse_native_config_json_for_platform(&ctrl_cfg, None, TunHostPlatform::Linux).is_err()
    );
}

#[test]
fn standalone_http_inbound_udp_relay_defaults_true_parses_udp_nat_and_warns_when_disabled() {
    let default_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "http-default",
            "protocol": "http",
            "listen": {"address": "127.0.0.1", "port": 18090}
        }],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    let plan = parse_native_config_json(&default_cfg.to_string()).unwrap();
    let http = plan.inbounds()[0].http().expect("http plan");
    assert!(http.udp_relay(), "standalone HTTP udpRelay must default to true");

    let custom_nat_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "http-uot",
            "protocol": "http",
            "listen": {"address": "127.0.0.1", "port": 18091},
            "settings": {
                "udpRelay": true,
                "udpNat": {"mapping": "addressAndPortDependent", "filtering": "endpointIndependent", "maxSessions": 64}
            }
        }],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    let nat_plan = parse_native_config_json(&custom_nat_cfg.to_string()).unwrap();
    let http_nat = nat_plan.inbounds()[0].http().expect("http plan");
    assert!(http_nat.udp_relay());
    assert_eq!(http_nat.udp_nat().max_sessions, Some(64));

    // Negative: udpRelay: false with udpNat emits warning and disables udp_relay.
    let disabled_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "http-no-udp",
            "protocol": "http",
            "listen": {"address": "127.0.0.1", "port": 18092},
            "settings": {
                "udpRelay": false,
                "udpNat": {"maxSessions": 32}
            }
        }],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    let dis_plan = parse_native_config_json(&disabled_cfg.to_string()).unwrap();
    assert!(!dis_plan.inbounds()[0].http().unwrap().udp_relay());
    assert!(
        dis_plan
            .warnings()
            .iter()
            .any(|w| w.message.contains("HTTP settings.udpNat is ignored when udpRelay is false")),
        "expected udpNat ignored warning, got {:?}",
        dis_plan.warnings()
    );

    // Detour L4 validation: http with udpRelay: true cannot detour into TCP-only target, whereas udpRelay: false can.
    let bad_detour = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "http-src",
                "protocol": "http",
                "listen": {"address": "127.0.0.1", "port": 18093},
                "detour": "tcp-dst"
            },
            {
                "tag": "tcp-dst",
                "protocol": "socks",
                "settings": {"udpRelay": false}
            }
        ],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    assert!(parse_native_config_json(&bad_detour.to_string()).is_err());

    let ok_detour = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "http-src",
                "protocol": "http",
                "listen": {"address": "127.0.0.1", "port": 18094},
                "settings": {"udpRelay": false},
                "detour": "tcp-dst"
            },
            {
                "tag": "tcp-dst",
                "protocol": "socks",
                "settings": {"udpRelay": false}
            }
        ],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    parse_native_config_json(&ok_detour.to_string()).unwrap();
}

#[test]
fn combined_trust_stores_parse_and_reject_invalid() {
    let base_inbound = json!([{
        "tag": "socks-in",
        "protocol": "socks",
        "listen": {"address": "127.0.0.1", "port": 18095},
        "settings": {"versions": ["5"], "udpRelay": false}
    }]);

    for (raw, expected) in [
        ("system", crate::NativeTrustStore::System),
        ("mozilla", crate::NativeTrustStore::Mozilla),
        ("chrome", crate::NativeTrustStore::Chrome),
        ("systemAndMozilla", crate::NativeTrustStore::SystemAndMozilla),
        ("systemAndChrome", crate::NativeTrustStore::SystemAndChrome),
    ] {
        let cfg = json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "trust": {"store": raw}
            },
            "inbound": base_inbound,
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        let plan = parse_native_config_json(&cfg.to_string()).unwrap();
        assert_eq!(plan.trust().store(), expected, "store {raw}");
        assert!(!plan.trust().auto_reload());
    }

    for invalid_store in ["system_and_mozilla", "systemAndFirefox", "SystemAndChrome", "", "all"] {
        let cfg = json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "trust": {"store": invalid_store}
            },
            "inbound": base_inbound,
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        let err = parse_native_config_json(&cfg.to_string()).unwrap_err();
        assert!(
            err.to_string().contains("unsupported trust store"),
            "unexpected error for {invalid_store:?}: {err}"
        );
    }

    // autoReload: true without file/dir sources must still be rejected for combined stores.
    for store_name in ["systemAndMozilla", "systemAndChrome"] {
        let cfg = json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "trust": {"store": store_name, "autoReload": true}
            },
            "inbound": base_inbound,
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        assert!(parse_native_config_json(&cfg.to_string()).is_err());
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end C2 Android user-CA empty PEM bundle and hash-named caCertDirs validation suite"
)]
fn android_user_ca_empty_bundle_and_hash_named_dir_hardening() {
    use base64ct::{Base64, Encoding};

    let dir = std::env::temp_dir().join(format!(
        "weneed-c2-config-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // Minimal valid X.509 DER structure accepted by validate_x509_der:
    // SEQUENCE (len 7) { SEQUENCE {} (tbs), SEQUENCE {} (alg), BIT STRING { 0x00 } (sig) }
    let synthetic_der: &[u8] = &[0x30, 0x07, 0x30, 0x00, 0x30, 0x00, 0x03, 0x01, 0x00];
    let synthetic_pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        Base64::encode_string(synthetic_der)
    );

    let empty_file = dir.join("android-user-cas-empty.pem");
    let comment_file = dir.join("android-user-cas-comment.pem");
    let garbage_file = dir.join("android-user-cas-garbage.pem");
    std::fs::write(&empty_file, "").unwrap();
    std::fs::write(&comment_file, "# Exported 0 Android user CAs\n\n").unwrap();
    std::fs::write(&garbage_file, "not a pem file\n").unwrap();

    let base_inbound = json!([{
        "tag": "socks-in",
        "protocol": "socks",
        "listen": {"address": "127.0.0.1", "port": 18096},
        "settings": {"versions": ["5"], "udpRelay": false}
    }]);

    // Empty and comment-only user-CA bundle files succeed when paired with system/built-in store.
    for path in [&empty_file, &comment_file] {
        for store_name in ["system", "systemAndChrome"] {
            let cfg = json!({
                "general": {
                    "schema": {"major": 1, "minor": 0},
                    "trust": {
                        "store": store_name,
                        "caCertFiles": [path.to_string_lossy()],
                        "autoReload": true
                    }
                },
                "inbound": base_inbound,
                "outbound": [{"tag": "d", "protocol": "direct"}],
                "route": {"final": "d"}
            });
            let plan = parse_native_config_json(&cfg.to_string()).unwrap();
            assert!(plan.trust().auto_reload());
            assert_eq!(plan.trust().ca_cert_files().len(), 1);
        }
    }

    // Empty user-CA file with store: "none" must STILL fail-closed!
    let none_empty = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "trust": {"store": "none", "caCertFiles": [empty_file.to_string_lossy()]}
        },
        "inbound": base_inbound,
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    assert!(parse_native_config_json(&none_empty.to_string()).is_err());

    // Non-PEM garbage in caCertFiles must still be rejected even with store: "system".
    let bad_file_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "trust": {"store": "system", "caCertFiles": [garbage_file.to_string_lossy()]}
        },
        "inbound": base_inbound,
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    assert!(parse_native_config_json(&bad_file_cfg.to_string()).is_err());

    // Termux/Magisk cacerts-added dir: Android <hash>.0 (PEM with text header & raw DER) + garbage entries.
    let cacerts_dir = dir.join("cacerts-added");
    std::fs::create_dir_all(&cacerts_dir).unwrap();
    std::fs::write(
        cacerts_dir.join("9a5ba575.0"),
        format!("Certificate:\n    Data:\n{synthetic_pem}\nSHA1 Fingerprint=AA:BB\n"),
    )
    .unwrap();
    std::fs::write(cacerts_dir.join("deadbeef.1"), synthetic_der).unwrap();
    std::fs::write(cacerts_dir.join("0000bad0.0"), b"\xff\xfe\xfdgarbage").unwrap();
    std::fs::write(cacerts_dir.join("corrupt.pem"), "-----BEGIN CERTIFICATE-----\n@@@\n-----END CERTIFICATE-----\n").unwrap();
    std::fs::write(cacerts_dir.join("notes.txt"), "non-cert file").unwrap();
    std::fs::create_dir_all(cacerts_dir.join("nested.pem")).unwrap();

    // Valid <hash>.0 entries allow store: "none" to succeed while skipping garbage/subdirs.
    let hash_dir_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "trust": {"store": "none", "caCertDirs": [cacerts_dir.to_string_lossy()]}
        },
        "inbound": base_inbound,
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    let plan = parse_native_config_json(&hash_dir_cfg.to_string()).unwrap();
    assert_eq!(plan.trust().ca_cert_dirs().len(), 1);
    assert!(plan.trust().auto_reload());

    // Garbage-only directory fails closed under store: "none", degrades safely under store: "system".
    let garbage_dir = dir.join("cacerts-garbage-only");
    std::fs::create_dir_all(&garbage_dir).unwrap();
    std::fs::write(garbage_dir.join("abcd1234.0"), b"not a cert").unwrap();
    std::fs::write(garbage_dir.join("broken.pem"), "garbage").unwrap();
    let garbage_none = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "trust": {"store": "none", "caCertDirs": [garbage_dir.to_string_lossy()]}
        },
        "inbound": base_inbound,
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    assert!(parse_native_config_json(&garbage_none.to_string()).is_err());

    let garbage_system = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "trust": {"store": "system", "caCertDirs": [garbage_dir.to_string_lossy()]}
        },
        "inbound": base_inbound,
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    parse_native_config_json(&garbage_system.to_string()).unwrap();

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "covers positive and negative autoRedirect mark conflicts across default and named netns"
)]
fn tun_auto_redirect_mark_conflicts_enforced_across_default_and_named_netns() {
    use crate::{TunHostPlatform, parse_native_config_json_for_platform};
    let base_netns = json!([
        {"tag": "ns-a", "type": "existing", "settings": {"path": "/var/run/netns/ns-a"}},
        {"tag": "ns-b", "type": "existing", "settings": {"path": "/var/run/netns/ns-b"}}
    ]);

    // Positive (named netns): outbound & remote DNS in ns-a matching outputMark (9002),
    // while host/ns-b entities use arbitrary marks without false conflict.
    let named_ok = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "networkNamespaces": base_netns,
            "api": {
                "enabled": true,
                "secret": "test-secret-0123456789abcdef",
                "listen": {"address": "127.0.0.1", "port": 19090, "routingMark": 9002}
            }
        },
        "dns": {
            "resolvers": [
                {"tag": "r-nsa", "type": "udp", "server": {"address": "1.1.1.1", "port": 53}, "dial": {"netns": "ns-a", "routingMark": 9002}},
                {"tag": "r-host", "type": "udp", "server": {"address": "8.8.8.8", "port": 53}, "dial": {"routingMark": 777}}
            ],
            "final": "r-nsa"
        },
        "inbound": [
            {
                "tag": "tun-nsa",
                "protocol": "tun",
                "settings": {
                    "address": ["172.22.0.1/30"],
                    "netns": "ns-a",
                    "route": {"autoRoute": true},
                    "autoRedirect": {"enabled": true, "inputMark": 9001, "outputMark": 9002, "resetMark": 9003}
                }
            },
            {
                "tag": "socks-nsb",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 11080, "netns": "ns-b", "routingMark": 9001}
            }
        ],
        "outbound": [
            {"tag": "d-nsa", "protocol": "direct", "dial": {"netns": "ns-a", "routingMark": 9002}},
            {"tag": "d-nsb", "protocol": "direct", "dial": {"netns": "ns-b", "routingMark": 9003}},
            {"tag": "d-host", "protocol": "direct", "dial": {"routingMark": 0}}
        ],
        "route": {"final": "d-nsa"}
    });
    parse_native_config_json_for_platform(&named_ok.to_string(), None, TunHostPlatform::Linux)
        .expect("matching outputMark in same named netns and distinct marks in other netns must pass");

    // Negative (named netns): outbound in ns-a with explicit routingMark == resetMark (9003) or 0 MUST fail.
    for bad_mark in [0u32, 9001, 9003, 555] {
        let bad_outbound = json!({
            "general": {"schema": {"major": 1, "minor": 0}, "networkNamespaces": base_netns},
            "inbound": [{
                "tag": "tun-nsa",
                "protocol": "tun",
                "settings": {
                    "address": ["172.22.0.1/30"],
                    "netns": "ns-a",
                    "route": {"autoRoute": true},
                    "autoRedirect": {"enabled": true, "inputMark": 9001, "outputMark": 9002, "resetMark": 9003}
                }
            }],
            "outbound": [
                {"tag": "d-nsa", "protocol": "direct", "dial": {"netns": "ns-a", "routingMark": bad_mark}}
            ],
            "route": {"final": "d-nsa"}
        });
        assert!(
            parse_native_config_json_for_platform(
                &bad_outbound.to_string(),
                None,
                TunHostPlatform::Linux,
            )
            .is_err(),
            "named netns outbound with routingMark={bad_mark} must conflict with outputMark=9002"
        );
    }

    // Negative (named netns): remote DNS resolver in ns-a with explicit routingMark: 0 MUST fail.
    let bad_dns_named = json!({
        "general": {"schema": {"major": 1, "minor": 0}, "networkNamespaces": base_netns},
        "dns": {
            "resolvers": [
                {"tag": "r-nsa", "type": "udp", "server": {"address": "1.1.1.1", "port": 53}, "dial": {"netns": "ns-a", "routingMark": 0}}
            ],
            "final": "r-nsa"
        },
        "inbound": [{
            "tag": "tun-nsa",
            "protocol": "tun",
            "settings": {
                "address": ["172.22.0.1/30"],
                "netns": "ns-a",
                "route": {"autoRoute": true},
                "autoRedirect": {"enabled": true, "inputMark": 9001, "outputMark": 9002, "resetMark": 9003}
            }
        }],
        "outbound": [{"tag": "d-nsa", "protocol": "direct", "dial": {"netns": "ns-a"}}],
        "route": {"final": "d-nsa"}
    });
    assert!(
        parse_native_config_json_for_platform(
            &bad_dns_named.to_string(),
            None,
            TunHostPlatform::Linux,
        )
        .is_err(),
        "named netns DNS resolver with explicit routingMark=0 must fail"
    );

    // Negative (named netns): default outbound dial in ns-a with conflicting routingMark MUST fail.
    let bad_default_named = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "networkNamespaces": base_netns,
            "defaults": {"outbound": {"netns": "ns-a", "routingMark": 9003}}
        },
        "inbound": [{
            "tag": "tun-nsa",
            "protocol": "tun",
            "settings": {
                "address": ["172.22.0.1/30"],
                "netns": "ns-a",
                "route": {"autoRoute": true},
                "autoRedirect": {"enabled": true, "inputMark": 9001, "outputMark": 9002, "resetMark": 9003}
            }
        }],
        "outbound": [{"tag": "d-nsa", "protocol": "direct"}],
        "route": {"final": "d-nsa"}
    });
    assert!(
        parse_native_config_json_for_platform(
            &bad_default_named.to_string(),
            None,
            TunHostPlatform::Linux,
        )
        .is_err()
    );

    // Negative (named netns): inbound in ns-a with routingMark colliding with inputMark/outputMark/resetMark MUST fail.
    let bad_inbound_named = json!({
        "general": {"schema": {"major": 1, "minor": 0}, "networkNamespaces": base_netns},
        "inbound": [
            {
                "tag": "tun-nsa",
                "protocol": "tun",
                "settings": {
                    "address": ["172.22.0.1/30"],
                    "netns": "ns-a",
                    "route": {"autoRoute": true},
                    "autoRedirect": {"enabled": true, "inputMark": 9001, "outputMark": 9002, "resetMark": 9003}
                }
            },
            {
                "tag": "socks-nsa",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 11081, "netns": "ns-a", "routingMark": 9003}
            }
        ],
        "outbound": [{"tag": "d-nsa", "protocol": "direct", "dial": {"netns": "ns-a"}}],
        "route": {"final": "d-nsa"}
    });
    assert!(
        parse_native_config_json_for_platform(
            &bad_inbound_named.to_string(),
            None,
            TunHostPlatform::Linux,
        )
        .is_err()
    );

    // Default netns positive (explicit outputMark=8228) & negative (API mark collision + outbound mark=0).
    let default_ok = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "tun-host",
            "protocol": "tun",
            "settings": {
                "address": ["172.22.1.1/30"],
                "route": {"autoRoute": true},
                "autoRedirect": {"enabled": true}
            }
        }],
        "outbound": [{"tag": "d", "protocol": "direct", "dial": {"routingMark": 8228}}],
        "route": {"final": "d"}
    });
    parse_native_config_json_for_platform(&default_ok.to_string(), None, TunHostPlatform::Linux)
        .expect("default netns explicit outputMark=8228 must pass");

    let default_bad_api = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "api": {
                "enabled": true,
                "secret": "test-secret-0123456789abcdef",
                "listen": {"address": "127.0.0.1", "port": 19091, "routingMark": 8229}
            }
        },
        "inbound": [{
            "tag": "tun-host",
            "protocol": "tun",
            "settings": {
                "address": ["172.22.1.1/30"],
                "route": {"autoRoute": true},
                "autoRedirect": {"enabled": true}
            }
        }],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    assert!(
        parse_native_config_json_for_platform(
            &default_bad_api.to_string(),
            None,
            TunHostPlatform::Linux,
        )
        .is_err()
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "G-09 fetch identity test covers general.trust inheritance, caCertFiles, caCertDirs contents, and HTTP/insecure isolation"
)]
fn remote_ruleset_fetch_identity_tracks_general_trust_and_ca_dir_contents() {
    use base64ct::{Base64, Encoding};
    let dir = std::env::temp_dir().join(format!(
        "weneed-g09-identity-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let ca_dir = dir.join("ca-dir");
    std::fs::create_dir_all(&ca_dir).unwrap();

    let make_cert_pem = |tag_byte: u8| {
        // Minimal valid ASN.1 DER X.509 Certificate outer layout:
        // SEQUENCE { SEQUENCE(tbs), SEQUENCE(alg), BIT STRING(sig) }
        let der = [
            0x30_u8, 0x0e, 0x30, 0x03, 0x02, 0x01, tag_byte, 0x30, 0x03, 0x06, 0x01, 0x00, 0x03,
            0x02, 0x00, 0x00,
        ];
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            Base64::encode_string(&der)
        )
    };
    let pem_a = make_cert_pem(0x11);
    let pem_b = make_cert_pem(0x22);
    let ca_file = dir.join("custom-ca.pem");
    std::fs::write(&ca_file, &pem_a).unwrap();
    let dir_cert_file = ca_dir.join("11223344.0");
    std::fs::write(&dir_cert_file, &pem_a).unwrap();

    let socks_in = json!([{
        "tag": "socks-in",
        "protocol": "socks",
        "listen": {"address": "127.0.0.1", "port": 10899},
        "settings": {"versions": ["5"], "udpRelay": false}
    }]);

    let parse_identity = |trust: serde_json::Value, rs_settings: serde_json::Value| {
        let doc = json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "trust": trust
            },
            "ruleSets": [{"tag": "rem", "type": "remote", "settings": rs_settings}],
            "inbound": socks_in,
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let plan = parse_native_config_json(&doc.to_string()).unwrap();
        plan.rule_sets().unwrap().remote_groups[0]
            .fetch_identity_bytes
            .clone()
    };

    // 1. Positive: HTTPS with omitted tls inherits general.trust (store + caCertFiles content).
    let https_default = json!({"url": "https://example.com/list.txt", "format": "textDomain"});
    let id_mozilla_1 = parse_identity(json!({"store": "mozilla"}), https_default.clone());
    let id_mozilla_2 = parse_identity(json!({"store": "mozilla"}), https_default.clone());
    let id_chrome = parse_identity(json!({"store": "chrome"}), https_default.clone());
    assert_eq!(id_mozilla_1, id_mozilla_2);
    assert_ne!(id_mozilla_1, id_chrome);

    let id_file_a = parse_identity(
        json!({"store": "mozilla", "caCertFiles": [ca_file.to_string_lossy()]}),
        https_default.clone(),
    );
    std::fs::write(&ca_file, &pem_b).unwrap();
    let id_file_b = parse_identity(
        json!({"store": "mozilla", "caCertFiles": [ca_file.to_string_lossy()]}),
        https_default,
    );
    assert_ne!(id_file_a, id_file_b);

    // 2. Positive: HTTPS with explicit tls.trust: {systemRoots: true} inherits general.trust.
    let https_sys_roots = json!({
        "url": "https://example.com/list.txt",
        "format": "textDomain",
        "tls": {"trust": {"systemRoots": true}}
    });
    assert_ne!(
        parse_identity(json!({"store": "mozilla"}), https_sys_roots.clone()),
        parse_identity(json!({"store": "chrome"}), https_sys_roots)
    );

    // 3. Positive: HTTPS with tls.trust.caCertDirs hashes actual CA file contents inside the dir.
    let https_ca_dir = json!({
        "url": "https://example.com/list.txt",
        "format": "textDomain",
        "tls": {"trust": {"caCertDirs": [ca_dir.to_string_lossy()]}}
    });
    let id_dir_a = parse_identity(json!({"store": "mozilla"}), https_ca_dir.clone());
    let id_dir_a2 = parse_identity(json!({"store": "mozilla"}), https_ca_dir.clone());
    assert_eq!(id_dir_a, id_dir_a2);
    std::fs::write(&dir_cert_file, &pem_b).unwrap();
    let id_dir_b = parse_identity(json!({"store": "mozilla"}), https_ca_dir.clone());
    assert_ne!(id_dir_a, id_dir_b);
    std::fs::write(ca_dir.join("extra.pem"), &pem_a).unwrap();
    let id_dir_c = parse_identity(json!({"store": "mozilla"}), https_ca_dir);
    assert_ne!(id_dir_b, id_dir_c);

    // 4. Negative / isolation: plaintext http:// loopback does not depend on general.trust,
    //    and insecure: true stays isolated from verified HTTPS and general.trust.
    let http_local = json!({"url": "http://127.0.0.1:8080/list.txt", "format": "textDomain"});
    assert_eq!(
        parse_identity(json!({"store": "mozilla"}), http_local.clone()),
        parse_identity(json!({"store": "chrome"}), http_local)
    );
    let https_insecure = json!({
        "url": "https://example.com/list.txt",
        "format": "textDomain",
        "tls": {"insecure": true}
    });
    assert_eq!(
        parse_identity(json!({"store": "mozilla"}), https_insecure.clone()),
        parse_identity(json!({"store": "chrome"}), https_insecure.clone())
    );
    assert_ne!(
        parse_identity(json!({"store": "mozilla"}), https_insecure),
        id_mozilla_1
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "G-24 matrix validates client/server defaults, single-sided derivations, global clamps, fail-closed rejections, and Chrome Parrot warnings across all 4 window fields"
)]
fn quic_window_resolution_and_validation_matrix() {
    use crate::{
        DEFAULT_HY2_CONN_RECEIVE_WINDOW, DEFAULT_HY2_STREAM_RECEIVE_WINDOW,
        DEFAULT_QUIC_CLIENT_INIT_CONN_RECEIVE_WINDOW,
        DEFAULT_QUIC_CLIENT_INIT_STREAM_RECEIVE_WINDOW,
        DEFAULT_QUIC_CLIENT_MAX_CONN_RECEIVE_WINDOW,
        DEFAULT_QUIC_CLIENT_MAX_STREAM_RECEIVE_WINDOW,
        DEFAULT_QUIC_SERVER_INIT_CONN_RECEIVE_WINDOW,
        DEFAULT_QUIC_SERVER_INIT_STREAM_RECEIVE_WINDOW,
        DEFAULT_QUIC_SERVER_MAX_CONN_RECEIVE_WINDOW,
        DEFAULT_QUIC_SERVER_MAX_STREAM_RECEIVE_WINDOW, DEFAULT_XHTTP_H3_CONN_RECEIVE_WINDOW,
        DEFAULT_XHTTP_H3_STREAM_RECEIVE_WINDOW, EffectiveQuicWindows, GeneralQuicLimits,
        InboundProtocolPlan, NativeQuicWindowPlan, OutboundProtocolPlan,
    };
    use serde_json::json;

    const M1: u64 = 1_048_576;
    const M2_5: u64 = 2_621_440;
    const M8: u64 = 8_388_608;
    const M20: u64 = 20_971_520;
    const SEND: u64 = 10_000_000;

    // 1. Unified golden constants
    assert_eq!(DEFAULT_QUIC_CLIENT_INIT_STREAM_RECEIVE_WINDOW, M8);
    assert_eq!(DEFAULT_QUIC_CLIENT_MAX_STREAM_RECEIVE_WINDOW, M8);
    assert_eq!(DEFAULT_QUIC_CLIENT_INIT_CONN_RECEIVE_WINDOW, M20);
    assert_eq!(DEFAULT_QUIC_CLIENT_MAX_CONN_RECEIVE_WINDOW, M20);
    assert_eq!(DEFAULT_QUIC_SERVER_INIT_STREAM_RECEIVE_WINDOW, M1);
    assert_eq!(DEFAULT_QUIC_SERVER_MAX_STREAM_RECEIVE_WINDOW, M8);
    assert_eq!(DEFAULT_QUIC_SERVER_INIT_CONN_RECEIVE_WINDOW, M2_5);
    assert_eq!(DEFAULT_QUIC_SERVER_MAX_CONN_RECEIVE_WINDOW, M20);
    assert_eq!(DEFAULT_HY2_STREAM_RECEIVE_WINDOW, M8);
    assert_eq!(DEFAULT_HY2_CONN_RECEIVE_WINDOW, M20);
    assert_eq!(DEFAULT_XHTTP_H3_STREAM_RECEIVE_WINDOW, M8);
    assert_eq!(DEFAULT_XHTTP_H3_CONN_RECEIVE_WINDOW, M20);

    let no_global = GeneralQuicLimits::default();
    let resolve_client = |plan: NativeQuicWindowPlan, global: GeneralQuicLimits| {
        plan.resolve_windows(
            DEFAULT_QUIC_CLIENT_INIT_STREAM_RECEIVE_WINDOW,
            DEFAULT_QUIC_CLIENT_MAX_STREAM_RECEIVE_WINDOW,
            DEFAULT_QUIC_CLIENT_INIT_CONN_RECEIVE_WINDOW,
            DEFAULT_QUIC_CLIENT_MAX_CONN_RECEIVE_WINDOW,
            SEND,
            global,
        )
    };
    let resolve_server = |plan: NativeQuicWindowPlan, global: GeneralQuicLimits| {
        plan.resolve_windows(
            DEFAULT_QUIC_SERVER_INIT_STREAM_RECEIVE_WINDOW,
            DEFAULT_QUIC_SERVER_MAX_STREAM_RECEIVE_WINDOW,
            DEFAULT_QUIC_SERVER_INIT_CONN_RECEIVE_WINDOW,
            DEFAULT_QUIC_SERVER_MAX_CONN_RECEIVE_WINDOW,
            SEND,
            global,
        )
    };

    // 2. Role defaults when node plan is all-zero
    assert_eq!(
        resolve_client(NativeQuicWindowPlan::default(), no_global),
        EffectiveQuicWindows {
            init_stream: M8,
            max_stream: M8,
            init_conn: M20,
            max_conn: M20,
            send: SEND,
        }
    );
    assert_eq!(
        resolve_server(NativeQuicWindowPlan::default(), no_global),
        EffectiveQuicWindows {
            init_stream: M1,
            max_stream: M8,
            init_conn: M2_5,
            max_conn: M20,
            send: SEND,
        }
    );

    // 3. Single-sided init-only derivation (including init > default_init_conn lift and init > default_max lift)
    assert_eq!(
        resolve_server(
            NativeQuicWindowPlan {
                init_stream_receive_window_bytes: 2 * M1,
                ..Default::default()
            },
            no_global
        ),
        EffectiveQuicWindows {
            init_stream: 2 * M1,
            max_stream: M8,
            init_conn: M2_5,
            max_conn: M20,
            send: SEND,
        }
    );
    assert_eq!(
        resolve_server(
            NativeQuicWindowPlan {
                init_stream_receive_window_bytes: 4 * M1,
                ..Default::default()
            },
            no_global
        ),
        EffectiveQuicWindows {
            init_stream: 4 * M1,
            max_stream: M8,
            init_conn: 4 * M1,
            max_conn: M20,
            send: SEND,
        }
    );
    assert_eq!(
        resolve_server(
            NativeQuicWindowPlan {
                init_stream_receive_window_bytes: 32 * M1,
                ..Default::default()
            },
            no_global
        ),
        EffectiveQuicWindows {
            init_stream: 32 * M1,
            max_stream: 32 * M1,
            init_conn: 32 * M1,
            max_conn: 32 * M1,
            send: SEND,
        }
    );
    assert_eq!(
        resolve_server(
            NativeQuicWindowPlan {
                init_stream_receive_window_bytes: 4 * M1,
                max_conn_receive_window_bytes: 12 * M1,
                ..Default::default()
            },
            no_global
        ),
        EffectiveQuicWindows {
            init_stream: 4 * M1,
            max_stream: M8,
            init_conn: 4 * M1,
            max_conn: 12 * M1,
            send: SEND,
        }
    );
    assert_eq!(
        resolve_server(
            NativeQuicWindowPlan {
                init_conn_receive_window_bytes: 4 * M1,
                ..Default::default()
            },
            no_global
        ),
        EffectiveQuicWindows {
            init_stream: M1,
            max_stream: M8,
            init_conn: 4 * M1,
            max_conn: M20,
            send: SEND,
        }
    );

    // 4. Single-sided max-only derivation (including max < default_init clamping)
    assert_eq!(
        resolve_server(
            NativeQuicWindowPlan {
                max_stream_receive_window_bytes: 512 * 1024,
                ..Default::default()
            },
            no_global
        ),
        EffectiveQuicWindows {
            init_stream: 512 * 1024,
            max_stream: 512 * 1024,
            init_conn: M2_5,
            max_conn: M20,
            send: SEND,
        }
    );
    assert_eq!(
        resolve_server(
            NativeQuicWindowPlan {
                max_conn_receive_window_bytes: 2 * M1,
                ..Default::default()
            },
            no_global
        ),
        EffectiveQuicWindows {
            init_stream: M1,
            max_stream: 2 * M1,
            init_conn: 2 * M1,
            max_conn: 2 * M1,
            send: SEND,
        }
    );
    assert_eq!(
        resolve_client(
            NativeQuicWindowPlan {
                max_conn_receive_window_bytes: 4 * M1,
                ..Default::default()
            },
            no_global
        ),
        EffectiveQuicWindows {
            init_stream: 4 * M1,
            max_stream: 4 * M1,
            init_conn: 4 * M1,
            max_conn: 4 * M1,
            send: SEND,
        }
    );

    // 5. Explicit init == max fixed window
    assert_eq!(
        resolve_server(
            NativeQuicWindowPlan {
                init_stream_receive_window_bytes: 2 * M1,
                max_stream_receive_window_bytes: 2 * M1,
                init_conn_receive_window_bytes: 4 * M1,
                max_conn_receive_window_bytes: 4 * M1,
            },
            no_global
        ),
        EffectiveQuicWindows {
            init_stream: 2 * M1,
            max_stream: 2 * M1,
            init_conn: 4 * M1,
            max_conn: 4 * M1,
            send: SEND,
        }
    );

    // 6. Global hard-cap clamping
    let tight_global = GeneralQuicLimits {
        max_memory_bytes: 0,
        stream_receive_window_bytes: 2 * M1,
        receive_window_bytes: 4 * M1,
        send_window_bytes: 3 * M1,
    };
    assert_eq!(
        resolve_server(NativeQuicWindowPlan::default(), tight_global),
        EffectiveQuicWindows {
            init_stream: M1,
            max_stream: 2 * M1,
            init_conn: M2_5,
            max_conn: 4 * M1,
            send: 3 * M1,
        }
    );
    assert_eq!(
        resolve_client(NativeQuicWindowPlan::default(), tight_global),
        EffectiveQuicWindows {
            init_stream: 2 * M1,
            max_stream: 2 * M1,
            init_conn: 4 * M1,
            max_conn: 4 * M1,
            send: 3 * M1,
        }
    );
    let very_tight_global = GeneralQuicLimits {
        max_memory_bytes: 0,
        stream_receive_window_bytes: 512 * 1024,
        receive_window_bytes: M1,
        send_window_bytes: 0,
    };
    assert_eq!(
        resolve_server(NativeQuicWindowPlan::default(), very_tight_global),
        EffectiveQuicWindows {
            init_stream: 512 * 1024,
            max_stream: 512 * 1024,
            init_conn: M1,
            max_conn: M1,
            send: SEND,
        }
    );
    assert_eq!(
        NativeQuicWindowPlan::default().effective_windows(M8, M20, SEND, tight_global),
        (2 * M1, 4 * M1, 3 * M1)
    );

    // 7. Config parser: single-sided explicit windows accepted, TUIC omitted quic stays all-zero,
    //    invalid relations & explicit > global rejected fail-closed, Chrome Parrot warns on all 4 fields.
    let cert_pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    let key_pem = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
    let uuid = "1b7e5c31-9811-40d4-94a3-702c27622222";

    let single_sided_ok = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "tuic-default-in",
                "protocol": "tuic",
                "listen": {"address": "127.0.0.1", "port": 24101},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                "settings": {"users": [{"uuid": uuid, "password": "pw"}]}
            },
            {
                "tag": "hy2-init-stream-only",
                "protocol": "hysteria2",
                "listen": {"address": "127.0.0.1", "port": 24102},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                "settings": {
                    "users": [{"name": "u1", "password": "pw1"}],
                    "quic": {"initStreamReceiveWindowBytes": 2 * M1}
                }
            },
            {
                "tag": "hy2-max-stream-gt-init-conn",
                "protocol": "hysteria2",
                "listen": {"address": "127.0.0.1", "port": 24103},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                "settings": {
                    "users": [{"name": "u2", "password": "pw2"}],
                    "quic": {"maxStreamReceiveWindowBytes": M8, "initConnReceiveWindowBytes": M2_5}
                }
            }
        ],
        "outbound": [
            {
                "tag": "tuic-default-out",
                "protocol": "tuic",
                "server": {"address": "127.0.0.1", "port": 24101},
                "security": {"type": "tls", "settings": {"insecure": true}},
                "settings": {"uuid": uuid, "password": "pw"}
            },
            {
                "tag": "h3-chrome-all4",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 24104},
                "transport": {
                    "type": "xhttp",
                    "settings": {
                        "httpVersion": "h3",
                        "quic": {
                            "initStreamReceiveWindowBytes": M1,
                            "maxStreamReceiveWindowBytes": M8,
                            "initConnReceiveWindowBytes": M2_5,
                            "maxConnReceiveWindowBytes": M20
                        }
                    }
                },
                "security": {"type": "tls", "settings": {"serverName": "h3.test", "fingerprint": "chrome", "insecure": true}},
                "settings": {"uuid": uuid}
            },
            {
                "tag": "hy2-chrome-all4",
                "protocol": "hysteria2",
                "server": {"address": "127.0.0.1", "port": 24102},
                "security": {"type": "tls", "settings": {"fingerprint": "chrome", "insecure": true}},
                "settings": {
                    "password": "pw1",
                    "quic": {
                        "initStreamReceiveWindowBytes": M1,
                        "maxStreamReceiveWindowBytes": M8,
                        "initConnReceiveWindowBytes": M2_5,
                        "maxConnReceiveWindowBytes": M20
                    }
                }
            },
            {
                "tag": "tuic-chrome-all4",
                "protocol": "tuic",
                "server": {"address": "127.0.0.1", "port": 24101},
                "security": {"type": "tls", "settings": {"fingerprint": "chrome", "insecure": true}},
                "settings": {
                    "uuid": uuid,
                    "password": "pw",
                    "quic": {
                        "initStreamReceiveWindowBytes": M1,
                        "maxStreamReceiveWindowBytes": M8,
                        "initConnReceiveWindowBytes": M2_5,
                        "maxConnReceiveWindowBytes": M20
                    }
                }
            }
        ],
        "route": {"final": "tuic-default-out"}
    });
    let parsed_ok = parse_native_config_json(&single_sided_ok.to_string()).unwrap();
    let InboundProtocolPlan::Tuic(tuic_in) = parsed_ok.inbounds()[0].protocol() else {
        panic!("expected tuic inbound");
    };
    assert_eq!(
        tuic_in.quic().windows,
        NativeQuicWindowPlan::default(),
        "TUIC inbound without explicit quic must keep all-zero NativeQuicWindowPlan so server defaults apply"
    );
    let OutboundProtocolPlan::Tuic(tuic_out) = parsed_ok.outbounds()[0].protocol() else {
        panic!("expected tuic outbound");
    };
    assert_eq!(
        tuic_out.quic().windows,
        NativeQuicWindowPlan::default(),
        "TUIC outbound without explicit quic must keep all-zero NativeQuicWindowPlan so client defaults apply"
    );
    for idx in [1_usize, 2, 3] {
        let warn = parsed_ok
            .warnings()
            .iter()
            .find(|w| {
                w.path.contains(&format!("outbound[{idx}]"))
                    && w.message.contains("Chrome QUIC Parrot")
            })
            .unwrap_or_else(|| {
                panic!(
                    "missing Chrome QUIC Parrot warning on outbound[{idx}]: {:?}",
                    parsed_ok.warnings()
                )
            });
        for field in [
            "initStreamReceiveWindowBytes",
            "maxStreamReceiveWindowBytes",
            "initConnReceiveWindowBytes",
            "maxConnReceiveWindowBytes",
        ] {
            assert!(
                warn.message.contains(field),
                "outbound[{idx}] Chrome Parrot warning missing {field}: {}",
                warn.message
            );
        }
    }

    // Fail-closed rejections:
    let make_window_cfg = |global_quic: serde_json::Value, node_quic: serde_json::Value| {
        json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "limits": {"quic": global_quic}
            },
            "inbound": [{
                "tag": "hy2-bad",
                "protocol": "hysteria2",
                "listen": {"address": "127.0.0.1", "port": 24109},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                "settings": {"users": [{"name": "u", "password": "pw"}], "quic": node_quic}
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        })
    };
    for (global_q, node_q, expected_err) in [
        (
            json!({}),
            json!({"initStreamReceiveWindowBytes": 2 * M1, "maxStreamReceiveWindowBytes": M1}),
            "initStreamReceiveWindowBytes cannot exceed maxStreamReceiveWindowBytes",
        ),
        (
            json!({}),
            json!({"initConnReceiveWindowBytes": 4 * M1, "maxConnReceiveWindowBytes": 2 * M1}),
            "initConnReceiveWindowBytes cannot exceed maxConnReceiveWindowBytes",
        ),
        (
            json!({}),
            json!({"initStreamReceiveWindowBytes": 2 * M1, "initConnReceiveWindowBytes": M1}),
            "initStreamReceiveWindowBytes cannot exceed initConnReceiveWindowBytes",
        ),
        (
            json!({}),
            json!({"maxStreamReceiveWindowBytes": 4 * M1, "maxConnReceiveWindowBytes": 2 * M1}),
            "maxStreamReceiveWindowBytes cannot exceed maxConnReceiveWindowBytes",
        ),
        (
            json!({}),
            json!({"initStreamReceiveWindowBytes": 4 * M1, "maxConnReceiveWindowBytes": 2 * M1}),
            "initStreamReceiveWindowBytes cannot exceed maxConnReceiveWindowBytes",
        ),
        (
            json!({"streamReceiveWindowBytes": 2 * M1}),
            json!({"initStreamReceiveWindowBytes": 4 * M1}),
            "exceeds general.limits.quic.streamReceiveWindowBytes",
        ),
        (
            json!({"receiveWindowBytes": 4 * M1}),
            json!({"initConnReceiveWindowBytes": M8}),
            "exceeds general.limits.quic.receiveWindowBytes",
        ),
        (
            json!({"receiveWindowBytes": 4 * M1}),
            json!({"maxConnReceiveWindowBytes": M8}),
            "exceeds general.limits.quic.receiveWindowBytes",
        ),
    ] {
        let err = parse_native_config_json(&make_window_cfg(global_q, node_q).to_string())
            .expect_err("invalid QUIC window config must fail closed");
        assert!(
            err.to_string().contains(expected_err),
            "expected error containing {expected_err:?}, got: {err}"
        );
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "G-24b matrix verifies new DNS/Chrome QUIC window constants, universal transport.type=quic flat window parsing across VLESS/VMess/Trojan/SS, fail-closed validation, and Chrome Parrot override warnings"
)]
fn quic_transport_window_parity_and_dns_constants() {
    use crate::{
        CHROME_PARROT_CONN_RECEIVE_WINDOW, CHROME_PARROT_STREAM_RECEIVE_WINDOW,
        DEFAULT_QUIC_DNS_CLIENT_STREAM_RECEIVE_WINDOW, DEFAULT_QUIC_DOH3_CLIENT_CONN_RECEIVE_WINDOW,
        DEFAULT_QUIC_DOH3_CLIENT_SEND_WINDOW, DEFAULT_QUIC_DOH3_SERVER_CONN_RECEIVE_WINDOW,
        DEFAULT_QUIC_DOH3_SERVER_SEND_WINDOW, DEFAULT_QUIC_DOH3_SERVER_STREAM_RECEIVE_WINDOW,
        DEFAULT_QUIC_DOQ_CLIENT_CONN_RECEIVE_WINDOW, DEFAULT_QUIC_DOQ_CLIENT_SEND_WINDOW,
        DEFAULT_QUIC_DOQ_SERVER_CONN_RECEIVE_WINDOW, DEFAULT_QUIC_DOQ_SERVER_SEND_WINDOW,
        DEFAULT_QUIC_DOQ_SERVER_STREAM_RECEIVE_WINDOW, NativeQuicWindowPlan, QuicPlan,
    };
    use serde_json::json;

    const M1: u64 = 1_048_576;
    const M2: u64 = 2_097_152;
    const M2_5: u64 = 2_621_440;
    const M4: u64 = 4_194_304;
    const M6: u64 = 6_291_456;
    const M8: u64 = 8_388_608;
    const M15: u64 = 15_728_640;
    const M20: u64 = 20_971_520;

    // 1. Exact golden constants for DoQ/DoH3 client & server and Chrome QUIC Parrot.
    assert_eq!(DEFAULT_QUIC_DNS_CLIENT_STREAM_RECEIVE_WINDOW, 262_144);
    assert_eq!(DEFAULT_QUIC_DOQ_CLIENT_CONN_RECEIVE_WINDOW, M1);
    assert_eq!(DEFAULT_QUIC_DOQ_CLIENT_SEND_WINDOW, M1);
    assert_eq!(DEFAULT_QUIC_DOH3_CLIENT_CONN_RECEIVE_WINDOW, M2);
    assert_eq!(DEFAULT_QUIC_DOH3_CLIENT_SEND_WINDOW, M2);
    assert_eq!(DEFAULT_QUIC_DOQ_SERVER_STREAM_RECEIVE_WINDOW, 65_537);
    assert_eq!(DEFAULT_QUIC_DOQ_SERVER_CONN_RECEIVE_WINDOW, M1);
    assert_eq!(DEFAULT_QUIC_DOQ_SERVER_SEND_WINDOW, M1);
    assert_eq!(DEFAULT_QUIC_DOH3_SERVER_STREAM_RECEIVE_WINDOW, 131_072);
    assert_eq!(DEFAULT_QUIC_DOH3_SERVER_CONN_RECEIVE_WINDOW, M2);
    assert_eq!(DEFAULT_QUIC_DOH3_SERVER_SEND_WINDOW, M2);
    assert_eq!(CHROME_PARROT_STREAM_RECEIVE_WINDOW, M6);
    assert_eq!(CHROME_PARROT_CONN_RECEIVE_WINDOW, M15);

    // 2. QuicPlan Default and Debug keep all-zero windows.
    let default_plan = QuicPlan::default();
    assert_eq!(default_plan.windows(), NativeQuicWindowPlan::default());
    assert!(format!("{default_plan:?}").contains("windows"));

    // 3. Universal transport.type: "quic" flat 4 window fields across VLESS, VMess, Trojan, Shadowsocks
    //    (inbound & outbound): defaults, init < max, init == max, single-sided, and Chrome warnings.
    let cert_pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    let key_pem = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
    let uuid = "1b7e5c31-9811-40d4-94a3-702c27622222";

    let valid_doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "vless-quic-default-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 24201},
                "transport": {"type": "quic"},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                "settings": {"users": [{"uuid": uuid}]}
            },
            {
                "tag": "vless-quic-autotune-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 24202},
                "transport": {
                    "type": "quic",
                    "settings": {
                        "initStreamReceiveWindowBytes": 262_144,
                        "maxStreamReceiveWindowBytes": M4,
                        "initConnReceiveWindowBytes": 524_288,
                        "maxConnReceiveWindowBytes": M8
                    }
                },
                "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                "settings": {"users": [{"uuid": uuid}]}
            },
            {
                "tag": "trojan-quic-fixed-in",
                "protocol": "trojan",
                "listen": {"address": "127.0.0.1", "port": 24203},
                "transport": {
                    "type": "quic",
                    "settings": {
                        "initStreamReceiveWindowBytes": M2,
                        "maxStreamReceiveWindowBytes": M2,
                        "initConnReceiveWindowBytes": M4,
                        "maxConnReceiveWindowBytes": M4
                    }
                },
                "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                "settings": {"users": [{"password": "pw-trojan"}]}
            },
            {
                "tag": "vmess-quic-single-in",
                "protocol": "vmess",
                "listen": {"address": "127.0.0.1", "port": 24204},
                "transport": {
                    "type": "quic",
                    "settings": {"initStreamReceiveWindowBytes": M2}
                },
                "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                "settings": {"users": [{"uuid": uuid}]}
            },
            {
                "tag": "ss-quic-single-in",
                "protocol": "shadowsocks",
                "listen": {"address": "127.0.0.1", "port": 24205},
                "transport": {
                    "type": "quic",
                    "settings": {
                        "maxStreamReceiveWindowBytes": M8,
                        "initConnReceiveWindowBytes": M2_5
                    }
                },
                "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                "settings": {"method": "aes-128-gcm", "password": "ss-quic-password"}
            }
        ],
        "outbound": [
            {
                "tag": "vless-quic-default-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 24201},
                "transport": {"type": "quic"},
                "security": {"type": "tls", "settings": {"serverName": "quic.test", "fingerprint": "rustls", "insecure": true}},
                "settings": {"uuid": uuid}
            },
            {
                "tag": "vless-quic-custom-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 24202},
                "transport": {
                    "type": "quic",
                    "settings": {
                        "initStreamReceiveWindowBytes": 262_144,
                        "maxStreamReceiveWindowBytes": M2,
                        "initConnReceiveWindowBytes": 524_288,
                        "maxConnReceiveWindowBytes": M4
                    }
                },
                "security": {"type": "tls", "settings": {"serverName": "quic.test", "fingerprint": "rustls", "insecure": true}},
                "settings": {"uuid": uuid}
            },
            {
                "tag": "trojan-quic-fixed-out",
                "protocol": "trojan",
                "server": {"address": "127.0.0.1", "port": 24203},
                "transport": {
                    "type": "quic",
                    "settings": {
                        "initStreamReceiveWindowBytes": M2,
                        "maxStreamReceiveWindowBytes": M2,
                        "initConnReceiveWindowBytes": M4,
                        "maxConnReceiveWindowBytes": M4
                    }
                },
                "security": {"type": "tls", "settings": {"serverName": "quic.test", "fingerprint": "rustls", "insecure": true}},
                "settings": {"password": "pw-trojan"}
            },
            {
                "tag": "vmess-quic-single-out",
                "protocol": "vmess",
                "server": {"address": "127.0.0.1", "port": 24204},
                "transport": {
                    "type": "quic",
                    "settings": {"maxConnReceiveWindowBytes": M4}
                },
                "security": {"type": "tls", "settings": {"serverName": "quic.test", "fingerprint": "rustls", "insecure": true}},
                "settings": {"uuid": uuid}
            },
            {
                "tag": "ss-quic-chrome-clean-out",
                "protocol": "shadowsocks",
                "server": {"address": "127.0.0.1", "port": 24205},
                "transport": {"type": "quic"},
                "security": {"type": "tls", "settings": {"serverName": "quic.test", "fingerprint": "chrome", "insecure": true}},
                "settings": {"method": "aes-128-gcm", "password": "ss-quic-password"}
            },
            {
                "tag": "vless-quic-chrome-warn-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 24201},
                "transport": {
                    "type": "quic",
                    "settings": {
                        "maxIdleTimeoutSecs": 45,
                        "initStreamReceiveWindowBytes": M1,
                        "maxStreamReceiveWindowBytes": M8,
                        "initConnReceiveWindowBytes": M2_5,
                        "maxConnReceiveWindowBytes": M20
                    }
                },
                "security": {"type": "tls", "settings": {"serverName": "quic.test", "fingerprint": "chrome", "insecure": true}},
                "settings": {"uuid": uuid}
            },
            {
                "tag": "trojan-quic-chrome-warn-out",
                "protocol": "trojan",
                "server": {"address": "127.0.0.1", "port": 24203},
                "transport": {
                    "type": "quic",
                    "settings": {
                        "initStreamReceiveWindowBytes": M1,
                        "maxConnReceiveWindowBytes": M8
                    }
                },
                "security": {"type": "tls", "settings": {"serverName": "quic.test", "fingerprint": "chrome", "insecure": true}},
                "settings": {"password": "pw-trojan"}
            }
        ],
        "route": {"final": "vless-quic-default-out"}
    });

    let parsed = parse_native_config_json(&valid_doc.to_string()).unwrap();

    // Check inbound parsed windows across all 4 protocols:
    assert_eq!(
        parsed.inbounds()[0].stream().unwrap().quic().unwrap().windows(),
        NativeQuicWindowPlan::default()
    );
    assert_eq!(
        parsed.inbounds()[1].stream().unwrap().quic().unwrap().windows(),
        NativeQuicWindowPlan {
            init_stream_receive_window_bytes: 262_144,
            max_stream_receive_window_bytes: M4,
            init_conn_receive_window_bytes: 524_288,
            max_conn_receive_window_bytes: M8,
        }
    );
    assert_eq!(
        parsed.inbounds()[2].stream().unwrap().quic().unwrap().windows(),
        NativeQuicWindowPlan {
            init_stream_receive_window_bytes: M2,
            max_stream_receive_window_bytes: M2,
            init_conn_receive_window_bytes: M4,
            max_conn_receive_window_bytes: M4,
        }
    );
    assert_eq!(
        parsed.inbounds()[3].stream().unwrap().quic().unwrap().windows(),
        NativeQuicWindowPlan {
            init_stream_receive_window_bytes: M2,
            ..Default::default()
        }
    );
    assert_eq!(
        parsed.inbounds()[4].stream().unwrap().quic().unwrap().windows(),
        NativeQuicWindowPlan {
            max_stream_receive_window_bytes: M8,
            init_conn_receive_window_bytes: M2_5,
            ..Default::default()
        }
    );

    // Check outbound parsed windows across all 4 protocols:
    assert_eq!(
        parsed.outbounds()[0].stream().unwrap().quic().unwrap().windows(),
        NativeQuicWindowPlan::default()
    );
    assert_eq!(
        parsed.outbounds()[1].stream().unwrap().quic().unwrap().windows(),
        NativeQuicWindowPlan {
            init_stream_receive_window_bytes: 262_144,
            max_stream_receive_window_bytes: M2,
            init_conn_receive_window_bytes: 524_288,
            max_conn_receive_window_bytes: M4,
        }
    );
    assert_eq!(
        parsed.outbounds()[2].stream().unwrap().quic().unwrap().windows(),
        NativeQuicWindowPlan {
            init_stream_receive_window_bytes: M2,
            max_stream_receive_window_bytes: M2,
            init_conn_receive_window_bytes: M4,
            max_conn_receive_window_bytes: M4,
        }
    );
    assert_eq!(
        parsed.outbounds()[3].stream().unwrap().quic().unwrap().windows(),
        NativeQuicWindowPlan {
            max_conn_receive_window_bytes: M4,
            ..Default::default()
        }
    );
    assert_eq!(
        parsed.outbounds()[4].stream().unwrap().quic().unwrap().windows(),
        NativeQuicWindowPlan::default()
    );

    // Check Chrome QUIC Parrot warnings:
    let parrot_warnings: Vec<_> = parsed
        .warnings()
        .iter()
        .filter(|w| w.message.contains("Chrome QUIC Parrot"))
        .collect();
    assert_eq!(
        parrot_warnings.len(),
        2,
        "only outbound[5] and outbound[6] must emit Chrome QUIC Parrot warnings: {parrot_warnings:?}"
    );
    let w5 = parrot_warnings
        .iter()
        .find(|w| w.path == "$.outbound[5].transport.settings")
        .unwrap_or_else(|| panic!("expected warning at $.outbound[5].transport.settings: {parrot_warnings:?}"));
    assert!(
        w5.message.contains(
            "[maxIdleTimeoutSecs, initStreamReceiveWindowBytes, maxStreamReceiveWindowBytes, initConnReceiveWindowBytes, maxConnReceiveWindowBytes]"
        ),
        "outbound[5] warning bracket list mismatch: {}",
        w5.message
    );
    let w6 = parrot_warnings
        .iter()
        .find(|w| w.path == "$.outbound[6].transport.settings")
        .unwrap_or_else(|| panic!("expected warning at $.outbound[6].transport.settings: {parrot_warnings:?}"));
    assert!(
        w6.message
            .contains("[initStreamReceiveWindowBytes, maxConnReceiveWindowBytes]"),
        "outbound[6] warning bracket list mismatch: {}",
        w6.message
    );

    // 4. Fail-closed rejections on transport.type: "quic" (inbound & outbound).
    let make_quic_cfg = |is_inbound: bool, global_quic: serde_json::Value, settings: serde_json::Value| {
        if is_inbound {
            json!({
                "general": {
                    "schema": {"major": 1, "minor": 0},
                    "limits": {"quic": global_quic}
                },
                "inbound": [{
                    "tag": "quic-bad-in",
                    "protocol": "vless",
                    "listen": {"address": "127.0.0.1", "port": 24219},
                    "transport": {"type": "quic", "settings": settings},
                    "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                    "settings": {"users": [{"uuid": uuid}]}
                }],
                "outbound": [{"tag": "d", "protocol": "direct"}],
                "route": {"final": "d"}
            })
        } else {
            json!({
                "general": {
                    "schema": {"major": 1, "minor": 0},
                    "limits": {"quic": global_quic}
                },
                "inbound": [{
                    "tag": "socks-in",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": 24220}
                }],
                "outbound": [{
                    "tag": "quic-bad-out",
                    "protocol": "trojan",
                    "server": {"address": "127.0.0.1", "port": 24219},
                    "transport": {"type": "quic", "settings": settings},
                    "security": {"type": "tls", "settings": {"serverName": "quic.test", "insecure": true}},
                    "settings": {"password": "pw"}
                }],
                "route": {"final": "quic-bad-out"}
            })
        }
    };

    for is_inbound in [true, false] {
        for (global_q, quic_settings, expected_err) in [
            (
                json!({}),
                json!({"initStreamReceiveWindowBytes": 16_383}),
                "QUIC flow-control window must be 0 or in 16384..=",
            ),
            (
                json!({}),
                json!({"initStreamReceiveWindowBytes": M2, "maxStreamReceiveWindowBytes": M1}),
                "initStreamReceiveWindowBytes cannot exceed maxStreamReceiveWindowBytes",
            ),
            (
                json!({}),
                json!({"initConnReceiveWindowBytes": M4, "maxConnReceiveWindowBytes": M2}),
                "initConnReceiveWindowBytes cannot exceed maxConnReceiveWindowBytes",
            ),
            (
                json!({}),
                json!({"initStreamReceiveWindowBytes": M2, "initConnReceiveWindowBytes": M1}),
                "initStreamReceiveWindowBytes cannot exceed initConnReceiveWindowBytes",
            ),
            (
                json!({}),
                json!({"maxStreamReceiveWindowBytes": M4, "maxConnReceiveWindowBytes": M2}),
                "maxStreamReceiveWindowBytes cannot exceed maxConnReceiveWindowBytes",
            ),
            (
                json!({}),
                json!({"initStreamReceiveWindowBytes": M4, "maxConnReceiveWindowBytes": M2}),
                "initStreamReceiveWindowBytes cannot exceed maxConnReceiveWindowBytes",
            ),
            (
                json!({"streamReceiveWindowBytes": M2}),
                json!({"maxStreamReceiveWindowBytes": M4}),
                "exceeds general.limits.quic.streamReceiveWindowBytes",
            ),
            (
                json!({"receiveWindowBytes": M4}),
                json!({"maxConnReceiveWindowBytes": M8}),
                "exceeds general.limits.quic.receiveWindowBytes",
            ),
        ] {
            let err = parse_native_config_json(
                &make_quic_cfg(is_inbound, global_q, quic_settings).to_string(),
            )
            .expect_err("invalid transport.type=quic window config must fail closed");
            assert!(
                err.to_string().contains(expected_err),
                "is_inbound={is_inbound}: expected error containing {expected_err:?}, got: {err}"
            );
        }
    }
}
