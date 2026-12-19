// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use serde_json::{Value, json};
use weneed_routing_core::InboundProtocol;

use crate::{
    DEFAULT_NOWHERE_EGRESS_MAX_PENDING_TLS, DEFAULT_NOWHERE_EGRESS_RECONNECT_INTERVAL_SECS,
    DEFAULT_NOWHERE_EGRESS_TLS_POOL_MAX, DEFAULT_NOWHERE_EGRESS_TLS_STANDBY_TTL_SECS,
    InboundProtocolPlan, OutboundProtocolPlan, TunHostPlatform, UdpAssociationMode,
    parse_native_config_json, parse_native_config_json_for_platform,
};

const TEST_KEY: &str = "0123456789abcdef0123456789abcdef";
const ALT_KEY: &str = "fedcba9876543210fedcba9876543210";
const TEST_PIN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const TEST_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----";
const TEST_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----";

fn server_tls_json() -> Value {
    json!({
        "type": "tls",
        "settings": {
            "certificates": [{
                "cert": TEST_CERT_PEM,
                "key": TEST_KEY_PEM
            }]
        }
    })
}

fn client_tls_pin_only_json() -> Value {
    json!({
        "type": "tls",
        "settings": {
            "trust": {
                "pinnedCertSha256Only": [TEST_PIN]
            }
        }
    })
}

fn portal_nowhere_inbound(tag: &str, carriers: &[&str]) -> Value {
    let networks = match carriers {
        ["tls"] => json!(["tcp"]),
        ["quic"] => json!(["udp"]),
        _ => json!(["tcp", "udp"]),
    };
    json!({
        "tag": tag,
        "protocol": "nowhere",
        "listen": {"address": "127.0.0.1", "port": 28443, "networks": networks},
        "settings": {
            "carriers": carriers,
            "key": TEST_KEY
        },
        "security": server_tls_json()
    })
}

fn egress_nowhere_outbound(tag: &str, carrier: &str) -> Value {
    json!({
        "tag": tag,
        "protocol": "nowhere",
        "server": {"address": "127.0.0.1", "port": 28443},
        "settings": {
            "carrier": carrier,
            "key": TEST_KEY
        },
        "security": client_tls_pin_only_json()
    })
}

#[test]
fn portal_nowhere_egress_outbound_defaults_bounds_and_registration_gate() {
    let unbound_doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [portal_nowhere_inbound("nw-portal", &["tls", "quic"])],
        "outbound": [{"tag": "direct-out", "protocol": "direct"}],
        "route": {"final": "direct-out"}
    });
    let unbound_plan =
        parse_native_config_json(&unbound_doc.to_string()).expect("unbound portal parses");
    assert!(
        !unbound_plan.inbounds()[0]
            .nowhere()
            .expect("nowhere inbound")
            .allows_egress_registration(),
        "unbound nowhere inbound must reject egress registration"
    );

    let bound_doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {"tag": "socks-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}},
            portal_nowhere_inbound("nw-portal", &["tls", "quic"])
        ],
        "outbound": [
            {
                "tag": "nw-egress-pool",
                "name": "Portal Egress Pool",
                "protocol": "nowhereEgress",
                "settings": {"inbound": "nw-portal"}
            },
            {"tag": "direct-out", "protocol": "direct"}
        ],
        "route": {"final": "nw-egress-pool"}
    });
    let plan = parse_native_config_json(&bound_doc.to_string()).expect("bound portal parses");
    let nw_in = plan.inbounds()[1].nowhere().expect("nowhere inbound");
    assert!(nw_in.allows_egress_registration());

    let eg_out_handler = &plan.outbounds()[0];
    assert_eq!(eg_out_handler.name(), Some("Portal Egress Pool"));
    assert_eq!(eg_out_handler.protocol().descriptor().name, "nowhereEgress");
    assert!(eg_out_handler.protocol().relay_capabilities().tcp);
    assert!(eg_out_handler.protocol().relay_capabilities().udp);

    let OutboundProtocolPlan::NowhereEgress(eg_out) = eg_out_handler.protocol() else {
        panic!("expected NowhereEgress outbound plan");
    };
    assert_eq!(eg_out.inbound_tag(), "nw-portal");
    assert_eq!(eg_out.inbound_index(), 1);
    assert!(eg_out.tcp_relay());
    assert!(eg_out.udp_relay());
    assert_eq!(eg_out.max_pending_tls(), DEFAULT_NOWHERE_EGRESS_MAX_PENDING_TLS);
    assert_eq!(
        eg_out.tls_standby_ttl_secs(),
        DEFAULT_NOWHERE_EGRESS_TLS_STANDBY_TTL_SECS
    );
    assert_ne!(eg_out.handoff_identity(), &[0u8; 32]);
    assert!(format!("{eg_out:?}").contains("[private connection identity]"));
}

#[test]
fn portal_nowhere_egress_outbound_validates_ranges_forbidden_fields_and_quic_only_gate() {
    for (pending, ttl, tcp, udp) in [(1, 5, true, false), (1023, 3600, false, true)] {
        let ok_doc = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [portal_nowhere_inbound("nw-portal", &["tls"])],
            "outbound": [{
                "tag": "eg-out",
                "protocol": "nowhereEgress",
                "settings": {
                    "inbound": "nw-portal",
                    "tcpRelay": tcp,
                    "udpRelay": udp,
                    "maxPendingTls": pending,
                    "tlsStandbyTtlSecs": ttl
                }
            }],
            "route": {"final": "eg-out"}
        });
        let plan = parse_native_config_json(&ok_doc.to_string()).expect("boundary values valid");
        let eg = plan.outbounds()[0].nowhere_egress().expect("egress outbound");
        assert_eq!(eg.max_pending_tls(), pending);
        assert_eq!(eg.tls_standby_ttl_secs(), ttl);
        assert_eq!(eg.tcp_relay(), tcp);
        assert_eq!(eg.udp_relay(), udp);
    }

    // QUIC-only nowhere inbound allows omitted TLS standby settings, but rejects explicit ones.
    let quic_ok = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [portal_nowhere_inbound("nw-quic", &["quic"])],
        "outbound": [{
            "tag": "eg-out",
            "protocol": "nowhereEgress",
            "settings": {"inbound": "nw-quic"}
        }],
        "route": {"final": "eg-out"}
    });
    parse_native_config_json(&quic_ok.to_string()).expect("QUIC-only portal with omitted TLS fields");

    for bad_quic_settings in [
        json!({"inbound": "nw-quic", "maxPendingTls": 64}),
        json!({"inbound": "nw-quic", "tlsStandbyTtlSecs": 60}),
    ] {
        let bad_doc = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [portal_nowhere_inbound("nw-quic", &["quic"])],
            "outbound": [{"tag": "eg-out", "protocol": "nowhereEgress", "settings": bad_quic_settings}],
            "route": {"final": "eg-out"}
        });
        assert!(
            parse_native_config_json(&bad_doc.to_string()).is_err(),
            "QUIC-only portal must reject explicit TLS standby field: {bad_doc}"
        );
    }

    for (forbidden_key, forbidden_val) in [
        ("server", json!({"address": "127.0.0.1", "port": 443})),
        ("dial", json!({"routingMark": 1})),
        ("transport", json!({"type": "ws"})),
        ("security", json!({"type": "none"})),
        ("multiplex", json!({"enabled": false})),
    ] {
        let mut ob = json!({
            "tag": "eg-out",
            "protocol": "nowhereEgress",
            "settings": {"inbound": "nw-portal"}
        });
        ob[forbidden_key] = forbidden_val;
        let bad = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [portal_nowhere_inbound("nw-portal", &["tls"])],
            "outbound": [ob],
            "route": {"final": "eg-out"}
        });
        assert!(
            parse_native_config_json(&bad.to_string()).is_err(),
            "nowhereEgress outbound must forbid {forbidden_key}"
        );
    }

    for bad_outbounds in [
        json!([{"tag": "eg-out", "protocol": "nowhereEgress", "settings": {"inbound": "missing"}}]),
        json!([{"tag": "eg-out", "protocol": "nowhereEgress", "settings": {"inbound": "socks-in"}}]),
        json!([
            {"tag": "eg-1", "protocol": "nowhereEgress", "settings": {"inbound": "nw-portal"}},
            {"tag": "eg-2", "protocol": "nowhereEgress", "settings": {"inbound": "nw-portal"}}
        ]),
        json!([{"tag": "eg-out", "protocol": "nowhereEgress", "settings": {"inbound": "nw-portal", "tcpRelay": false, "udpRelay": false}}]),
        json!([{"tag": "eg-out", "protocol": "nowhereEgress", "settings": {"inbound": "nw-portal", "maxPendingTls": 0}}]),
        json!([{"tag": "eg-out", "protocol": "nowhereEgress", "settings": {"inbound": "nw-portal", "maxPendingTls": 1024}}]),
        json!([{"tag": "eg-out", "protocol": "nowhereEgress", "settings": {"inbound": "nw-portal", "tlsStandbyTtlSecs": 4}}]),
        json!([{"tag": "eg-out", "protocol": "nowhereEgress", "settings": {"inbound": "nw-portal", "tlsStandbyTtlSecs": 3601}}]),
    ] {
        let bad = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [
                {"tag": "socks-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}},
                portal_nowhere_inbound("nw-portal", &["tls"])
            ],
            "outbound": bad_outbounds,
            "route": {"final": "eg-out"}
        });
        assert!(
            parse_native_config_json(&bad.to_string()).is_err(),
            "invalid portal nowhereEgress config should fail: {bad}"
        );
    }
}

#[test]
fn egress_nowhere_egress_inbound_defaults_ranges_carrier_gate_and_udp_mode_warning() {
    let mut nw_out = egress_nowhere_outbound("nw-up", "tls");
    nw_out["settings"]["udpAssociationMode"] = json!("perTarget");

    let doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "eg-in",
            "name": "Remote Egress Responder",
            "protocol": "nowhereEgress",
            "settings": {"outbound": "nw-up"}
        }],
        "outbound": [
            nw_out,
            {
                "tag": "safe-direct",
                "protocol": "direct",
                "settings": {"egressFilter": {"denyPrivateIp": true}}
            }
        ],
        "route": {
            "rules": [{
                "when": {"inboundProtocol": ["nowhereEgress"]},
                "action": {"type": "route", "outbound": "safe-direct"}
            }],
            "final": "safe-direct"
        }
    });
    let plan = parse_native_config_json(&doc.to_string()).expect("valid egress config");
    let inb_handler = &plan.inbounds()[0];
    assert_eq!(inb_handler.name(), Some("Remote Egress Responder"));
    assert_eq!(
        inb_handler.descriptor().protocol,
        Some(InboundProtocol::NowhereEgress)
    );
    assert!(inb_handler.descriptor().capabilities.tcp);
    assert!(inb_handler.descriptor().capabilities.udp);

    let InboundProtocolPlan::NowhereEgress(eg_in) = inb_handler.protocol() else {
        panic!("expected NowhereEgress inbound plan");
    };
    assert_eq!(eg_in.outbound_tag(), "nw-up");
    assert_eq!(eg_in.outbound_index(), 0);
    assert_eq!(eg_in.detour_tag(), None);
    assert_eq!(eg_in.detour_inbound_index(), None);
    assert_eq!(eg_in.tls_pool_max(), DEFAULT_NOWHERE_EGRESS_TLS_POOL_MAX);
    assert_eq!(
        eg_in.tls_standby_ttl_secs(),
        DEFAULT_NOWHERE_EGRESS_TLS_STANDBY_TTL_SECS
    );
    assert_eq!(
        eg_in.reconnect_interval_secs(),
        DEFAULT_NOWHERE_EGRESS_RECONNECT_INTERVAL_SECS
    );
    assert_ne!(eg_in.handoff_identity(), &[0u8; 32]);
    assert!(format!("{eg_in:?}").contains("[private connection identity]"));

    let bound_nw_out = plan.outbounds()[0].nowhere().expect("bound nowhere outbound");
    assert_eq!(bound_nw_out.udp_association_mode(), UdpAssociationMode::Auto);
    assert!(
        plan.warnings()
            .iter()
            .any(|w| w.message.contains("udpAssociationMode is ignored on nowhere outbounds bound by nowhereEgress")),
        "expected udpAssociationMode warning, got: {:?}",
        plan.warnings()
    );
    assert!(
        !plan.warnings()
            .iter()
            .any(|w| w.message.contains("without egressFilter")),
        "egressFilter on direct outbound must suppress intranet warning"
    );

    // Boundary values on TLS carrier succeed.
    for (pool_max, ttl, reconnect) in [(1, 5, 1), (1024, 3600, 300)] {
        let ok = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "eg-in",
                "protocol": "nowhereEgress",
                "settings": {
                    "outbound": "nw-up",
                    "tlsPoolMax": pool_max,
                    "tlsStandbyTtlSecs": ttl,
                    "reconnectIntervalSecs": reconnect
                }
            }],
            "outbound": [
                egress_nowhere_outbound("nw-up", "tls"),
                {"tag": "d", "protocol": "direct"}
            ],
            "route": {"final": "d"}
        });
        let p = parse_native_config_json(&ok.to_string()).expect("boundary egress values valid");
        let eg = p.inbounds()[0].nowhere_egress().expect("egress inbound");
        assert_eq!(eg.tls_pool_max(), pool_max);
        assert_eq!(eg.tls_standby_ttl_secs(), ttl);
        assert_eq!(eg.reconnect_interval_secs(), reconnect);
        assert!(
            p.warnings()
                .iter()
                .any(|w| w.message.contains("nowhereEgress inbound can reach a direct outbound without egressFilter")),
            "expected unfiltered direct warning, got: {:?}",
            p.warnings()
        );
    }

    // QUIC carrier allows omitted TLS pool fields, but rejects explicit tlsPoolMax / tlsStandbyTtlSecs.
    let quic_ok = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "eg-in",
            "protocol": "nowhereEgress",
            "settings": {"outbound": "nw-quic-up", "reconnectIntervalSecs": 10}
        }],
        "outbound": [
            egress_nowhere_outbound("nw-quic-up", "quic"),
            {"tag": "d", "protocol": "direct"}
        ],
        "route": {"final": "d"}
    });
    parse_native_config_json(&quic_ok.to_string()).expect("QUIC egress with omitted TLS pool fields");

    for bad_quic_settings in [
        json!({"outbound": "nw-quic-up", "tlsPoolMax": 16}),
        json!({"outbound": "nw-quic-up", "tlsStandbyTtlSecs": 60}),
    ] {
        let bad = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "eg-in", "protocol": "nowhereEgress", "settings": bad_quic_settings}],
            "outbound": [
                egress_nowhere_outbound("nw-quic-up", "quic"),
                {"tag": "d", "protocol": "direct"}
            ],
            "route": {"final": "d"}
        });
        assert!(
            parse_native_config_json(&bad.to_string()).is_err(),
            "QUIC egress must reject explicit TLS standby field: {bad}"
        );
    }
}

#[test]
fn egress_inbound_rejects_forbidden_fields_bad_bindings_and_enforces_full_isolation() {
    for (forbidden_key, forbidden_val) in [
        ("listen", json!({"address": "127.0.0.1", "port": 9000})),
        ("transport", json!({"type": "ws"})),
        ("security", json!({"type": "none"})),
        ("multiplex", json!({"enabled": false})),
        ("detour", json!("")),
    ] {
        let mut inb = json!({
            "tag": "eg-in",
            "protocol": "nowhereEgress",
            "settings": {"outbound": "nw-up"}
        });
        inb[forbidden_key] = forbidden_val;
        let bad = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [inb],
            "outbound": [egress_nowhere_outbound("nw-up", "tls"), {"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        assert!(
            parse_native_config_json(&bad.to_string()).is_err(),
            "nowhereEgress inbound must reject {forbidden_key}"
        );
    }

    for bad_inbounds in [
        json!([{"tag": "eg-in", "protocol": "nowhereEgress", "settings": {"outbound": "missing"}}]),
        json!([{"tag": "eg-in", "protocol": "nowhereEgress", "settings": {"outbound": "d"}}]),
        json!([
            {"tag": "eg-1", "protocol": "nowhereEgress", "settings": {"outbound": "nw-up"}},
            {"tag": "eg-2", "protocol": "nowhereEgress", "settings": {"outbound": "nw-up"}}
        ]),
        json!([{"tag": "eg-in", "protocol": "nowhereEgress", "settings": {"outbound": "nw-up", "tlsPoolMax": 0}}]),
        json!([{"tag": "eg-in", "protocol": "nowhereEgress", "settings": {"outbound": "nw-up", "tlsPoolMax": 1025}}]),
        json!([{"tag": "eg-in", "protocol": "nowhereEgress", "settings": {"outbound": "nw-up", "tlsStandbyTtlSecs": 4}}]),
        json!([{"tag": "eg-in", "protocol": "nowhereEgress", "settings": {"outbound": "nw-up", "tlsStandbyTtlSecs": 3601}}]),
        json!([{"tag": "eg-in", "protocol": "nowhereEgress", "settings": {"outbound": "nw-up", "reconnectIntervalSecs": 0}}]),
        json!([{"tag": "eg-in", "protocol": "nowhereEgress", "settings": {"outbound": "nw-up", "reconnectIntervalSecs": 301}}]),
    ] {
        let bad = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": bad_inbounds,
            "outbound": [egress_nowhere_outbound("nw-up", "tls"), {"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        assert!(parse_native_config_json(&bad.to_string()).is_err());
    }

    // Route & detour isolation: bound nowhere outbound cannot be referenced anywhere else.
    let leak_docs = [
        // 1. route.final
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "eg-in", "protocol": "nowhereEgress", "settings": {"outbound": "nw-up"}}],
            "outbound": [egress_nowhere_outbound("nw-up", "tls"), {"tag": "d", "protocol": "direct"}],
            "route": {"final": "nw-up"}
        }),
        // 2. route.rules
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "eg-in", "protocol": "nowhereEgress", "settings": {"outbound": "nw-up"}}],
            "outbound": [egress_nowhere_outbound("nw-up", "tls"), {"tag": "d", "protocol": "direct"}],
            "route": {
                "rules": [{"when": {"network": ["tcp"]}, "action": {"type": "route", "outbound": "nw-up"}}],
                "final": "d"
            }
        }),
        // 3. outbound group members
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "eg-in", "protocol": "nowhereEgress", "settings": {"outbound": "nw-up"}}],
            "outbound": [
                egress_nowhere_outbound("nw-up", "tls"),
                {"tag": "d", "protocol": "direct"},
                {"tag": "grp", "group": "selector", "settings": {"members": ["nw-up", "d"]}}
            ],
            "route": {"final": "d"}
        }),
        // 4. outbound dial.detour
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "eg-in", "protocol": "nowhereEgress", "settings": {"outbound": "nw-up"}}],
            "outbound": [
                egress_nowhere_outbound("nw-up", "tls"),
                {
                    "tag": "s-out",
                    "protocol": "socks",
                    "server": {"address": "127.0.0.1", "port": 1080},
                    "dial": {"detour": "nw-up"}
                },
                {"tag": "d", "protocol": "direct"}
            ],
            "route": {"final": "d"}
        }),
        // 5. DNS resolver detour
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "dns": {"resolvers": [{"tag": "r", "type": "udp", "server": {"address": "1.1.1.1"}, "dial": {"detour": "nw-up"}}]},
            "inbound": [{"tag": "eg-in", "protocol": "nowhereEgress", "settings": {"outbound": "nw-up"}}],
            "outbound": [egress_nowhere_outbound("nw-up", "tls"), {"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        }),
        // 6. NTP detour
        json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "ntp": {"enabled": true, "server": "time.cloudflare.com", "detour": "nw-up"}
            },
            "inbound": [{"tag": "eg-in", "protocol": "nowhereEgress", "settings": {"outbound": "nw-up"}}],
            "outbound": [egress_nowhere_outbound("nw-up", "tls"), {"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        }),
    ];
    for (idx, doc) in leak_docs.iter().enumerate() {
        assert!(
            parse_native_config_json(&doc.to_string()).is_err(),
            "isolation leak case #{idx} must be rejected: {doc}"
        );
    }
}

#[test]
fn nowhere_egress_detour_links_listenerless_target_and_handoff_identity_rotates_cleanly() {
    let detoured = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "eg-in",
                "protocol": "nowhereEgress",
                "detour": "local-forward",
                "settings": {"outbound": "nw-up"}
            },
            {
                "tag": "local-forward",
                "protocol": "direct",
                "settings": {"overrideAddress": "127.0.0.1", "overridePort": 8080}
            }
        ],
        "outbound": [
            egress_nowhere_outbound("nw-up", "quic"),
            {"tag": "d", "protocol": "direct"}
        ],
        "route": {"final": "d"}
    });
    let detoured_plan = parse_native_config_json(&detoured.to_string())
        .expect("detoured nowhereEgress to listenerless direct must succeed");
    assert_eq!(
        detoured_plan.inbounds()[0]
            .nowhere_egress()
            .expect("egress inbound")
            .detour_inbound_index(),
        Some(1)
    );

    // Other inbounds cannot detour INTO nowhereEgress.
    let bad_detour_into_egress = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "socks-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 1080},
                "detour": "eg-in"
            },
            {"tag": "eg-in", "protocol": "nowhereEgress", "settings": {"outbound": "nw-up"}}
        ],
        "outbound": [egress_nowhere_outbound("nw-up", "quic"), {"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    assert!(parse_native_config_json(&bad_detour_into_egress.to_string()).is_err());

    // Hot-reload handoff_identity invariance under route / pool-limit edits vs rotation under key change.
    let make_combined = |key: &str, pool_max: u32, pending_max: u32, extra_rule: bool| {
        let mut rules = Vec::new();
        if extra_rule {
            rules.push(json!({
                "when": {"domainSuffix": ["example.com"]},
                "action": {"type": "route", "outbound": "d"}
            }));
        }
        let mut portal_in = portal_nowhere_inbound("nw-portal", &["tls"]);
        portal_in["settings"]["key"] = json!(key);
        let mut egress_out = egress_nowhere_outbound("nw-up", "tls");
        egress_out["settings"]["key"] = json!(key);
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [
                portal_in,
                {
                    "tag": "eg-in",
                    "protocol": "nowhereEgress",
                    "settings": {"outbound": "nw-up", "tlsPoolMax": pool_max}
                }
            ],
            "outbound": [
                egress_out,
                {
                    "tag": "eg-out",
                    "protocol": "nowhereEgress",
                    "settings": {"inbound": "nw-portal", "maxPendingTls": pending_max}
                },
                {"tag": "d", "protocol": "direct"}
            ],
            "route": {"rules": rules, "final": "d"}
        })
    };

    let base = parse_native_config_json(&make_combined(TEST_KEY, 128, 128, false).to_string())
        .expect("base combined config");
    let tuned = parse_native_config_json(&make_combined(TEST_KEY, 256, 512, true).to_string())
        .expect("tuned combined config");
    let rotated = parse_native_config_json(&make_combined(ALT_KEY, 128, 128, false).to_string())
        .expect("rotated key combined config");

    assert_eq!(
        base.inbounds()[1].nowhere_egress().expect("egress in").handoff_identity(),
        tuned.inbounds()[1].nowhere_egress().expect("egress in").handoff_identity(),
        "route and pool sizing edits must preserve egress inbound handoff_identity"
    );
    assert_eq!(
        base.outbounds()[1].nowhere_egress().expect("egress out").handoff_identity(),
        tuned.outbounds()[1].nowhere_egress().expect("egress out").handoff_identity(),
        "route and pool sizing edits must preserve portal outbound handoff_identity"
    );
    assert_ne!(
        base.inbounds()[1].nowhere_egress().expect("egress in").handoff_identity(),
        rotated.inbounds()[1].nowhere_egress().expect("egress in").handoff_identity(),
        "rotating SharedKey must rotate egress inbound handoff_identity"
    );
    assert_ne!(
        base.outbounds()[1].nowhere_egress().expect("egress out").handoff_identity(),
        rotated.outbounds()[1].nowhere_egress().expect("egress out").handoff_identity(),
        "rotating SharedKey must rotate portal outbound handoff_identity"
    );
}

#[test]
fn nowhere_egress_rejects_self_detour_and_uncached_acme_bootstrap_deadlock() {
    let self_detour = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "eg-in",
            "protocol": "nowhereEgress",
            "detour": "eg-in",
            "settings": {"outbound": "nw-up"}
        }],
        "outbound": [egress_nowhere_outbound("nw-up", "quic"), {"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    assert!(parse_native_config_json(&self_detour.to_string()).is_err());

    let unique_dir = std::env::temp_dir().join(format!(
        "weneed-nowhere-egress-acme-test-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&unique_dir).expect("create isolated acme temp dir");
    let acme_deadlock = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "certificates": [{
            "tag": "acme-nw",
            "type": "acme",
            "settings": {
                "domains": ["portal.example.test"],
                "ca": "https://127.0.0.1:28444/dir",
                "dataDir": unique_dir,
                "detour": "eg-portal",
                "challenge": {"type": "http01", "settings": {"listen": {"address": "127.0.0.1", "port": 28082}}}
            }
        }],
        "inbound": [{
            "tag": "nw-portal",
            "protocol": "nowhere",
            "listen": {"address": "127.0.0.1", "port": 28445, "networks": ["udp"]},
            "settings": {"carriers": ["quic"], "key": TEST_KEY},
            "security": {"type": "tls", "settings": {"certificates": [{"provider": "acme-nw"}]}}
        }],
        "outbound": [
            {
                "tag": "eg-portal",
                "protocol": "nowhereEgress",
                "settings": {"inbound": "nw-portal"}
            },
            {"tag": "d", "protocol": "direct"}
        ],
        "route": {"final": "d"}
    });
    let err = parse_native_config_json(&acme_deadlock.to_string())
        .expect_err("uncached ACME detouring through its own nowhereEgress portal must fail")
        .to_string();
    let _cleanup = std::fs::remove_dir_all(&unique_dir);
    assert!(
        err.contains("cold-start certificate bootstrap deadlock"),
        "expected cold-start certificate bootstrap deadlock, got: {err}"
    );
}

#[test]
fn nowhere_egress_descriptor_forbids_detour_tracks_transitive_detour_identity_and_udp_nat() {
    let build_detoured_egress = |hop_port: u16, unrelated_port: u16, reconnect: u64, udp_relay: bool| {
        let mut nw_up = egress_nowhere_outbound("nw-up", "quic");
        nw_up["dial"] = json!({"detour": "socks-hop"});
        nw_up["settings"]["udpRelay"] = json!(udp_relay);
        json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "defaults": {
                    "inbound": {
                        "udpNat": {"maxSessions": 64}
                    }
                }
            },
            "inbound": [
                portal_nowhere_inbound("nw-portal", &["quic"]),
                {
                    "tag": "eg-in",
                    "protocol": "nowhereEgress",
                    "settings": {"outbound": "nw-up", "reconnectIntervalSecs": reconnect}
                }
            ],
            "outbound": [
                nw_up,
                {
                    "tag": "socks-hop",
                    "protocol": "socks",
                    "server": {"address": "127.0.0.1", "port": hop_port}
                },
                {
                    "tag": "unrelated-socks",
                    "protocol": "socks",
                    "server": {"address": "127.0.0.1", "port": unrelated_port}
                },
                {
                    "tag": "eg-portal",
                    "protocol": "nowhereEgress",
                    "settings": {"inbound": "nw-portal"}
                },
                {"tag": "d", "protocol": "direct"}
            ],
            "route": {"final": "d"}
        })
    };

    let base =
        parse_native_config_json(&build_detoured_egress(1080, 2080, 3, true).to_string())
            .expect("base detoured egress");
    let same_tunnel =
        parse_native_config_json(&build_detoured_egress(1080, 2081, 15, true).to_string())
            .expect("unrelated outbound & reconnect edit");
    let rotated_hop =
        parse_native_config_json(&build_detoured_egress(1081, 2080, 3, true).to_string())
            .expect("detour hop port edit");
    let udp_off =
        parse_native_config_json(&build_detoured_egress(1080, 2080, 3, false).to_string())
            .expect("udpRelay disabled on bound nowhere outbound");

    // 1. `forbids_detour` capability flag is true ONLY on reverse Portal outbounds.
    assert!(!base.outbounds()[0].protocol().descriptor().forbids_detour);
    assert!(!base.outbounds()[1].protocol().descriptor().forbids_detour);
    assert!(base.outbounds()[3].protocol().descriptor().forbids_detour);
    assert!(base.outbounds()[3].protocol().forbids_detour());
    assert!(!base.outbounds()[4].protocol().descriptor().forbids_detour);

    // 2. Unrelated outbound / reconnect edits preserve `handoff_identity`; changing `dial.detour`
    //    hop rotates `handoff_identity` so persistent QUIC Egress tunnels reconnect cleanly.
    let base_eg = base.inbounds()[1].nowhere_egress().expect("eg-in");
    let same_eg = same_tunnel.inbounds()[1].nowhere_egress().expect("eg-in");
    let rotated_eg = rotated_hop.inbounds()[1].nowhere_egress().expect("eg-in");
    assert_eq!(base_eg.handoff_identity(), same_eg.handoff_identity());
    assert_ne!(base_eg.handoff_identity(), rotated_eg.handoff_identity());

    // 3. `udp_nat()` inherits `general.defaults.inbound.udpNat` when `udpRelay` is enabled,
    //    and falls back to builtin default when `udpRelay` is false, emitting zero `udpNat` warnings.
    assert_eq!(base_eg.udp_nat().max_sessions, Some(64));
    assert_eq!(
        udp_off.inbounds()[1]
            .nowhere_egress()
            .expect("eg-in")
            .udp_nat()
            .max_sessions,
        None
    );
    assert!(
        !udp_off
            .warnings()
            .iter()
            .any(|w| w.message.contains("udpNat") || w.path.contains("udpNat"))
    );
}

#[test]
fn nowhere_egress_detour_allows_direct_and_rejects_nowhere_across_windows_and_linux() {
    for platform in [TunHostPlatform::Windows, TunHostPlatform::Linux] {
        let valid_detour_to_direct = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [
                {
                    "tag": "eg-in",
                    "protocol": "nowhereEgress",
                    "detour": "local-direct",
                    "settings": {"outbound": "nw-up"}
                },
                {
                    "tag": "local-direct",
                    "protocol": "direct",
                    "settings": {"overrideAddress": "127.0.0.1", "overridePort": 8080}
                }
            ],
            "outbound": [
                egress_nowhere_outbound("nw-up", "tls"),
                {"tag": "d", "protocol": "direct"}
            ],
            "route": {"final": "d"}
        });
        let plan = parse_native_config_json_for_platform(
            &valid_detour_to_direct.to_string(),
            None,
            platform,
        )
        .expect("nowhereEgress top-level detour to direct must succeed on both platforms");
        assert_eq!(
            plan.inbounds()[0]
                .nowhere_egress()
                .expect("egress inbound")
                .detour_inbound_index(),
            Some(1)
        );

        for morph_enabled in [false, true] {
            let mut nw_in = portal_nowhere_inbound("nw-portal", &["tls"]);
            nw_in["settings"]["morph"] = json!({"enabled": morph_enabled});
            let bad_detour_to_nowhere = json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [
                    {
                        "tag": "eg-in",
                        "protocol": "nowhereEgress",
                        "detour": "nw-portal",
                        "settings": {"outbound": "nw-up"}
                    },
                    nw_in
                ],
                "outbound": [
                    egress_nowhere_outbound("nw-up", "tls"),
                    {"tag": "d", "protocol": "direct"}
                ],
                "route": {"final": "d"}
            });
            assert!(
                parse_native_config_json_for_platform(
                    &bad_detour_to_nowhere.to_string(),
                    None,
                    platform,
                )
                .is_err(),
                "{platform:?} morph={morph_enabled}: nowhereEgress detour targeting nowhere must fail"
            );
        }
    }
}
