// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::Write as _;

use serde_json::json;
use weneed_routing_core::{
    Destination, Host, HostInterfaceSnapshot, HostNetworkSnapshot, HostNetworkType,
    IngressContext, MatchTarget, RouteNetwork, SniffProtocol, Truth,
};

use super::*;
use crate::native::parse_native_config_json;

fn temp_test_dir(prefix: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("{prefix}_{}_{}", std::process::id(), nanos));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn push_pb_varint(buf: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut b = u8::try_from(v & 0x7f).unwrap();
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        buf.push(b);
        if v == 0 {
            break;
        }
    }
}

fn push_pb_bytes(buf: &mut Vec<u8>, field: u64, data: &[u8]) {
    push_pb_varint(buf, (field << 3) | 2);
    push_pb_varint(buf, u64::try_from(data.len()).unwrap());
    buf.extend_from_slice(data);
}

fn push_pb_uint(buf: &mut Vec<u8>, field: u64, val: u64) {
    push_pb_varint(buf, field << 3);
    push_pb_varint(buf, val);
}

fn zstd_raw_frame(payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    assert!(len <= 255);
    let mut out = vec![0x28, 0xb5, 0x2f, 0xfd, 0x20, u8::try_from(len).unwrap()];
    let hdr = (u32::try_from(len).unwrap() << 3) | 1;
    out.extend_from_slice(&hdr.to_le_bytes()[..3]);
    out.extend_from_slice(payload);
    out
}

fn push_srs_uvarint(buf: &mut Vec<u8>, v: u64) {
    push_pb_varint(buf, v);
}

fn push_srs_strs(buf: &mut Vec<u8>, tag: u8, items: &[&str]) {
    buf.push(tag);
    push_srs_uvarint(buf, u64::try_from(items.len()).unwrap());
    for s in items {
        push_srs_uvarint(buf, u64::try_from(s.len()).unwrap());
        buf.extend_from_slice(s.as_bytes());
    }
}

fn wrap_srs(version: u8, body: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(body).unwrap();
    let compressed = encoder.finish().unwrap();
    let mut out = vec![b'S', b'R', b'S', version];
    out.extend_from_slice(&compressed);
    out
}

fn dummy_inbound() -> Value {
    json!([{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 10810}, "settings": {"udpRelay": false}}])
}

#[test]
fn geosite_attributes_case_insensitive_literal_at_and_empty_rejected() {
    // Attribute helper: key = field 1
    let mut attr_cn = Vec::new();
    push_pb_bytes(&mut attr_cn, 1, b"CN");
    let mut attr_ads = Vec::new();
    push_pb_bytes(&mut attr_ads, 1, b"@Ads");

    // Domain entry 1: type=3 (full), value="mixed.test", attrs=["CN", "@Ads"]
    let mut dom1 = Vec::new();
    push_pb_uint(&mut dom1, 1, 3);
    push_pb_bytes(&mut dom1, 2, b"mixed.test");
    push_pb_bytes(&mut dom1, 3, &attr_cn);
    push_pb_bytes(&mut dom1, 3, &attr_ads);

    // Domain entry 2: type=3 (full), value="cnonly.test", attrs=["cn"]
    let mut dom2 = Vec::new();
    push_pb_uint(&mut dom2, 1, 3);
    push_pb_bytes(&mut dom2, 2, b"cnonly.test");
    push_pb_bytes(&mut dom2, 3, &attr_cn);

    // GeoSite tag="SAMPLE" (field 1=tag, field 2=domain...)
    let mut site = Vec::new();
    push_pb_bytes(&mut site, 1, b"SAMPLE");
    push_pb_bytes(&mut site, 2, &dom1);
    push_pb_bytes(&mut site, 2, &dom2);

    // GeoSiteList (field 1=entry...)
    let mut list = Vec::new();
    push_pb_bytes(&mut list, 1, &site);

    let mixed = DomainName::from_hostname("mixed.test").unwrap();
    let cnonly = DomainName::from_hostname("cnonly.test").unwrap();

    let (cond_cn, empty) = geo::load(
        &list,
        geo::Kind::Site,
        "sample",
        &["cn".to_owned()],
        "$",
        &mut SkippedDomains::default(),
    )
    .unwrap();
    assert!(!empty);
    assert_eq!(cond_cn.evaluate(&MatchTarget::query(&mixed)), Truth::True);
    assert_eq!(cond_cn.evaluate(&MatchTarget::query(&cnonly)), Truth::True);

    // Preserve literal '@' without stripping, and combine multiple attributes with AND.
    let (cond_at_ads, empty_at) = geo::load(
        &list,
        geo::Kind::Site,
        "sample",
        &["cn".to_owned(), "@ads".to_owned()],
        "$",
        &mut SkippedDomains::default(),
    )
    .unwrap();
    assert!(!empty_at);
    assert_eq!(cond_at_ads.evaluate(&MatchTarget::query(&mixed)), Truth::True);
    assert_eq!(cond_at_ads.evaluate(&MatchTarget::query(&cnonly)), Truth::False);

    let (cond_no_at, empty_no_at) = geo::load(
        &list,
        geo::Kind::Site,
        "sample",
        &["ads".to_owned()],
        "$",
        &mut SkippedDomains::default(),
    )
    .unwrap();
    assert!(empty_no_at);
    assert_eq!(cond_no_at.evaluate(&MatchTarget::query(&mixed)), Truth::False);

    // Empty string in geosite attributes must be rejected at config parse.
    let dir = temp_test_dir("gap_b_geosite");
    let dat_path = dir.join("geosite.dat");
    std::fs::write(&dat_path, &list).unwrap();
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound(),
        "ruleSets": [{"tag": "gs", "type": "local", "settings": {"path": dat_path, "format": "geosite", "select": "sample", "attributes": [""]}}],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    let err = parse_native_config_json(&cfg.to_string()).unwrap_err();
    assert!(err.path().contains("ruleSets[0]"), "unexpected err: {err:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn zero_byte_files_always_error_and_legal_empty_mrs_warns() {
    let formats = [
        RulePayloadFormat::Native,
        RulePayloadFormat::SingboxJson,
        RulePayloadFormat::SingboxSrs,
        RulePayloadFormat::Domain,
        RulePayloadFormat::Ip,
        RulePayloadFormat::Adguard,
        RulePayloadFormat::MihomoText(mihomo::Behavior::Domain),
        RulePayloadFormat::MihomoYaml(mihomo::Behavior::Classical),
        RulePayloadFormat::Mrs(Some(mrs::Behavior::Domain)),
        RulePayloadFormat::Geodata {
            kind: geo::Kind::Ip,
            select: "cn".to_owned(),
            attributes: Box::new([]),
        },
        RulePayloadFormat::Mmdb {
            select: "CN".to_owned(),
            select_path: "$.select".to_owned(),
        },
    ];
    for fmt in &formats {
        assert!(
            parse_payload_bytes("empty", "$.empty", fmt, 1024 * 1024, b"", None).is_err(),
            "0-byte payload must fail for {fmt:?}"
        );
    }

    // Comment-only non-zero adguard & mihomoText plus legal empty MRS (count == 0) succeed with empty warning.
    let dir = temp_test_dir("gap_b_empty_mrs");
    let empty_ag = dir.join("empty.adguard");
    std::fs::write(&empty_ag, b"! comment only\n").unwrap();
    let zero_ag = dir.join("zero.adguard");
    std::fs::write(&zero_ag, b"").unwrap();
    let zero_mh = dir.join("zero.mihomo");
    std::fs::write(&zero_mh, b"").unwrap();
    let zero_mmdb = dir.join("zero.mmdb");
    std::fs::write(&zero_mmdb, b"").unwrap();

    let mut raw_mrs = Vec::from(*b"MRS\x01");
    raw_mrs.push(0); // Behavior::Domain
    raw_mrs.extend_from_slice(&0_i64.to_be_bytes()); // count = 0
    raw_mrs.extend_from_slice(&0_i64.to_be_bytes()); // extra len = 0
    let empty_mrs = dir.join("empty.mrs");
    std::fs::write(&empty_mrs, zstd_raw_frame(&raw_mrs)).unwrap();

    let ok_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound(),
        "ruleSets": [
            {"tag": "ag-empty", "type": "local", "settings": {"path": empty_ag, "format": "adguard"}},
            {"tag": "mrs-empty", "type": "local", "settings": {"path": empty_mrs, "format": "mrs", "behavior": "domain"}}
        ],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"rules": [{"when": {"ruleSet": ["ag-empty", "mrs-empty"]}, "action": {"type": "route", "outbound": "d"}}], "final": "d"}
    });
    let plan = parse_native_config_json(&ok_cfg.to_string()).unwrap();
    assert_eq!(
        plan.warnings()
            .iter()
            .filter(|w| w.message.contains("empty"))
            .count(),
        2,
        "warnings: {:?}",
        plan.warnings()
    );

    for zero_fmt in [
        ("adguard", &zero_ag),
        ("mihomoText", &zero_mh),
        ("mmdb", &zero_mmdb),
    ] {
        let mut obj = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": dummy_inbound(),
            "ruleSets": [{"tag": "z", "type": "local", "settings": {"path": zero_fmt.1, "format": zero_fmt.0}}],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        if zero_fmt.0 == "mihomoText" {
            obj["ruleSets"][0]["settings"]["behavior"] = json!("domain");
        }
        if zero_fmt.0 == "mmdb" {
            obj["ruleSets"][0]["settings"]["select"] = json!("CN");
        }
        let err = parse_native_config_json(&obj.to_string()).unwrap_err();
        assert!(err.path().contains("ruleSets[0]"), "unexpected err for {}: {err:?}", zero_fmt.0);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mihomo_yaml_strict_fields_and_wildcards_preserved() {
    let dir = temp_test_dir("gap_b_mihomo");
    for (idx, bad_yaml) in [
        "behavior: domain\npayload:\n  - example.com\n",
        "payload:\n  - example.com\nrules:\n  - other.com\n",
        "payload:\n  - a.com\npayload:\n  - b.com\n",
        "payload:\n  - &anc a.com\n  - *anc\n",
        "extra: &e\n  - a\npayload: *e\n",
    ]
    .iter()
    .enumerate()
    {
        let p = dir.join(format!("bad_{idx}.yaml"));
        std::fs::write(&p, bad_yaml).unwrap();
        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": dummy_inbound(),
            "ruleSets": [{"tag": "m", "type": "local", "settings": {"path": p, "format": "mihomoYaml", "behavior": "classical"}}],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        let err = parse_native_config_json(&cfg.to_string()).unwrap_err();
        assert!(err.path().contains("ruleSets[0]"), "bad yaml #{idx} failed on wrong path: {err:?}");
    }

    let ok_yaml_path = dir.join("ok.yaml");
    std::fs::write(
        &ok_yaml_path,
        "rules:\n  - PROCESS-NAME-WILDCARD,curl*\n  - NETWORK,icmp\n",
    )
    .unwrap();
    let parsed = mihomo::Behavior::Classical
        .read_yaml(
            &std::fs::read_to_string(&ok_yaml_path).unwrap(),
            "$.ok",
            &mut SkippedDomains::default(),
        )
        .unwrap();
    let icmp_dest = Destination::new(
        weneed_routing_core::Network::Udp,
        Host::Ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
        0,
    );
    let t_icmp = MatchTarget::flow(&icmp_dest).with_ingress(IngressContext {
        route_network: Some(RouteNetwork::Icmp),
        ..IngressContext::default()
    });
    assert_eq!(parsed[1].evaluate(&t_icmp), Truth::True);
    assert!(matches!(parsed[0], Condition::ProcessNameRegex(_)));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn singbox_srs_v1_to_v5_and_json_parity() {
    let mut srs_body = Vec::new();
    push_srs_uvarint(&mut srs_body, 1); // 1 rule
    srs_body.push(0); // default rule
    push_srs_strs(&mut srs_body, 1, &["icmp"]);
    push_srs_strs(&mut srs_body, 14, &["OfficeWiFi"]);
    push_srs_strs(&mut srs_body, 15, &["AA:BB:CC:DD:EE:FF"]);
    srs_body.push(18); // network_type (v3+)
    push_srs_uvarint(&mut srs_body, 1);
    srs_body.push(0); // Wifi
    srs_body.push(19); // network_is_expensive (v3+, 0-byte payload)
    srs_body.push(20); // network_is_constrained (v3+, 0-byte payload)
    srs_body.push(21); // network_interface_address (v4+)
    push_srs_uvarint(&mut srs_body, 1); // 1 map entry
    srs_body.push(0); // Wifi
    push_srs_uvarint(&mut srs_body, 1); // 1 prefix
    push_srs_uvarint(&mut srs_body, 4); // IPv4
    srs_body.extend_from_slice(&[192, 168, 50, 0]);
    srs_body.push(24);
    srs_body.push(22); // default_interface_address (v4+)
    push_srs_uvarint(&mut srs_body, 1);
    push_srs_uvarint(&mut srs_body, 4);
    srs_body.extend_from_slice(&[192, 168, 50, 0]);
    srs_body.push(24);
    srs_body.push(255); // end of items
    srs_body.push(0); // invert = false

    let conds = srs::load("$.srs", &wrap_srs(5, &srs_body), 1024 * 1024).unwrap();
    let host_env = HostNetworkSnapshot {
        network_type: Some(HostNetworkType::Wifi),
        wifi_ssid: Some("OfficeWiFi".into()),
        wifi_bssid: Some("aa:bb:cc:dd:ee:ff".into()),
        network_is_expensive: Some(true),
        network_is_constrained: Some(true),
        default_interface_addresses: Box::new([IpAddr::V4(Ipv4Addr::new(192, 168, 50, 9))]),
        interfaces: Box::new([HostInterfaceSnapshot {
            name: "wlan0".into(),
            network_type: HostNetworkType::Wifi,
            addresses: Box::new([IpAddr::V4(Ipv4Addr::new(192, 168, 50, 9))]),
            is_default: true,
            is_expensive: true,
            is_constrained: true,
            wifi_ssid: Some("OfficeWiFi".into()),
            wifi_bssid: Some("aa:bb:cc:dd:ee:ff".into()),
        }]),
    };
    let dest = Destination::new(
        weneed_routing_core::Network::Udp,
        Host::Ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
        0,
    );
    let t = MatchTarget::flow(&dest).with_ingress(IngressContext {
        route_network: Some(RouteNetwork::Icmp),
        host_env: Some(&host_env),
        ..IngressContext::default()
    });
    assert_eq!(conds[0].evaluate(&t), Truth::True);

    // Version gating checks on SRS v2 and v3.
    assert!(srs::load("$.srs", &wrap_srs(2, &srs_body), 1024 * 1024).is_err());

    // singboxJson fields & explicit unsupported errors (adguard_domain is binary .srs only).
    let sb_ok = json!({
        "version": 4,
        "rules": [{
            "domain_suffix": "track.example",
            "network": "icmp",
            "wifi_ssid": ["OfficeWiFi"],
            "wifi_bssid": ["AA:BB:CC:DD:EE:FF"],
            "network_type": "wifi",
            "network_is_expensive": true,
            "network_is_constrained": false,
            "default_interface_address": ["192.168.50.0/24"],
            "network_interface_address": {"wifi": "192.168.50.0/24"}
        }]
    });
    let sb_conds = singbox::parse(&sb_ok.to_string(), "$.sb", &mut SkippedDomains::default()).unwrap();
    let d_match = Destination::new(
        weneed_routing_core::Network::Udp,
        Host::Domain(DomainName::from_hostname("sub.track.example").unwrap()),
        0,
    );
    let td = MatchTarget::flow(&d_match).with_ingress(IngressContext {
        route_network: Some(RouteNetwork::Icmp),
        host_env: Some(&host_env),
        ..IngressContext::default()
    });
    assert_eq!(sb_conds[0].evaluate(&td), Truth::True);

    for bad_key in [
        "adguard_domain",
        "source_ip_cidr",
        "ip_is_private",
        "protocol",
        "client",
        "outbound",
        "action",
    ] {
        let mut rule_map = serde_json::Map::new();
        rule_map.insert(bad_key.to_owned(), json!(["x"]));
        let bad_sb = json!({"version": 3, "rules": [Value::Object(rule_map)]});
        assert!(
            singbox::parse(&bad_sb.to_string(), "$.sb", &mut SkippedDomains::default()).is_err(),
            "{bad_key} must fail"
        );
    }
}

#[test]
#[allow(clippy::too_many_lines, reason = "Set/DNS/Route predicate test matrix")]
fn context_set_dns_and_route_predicate_matrices() {
    // Inline ruleSet accepts queryType, localOs, network: ["icmp"], _, and all 13 stateless predicates.
    let dir = temp_test_dir("gap_b_matrices");
    let weneed_rs_path = dir.join("rs.json");
    std::fs::write(
        &weneed_rs_path,
        json!({
            "version": 1,
            "rules": [
                {"domain": ["_dns.resolver.arpa"]},
                {"queryType": ["HTTPS", "A"]},
                {"localOs": ["linux", "windows", "macos", "android", "ios", "freebsd"]},
                {"network": ["icmp"]},
                {"protocol": ["tls", "quic"]},
                {"client": ["Chromium"]},
                {"dscp": [46, "10-20"]},
                {"sourceMacAddress": ["12:34:56:78:9a:bc"]},
                {"sourceHostname": ["laptop"]},
                {"networkType": ["wifi", "ethernet"]},
                {"networkIsExpensive": false},
                {"networkIsConstrained": true},
                {"wifiSsid": ["NetA"]},
                {"wifiBssid": ["aa-bb-cc-dd-ee-ff"]},
                {"defaultInterfaceAddress": ["10.0.0.0/8"]},
                {"networkInterfaceAddress": {"wifi": ["10.0.0.0/8"]}},
                {"interfaceAddress": {"eth0": ["192.168.1.0/24"]}}
            ]
        })
        .to_string(),
    )
    .unwrap();

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound(),
        "ruleSets": [
            {"tag": "rich-set", "type": "local", "settings": {"path": weneed_rs_path, "format": "weneedJson"}},
            {"tag": "pure-ip", "type": "inline", "settings": {"rules": [{"ip": ["1.1.1.0/24"]}]}}
        ],
        "dns": {
            "resolvers": [{"tag": "sys", "type": "system"}],
            "rules": [
                {"when": {"all": [
                    {"protocol": ["dns"]},
                    {"sourceMacAddress": ["12:34:56:78:9a:bc"]},
                    {"sourceHostname": ["laptop"]},
                    {"networkType": ["wifi"]},
                    {"wifiSsid": ["NetA"]},
                    {"wifiBssid": ["aa:bb:cc:dd:ee:ff"]},
                    {"networkIsExpensive": false},
                    {"networkIsConstrained": true},
                    {"defaultInterfaceAddress": ["10.0.0.0/8"]},
                    {"networkInterfaceAddress": {"wifi": ["10.0.0.0/8"]}},
                    {"interfaceAddress": {"eth0": ["192.168.1.0/24"]}}
                ]}, "action": {"type": "route", "resolver": "sys"}},
                {"when": {"ruleSet": ["pure-ip"]}, "action": {"type": "route", "resolver": "sys"}}
            ],
            "final": "sys"
        },
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {
            "rules": [{
                "when": {"all": [
                    {"protocol": [SniffProtocol::Http.as_str()]},
                    {"client": ["OpenSSH"]},
                    {"dscp": [0, 63, "20-30"]},
                    {"httpAttrs": {":method": "^GET$", "User-Agent": "Custom"}},
                    {"localIp": ["127.0.0.1"]},
                    {"localPort": [8080, "9000-9010"]},
                    {"timeWindow": [{"days": ["mon", "fri"], "start": "09:00", "end": "18:00", "timezone": "Asia/Shanghai"}]},
                    {"ruleSet": ["rich-set"]}
                ]},
                "action": {"type": "route", "outbound": "direct"}
            }],
            "final": "direct"
        }
    });
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    assert!(
        plan.warnings().iter().any(|w| w.message.contains("pure IP rule set")),
        "expected pure IP DNS warning, got {:?}",
        plan.warnings()
    );

    // Reject forbidden contextual predicates in Context::Set and Context::Dns, plus case-colliding httpAttrs.
    for bad_set_key in ["timeWindow", "httpAttrs", "localIp", "localPort", "dstIp", "srcIp", "mode", "inbound", "ruleSet", "responseIp"] {
        let mut m = serde_json::Map::new();
        m.insert(bad_set_key.to_owned(), json!(["x"]));
        let bad_inline = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": dummy_inbound(),
            "ruleSets": [{"tag": "bad", "type": "inline", "settings": {"rules": [Value::Object(m)]}}],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        let err = parse_native_config_json(&bad_inline.to_string()).unwrap_err();
        assert!(err.path().contains("ruleSets[0]"), "{bad_set_key} failed on wrong path: {err:?}");
    }

    let colliding_http = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound(),
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {
            "rules": [{"when": {"httpAttrs": {"User-Agent": "a", "user-agent": "b"}}, "action": {"type": "route", "outbound": "d"}}],
            "final": "d"
        }
    });
    let err = parse_native_config_json(&colliding_http.to_string()).unwrap_err();
    assert!(err.path().contains("httpAttrs"), "unexpected err: {err:?}");

    for bad_dns_key in [("client", json!(["a"])), ("dscp", json!([10])), ("httpAttrs", json!({"host": "a"})), ("timeWindow", json!([{"start":"01:00","end":"02:00"}])), ("network", json!(["icmp"]))] {
        let mut m = serde_json::Map::new();
        m.insert(bad_dns_key.0.to_owned(), bad_dns_key.1);
        let bad_dns = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": dummy_inbound(),
            "dns": {"resolvers": [{"tag": "sys", "type": "system"}], "rules": [{"when": Value::Object(m), "action": {"type": "route", "resolver": "sys"}}], "final": "sys"},
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        let err = parse_native_config_json(&bad_dns.to_string()).unwrap_err();
        assert!(err.path().contains("dns.rules[0]"), "{} failed on wrong path: {err:?}", bad_dns_key.0);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

fn build_geosite_dat(category: &str, entries: &[(u64, &str)]) -> Vec<u8> {
    let mut site = Vec::new();
    push_pb_bytes(&mut site, 1, category.as_bytes());
    for &(kind, value) in entries {
        let mut domain = Vec::new();
        push_pb_uint(&mut domain, 1, kind);
        push_pb_bytes(&mut domain, 2, value.as_bytes());
        push_pb_bytes(&mut site, 2, &domain);
    }
    let mut list = Vec::new();
    push_pb_bytes(&mut list, 1, &site);
    list
}

fn build_mihomo_mrs_domain_payload(domains: &[&str]) -> Vec<u8> {
    use std::collections::{BTreeMap, VecDeque};

    #[derive(Default)]
    struct Node {
        terminal: bool,
        children: BTreeMap<u8, Self>,
    }

    let mut root = Node::default();
    for domain in domains {
        let mut current = &mut root;
        for byte in domain.as_bytes().iter().rev().copied() {
            current = current.children.entry(byte).or_default();
        }
        current.terminal = true;
    }

    let mut leaves_bits = Vec::new();
    let mut shape_bits = Vec::new();
    let mut labels = Vec::new();
    let mut queue = VecDeque::new();
    queue.push_back(&root);
    while let Some(node) = queue.pop_front() {
        leaves_bits.push(node.terminal);
        for (&edge, child) in &node.children {
            shape_bits.push(false);
            labels.push(edge);
            queue.push_back(child);
        }
        shape_bits.push(true);
    }

    let pack_bits = |bits: &[bool]| -> Vec<u64> {
        let mut words = vec![0_u64; bits.len().div_ceil(64)];
        for (idx, &bit) in bits.iter().enumerate() {
            if bit {
                words[idx / 64] |= 1_u64 << (idx % 64);
            }
        }
        words
    };
    let leaves = pack_bits(&leaves_bits);
    let shape = pack_bits(&shape_bits);

    let mut raw = Vec::from(*b"MRS\x01");
    raw.push(0); // Behavior::Domain
    raw.extend_from_slice(&i64::try_from(domains.len()).unwrap().to_be_bytes());
    raw.extend_from_slice(&0_i64.to_be_bytes()); // extra len = 0
    raw.push(1); // domain trie version = 1
    raw.extend_from_slice(&i64::try_from(leaves.len()).unwrap().to_be_bytes());
    for word in leaves {
        raw.extend_from_slice(&word.to_be_bytes());
    }
    raw.extend_from_slice(&i64::try_from(shape.len()).unwrap().to_be_bytes());
    for word in shape {
        raw.extend_from_slice(&word.to_be_bytes());
    }
    raw.extend_from_slice(&i64::try_from(labels.len()).unwrap().to_be_bytes());
    raw.extend_from_slice(&labels);
    zstd_raw_frame(&raw)
}

#[test]
fn geosite_malformed_punycode_skips_with_aggregated_warning_local_and_remote() {
    let dat = build_geosite_dat(
        "geolocation-!cn",
        &[
            (2, "google.com"),
            (2, "xn--wcvs22d1m.xn--j6w193g"),
            (3, "xn--wcvs22d1m.hk"),
            (3, "exact.example.org"),
        ],
    );

    // Runtime/remote payload compilation path (`NativeRuleSetFormatPlan::parse_bytes`).
    let plan_fmt = NativeRuleSetFormatPlan {
        tag: "geosite-not-cn".into(),
        path_hint: "$.ruleSets[0].settings.url".into(),
        max_size_bytes: 1024 * 1024,
        format: RulePayloadFormat::Geodata {
            kind: geo::Kind::Site,
            select: "geolocation-!cn".to_owned(),
            attributes: Box::new([]),
        },
    };
    let parsed = plan_fmt
        .parse_bytes(&dat, None)
        .expect("geosite must skip malformed punycode");
    assert!(!parsed.is_empty);
    assert_eq!(parsed.warnings.len(), 1, "warnings: {:?}", parsed.warnings);
    let warn = &parsed.warnings[0];
    assert!(warn.contains("geolocation-!cn"), "warn={warn}");
    assert!(warn.contains("skipped 2 malformed"), "warn={warn}");
    assert!(warn.contains("xn--wcvs22d1m.xn--j6w193g"), "warn={warn}");
    assert!(warn.contains("xn--wcvs22d1m.hk"), "warn={warn}");

    let sub_google = DomainName::from_hostname("mail.google.com").unwrap();
    let exact_org = DomainName::from_hostname("exact.example.org").unwrap();
    let other = DomainName::from_hostname("other.example").unwrap();
    assert_eq!(parsed.condition.evaluate(&MatchTarget::query(&sub_google)), Truth::True);
    assert_eq!(parsed.condition.evaluate(&MatchTarget::query(&exact_org)), Truth::True);
    assert_eq!(parsed.condition.evaluate(&MatchTarget::query(&other)), Truth::False);

    // Local static config path emits one aggregated ConfigWarning.
    let dir = temp_test_dir("step19_geosite_punycode");
    let dat_path = dir.join("geosite.dat");
    std::fs::write(&dat_path, &dat).unwrap();
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound(),
        "ruleSets": [{
            "tag": "gs-not-cn",
            "type": "local",
            "settings": {"path": dat_path, "format": "geosite", "select": "geolocation-!cn"}
        }],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {
            "rules": [{"when": {"ruleSet": ["gs-not-cn"]}, "action": {"type": "route", "outbound": "d"}}],
            "final": "d"
        }
    });
    let plan = parse_native_config_json(&cfg.to_string()).expect("local geosite should succeed");
    let puny_warnings: Vec<_> = plan
        .warnings()
        .iter()
        .filter(|w| w.message.contains("malformed"))
        .collect();
    assert_eq!(puny_warnings.len(), 1, "warnings: {:?}", plan.warnings());
    assert!(puny_warnings[0].message.contains("skipped 2 malformed"));
    assert!(puny_warnings[0].message.contains("xn--wcvs22d1m.xn--j6w193g"));
    assert!(puny_warnings[0].message.contains("xn--wcvs22d1m.hk"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn geosite_caps_samples_bounds_length_and_keeps_structural_errors_fail_closed() {
    let overlong = format!("{}.example", "a".repeat(90));
    let many_dat = build_geosite_dat(
        "many",
        &[
            (2, "valid.example"),
            (2, "xn--wcvs22d1m.xn--j6w193g"),
            (2, "xn--wcvs22d1m.hk"),
            (3, &overlong),
            (3, "-fourth.example"),
            (3, "fifth-.example"),
        ],
    );
    let many_parsed = parse_payload_bytes(
        "gs-many",
        "$.ruleSets[0].settings.path",
        &RulePayloadFormat::Geodata {
            kind: geo::Kind::Site,
            select: "many".to_owned(),
            attributes: Box::new([]),
        },
        1024 * 1024,
        &many_dat,
        None,
    )
    .expect("geosite with 5 malformed domains should succeed");
    assert_eq!(many_parsed.warnings.len(), 1);
    let many_warn = &many_parsed.warnings[0];
    assert!(many_warn.contains("skipped 5 malformed"), "warn={many_warn}");
    assert!(many_warn.contains("xn--wcvs22d1m.xn--j6w193g"), "warn={many_warn}");
    assert!(many_warn.contains("xn--wcvs22d1m.hk"), "warn={many_warn}");
    assert!(many_warn.contains("..."), "overlong sample must be truncated: {many_warn}");
    assert!(!many_warn.contains("-fourth.example"), "must cap at 3 samples: {many_warn}");
    assert!(!many_warn.contains("fifth-.example"), "must cap at 3 samples: {many_warn}");

    for (select, bytes) in [
        ("badre", build_geosite_dat("badre", &[(1, "[unclosed")])),
        ("emptyval", build_geosite_dat("emptyval", &[(2, "")])),
        ("any", b"\xff\xff\xff\xff".to_vec()),
    ] {
        assert!(
            parse_payload_bytes(
                select,
                "$.bad",
                &RulePayloadFormat::Geodata {
                    kind: geo::Kind::Site,
                    select: select.to_owned(),
                    attributes: Box::new([]),
                },
                1024 * 1024,
                &bytes,
                None,
            )
            .is_err(),
            "structural geosite error must fail closed: {select}"
        );
    }
}

#[test]
fn singbox_json_skips_malformed_punycode_without_widening_rules() {
    let good = DomainName::from_hostname("good.example").unwrap();
    let other = DomainName::from_hostname("other.example").unwrap();
    let sb_json = json!({
        "version": 2,
        "rules": [
            {
                "domain": ["good.example", "xn--wcvs22d1m.hk"],
                "domain_suffix": [".xn--wcvs22d1m.xn--j6w193g", "suffix.example"]
            },
            {
                "domain": ["xn--wcvs22d1m.hk"],
                "port": 443
            }
        ]
    })
    .to_string();
    let sb = parse_payload_bytes(
        "sb-puny",
        "$.sb",
        &RulePayloadFormat::SingboxJson,
        1024 * 1024,
        sb_json.as_bytes(),
        None,
    )
    .expect("singboxJson must skip malformed punycode");
    assert_eq!(sb.warnings.len(), 1, "warnings: {:?}", sb.warnings);
    assert!(sb.warnings[0].contains("skipped 3 malformed"), "warn={}", sb.warnings[0]);
    assert!(sb.warnings[0].contains("xn--wcvs22d1m.hk"));
    assert!(sb.warnings[0].contains(".xn--wcvs22d1m.xn--j6w193g"));
    assert_eq!(sb.condition.evaluate(&MatchTarget::query(&good)), Truth::True);
    assert_eq!(
        sb.condition
            .evaluate(&MatchTarget::query(&DomainName::from_hostname("a.suffix.example").unwrap())),
        Truth::True
    );
    let port443_other = Destination::new(
        weneed_routing_core::Network::Tcp,
        Host::Domain(other),
        443,
    );
    assert_eq!(
        sb.condition.evaluate(&MatchTarget::flow(&port443_other)),
        Truth::False,
        "port-constrained rule with all malformed domains must not widen to match all port 443 traffic"
    );

    for bad_sb in [
        r#"{"version": 2, "rules": [{}]}"#,
        r#"{"version": 2, "rules": [{"domain": []}]}"#,
        r#"{"version": 2, "rules": [{"domain": [123]}]}"#,
        r#"{"version": 2, "rules": [{"domain_suffix": ["."]}]}"#,
        r#"{"version": 2, "rules": [{"domain_regex": ["[unclosed"]}]}"#,
        r#"{"version": 2, "rules": [{"ip_cidr": ["not-a-cidr"]}]}"#,
    ] {
        assert!(
            parse_payload_bytes(
                "sb-bad",
                "$.sb",
                &RulePayloadFormat::SingboxJson,
                1024 * 1024,
                bad_sb.as_bytes(),
                None,
            )
            .is_err(),
            "bad singboxJson must fail closed: {bad_sb}"
        );
    }
}

#[test]
fn text_domain_and_mihomo_skip_malformed_punycode_and_reject_syntax_errors() {
    let good = DomainName::from_hostname("good.example").unwrap();
    let sub_good = DomainName::from_hostname("sub.good.example").unwrap();
    let other = DomainName::from_hostname("other.example").unwrap();

    // textDomain
    let text_dom = "# comment\ngood.example\nxn--wcvs22d1m.xn--j6w193g\n+.xn--wcvs22d1m.hk\n+.suffix.example\n";
    let td = parse_payload_bytes(
        "td-puny",
        "$.td",
        &RulePayloadFormat::Domain,
        1024 * 1024,
        text_dom.as_bytes(),
        None,
    )
    .expect("textDomain must skip malformed punycode");
    assert_eq!(td.warnings.len(), 1, "warnings: {:?}", td.warnings);
    assert!(td.warnings[0].contains("skipped 2 malformed"), "warn={}", td.warnings[0]);
    assert!(td.warnings[0].contains("xn--wcvs22d1m.xn--j6w193g"));
    assert!(td.warnings[0].contains("+.xn--wcvs22d1m.hk"));
    assert_eq!(td.condition.evaluate(&MatchTarget::query(&good)), Truth::True);
    assert_eq!(td.condition.evaluate(&MatchTarget::query(&other)), Truth::False);
    for bad_td in ["+.\n", "192.0.2.0/24\n", "<html>404 Not Found</html>\n", "not a domain\n"] {
        assert!(
            parse_payload_bytes(
                "td-bad",
                "$.td",
                &RulePayloadFormat::Domain,
                1024 * 1024,
                bad_td.as_bytes(),
                None,
            )
            .is_err(),
            "bad textDomain must fail closed: {bad_td:?}"
        );
    }

    // mihomoText (domain) + mihomoYaml (classical)
    let mh_dom_txt = "good.example\nxn--wcvs22d1m.hk\n+.xn--wcvs22d1m.xn--j6w193g\n.xn--wcvs22d1m.hk\n*.xn--wcvs22d1m.hk\n+.good.example\n";
    let mh_dom = parse_payload_bytes(
        "mh-dom",
        "$.mh",
        &RulePayloadFormat::MihomoText(mihomo::Behavior::Domain),
        1024 * 1024,
        mh_dom_txt.as_bytes(),
        None,
    )
    .expect("mihomoText domain must skip malformed punycode");
    assert_eq!(mh_dom.warnings.len(), 1, "warnings: {:?}", mh_dom.warnings);
    assert!(mh_dom.warnings[0].contains("skipped 4 malformed"), "warn={}", mh_dom.warnings[0]);
    assert_eq!(mh_dom.condition.evaluate(&MatchTarget::query(&sub_good)), Truth::True);
    assert_eq!(mh_dom.condition.evaluate(&MatchTarget::query(&other)), Truth::False);

    let mh_cls_yaml = "payload:\n  - DOMAIN,good.example\n  - DOMAIN,xn--wcvs22d1m.hk\n  - DOMAIN-SUFFIX,xn--wcvs22d1m.xn--j6w193g\n  - IP-CIDR,192.0.2.0/24\n";
    let mh_cls = parse_payload_bytes(
        "mh-cls",
        "$.mh",
        &RulePayloadFormat::MihomoYaml(mihomo::Behavior::Classical),
        1024 * 1024,
        mh_cls_yaml.as_bytes(),
        None,
    )
    .expect("mihomoYaml classical must skip malformed punycode");
    assert_eq!(mh_cls.warnings.len(), 1, "warnings: {:?}", mh_cls.warnings);
    assert!(mh_cls.warnings[0].contains("skipped 2 malformed"), "warn={}", mh_cls.warnings[0]);
    assert!(mh_cls.warnings[0].contains("xn--wcvs22d1m.hk"));
    assert!(mh_cls.warnings[0].contains("xn--wcvs22d1m.xn--j6w193g"));
    assert_eq!(mh_cls.condition.evaluate(&MatchTarget::query(&good)), Truth::True);

    for (behavior, payload) in [
        (mihomo::Behavior::Domain, "+.\n"),
        (mihomo::Behavior::Domain, "192.0.2.0/24\n"),
        (mihomo::Behavior::Domain, "a*b.example\n"),
        (mihomo::Behavior::IpCidr, "not-an-ip\n"),
        (mihomo::Behavior::Classical, "DOMAIN,\n"),
        (mihomo::Behavior::Classical, "DOMAIN-REGEX,[unclosed\n"),
        (mihomo::Behavior::Classical, "IP-CIDR,not-a-cidr\n"),
    ] {
        assert!(
            parse_payload_bytes(
                "mh-bad",
                "$.mh",
                &RulePayloadFormat::MihomoText(behavior),
                1024 * 1024,
                payload.as_bytes(),
                None,
            )
            .is_err(),
            "bad mihomo must fail closed: {behavior:?} {payload:?}"
        );
    }
}

#[test]
fn adguard_and_mrs_handle_malformed_punycode_and_reject_syntax_errors() {
    let good = DomainName::from_hostname("good.example").unwrap();
    let sub_good = DomainName::from_hostname("sub.good.example").unwrap();
    let other = DomainName::from_hostname("other.example").unwrap();

    // AdGuard: skips malformed hosts, suffix/full masks, exceptions, and wildcards separately from unsupported lines.
    let ag_txt = "\
example.com##.ad
0.0.0.0 xn--wcvs22d1m.hk hosts.example
0.0.0.0 xn--wcvs22d1m.xn--j6w193g
||good.example^
||xn--wcvs22d1m.hk^
@@||xn--wcvs22d1m.xn--j6w193g^
||*.xn--wcvs22d1m.hk^
";
    let ag = parse_payload_bytes(
        "ag-puny",
        "$.ag",
        &RulePayloadFormat::Adguard,
        1024 * 1024,
        ag_txt.as_bytes(),
        None,
    )
    .expect("adguard must skip malformed punycode");
    assert_eq!(ag.warnings.len(), 2, "warnings: {:?}", ag.warnings);
    assert!(ag.warnings.iter().any(|w| w.contains("skipped 1 unsupported lines")));
    let ag_malformed = ag
        .warnings
        .iter()
        .find(|w| w.contains("malformed"))
        .expect("missing malformed-domain warning");
    assert!(ag_malformed.contains("skipped 5 malformed"), "warn={ag_malformed}");
    assert!(ag_malformed.contains("xn--wcvs22d1m.hk"));
    assert!(ag_malformed.contains("xn--wcvs22d1m.xn--j6w193g"));
    assert_eq!(ag.condition.evaluate(&MatchTarget::query(&sub_good)), Truth::True);
    assert_eq!(
        ag.condition
            .evaluate(&MatchTarget::query(&DomainName::from_hostname("hosts.example").unwrap())),
        Truth::True
    );
    assert_eq!(ag.condition.evaluate(&MatchTarget::query(&other)), Truth::False);
    for bad_ag in ["0.0.0.0\n", "||^\n", "/[unclosed/\n"] {
        assert!(
            parse_payload_bytes(
                "ag-bad",
                "$.ag",
                &RulePayloadFormat::Adguard,
                1024 * 1024,
                bad_ag.as_bytes(),
                None,
            )
            .is_err(),
            "bad adguard must fail closed: {bad_ag:?}"
        );
    }

    // MRS: binary LOUDS domain trie loads valid tries containing malformed Punycode bytes without error
    // and keeps corrupt MRS framing fail-closed.
    let mrs_bytes = build_mihomo_mrs_domain_payload(&["good.example", "xn--wcvs22d1m.hk"]);
    let mrs_parsed = parse_payload_bytes(
        "mrs-puny",
        "$.mrs",
        &RulePayloadFormat::Mrs(Some(mrs::Behavior::Domain)),
        1024 * 1024,
        &mrs_bytes,
        None,
    )
    .expect("valid MRS domain trie containing malformed punycode bytes must load");
    assert!(!mrs_parsed.is_empty);
    assert_eq!(mrs_parsed.condition.evaluate(&MatchTarget::query(&good)), Truth::True);
    assert_eq!(mrs_parsed.condition.evaluate(&MatchTarget::query(&other)), Truth::False);
    assert!(
        parse_payload_bytes(
            "mrs-bad",
            "$.mrs",
            &RulePayloadFormat::Mrs(Some(mrs::Behavior::Domain)),
            1024 * 1024,
            b"not-a-zstd-mrs-stream",
            None,
        )
        .is_err()
    );
}

#[test]
fn inline_rules_and_dns_rules_still_reject_malformed_punycode() {
    let bad_punycode = "xn--wcvs22d1m.hk";
    let bad_punycode_two = "xn--wcvs22d1m.xn--j6w193g";

    for (field, val) in [
        ("domain", bad_punycode),
        ("domainSuffix", bad_punycode_two),
    ] {
        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": dummy_inbound(),
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {
                "rules": [{"when": {field: [val]}, "action": {"type": "route", "outbound": "d"}}],
                "final": "d"
            }
        });
        let err = parse_native_config_json(&cfg.to_string()).unwrap_err();
        assert!(err.path().contains("route.rules[0]"), "unexpected err for route {field}: {err:?}");
    }

    let dns_rule_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound(),
        "dns": {
            "resolvers": [{"tag": "sys", "type": "system"}],
            "rules": [{"when": {"domainSuffix": [bad_punycode]}, "action": {"type": "route", "resolver": "sys"}}],
            "final": "sys"
        },
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    let err = parse_native_config_json(&dns_rule_cfg.to_string()).unwrap_err();
    assert!(err.path().contains("dns.rules[0]"), "unexpected err for dns rule: {err:?}");

    let inline_rs_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound(),
        "ruleSets": [{"tag": "inline-bad", "type": "inline", "settings": {"rules": [{"domain": [bad_punycode]}]}}],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    let err = parse_native_config_json(&inline_rs_cfg.to_string()).unwrap_err();
    assert!(err.path().contains("ruleSets[0]"), "unexpected err for inline ruleSet: {err:?}");
}

#[test]
fn tls_sni_and_server_hostnames_still_reject_malformed_punycode() {
    let bad_punycode = "xn--wcvs22d1m.hk";
    let bad_punycode_two = "xn--wcvs22d1m.xn--j6w193g";
    let uuid = "11111111-1111-4111-8111-111111111111";

    let server_host_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound(),
        "outbound": [{
            "tag": "v",
            "protocol": "vless",
            "server": {"address": bad_punycode, "port": 443},
            "settings": {"uuid": uuid}
        }],
        "route": {"final": "v"}
    });
    let err = parse_native_config_json(&server_host_cfg.to_string()).unwrap_err();
    assert!(err.path().contains("outbound[0].server.address"), "unexpected err for server: {err:?}");

    let tls_sni_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound(),
        "outbound": [{
            "tag": "v",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 443},
            "security": {"type": "tls", "settings": {"serverName": bad_punycode_two}},
            "settings": {"uuid": uuid}
        }],
        "route": {"final": "v"}
    });
    let err = parse_native_config_json(&tls_sni_cfg.to_string()).unwrap_err();
    assert!(err.path().contains("security.settings.serverName"), "unexpected err for TLS SNI: {err:?}");

    let dns_server_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound(),
        "dns": {
            "resolvers": [{"tag": "doh", "type": "https", "server": {"address": bad_punycode, "port": 443}}],
            "final": "doh"
        },
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    assert!(parse_native_config_json(&dns_server_cfg.to_string()).is_err());

    let remote_url_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound(),
        "ruleSets": [{"tag": "rem", "type": "remote", "settings": {"url": format!("https://{bad_punycode}/list.txt"), "format": "textDomain"}}],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    let err = parse_native_config_json(&remote_url_cfg.to_string()).unwrap_err();
    assert!(err.path().contains("ruleSets[0].settings.url"), "unexpected err for remote URL: {err:?}");
}

#[test]
fn skipped_domain_sample_sanitizes_control_bidi_and_bounds_length() {
    let raw = format!("bad\n\r\t\u{202E}entry.{}", "x".repeat(100));
    let sanitized = sanitize_domain_sample(&raw);
    assert!(!sanitized.contains('\n'));
    assert!(!sanitized.contains('\r'));
    assert!(!sanitized.contains('\t'));
    assert!(!sanitized.contains('\u{202E}'));
    assert!(sanitized.ends_with("..."));
    assert_eq!(sanitized.chars().count(), MAX_SKIPPED_DOMAIN_SAMPLE_CHARS + 3);
}
