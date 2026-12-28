// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use crate::{
    ConfigError, CoreConfigPlan, NativeTunDnsPlan, TunHostPlatform,
    parse_native_config_json_for_platform,
};
use serde_json::{Value, json};
use std::net::IpAddr;

fn device(tag: &str, address: &str) -> Value {
    json!({
        "tag":tag, "protocol":"tun", "settings":{
            "address":[address], "route":{"autoRoute":false}, "dns":{"mode":"disabled"}
        }
    })
}

fn plan(inbounds: &[Value]) -> Result<CoreConfigPlan, ConfigError> {
    let cfg = json!({
        "general":{"schema":{"major":1, "minor":0}},
        "inbound":inbounds, "outbound":[{"tag":"local","protocol":"direct"}],
        "route":{"final":"local"}
    });
    parse_native_config_json_for_platform(&cfg.to_string(), None, TunHostPlatform::Linux)
}

#[test]
fn tun_detour_links_to_the_socket_index_and_preserves_error_paths() {
    let mut source = device("packet", "192.0.2.1/24");
    source["settings"]["udpEnabled"] = json!(false);
    source["detour"] = json!("inner");
    let target = json!({"tag":"inner","protocol":"socks","settings":{"udpRelay":false}});
    let valid = plan(&[source.clone(), target.clone()]).expect("listenerless TCP target");
    let detour = valid.tuns()[0].detour().expect("resolved detour");
    assert_eq!(detour.inbound_index, 0);
    assert_eq!(valid.inbounds()[detour.inbound_index].tag(), "inner");
    assert_eq!(detour.path.as_ref(), "$.inbound[0].detour");
    assert!(detour.supports_tcp && !detour.supports_udp);
    for (tag, reason) in [
        ("", "cannot be empty"),
        ("missing", "does not exist"),
        ("packet", "cannot target"),
        ("other", "cannot target"),
    ] {
        source["detour"] = json!(tag);
        let error = plan(&[source.clone(), device("other", "198.51.100.1/24")])
            .expect_err("reject invalid TUN detour");
        assert_eq!(error.path(), "$.inbound[0].detour");
        assert!(error.to_string().contains(reason), "{tag}: {error}");
    }
    source["detour"] = json!("inner");
    source["settings"]["udpEnabled"] = json!(true);
    let error = plan(&[source, target]).expect_err("TCP-only target cannot carry UDP");
    assert_eq!(error.path(), "$.inbound[0].detour");
    assert!(
        error.to_string().contains("all enabled TUN L4 networks"),
        "{error}"
    );
}

#[test]
fn tun_dns_distinguishes_published_addresses_from_interception() {
    let mut tun = device("packet", "192.0.2.1/24");
    let local: IpAddr = "192.0.2.2".parse().expect("virtual DNS IP");
    let remote: IpAddr = "198.51.100.7".parse().expect("external DNS IP");
    tun["settings"]["route"]["autoRoute"] = json!(true);
    for mode in ["native", "systemAndHijack"] {
        tun["settings"]["dns"] = json!({"mode":mode, "addresses":[local,remote]});
        let cfg = plan(&[tun.clone()]).expect("managed TUN with two DNS addresses");
        let parsed = &cfg.tuns()[0];
        assert_eq!(parsed.published_dns_ips(), &[local, remote]);
        assert_eq!(parsed.virtual_dns_ips(), &[local]);
        assert_eq!(parsed.external_dns_ips(), &[remote]);
        if mode == "native" {
            assert!(
                matches!(parsed.dns(), NativeTunDnsPlan::HijackAddresses(ips) if ips.as_ref() == [local])
            );
        } else {
            assert_eq!(parsed.dns(), &NativeTunDnsPlan::HijackAll);
        }
    }
    tun["settings"]["route"]["autoRoute"] = json!(false);
    tun["settings"]["dns"] = json!({"mode":"hijackOnly", "addresses":[local]});
    let cfg = plan(&[tun.clone()]).expect("local interception");
    assert!(
        matches!(cfg.tuns()[0].dns(), NativeTunDnsPlan::HijackAddresses(ips) if ips.as_ref() == [local])
    );
    tun["settings"]["dns"] = json!({"mode":"disabled","addresses":[remote]});
    let cfg = plan(&[tun]).expect("disabled DNS with a warning");
    assert_eq!(cfg.tuns()[0].published_dns_ips(), &[] as &[IpAddr]);
    assert_eq!(cfg.tuns()[0].dns(), &NativeTunDnsPlan::Disabled);
    assert!(
        cfg.warnings()
            .iter()
            .any(|w| w.to_string().contains("ignored while dns.mode is disabled"))
    );
}

#[test]
fn tun_dns_rejects_conflicting_publication_and_incomplete_delivery() {
    let managed = |tag: &str, address: &str| {
        let mut tun = device(tag, address);
        tun["settings"]["route"]["autoRoute"] = json!(true);
        tun["settings"]["dns"] = json!({"mode":"systemAndHijack"});
        tun
    };
    let first = managed("one", "192.0.2.1/24");
    let second = managed("two", "198.51.100.1/24");
    let error = plan(&[first.clone(), second]).expect_err("one DNS publisher per namespace");
    assert!(
        error.to_string().contains("publishing system DNS"),
        "{error}"
    );
    for disabled in ["tcpEnabled", "udpEnabled"] {
        let mut tun = first.clone();
        tun["settings"][disabled] = json!(false);
        let error = plan(&[tun]).expect_err("require TCP and UDP");
        assert_eq!(error.path(), "$.inbound[0].settings.dns.mode");
        assert!(
            error.to_string().contains("both tcpEnabled and udpEnabled"),
            "{error}"
        );
    }
    let mut excluded = first;
    excluded["settings"]["route"]["excludeAddresses"] = json!(["192.0.2.2/32"]);
    let error = plan(&[excluded]).expect_err("exclude conflicts with virtual DNS");
    assert!(
        error
            .to_string()
            .contains("conflicts with published TUN DNS address"),
        "{error}"
    );
}
