#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


//! Pure Linux TUN `autoRedirect` nftables script and `ip rule` specification builders.
//!
//! Authoritative mark semantics (Native JSON spec L206 & L1166):
//! - `inputMark` (default `8227`): marks incoming/forwarded packets in `chain prerouting`
//!   for capture into the TUN routing table (`ip rule fwmark <inputMark> lookup <table>`).
//! - `outputMark` (default `8228`): **escape mark** applied via `SO_MARK` to Weneed's own
//!   outbound, DNS, health-check, rule-set, and internal dials in the same `netns`. Both
//!   `prerouting` and `output` chains immediately `return` on `meta mark <outputMark>`, and
//!   NO TUN-capture `ip rule` ever matches `outputMark`.
//! - `resetMark` (default `8229`): companion capture/reroute mark applied to locally
//!   originated traffic in `chain output` and routed into the TUN routing table
//!   (`ip rule fwmark <resetMark> lookup <table>`).

use std::fmt::Write as _;

use weneed_config_adapter::{
    NativeTunAutoRedirectPlan, NativeTunFilterPlan, NativeTunFilterRange,
};

#[must_use]
pub fn sanitize_nft_table_suffix(tag: &str) -> String {
    let mut out: String = tag
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() {
        out.push_str("tun");
    }
    out
}

#[must_use]
pub fn format_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

#[must_use]
pub fn format_nft_range(r: NativeTunFilterRange) -> String {
    if r.start == r.end {
        r.start.to_string()
    } else {
        format!("{}-{}", r.start, r.end)
    }
}

fn append_prerouting_chain(
    s: &mut String,
    tun_ifname: &str,
    filter: &NativeTunFilterPlan,
    ar: &NativeTunAutoRedirectPlan,
) {
    s.push_str("  chain prerouting {\n");
    s.push_str("    type filter hook prerouting priority mangle; policy accept;\n");
    s.push_str("    iifname \"lo\" return\n");
    let _ = writeln!(s, "    iifname \"{tun_ifname}\" return");
    let _ = writeln!(s, "    meta mark {} return", ar.output_mark);
    s.push_str("    fib daddr type local return\n");
    s.push_str("    ip daddr 127.0.0.0/8 return\n");
    s.push_str("    ip6 daddr ::1 return\n");
    for iface in &filter.exclude_interfaces {
        let _ = writeln!(s, "    iifname \"{iface}\" return");
    }
    for mac in &filter.exclude_mac_addresses {
        let _ = writeln!(s, "    meta iiftype ether ether saddr {} return", format_mac(mac));
    }
    for sp in &filter.exclude_src_ports {
        let range = format_nft_range(*sp);
        let _ = writeln!(s, "    tcp sport {range} return");
        let _ = writeln!(s, "    udp sport {range} return");
    }
    for dp in &filter.exclude_dst_ports {
        let range = format_nft_range(*dp);
        let _ = writeln!(s, "    tcp dport {range} return");
        let _ = writeln!(s, "    udp dport {range} return");
    }
    if filter.exclude_mptcp {
        s.push_str("    tcp option mptcp exists return\n");
    }
    if !filter.include_interfaces.is_empty() {
        let list = filter
            .include_interfaces
            .iter()
            .map(|i| format!("\"{i}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(s, "    iifname != {{ {list} }} return");
    }
    if !filter.include_mac_addresses.is_empty() {
        let list = filter
            .include_mac_addresses
            .iter()
            .map(format_mac)
            .collect::<Vec<_>>()
            .join(", ");
        s.push_str("    meta iiftype != ether return\n");
        let _ = writeln!(s, "    ether saddr != {{ {list} }} return");
    }
    let _ = writeln!(s, "    meta mark set {}", ar.input_mark);
    s.push_str("  }\n");
}

fn append_output_chain(
    s: &mut String,
    tun_ifname: &str,
    filter: &NativeTunFilterPlan,
    ar: &NativeTunAutoRedirectPlan,
) {
    s.push_str("  chain output {\n");
    s.push_str("    type route hook output priority mangle; policy accept;\n");
    s.push_str("    oifname \"lo\" return\n");
    let _ = writeln!(s, "    oifname \"{tun_ifname}\" return");
    let _ = writeln!(s, "    meta mark {} return", ar.output_mark);
    s.push_str("    fib daddr type local return\n");
    s.push_str("    ip daddr 127.0.0.0/8 return\n");
    s.push_str("    ip6 daddr ::1 return\n");
    for uid in &filter.exclude_uids {
        let _ = writeln!(s, "    meta skuid {} return", format_nft_range(*uid));
    }
    for sp in &filter.exclude_src_ports {
        let range = format_nft_range(*sp);
        let _ = writeln!(s, "    tcp sport {range} return");
        let _ = writeln!(s, "    udp sport {range} return");
    }
    for dp in &filter.exclude_dst_ports {
        let range = format_nft_range(*dp);
        let _ = writeln!(s, "    tcp dport {range} return");
        let _ = writeln!(s, "    udp dport {range} return");
    }
    if filter.exclude_mptcp {
        s.push_str("    tcp option mptcp exists return\n");
    }
    if filter.include_uids.is_empty() {
        let _ = writeln!(s, "    meta mark set {}", ar.reset_mark);
    } else {
        for uid in &filter.include_uids {
            let _ = writeln!(
                s,
                "    meta skuid {} meta mark set {}",
                format_nft_range(*uid),
                ar.reset_mark
            );
        }
    }
    s.push_str("  }\n");
}

/// Builds the nftables `table inet <table_name>` script for Linux TUN `autoRedirect`.
///
/// Traffic marked with `ar.output_mark` immediately executes `return` in both `prerouting`
/// and `output` so Core's own outbound/DNS/internal sockets bypass TUN capture without looping.
/// Captured forwarded packets are marked `ar.input_mark`; captured locally-originated packets
/// are marked `ar.reset_mark`.
#[must_use]
pub fn build_auto_redirect_nft_script(
    table_name: &str,
    tun_ifname: &str,
    filter: &NativeTunFilterPlan,
    ar: &NativeTunAutoRedirectPlan,
) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "table inet {table_name} {{");
    append_prerouting_chain(&mut s, tun_ifname, filter, ar);
    if filter.include_mac_addresses.is_empty() && filter.include_interfaces.is_empty() {
        append_output_chain(&mut s, tun_ifname, filter, ar);
    }
    s.push_str("}\n");
    s
}

/// Builds the two `ip rule` argument lists routing captured `autoRedirect` traffic to `table_str`.
///
/// Only `ar.reset_mark` (output chain capture) and `ar.input_mark` (prerouting chain capture)
/// match TUN-capture rules; `ar.output_mark` (outbound/DNS escape) is strictly excluded.
#[must_use]
pub fn build_auto_redirect_ip_rule_args(
    rule_idx: u32,
    table_str: &str,
    ar: &NativeTunAutoRedirectPlan,
) -> [Vec<String>; 2] {
    let rule_pref = rule_idx.to_string();
    let reset_mark = ar.reset_mark.to_string();
    let in_mark = ar.input_mark.to_string();
    [
        vec![
            "pref".to_owned(),
            rule_pref.clone(),
            "fwmark".to_owned(),
            reset_mark,
            "lookup".to_owned(),
            table_str.to_owned(),
        ],
        vec![
            "pref".to_owned(),
            rule_pref,
            "fwmark".to_owned(),
            in_mark,
            "lookup".to_owned(),
            table_str.to_owned(),
        ],
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_redirect_nft_and_ip_rules_escape_output_mark_and_never_capture_it() {
        let ar = NativeTunAutoRedirectPlan {
            enabled: true,
            input_mark: 9001,
            output_mark: 9002,
            reset_mark: 9003,
            nf_queue: 100,
            fallback_rule_index: 32768,
        };
        let filter = NativeTunFilterPlan {
            exclude_uids: Box::new([NativeTunFilterRange {
                start: 1000,
                end: 1005,
            }]),
            exclude_dst_ports: Box::new([NativeTunFilterRange {
                start: 5353,
                end: 5353,
            }]),
            exclude_mptcp: true,
            ..NativeTunFilterPlan::default()
        };

        let script = build_auto_redirect_nft_script("weneed_tun_demo", "wntun0", &filter, &ar);
        let (prerouting, output) = script
            .split_once("  chain output {")
            .expect("script must include both prerouting and output chains");

        // Positive: outputMark (9002) executes `return` in BOTH prerouting and output BEFORE capture.
        let pre_return_idx = prerouting
            .find("meta mark 9002 return")
            .expect("prerouting must return on outputMark");
        let pre_capture_idx = prerouting
            .find("meta mark set 9001")
            .expect("prerouting must set inputMark");
        assert!(pre_return_idx < pre_capture_idx);

        let out_return_idx = output
            .find("meta mark 9002 return")
            .expect("output must return on outputMark");
        let out_capture_idx = output
            .find("meta mark set 9003")
            .expect("output must set resetMark");
        assert!(out_return_idx < out_capture_idx);

        // Negative: outputMark is NEVER set as a capture mark; resetMark is NEVER used as return.
        assert!(!script.contains("meta mark set 9002"));
        assert!(!script.contains("meta mark 9003 return"));
        assert!(!script.contains("meta mark 9001 return"));

        // ip rule verification: only resetMark (9003) and inputMark (9001) lookup TUN table;
        // outputMark (9002) MUST NEVER match any TUN-capture ip rule.
        let rules = build_auto_redirect_ip_rule_args(9000, "2022", &ar);
        assert_eq!(
            rules[0],
            vec!["pref", "9000", "fwmark", "9003", "lookup", "2022"]
        );
        assert_eq!(
            rules[1],
            vec!["pref", "9000", "fwmark", "9001", "lookup", "2022"]
        );
        for rule in &rules {
            assert!(
                !rule.iter().any(|tok| tok == "9002"),
                "outputMark must never appear in TUN-capture ip rule: {rule:?}"
            );
        }
    }

    #[test]
    fn auto_redirect_include_uids_uses_reset_mark_not_output_mark() {
        let ar = NativeTunAutoRedirectPlan {
            enabled: true,
            ..NativeTunAutoRedirectPlan::default()
        };
        let filter = NativeTunFilterPlan {
            include_uids: Box::new([NativeTunFilterRange {
                start: 1000,
                end: 2000,
            }]),
            ..NativeTunFilterPlan::default()
        };
        let script = build_auto_redirect_nft_script("weneed_tun_uid", "wntun1", &filter, &ar);
        assert!(script.contains("meta mark 8228 return"));
        assert!(script.contains("meta skuid 1000-2000 meta mark set 8229"));
        assert!(!script.contains("meta mark set 8228"));
    }
}
