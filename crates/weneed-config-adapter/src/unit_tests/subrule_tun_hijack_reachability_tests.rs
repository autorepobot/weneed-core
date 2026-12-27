// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

trait TunDnsActionView {
    fn found_index(self) -> Option<usize>;
}

impl TunDnsActionView for Option<usize> {
    fn found_index(self) -> Option<usize> {
        self
    }
}

impl TunDnsActionView for (Option<usize>, bool) {
    fn found_index(self) -> Option<usize> {
        self.0
    }
}

fn make_rule(when: Option<Condition>, action: NativeRouteAction) -> NativeRouteRule {
    NativeRouteRule {
        when,
        audit_tag: None,
        action,
        ext: RouteRuleExt::Normal,
    }
}

fn net_cond(net: Network) -> Condition {
    Condition::Network(Box::new([net]))
}

fn inbound_cond(tag: &str) -> Condition {
    Condition::Inbound(vec![Box::<str>::from(tag)].into_boxed_slice())
}

fn unknown_cond() -> Condition {
    Condition::HasDomain(true)
}

fn outbound_action() -> NativeRouteAction {
    NativeRouteAction::Outbound {
        tag: String::from("direct"),
        options: RouteOptions::default(),
    }
}

fn sub_rule_action(inner: Vec<NativeRouteRule>, always_terminates: bool) -> NativeRouteAction {
    NativeRouteAction::SubRule {
        rules: inner.into(),
        always_terminates,
    }
}

fn tcp_hidden_rules() -> Vec<NativeRouteRule> {
    let inner_tcp_stop = vec![make_rule(Some(net_cond(Network::Tcp)), outbound_action())];
    vec![
        make_rule(None, sub_rule_action(inner_tcp_stop, false)),
        make_rule(None, NativeRouteAction::HijackDns),
    ]
}

fn inbound_hidden_rules() -> Vec<NativeRouteRule> {
    let inner_inb_stop = vec![make_rule(Some(inbound_cond("tun-a")), outbound_action())];
    vec![
        make_rule(None, sub_rule_action(inner_inb_stop, false)),
        make_rule(None, NativeRouteAction::HijackDns),
    ]
}

fn nested_udp_hidden_rules() -> Vec<NativeRouteRule> {
    let leaf_udp_stop = vec![make_rule(Some(net_cond(Network::Udp)), outbound_action())];
    let mid_rules = vec![
        make_rule(None, sub_rule_action(leaf_udp_stop, false)),
        make_rule(None, NativeRouteAction::HijackDns),
    ];
    vec![
        make_rule(None, sub_rule_action(mid_rules, true)),
        make_rule(None, NativeRouteAction::HijackDns),
    ]
}

#[test]
fn unreachable_hijack_after_stopping_subrule_is_not_reported() {
    let outer_tcp_hidden = tcp_hidden_rules();
    assert!(
        first_tun_dns_action(&outer_tcp_hidden, "tun-a", Network::Tcp)
            .found_index()
            .is_none(),
        "subrule-network-stop-must-hide-unreachable-tun-hijack"
    );
    let outer_inb_hidden = inbound_hidden_rules();
    assert!(
        first_tun_dns_action(&outer_inb_hidden, "tun-a", Network::Udp)
            .found_index()
            .is_none(),
        "subrule-network-stop-must-hide-unreachable-tun-hijack"
    );
    let outer_udp_nested = nested_udp_hidden_rules();
    assert!(
        first_tun_dns_action(&outer_udp_nested, "tun-a", Network::Udp)
            .found_index()
            .is_none(),
        "subrule-network-stop-must-hide-unreachable-tun-hijack"
    );
}

#[test]
fn reachable_hijack_and_nonstopping_subrule_controls_hold() {
    let direct_rules = vec![make_rule(None, NativeRouteAction::HijackDns)];
    assert_eq!(
        first_tun_dns_action(&direct_rules, "tun-a", Network::Tcp).found_index(),
        Some(0),
        "direct top-level hijackDns must be reported"
    );

    let blocked_by_outbound = vec![
        make_rule(None, outbound_action()),
        make_rule(None, NativeRouteAction::HijackDns),
    ];
    assert!(
        first_tun_dns_action(&blocked_by_outbound, "tun-a", Network::Tcp)
            .found_index()
            .is_none(),
        "top-level unconditional outbound blocks later hijackDns"
    );

    let inner_hijack = vec![
        make_rule(
            None,
            sub_rule_action(vec![make_rule(None, NativeRouteAction::HijackDns)], true),
        ),
        make_rule(None, NativeRouteAction::HijackDns),
    ];
    assert_eq!(
        first_tun_dns_action(&inner_hijack, "tun-a", Network::Tcp).found_index(),
        Some(0),
        "subRule with inner unconditional hijackDns must be reported"
    );

    let conditional_inner_hijack = vec![make_rule(
        None,
        sub_rule_action(
            vec![make_rule(
                Some(unknown_cond()),
                NativeRouteAction::HijackDns,
            )],
            false,
        ),
    )];
    assert_eq!(
        first_tun_dns_action(&conditional_inner_hijack, "tun-a", Network::Udp).found_index(),
        Some(0),
        "subRule with conditional inner hijackDns must stay visible"
    );

    let nonstopping_sub = vec![
        make_rule(
            None,
            sub_rule_action(
                vec![make_rule(
                    None,
                    NativeRouteAction::SetOptions(RouteOptions::default()),
                )],
                false,
            ),
        ),
        make_rule(None, NativeRouteAction::HijackDns),
    ];
    assert_eq!(
        first_tun_dns_action(&nonstopping_sub, "tun-a", Network::Tcp).found_index(),
        Some(1),
        "non-terminating subRule falls through to outer hijackDns"
    );

    let tcp_only_sub = tcp_hidden_rules();
    assert_eq!(
        first_tun_dns_action(&tcp_only_sub, "tun-a", Network::Udp).found_index(),
        Some(1),
        "tcp-only inner route does not block UDP flows"
    );

    let unknown_outer_sub = vec![
        make_rule(
            Some(unknown_cond()),
            sub_rule_action(vec![make_rule(None, outbound_action())], true),
        ),
        make_rule(None, NativeRouteAction::HijackDns),
    ];
    assert_eq!(
        first_tun_dns_action(&unknown_outer_sub, "tun-a", Network::Tcp).found_index(),
        Some(1),
        "unknown outer match conservatively continues to later hijackDns"
    );

    let sibling_check = tcp_hidden_rules();
    assert!(
        first_dns_action(&sibling_check, Network::Tcp).0.is_none(),
        "network-level sibling scan also ignores unreachable TCP hijack"
    );
}
