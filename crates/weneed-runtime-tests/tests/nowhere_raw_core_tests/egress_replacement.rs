// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Isolate the egress supervisor. The remote portal never reloads. A zero
//! deadline applies only to the middle generation, not to the older flow.

use super::*;

fn hold_through_replacement(carrier: &str) {
    let (cert, key, pin) = generate_self_signed_identity("held-connection.example");
    let echo = PersistentEchoServer::start();
    let port = if carrier == "quic" {
        reserve_udp_port()
    } else {
        reserve_tcp_port()
    };
    let proxy = reserve_tcp_port();
    let portal_doc = json!({
        "general":{"schema":{"major":1,"minor":0},"lifecycle":{"shutdownDrainSecs":0}},
        "inbound":[
            build_nowhere_portal_inbound_json("portal",port,carrier,SHARED_KEY_A,&cert,&key),
            {"tag":"local","protocol":"socks","listen":{"address":"127.0.0.1","port":proxy},
             "settings":{"versions":["5"],"udpRelay":false}}
        ],
        "outbound":[{"tag":"reverse","protocol":"nowhereEgress",
            "settings":{"inbound":"portal","tcpRelay":true,"udpRelay":true}}],
        "route":{"final":"reverse"}
    });
    let egress_doc = json!({
        "general":{"schema":{"major":1,"minor":0},"lifecycle":{"shutdownDrainSecs":0,"reloadDrainSecs":0}},
        "inbound":[{"tag":"responder","protocol":"nowhereEgress",
            "settings":{"outbound":"upstream","reconnectIntervalSecs":1}}],
        "outbound":[
            build_nowhere_vector_outbound_json("upstream",port,carrier,SHARED_KEY_A,&pin),
            {"tag":"exit","protocol":"direct"}
        ],
        "route":{"final":"exit"}
    });
    let portal = start_reload_host(&portal_doc);
    let mut egress = start_reload_host(&egress_doc);
    let mut first = wait_socks5_interactive_tcp(proxy, echo.addr);
    let original = egress.active_control().expect("original owner");
    let adopted = egress
        .reload_with(CoreReloadOptions::default(), || {
            prepare_reloadable_plan(&egress_doc)
        })
        .expect("adopt supervisor");
    assert_eq!(adopted.config_gen, 2);
    exchange_interactive_chunk(&mut first, 0x71);
    let middle = egress.active_control().expect("intermediate owner");
    let final_port = reserve_tcp_port();
    let replacement = json!({
        "general":{"schema":{"major":1,"minor":0},"lifecycle":{"shutdownDrainSecs":0}},
        "inbound":[{"tag":"replacement","protocol":"socks","listen":{"address":"127.0.0.1","port":final_port},
            "settings":{"versions":["5"],"udpRelay":false}}],
        "outbound":[{"tag":"exit","protocol":"direct"}],
        "route":{"final":"exit"}
    });
    let switched = egress
        .reload_controlled(CoreReloadOptions::default(), true, || {
            prepare_reloadable_plan(&replacement)
        })
        .expect("replace supervisor");
    assert_eq!((switched.config_gen, switched.draining_generations), (3, 2));
    assert!(!original.status().shutdown_requested() && !middle.status().shutdown_requested());
    let mut current = wait_socks5_interactive_tcp(final_port, echo.addr);
    exchange_interactive_chunk(&mut first, 0xd4);
    first
        .shutdown(std::net::Shutdown::Write)
        .expect("old flow write EOF");
    let mut end = [0u8; 1];
    assert_eq!(first.read(&mut end).expect("old flow read EOF"), 0);
    drop(first);
    wait_until(
        "retire both previous owners after final EOF",
        IO_BOUND,
        || egress.snapshot().draining_generations == 0,
    );
    assert!(middle.status().terminal_report_available());
    assert!(original.status().terminal_report_available());
    exchange_interactive_chunk(&mut current, 0x24);
    drop(current);
    shutdown_reload_host_cleanly(egress);
    shutdown_reload_host_cleanly(portal);
}

#[test]
fn adopted_tls_supervisor_retains_the_original_request() {
    hold_through_replacement("tls");
}

#[test]
fn adopted_quic_supervisor_retains_the_original_request() {
    hold_through_replacement("quic");
}
