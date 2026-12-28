// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! DNS resolver overrides are local to the resolver that owns the socket.

use super::*;

#[test]
fn dns_tcp_nodelay_preserves_resolver_precedence_on_connected_sockets() {
    use super::super::transport_wire::{DnsTcpConnectArgs, connect_dns_tcp_with_network_selection};
    use crate::platform_network::OutboundDialConfig;
    use weneed_platform_net::anti_dpi::MaybeAntiDpiTcpStream;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("DNS test runtime");
    let listener = runtime
        .block_on(tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)))
        .expect("bind DNS peer");
    let target = listener.local_addr().expect("DNS peer address");
    for local in [None, Some(false), Some(true)] {
        let mut resolver = json!({
            "tag": "remote", "type": "tcp",
            "server": {"address": "127.0.0.1", "port": target.port()}
        });
        if let Some(value) = local {
            resolver["dial"] = json!({"tcpNoDelay": value});
        }
        let config = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": dummy_inbound_json(),
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "dns": {"resolvers": [resolver], "final": "remote"},
            "route": {"final": "direct"}
        });
        let plan = parse_native_config_json(&config.to_string()).expect("parse DNS resolver");
        let prepared = prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic())
            .expect("prepare DNS resolver");
        let server = prepared.servers[0]
            .native_server
            .as_ref()
            .expect("native DNS server");
        assert_eq!(server.tcp_no_delay(), local.unwrap_or(true));
        assert_eq!(server.outbound_dial_options().tcp_no_delay, local);
        for host in [Some(false), Some(true), None] {
            let base = PlatformNetwork::default().with_outbound_dial(OutboundDialConfig {
                tcp_no_delay: host,
                ..OutboundDialConfig::default()
            });
            let platform =
                owner_state::platform_with_native_server_dial(&base, Some(server), None, None);
            let (_sender, wake) = tokio::sync::watch::channel(false);
            let (stream, _reservation, _lease) = runtime
                .block_on(connect_dns_tcp_with_network_selection(
                    &platform,
                    PlatformNetworkPurpose::DnsTcp,
                    DnsTcpConnectArgs {
                        endpoint: target,
                        bind_ip: None,
                        deadline: Instant::now() + Duration::from_secs(30),
                        network_cancellation: &CancellationToken::new(),
                        cancellation: wake,
                        scope: None,
                    },
                ))
                .expect("connect DNS peer");
            let MaybeAntiDpiTcpStream::Plain(socket) = stream else {
                panic!("expected a connected DNS socket without TFO or fragmentation");
            };
            let (_peer, remote) = runtime.block_on(async {
                tokio::time::timeout(Duration::from_secs(30), listener.accept())
                    .await
                    .expect("DNS accept deadline")
                    .expect("accept DNS client")
            });
            assert_eq!(remote, socket.local_addr().expect("DNS dial address"));
            assert_eq!(
                socket.nodelay().expect("read DNS dial socket TCP_NODELAY"),
                local.or(host).unwrap_or(true),
                "resolver {local:?}, host {host:?}"
            );
            assert_eq!(
                platform.outbound_dial().and_then(|dial| dial.tcp_no_delay),
                local.or(host)
            );
            assert_eq!(
                base.outbound_dial().and_then(|dial| dial.tcp_no_delay),
                host
            );
        }
    }
}

#[test]
fn dns_tcp_nodelay_distinguishes_udp_fallback_from_quic_and_h3() {
    for value in [true, false] {
        let mut config = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": dummy_inbound_json(),
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "dns": {
                "resolvers": [{
                    "tag": "remote", "type": "udp",
                    "server": {"address": "127.0.0.1", "port": 5353},
                    "dial": {"tcpNoDelay": value}
                }],
                "final": "remote"
            },
            "route": {"final": "direct"}
        });
        for kind in ["quic", "h3", "tcp", "udp"] {
            let mut case = config.clone();
            let resolver = &mut case["dns"]["resolvers"][0];
            resolver["type"] = json!(kind);
            if matches!(kind, "quic" | "h3") {
                resolver["tls"] = json!({"serverName": "resolver.test"});
            }
            let plan = parse_native_config_json(&case.to_string()).expect("parse DNS transport");
            let warnings: Vec<_> = plan
                .warnings()
                .iter()
                .map(ToString::to_string)
                .filter(|warning| warning.contains("TCP-specific dial options"))
                .collect();
            if kind == "tcp" {
                assert!(warnings.is_empty(), "TCP resolver: {warnings:?}");
                continue;
            }
            assert_eq!(warnings.len(), 1, "{kind}: {warnings:?}");
            let expected = if kind == "udp" {
                "TCP-specific dial options do not affect UDP datagrams but may apply to TCP fallback after a truncated DNS response"
            } else {
                "TCP-specific dial options on pure UDP DNS resolver are ignored"
            };
            assert!(warnings[0].ends_with(expected), "{kind}: {warnings:?}");
        }
        let resolver = &mut config["dns"]["resolvers"][0];
        resolver["type"] = json!("tcp");
        resolver["dial"]["detour"] = json!("direct");
        let err = parse_native_config_json(&config.to_string())
            .expect_err("reject physical options on detour");
        assert!(
            err.to_string()
                .contains("DNS dial.detour cannot be combined"),
            "{err}"
        );
    }
}

#[test]
fn dns_tcp_nodelay_finalization_failure_is_a_network_error() {
    let error = PlatformNetworkError::Finalize {
        kind: weneed_platform_net::PlatformIoErrorKind::PermissionDenied,
    };
    assert_eq!(map_platform_failure(error), LookupFailure::Network);
}
