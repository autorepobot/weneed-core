// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A request retained by the first generation still relies on the pool
//! adopted by the second, even after a third generation replaces that pool.

use super::*;
use crate::{CoreReloadBlock, CoreReloadError, CoreReloadPermissions};

fn with_dns_socket(mut doc: Value, port: u16) -> Value {
    doc["dns"] = json!({
        "resolvers":[{"tag":"fixed","type":"hosts","settings":{"entries":{"host.test":"127.0.0.1"}}}],
        "final":"fixed"
    });
    doc["inbound"].as_array_mut().expect("listener table").push(json!({
        "tag":"dns","protocol":"dns","listen":{"address":"127.0.0.1","port":port,"networks":["udp"]}
    }));
    doc
}

fn exercise(allow_last: bool, use_middle: bool) {
    let tls = generate_tls_material("adoption.example");
    let mut parallel = TaggedTcpEchoServer::start(*b"PARA");
    let mut original = TaggedTcpEchoServer::start(*b"KEEP");
    let mut replacement = TaggedTcpEchoServer::start(*b"NEXT");
    let config = GenerationSpec {
        vless_uuid: VLESS_UUID_ALPHA,
        nowhere_key: NOWHERE_KEY_ALPHA,
        vless_tcp_target_port: parallel.addr.port(),
        nowhere_tcp_target_port: original.addr.port(),
        #[cfg(feature = "udp-relay")]
        vless_udp_target_port: parallel.addr.port(),
        #[cfg(feature = "udp-relay")]
        nowhere_udp_target_port: original.addr.port(),
    };
    let (mut host, ports, mut vless, mut nowhere) = start_cohosted_reload_host(&tls, config);
    let mut earliest =
        open_verified_tagged_stream(ports.socks_nowhere, original.addr, *b"KEEP", b"first");
    wait_until("original standby replenished", IO_BOUND, || {
        nowhere.open_count() == 2
    });
    let before = nowhere.total_accepted();
    let socket = crate::test_ports::reserve_v4_udp();
    let dns = socket.local_addr().expect("DNS address").port();
    let mut adopted = with_dns_socket(build_single_core_coexistence_doc(ports, &tls, config), dns);
    adopted["general"]["lifecycle"]["reloadDrainSecs"] = json!(0);
    drop(socket);
    let after = host
        .reload_with(CoreReloadOptions::default(), || {
            prepare_coexistence_plan(&adopted)
        })
        .expect("reuse physical connections");
    assert_eq!(after.config_gen, 2);
    assert_eq!(before, nowhere.total_accepted());
    let middle = host.active_control().expect("middle owner");
    assert!(
        middle
            .reverse_handoff_handle()
            .expect("reverse owner")
            .pools
            .has_inherited_work()
    );
    let second = use_middle.then(|| {
        open_verified_tagged_stream(ports.socks_nowhere, original.addr, *b"KEEP", b"second")
    });
    let changed = GenerationSpec {
        nowhere_key: NOWHERE_KEY_BETA,
        nowhere_tcp_target_port: replacement.addr.port(),
        ..config
    };
    let proposal = build_single_core_coexistence_doc(ports, &tls, changed);
    let conflict = with_dns_socket(proposal.clone(), dns);
    let forced = CoreReloadPermissions {
        allow_interruption: true,
        allow_without_recovery: true,
    };
    let denied = host.reload_controlled(CoreReloadOptions::default(), forced, || {
        prepare_coexistence_plan(&conflict)
    });
    assert!(
        matches!(
            denied,
            Err(CoreReloadError::Blocked(
                CoreReloadBlock::InheritedReverseWork
            ))
        ),
        "{denied:?}"
    );
    assert_eq!(host.current_config_gen(), 2);
    exchange_tagged_frame(&mut earliest, *b"KEEP", b"after refused full cutover");
    // An immediate-stop grant would usually need no extra slot. The
    // inherited user prevents immediate stop even when the middle is idle.
    let mut limited = proposal.clone();
    limited["general"]["limits"] = json!({"maxDrainingGenerations":1});
    let blocked = host.reload_controlled(CoreReloadOptions::default(), forced, || {
        prepare_coexistence_plan(&limited)
    });
    assert!(
        matches!(
            blocked,
            Err(CoreReloadError::Blocked(CoreReloadBlock::DrainingLimit {
                limit: 1,
                draining: 1
            }))
        ),
        "{blocked:?}"
    );
    assert_eq!(host.current_config_gen(), 2);
    exchange_tagged_frame(&mut earliest, *b"KEEP", b"capacity refusal");
    let published = host
        .reload_controlled(CoreReloadOptions::default(), allow_last, || {
            prepare_coexistence_plan(&proposal)
        })
        .expect("replace pool without the DNS conflict");
    assert_eq!(published.config_gen, 3);
    let mut current =
        open_verified_tagged_stream(ports.socks_nowhere, original.addr, *b"NEXT", b"new pool");
    if let Some(held) = second {
        finish_tagged_stream_cleanly(held, *b"KEEP");
    }
    assert!(
        !middle.try_finish_reverse_reload(true),
        "a later grant cannot release an inherited flow"
    );
    let denied = host.reload_controlled(CoreReloadOptions::default(), forced, || {
        prepare_coexistence_plan(&conflict)
    });
    assert!(
        matches!(
            denied,
            Err(CoreReloadError::Blocked(
                CoreReloadBlock::ProtectedGeneration
            ))
        ),
        "{denied:?}"
    );
    assert!(!middle.status().shutdown_requested());
    exchange_tagged_frame(&mut earliest, *b"KEEP", b"old pool survives");
    finish_tagged_stream_cleanly(earliest, *b"KEEP");
    wait_until("both predecessors naturally retired", IO_BOUND, || {
        host.snapshot().draining_generations == 0
    });
    assert!(middle.status().terminal_report_available());
    wait_until("only the new stream and standby remain", IO_BOUND, || {
        nowhere.open_count() == 2
    });
    exchange_tagged_frame(
        &mut current,
        *b"NEXT",
        b"current survives predecessor retirement",
    );
    let released = host
        .reload_with(CoreReloadOptions::default(), || {
            prepare_coexistence_plan(&conflict)
        })
        .expect("reuse DNS after release");
    assert_eq!(released.config_gen, 4);
    finish_tagged_stream_cleanly(current, *b"NEXT");
    shutdown_cohosted_reload_host(host, &mut vless, &mut nowhere);
    original.shutdown();
    replacement.shutdown();
    parallel.shutdown();
}

#[test]
fn replacing_an_adopted_pool_keeps_the_first_user() {
    exercise(false, false);
}

#[test]
fn a_zero_grace_grant_cannot_release_a_pool_with_earlier_users() {
    exercise(true, true);
}
