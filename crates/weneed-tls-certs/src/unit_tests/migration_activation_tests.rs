// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Use real certificate managers and a local challenge listener, without issuing.
use super::*;
use crate::cert_manager::{
    AcmeChallengePlan, NativeCertificateProviderKind, PreparedCertificateManager,
    store::fingerprint_acme,
};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

#[path = "migration_notice_tests.rs"]
mod notice;

fn prepare(
    dir: &TestDirectory,
    live: &Arc<LiveReloadRegistry>,
    local: SocketAddr,
    original: bool,
) -> PreparedCertificateManager {
    prepare_with_policy(dir, live, local, original, false)
}

fn prepare_with_policy(
    dir: &TestDirectory,
    live: &Arc<LiveReloadRegistry>,
    local: SocketAddr,
    original: bool,
    runtime_off: bool,
) -> PreparedCertificateManager {
    let mut fixture = serde_json::json!({
        "general":{"schema":{"major":1,"minor":0}},
        "certificates":[{"tag":"automatic","type":"acme","settings":{
            "domains":["shared.example.test"],"ca":format!("http://{local}/dir"),"dataDir":dir.0,
            "challenge":{"type":"http01","settings":{"listen":{"address":"127.0.0.1","port":local.port()}}}
        }}],
        "inbound":[{"tag":"proxy","protocol":"socks","listen":{"address":"127.0.0.1","port":1080},
            "settings":{"versions":["5"],"udpRelay":false},"security":{"type":"tls","settings":{"certificates":[{"provider":"automatic"}]}}}],
        "outbound":[{"tag":"direct","protocol":"direct"}],"route":{"final":"direct"}
    });
    if runtime_off {
        fixture["general"]["log"] = serde_json::json!({"runtime":{"level":"off"}});
    }
    let config = weneed_config_adapter::parse_native_config_json(&fixture.to_string())
        .expect("local synthetic plan");
    let NativeCertificateProviderKind::Acme(plan) = &config.certificate_providers()[0].kind else {
        panic!("ACME plan")
    };
    if original {
        let mut sample = renewal_identity("shared.example.test");
        sample.meta.domains_fingerprint = fingerprint_acme(plan);
        sample.meta.ari_next_check_unix = Some(sample.meta.expires_at_unix);
        legacy_files(&dir.0, &sample, &sample.meta);
    }
    let mut manager = PreparedCertificateManager::prepare_registry(&config, live)
        .expect("stage automatic manager");
    let entry = manager.acme_entries.first_mut().expect("active issuer");
    assert!(entry.slot.current().is_some());
    entry.plan.challenge = AcmeChallengePlan::Http01 {
        listen: vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))].into_boxed_slice(),
        default_port_80: false,
    };
    manager
}

async fn await_state(root: &Path, expected: &str) -> serde_json::Value {
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut poll = tokio::time::interval(Duration::from_millis(20));
        loop {
            poll.tick().await;
            let _reader = match Guard::inspect(root) {
                Ok(Some(reader)) => reader,
                Ok(None) | Err(Fault::Busy) => continue,
                Err(error) => panic!("cannot inspect migration: {error}"),
            };
            let value = files::read_record::<serde_json::Value>(&root.join("current"))
                .expect("read selected state");
            if let Some(value) = value
                && value["legacy_migration"]["window"]["state"] == expected
            {
                return value;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no confirmed migration state {expected}"))
}

async fn staged(live: &LiveReloadRegistry) {
    tokio::time::timeout(Duration::from_secs(45), live.issuance.waiting.cancelled())
        .await
        .expect("issuer reached the activation boundary");
}

#[tokio::test]
async fn a_discarded_candidate_never_collects_and_its_authorized_successor_keeps_the_same_deadline()
{
    let dir = TestDirectory::new("reload-ownership");
    let ca = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("local directory");
    ca.set_nonblocking(true).expect("inspect local directory");
    let local = ca.local_addr().expect("bound directory");
    let current = pending_registry();
    set_time(&current, START);
    let root = dir
        .0
        .join(weneed_config_adapter::ISSUED_CERTIFICATE_DIRECTORY);
    let first = prepare(&dir, &current, local, true)
        .start_staged(None, CancellationToken::new())
        .expect("start first instance");
    staged(&current).await;
    assert!(!root.try_exists().expect("no candidate writes"));
    current.activate_certificate_publication();
    let phase = if cfg!(windows) {
        "scheduled"
    } else {
        "preserved"
    };
    let beginning = await_state(&root, phase).await;
    let before = contents(&dir.0);
    let discarded = pending_registry();
    set_time(&discarded, START + RETENTION + 3600);
    let reject = prepare(&dir, &discarded, local, false)
        .start_staged(None, CancellationToken::new())
        .expect("start discarded manager");
    staged(&discarded).await;
    assert!(reject.finish(), "discarded manager joined");
    assert!(contents(&dir.0) == before, "candidate changed files");

    let next = pending_registry();
    set_time(&next, START + RETENTION + 3600);
    let promoted = prepare(&dir, &next, local, false)
        .start_staged(None, CancellationToken::new())
        .expect("start successor");
    staged(&next).await;
    current.handoff_certificate_publication(&next);
    assert!(first.finish(), "previous manager joined");
    assert!(
        contents(&dir.0) == before,
        "authority handoff prematurely cleaned files"
    );
    next.activate_certificate_publication();
    let terminal = if cfg!(windows) {
        "removed"
    } else {
        "preserved"
    };
    let after = await_state(&root, terminal).await;
    assert!(promoted.finish(), "promoted manager joined");
    assert_eq!(beginning["active"]["id"], after["active"]["id"]);
    assert_eq!(
        beginning["legacy_migration"]["window"]["deadline_ms"],
        after["legacy_migration"]["window"]["deadline_ms"]
    );
    check_files(&dir, [!cfg!(windows); 3]);
    assert!(matches!(ca.accept(),Err(error) if error.kind()==std::io::ErrorKind::WouldBlock));
    println!(
        "migration_reload discarded_writes=false handed_off=true clock_reused=true order_count=0"
    );
}
