// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::cert_manager::fixtures::{
    TestDirectory, legacy_files, pending_registry, renewal_identity,
};
use std::net::Ipv4Addr;

#[path = "replacement_handoff_tests.rs"]
mod replacement_handoff;

fn prepare(
    directory: &TestDirectory,
    live: &Arc<LiveReloadRegistry>,
    ca: SocketAddr,
) -> PreparedCertificateManager {
    let config = serde_json::json!({
        "general":{"schema":{"major":1,"minor":0}},
        "certificates":[{"tag":"automatic","type":"acme","settings":{
            "domains":["shared.example.test"],"ca":format!("http://{ca}/dir"),"dataDir":directory.0,
            "challenge":{"type":"http01","settings":{"listen":{"address":"127.0.0.1","port":ca.port()}}}
        }}],
        "inbound":[{"tag":"local","protocol":"socks","listen":{"address":"127.0.0.1","port":1080},
            "settings":{"udpRelay":false},"security":{"type":"tls","settings":{"certificates":[{"provider":"automatic"}]}}}],
        "outbound":[{"tag":"direct","protocol":"direct"}],"route":{"final":"direct"}
    });
    let config = weneed_config_adapter::parse_native_config_json(&config.to_string())
        .expect("synthetic provider");
    let NativeCertificateProviderKind::Acme(plan) = &config.certificate_providers()[0].kind else {
        panic!("expected ACME provider");
    };
    let mut old = renewal_identity("shared.example.test");
    old.meta.domains_fingerprint = fingerprint_acme(plan);
    old.meta.ari_next_check_unix = Some(old.meta.expires_at_unix);
    legacy_files(&directory.0, &old, &old.meta);
    let mut prepared = PreparedCertificateManager::prepare_registry(&config, live)
        .expect("prepare without migrating");
    let first = prepared
        .acme_entries
        .first_mut()
        .expect("configured provider");
    assert!(first.slot.current().is_some());
    // Keep the fake CA bound but use an independent ephemeral listener for challenges.
    first.plan.challenge = AcmeChallengePlan::Http01 {
        listen: vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))].into_boxed_slice(),
        default_port_80: false,
    };
    prepared
}

#[tokio::test]
async fn staged_manager_needs_promotion_before_migrating_legacy_files() {
    for commit in [false, true] {
        let dir = TestDirectory::new("candidate-writes");
        let live = pending_registry();
        let listener =
            std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("loopback fixture");
        let prepared = prepare(&dir, &live, listener.local_addr().expect("CA address"));
        let state = dir
            .0
            .join(weneed_config_adapter::ISSUED_CERTIFICATE_DIRECTORY);
        assert!(!state.try_exists().expect("no prepared state"));
        let original = std::fs::read(dir.0.join("cert.pem")).expect("original chain");
        let manager = prepared
            .start_staged(None, CancellationToken::new())
            .expect("staged start");
        tokio::time::timeout(Duration::from_secs(20), live.issuance.waiting.cancelled())
            .await
            .expect("candidate entered activation wait");
        assert!(!state.try_exists().expect("no candidate migration"));
        if commit {
            live.activate_certificate_publication();
            let ready = async {
                let mut poll = tokio::time::interval(Duration::from_millis(20));
                loop {
                    if state
                        .join("current")
                        .try_exists()
                        .expect("publication status")
                    {
                        break;
                    }
                    poll.tick().await;
                }
            };
            tokio::time::timeout(Duration::from_secs(30), ready)
                .await
                .expect("activated migration");
        }
        assert!(manager.finish(), "staged worker must be joinable");
        assert_eq!(
            state
                .join("current")
                .try_exists()
                .expect("selected generation"),
            commit
        );
        assert_eq!(
            std::fs::read(dir.0.join("cert.pem")).expect("original retained"),
            original
        );
    }
}

#[test]
fn managed_cache_is_a_bootstrap_hint_only_after_runtime_verification() {
    let dir = TestDirectory::new("managed-self-detour");
    let config = serde_json::json!({
        "general":{"schema":{"major":1,"minor":0}},
        "certificates":[{"tag":"automatic","type":"acme","settings":{
            "domains":["shared.example.test"],"ca":"https://127.0.0.1:18443/dir","dataDir":dir.0,
            "detour":"self","challenge":{"type":"http01","settings":{"listen":{"address":"127.0.0.1","port":18083}}}
        }}],
        "inbound":[{"tag":"s","protocol":"socks","listen":{"address":"127.0.0.1","port":18447},
          "settings":{"udpRelay":false},"security":{"type":"tls","settings":{"certificates":[{"provider":"automatic"}]}}}],
        "outbound":[{"tag":"self","protocol":"socks","server":{"address":"127.0.0.1","port":18447},
          "settings":{"udpRelay":false},"security":{"type":"tls","settings":{"serverName":"shared.example.test"}}}],
        "route":{"final":"self"}
    });
    let parse = || weneed_config_adapter::parse_native_config_json(&config.to_string());
    assert!(parse().is_err(), "definite absence must not bootstrap");
    let marker = dir
        .0
        .join(weneed_config_adapter::ISSUED_CERTIFICATE_DIRECTORY);
    std::fs::create_dir(&marker).expect("synthetic index directory");
    let path = marker.join("current");
    std::fs::write(&path, b"not a trusted receipt").expect("unusable hint");
    let live = pending_registry();
    let candidate = parse().expect("preflight defers full verification");
    assert!(PreparedCertificateManager::prepare_registry(&candidate, &live).is_err());
    assert_eq!(
        std::fs::read(&path).expect("preserve marker"),
        b"not a trusted receipt"
    );
    std::fs::remove_file(&path).expect("remove test marker");
    let NativeCertificateProviderKind::Acme(plan) = &candidate.certificate_providers()[0].kind
    else {
        panic!("expected ACME");
    };
    assert!(plan.detour_solely_self_dependent);
    let mut issued = renewal_identity("shared.example.test");
    issued.meta.domains_fingerprint = fingerprint_acme(plan);
    persist_issued_cert(&dir.0, &issued.cert, &issued.key, &issued.meta)
        .expect("managed publication");
    let runtime = PreparedCertificateManager::prepare_registry(
        &parse().expect("managed preflight"),
        &pending_registry(),
    )
    .expect("verified bootstrap");
    assert!(runtime.acme_entries[0].slot.current().is_some());
}
