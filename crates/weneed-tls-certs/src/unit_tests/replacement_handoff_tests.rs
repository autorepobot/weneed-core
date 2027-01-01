// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Host-to-host receipt routing uses the real provider parser and isolated directories.
use super::*;
use crate::live_reload::{Replaced, ReplacementScope};
use std::path::Path;

fn configured(path: &Path, name: &str, live: &Arc<LiveReloadRegistry>) -> (ReplacementScope, bool) {
    let value = serde_json::json!({
        "general":{"schema":{"major":1,"minor":0}},
        "certificates":[{"tag":"automatic","type":"acme","settings":{
            "domains":[name],"ca":"http://127.0.0.1:18200/dir","dataDir":path,
            "challenge":{"type":"http01","settings":{"listen":{"address":"127.0.0.1","port":18201}}}
        }}],
        "inbound":[{"tag":"local","protocol":"socks","listen":{"address":"127.0.0.1","port":18202},
            "settings":{"udpRelay":false},"security":{"type":"tls","settings":{"certificates":[{"provider":"automatic"}]}}}],
        "outbound":[{"tag":"direct","protocol":"direct"}],"route":{"final":"direct"}
    });
    let plan =
        weneed_config_adapter::parse_native_config_json(&value.to_string()).expect("local plan");
    let manager =
        PreparedCertificateManager::prepare_registry(&plan, live).expect("prepare lifecycle");
    let provider = &manager.acme_entries[0].plan;
    let stable = provider.data_dir == path.canonicalize().expect("prepared directory");
    (
        ReplacementScope::new(&provider.data_dir, &fingerprint_acme(provider)),
        stable,
    )
}

fn fact() -> Replaced {
    Replaced {
        id: "synthetic-receipt".to_owned(),
        expires: 4_102_444_800,
    }
}

#[test]
fn same_configuration_survives_the_first_creation_of_two_directory_levels() {
    let directory = TestDirectory::new("first-provider");
    let root = directory.0.join("service").join("issuer");
    assert!(root.is_absolute());
    assert!(
        !root
            .parent()
            .expect("parent")
            .try_exists()
            .expect("not created")
    );
    let old = pending_registry();
    let (first, ready) = configured(&root, "same.example.test", &old);
    old.activate_certificate_publication();
    let successor = pending_registry();
    let (next, stable) = configured(&root, "same.example.test", &successor);
    assert!(old.issuance.observe(&first, &fact()));
    old.handoff_certificate_publication(&successor);
    assert!(!old.issuance.observe(&first, &fact()));
    assert!(successor.issuance.permission().is_none());
    assert!(successor.issuance.pending(&next).is_none());
    successor.activate_certificate_publication();
    let handed = successor.issuance.pending(&next);
    println!(
        "directory_ready={ready} reloaded={stable} same_scope={} handed_off={}",
        first == next,
        handed.is_some()
    );
    assert!(handed.is_some_and(|r| r.id == fact().id && r.expires == fact().expires));
    assert!(ready && stable && first == next);
    assert!(
        !root
            .join(weneed_config_adapter::ISSUED_CERTIFICATE_DIRECTORY)
            .try_exists()
            .expect("no writes during handoff")
    );
}

#[test]
fn an_unrelated_provider_or_directory_never_receives_an_unresolved_conflict() {
    let directory = TestDirectory::new("provider-isolation");
    let original = directory.0.join("issuer");
    let other = directory.0.join("another");
    for (path, domain) in [
        (&original, "different.example.test"),
        (&other, "same.example.test"),
    ] {
        let old = pending_registry();
        let (scope, _) = configured(&original, "same.example.test", &old);
        old.activate_certificate_publication();
        assert!(old.issuance.observe(&scope, &fact()));
        let next = pending_registry();
        let (unrelated, _) = configured(path, domain, &next);
        assert!(scope != unrelated);
        old.handoff_certificate_publication(&next);
        next.activate_certificate_publication();
        assert!(next.issuance.pending(&scope).is_none());
        assert!(next.issuance.pending(&unrelated).is_none());
    }
}

#[test]
fn discarding_a_candidate_does_not_drain_the_active_owners_pending_facts() {
    let directory = TestDirectory::new("cancelled-reload");
    let old = pending_registry();
    let (scope, _) = configured(&directory.0, "same.example.test", &old);
    old.activate_certificate_publication();
    let discarded = pending_registry();
    configured(&directory.0, "same.example.test", &discarded);
    discarded.retire_certificate_publication();
    assert!(old.issuance.observe(&scope, &fact()));
    assert!(!discarded.issuance.observe(&scope, &fact()));
    let replacement = pending_registry();
    let (target, _) = configured(&directory.0, "same.example.test", &replacement);
    old.retire_certificate_publication();
    old.handoff_certificate_publication(&replacement);
    replacement.activate_certificate_publication();
    assert!(
        replacement
            .issuance
            .pending(&target)
            .is_some_and(|r| r.id == fact().id)
    );
    assert!(old.issuance.permission().is_none());
    let competing = pending_registry();
    configured(&directory.0, "same.example.test", &competing);
    competing.activate_certificate_publication();
    assert!(competing.issuance.pending(&target).is_none());
}

#[test]
fn a_second_authorized_reload_relay_preserves_the_original_fact_only_once() {
    let directory = TestDirectory::new("successive-owners");
    let old = pending_registry();
    let middle = pending_registry();
    let next = pending_registry();
    let name = "same.example.test";
    let (first, _) = configured(&directory.0, name, &old);
    let (second, _) = configured(&directory.0, name, &middle);
    let (last, _) = configured(&directory.0, name, &next);
    old.activate_certificate_publication();
    assert!(old.issuance.observe(&first, &fact()));
    old.handoff_certificate_publication(&middle);
    middle.activate_certificate_publication();
    assert!(middle.issuance.pending(&second).is_some());
    middle.handoff_certificate_publication(&next);
    next.activate_certificate_publication();
    assert!(
        next.issuance
            .pending(&last)
            .is_some_and(|r| r.id == fact().id)
    );
    assert!(!old.issuance.observe(&first, &fact()));
    assert!(!middle.issuance.observe(&second, &fact()));
    let late = pending_registry();
    let (stale, _) = configured(&directory.0, name, &late);
    old.handoff_certificate_publication(&late);
    late.activate_certificate_publication();
    assert!(late.issuance.pending(&stale).is_none());
    next.issuance.persisted(&last, &fact().id);
    assert!(next.issuance.pending(&last).is_none());
}
