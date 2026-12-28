// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::super::fixtures::{TestDirectory, identity, registry};
use super::*;
use std::fs;

#[test]
fn dynamic_ocsp_no_change_preserves_session_generation() {
    let live = registry();
    let cert = identity("dynamic.example.test");
    let slot = DynamicCertSlot::new("dynamic".into(), true);
    slot.set_certified_key(cert.certified, cert.meta, &live);
    let before = live.snapshot().server_cert_gen;
    assert!(slot.set_ocsp_if_current(&slot.current().expect("active identity"), None, &live));
    assert_eq!(
        live.snapshot().server_cert_gen,
        before,
        "clearing an absent staple is a no-op"
    );
}

#[test]
fn completion_from_a_previous_dynamic_identity_cannot_change_the_current_key() {
    let live = registry();
    let first = identity("old.example.test");
    let next = identity("new.example.test");
    let slot = DynamicCertSlot::new("dynamic".into(), true);
    slot.set_certified_key(first.certified, first.meta, &live);
    let observed = slot.current().expect("observed identity");
    assert!(slot.current().is_some_and(|key| key.cert == observed.cert));
    // Model the worker after its generation check, before publishing a result.
    slot.set_certified_key(next.certified, next.meta, &live);
    let before = live.snapshot().server_cert_gen;
    assert!(!slot.set_ocsp_if_current(&observed, Some(vec![1, 2, 3]), &live));
    assert!(slot.current().expect("replacement key").ocsp.is_none());
    assert_eq!(live.snapshot().server_cert_gen, before);
}

fn static_resolver(
    dir: &TestDirectory,
    live: &LiveReloadRegistry,
) -> Arc<crate::live_reload::LiveServerCertResolver> {
    let config = serde_json::json!({
        "general":{"schema":{"major":1,"minor":0}},
        "certificates":[{"tag":"static","type":"static","settings":{
            "certFile":dir.0.join("cert.pem"),"keyFile":dir.0.join("cert.key"),
            "autoReload":true,"ocspStapling":true
        }}],
        "inbound":[{"tag":"in","protocol":"socks","listen":{"address":"127.0.0.1","port":1080},
            "settings":{"udpRelay":false},
            "security":{"type":"tls","settings":{"certificates":[{"provider":"static"}]}}}],
        "outbound":[{"tag":"direct","protocol":"direct"}],
        "route":{"final":"direct"}
    });
    let plan = weneed_config_adapter::parse_native_config_json(&config.to_string())
        .expect("static provider");
    let weneed_config_adapter::NativeCertificateProviderKind::Static { material, .. } =
        &plan.certificate_providers()[0].kind
    else {
        panic!("expected static provider");
    };
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    live.server_cert_resolver(material, &provider)
        .expect("load static fixture")
}

#[test]
fn stale_static_ocsp_update_does_not_evict_the_replacement_session() {
    use crate::live_reload::GenerationSessionStorage;
    use rustls::server::StoresServerSessions;
    let dir = TestDirectory::new("static-ocsp");
    let first = identity("earlier.example.test");
    let next = identity("later.example.test");
    persist_issued_cert(&dir.0, &first.cert, &first.key, &first.meta).expect("first bundle");
    let live = registry();
    let resolver = static_resolver(&dir, &live);
    let cache = GenerationSessionStorage::new(Some(live.server_cert_gen_handle()), None);
    let seen = resolver.current_certified_key();
    let generation = resolver.cert_reload_generation();
    assert!(cache.put(vec![1], vec![1]));
    assert!(seen.ocsp.is_none());
    persist_issued_cert(&dir.0, &next.cert, &next.key, &next.meta).expect("replacement bundle");
    live.poll_once();
    assert!(resolver.cert_reload_generation() > generation);
    assert_eq!(resolver.current_certified_key().cert, next.certified.cert);
    assert_eq!(cache.get(&[1]), None);
    assert!(cache.put(vec![2], vec![2]));
    let after = live.snapshot().server_cert_gen;
    assert!(!resolver.set_ocsp_if_current(&seen, Some(&live), Some(vec![4, 5, 6])));
    assert!(
        resolver.current_certified_key().ocsp.is_none(),
        "stale static staple was published"
    );
    assert_eq!(live.snapshot().server_cert_gen, after);
    assert_eq!(cache.get(&[2]), Some(vec![2]));
}

#[test]
fn identical_staples_do_not_advance_the_session_cache_epoch() {
    let dir = TestDirectory::new("ocsp-idempotence");
    let first = identity("same.example.test");
    persist_issued_cert(&dir.0, &first.cert, &first.key, &first.meta).expect("initial bundle");
    let live = registry();
    let resolver = static_resolver(&dir, &live);
    let before = live.snapshot().server_cert_gen;
    let cert_gen = resolver.cert_reload_generation();
    resolver.bump_ocsp(Some(&live), Some(vec![1]));
    assert_eq!(live.snapshot().server_cert_gen, before + 1);
    assert!(resolver.set_ocsp_if_current(
        &resolver.current_certified_key(),
        Some(&live),
        Some(vec![1])
    ));
    assert_eq!(
        live.snapshot().server_cert_gen,
        before + 1,
        "idempotent update evicted sessions"
    );
    assert_eq!(resolver.cert_reload_generation(), cert_gen);
}

#[test]
fn restoring_the_original_files_after_a_failed_reload_retains_sessions() {
    use crate::live_reload::GenerationSessionStorage;
    use rustls::server::StoresServerSessions;
    let dir = TestDirectory::new("failed-reload");
    let prior = identity("resident.example.test");
    persist_issued_cert(&dir.0, &prior.cert, &prior.key, &prior.meta).expect("initial files");
    let live = registry();
    let resolver = static_resolver(&dir, &live);
    let cache = GenerationSessionStorage::new(Some(live.server_cert_gen_handle()), None);
    let before = live.snapshot();
    let observed = resolver.current_certified_key();
    assert!(cache.put(vec![1], vec![3]));
    fs::write(dir.0.join("cert.key"), b"temporarily unavailable").expect("broken fixture key");
    live.poll_once();
    live.poll_once();
    assert_eq!(live.snapshot().reload_failures, before.reload_failures + 1);
    assert!(Arc::ptr_eq(&resolver.current_certified_key(), &observed));
    fs::write(dir.0.join("cert.key"), prior.key.as_bytes()).expect("restore same key");
    live.poll_once();
    assert_eq!(live.snapshot().server_cert_gen, before.server_cert_gen);
    assert!(Arc::ptr_eq(&resolver.current_certified_key(), &observed));
    assert_eq!(cache.get(&[1]), Some(vec![3]));
}

#[test]
fn stale_clear_cannot_remove_the_new_identity_staple_even_with_identical_der() {
    let live = registry();
    let first = identity("same.example.test");
    let slot = DynamicCertSlot::new("same".into(), true);
    slot.set_certified_key(first.certified.clone(), first.meta.clone(), &live);
    assert!(slot.set_ocsp_if_current(&slot.current().expect("active key"), Some(vec![1]), &live));
    let observed = slot.current().expect("initial generation");
    slot.set_certified_key(first.certified, first.meta, &live);
    assert!(slot.set_ocsp_if_current(&slot.current().expect("active key"), Some(vec![2]), &live));
    let next = slot.current().expect("replacement");
    assert_eq!(observed.cert, next.cert);
    assert!(!Arc::ptr_eq(&observed, &next));
    let before = live.snapshot().server_cert_gen;
    assert!(!slot.set_ocsp_if_current(&observed, None, &live));
    assert_eq!(
        slot.current().expect("replacement").ocsp.as_deref(),
        Some([2_u8].as_slice())
    );
    assert_eq!(live.snapshot().server_cert_gen, before);
}

#[test]
fn dynamic_session_tickets_survive_only_no_op_updates() {
    use crate::live_reload::{GenerationSessionStorage, GenerationTicketer};
    use rustls::server::{ProducesTickets, StoresServerSessions};
    let live = registry();
    let first = identity("same.example.test");
    let slot = DynamicCertSlot::new("same".into(), true);
    slot.set_certified_key(first.certified, first.meta, &live);
    assert!(slot.set_ocsp_if_current(&slot.current().expect("active key"), Some(vec![1]), &live));
    let cache = GenerationSessionStorage::new(Some(live.server_cert_gen_handle()), None);
    let tickets = GenerationTicketer::new(Some(live.server_cert_gen_handle()), None)
        .expect("session ticket fixture");
    let ticket = tickets
        .encrypt(b"synthetic-session")
        .expect("cache a session");
    assert!(cache.put(vec![1], vec![42]));
    assert!(slot.set_ocsp_if_current(&slot.current().expect("active key"), Some(vec![1]), &live));
    assert_eq!(cache.get(&[1]), Some(vec![42]));
    assert_eq!(
        tickets.decrypt(&ticket).as_deref(),
        Some(b"synthetic-session".as_slice())
    );
    assert!(slot.set_ocsp_if_current(&slot.current().expect("active key"), Some(vec![2]), &live));
    assert_eq!(cache.get(&[1]), None);
    assert!(tickets.decrypt(&ticket).is_none());
}
