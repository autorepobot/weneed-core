// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{load_warm_cert, persist_issued_cert};
use crate::cert_manager::fixtures::{TestDirectory, legacy_files, renewal_identity};

#[test]
fn matching_keys_and_dates_do_not_authorize_another_leafs_schedule() {
    let dir = TestDirectory::new("overlapping-renewals");
    let mut a = renewal_identity("shared.example.test");
    let b = renewal_identity("shared.example.test");
    a.meta.ari_selected_renew_unix = Some(111);
    assert_eq!(a.meta.issued_at_unix, b.meta.issued_at_unix);
    assert_eq!(a.meta.expires_at_unix, b.meta.expires_at_unix);
    assert_ne!(a.meta.ari_cert_id, b.meta.ari_cert_id);
    legacy_files(&dir.0, &b, &a.meta);
    assert!(
        load_warm_cert(&dir.0, "fixture", None).is_none(),
        "mixed cache associated the previous renewal schedule with another leaf"
    );
}

#[test]
fn a_matching_legacy_bundle_is_readable_without_changing_disk() {
    let dir = TestDirectory::new("intact-legacy");
    let a = renewal_identity("shared.example.test");
    legacy_files(&dir.0, &a, &a.meta);
    let (key, meta) = load_warm_cert(&dir.0, "fixture", None).expect("valid warm cache");
    assert_eq!(key.cert, a.certified.cert);
    assert_eq!(meta, a.meta);
    assert_eq!(
        std::fs::read_dir(&dir.0)
            .expect("read legacy directory")
            .count(),
        3
    );
}

#[test]
fn a_legacy_pair_without_proof_is_kept_out_of_the_active_slot() {
    let dir = TestDirectory::new("unproven-legacy");
    let a = renewal_identity("shared.example.test");
    let mut meta = a.meta.clone();
    meta.ari_cert_id = None;
    legacy_files(&dir.0, &a, &meta);
    assert!(
        load_warm_cert(&dir.0, "fixture", None).is_none(),
        "key matching and a configuration hash alone do not bind the leaf to its metadata"
    );
    assert!(dir.0.join("cert.key").is_file());
}

#[test]
fn failed_publication_does_not_expose_a_new_key_with_the_old_chain() {
    let dir = TestDirectory::new("partial-chain");
    let a = renewal_identity("shared.example.test");
    let b = renewal_identity("shared.example.test");
    legacy_files(&dir.0, &a, &a.meta);
    let chain = dir.0.join("cert.pem");
    let original = dir.0.join("retained.pem");
    std::fs::rename(&chain, &original).expect("retain legacy file");
    std::fs::create_dir(&chain).expect("block destination");
    let outcome = persist_issued_cert(&dir.0, &b.cert, &b.key, &b.meta);
    assert!(
        outcome.is_err(),
        "inconsistent storage must be preserved for recovery"
    );
    std::fs::remove_dir(&chain).expect("remove fixture blocker");
    std::fs::rename(&original, &chain).expect("restore original chain");
    let (active, _) =
        load_warm_cert(&dir.0, "fixture", None).expect("previous generation still complete");
    assert_eq!(active.cert, a.certified.cert);
}

#[test]
fn publisher_checks_key_match_before_changing_current_generation() {
    let dir = TestDirectory::new("mismatched-response");
    let a = renewal_identity("shared.example.test");
    let b = renewal_identity("shared.example.test");
    persist_issued_cert(&dir.0, &a.cert, &a.key, &a.meta).expect("initial generation");
    let result = persist_issued_cert(&dir.0, &b.cert, &a.key, &b.meta);
    assert!(result.is_err(), "publication accepted a non-matching key");
    let (active, _) = load_warm_cert(&dir.0, "fixture", None).expect("previous generation");
    assert_eq!(active.cert, a.certified.cert);
}

#[test]
fn legacy_import_checks_the_whole_chain_before_adoption() {
    let dir = TestDirectory::new("incomplete-legacy-chain");
    let mut interrupted = renewal_identity("shared.example.test");
    // A valid PEM envelope alone does not mean the last certificate is complete.
    interrupted
        .cert
        .push_str(&crate::cert_crypto::pem_encode("CERTIFICATE", &[0x30, 0]));
    legacy_files(&dir.0, &interrupted, &interrupted.meta);
    assert!(
        load_warm_cert(&dir.0, "fixture", None).is_none(),
        "a valid leaf hid an unreadable intermediate certificate"
    );
}

#[test]
fn publication_checks_the_whole_chain_before_switching() {
    let dir = TestDirectory::new("incomplete-replacement-chain");
    let old = renewal_identity("shared.example.test");
    persist_issued_cert(&dir.0, &old.cert, &old.key, &old.meta).expect("original generation");
    let mut next = renewal_identity("shared.example.test");
    next.cert
        .push_str(&crate::cert_crypto::pem_encode("CERTIFICATE", &[0x30, 0]));
    assert!(
        persist_issued_cert(&dir.0, &next.cert, &next.key, &next.meta).is_err(),
        "an incomplete certificate was published"
    );
    let (loaded, meta) = load_warm_cert(&dir.0, "fixture", None).expect("original retained");
    assert_eq!(loaded.cert, old.certified.cert);
    assert_eq!(meta, old.meta);
}

#[test]
fn complete_chain_round_trips_and_rejects_trailing_der_bytes() {
    let dir = TestDirectory::new("issuer-chain");
    let mut params = rcgen::CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let issuer = rcgen::CertifiedIssuer::self_signed(
        params,
        rcgen::KeyPair::generate().expect("issuer key"),
    )
    .expect("synthetic issuer");
    let response = crate::cert_manager::fixtures::issued_by("shared.example.test", &issuer);
    let issuer_pem = crate::cert_crypto::pem_encode("CERTIFICATE", issuer.der());
    let full = format!("{}{issuer_pem}", response.cert);
    persist_issued_cert(&dir.0, &full, &response.key, &response.meta).expect("valid chain");
    let (loaded, meta) = load_warm_cert(&dir.0, "fixture", None).expect("complete chain");
    assert_eq!(loaded.cert.len(), 2);
    assert_eq!(&loaded.cert[0], &response.certified.cert[0]);
    assert_eq!(loaded.cert[1].as_ref(), issuer.der().as_ref());
    assert_eq!(meta, response.meta);

    for position in 0..2 {
        let mut broken = loaded.cert.clone();
        let mut extended = broken[position].to_vec();
        extended.push(0);
        broken[position] = extended.into();
        let chain = broken
            .iter()
            .map(|cert| crate::cert_crypto::pem_encode("CERTIFICATE", cert.as_ref()))
            .collect::<String>();
        assert!(persist_issued_cert(&dir.0, &chain, &response.key, &response.meta).is_err());
        let (original, _) = load_warm_cert(&dir.0, "fixture", None).expect("original chain");
        assert_eq!(original.cert, loaded.cert);
    }
}
