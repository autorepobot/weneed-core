// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{load_warm_cert, save_renewal_state};
use crate::cert_manager::acme::unreplaced_ari_cert_id;
use crate::cert_manager::fixtures::{TestDirectory, legacy_files, renewal_identity};

#[test]
fn delayed_renewal_update_cannot_replace_the_new_generation_metadata() {
    let dir = TestDirectory::new("late-renewal");
    let mut old = renewal_identity("shared.example.test");
    let mut current = renewal_identity("shared.example.test");
    current.meta.ari_selected_renew_unix = Some(1001);
    legacy_files(&dir.0, &current, &current.meta);
    old.meta
        .ari_last_replaced_cert_id
        .clone_from(&old.meta.ari_cert_id);
    save_renewal_state(&dir.0, &old.meta, None);
    let (key, metadata) =
        load_warm_cert(&dir.0, "fixture", None).expect("newer certificate preserved");
    assert_eq!(key.cert, current.certified.cert);
    assert_eq!(
        metadata.ari_selected_renew_unix,
        Some(1001),
        "late update erased the current schedule"
    );
    assert_eq!(metadata.ari_cert_id, current.meta.ari_cert_id);
}

#[test]
fn a_late_poll_never_forgets_an_already_replaced_result() {
    let dir = TestDirectory::new("renewal-monotonicity");
    let old = renewal_identity("shared.example.test");
    legacy_files(&dir.0, &old, &old.meta);
    let mut marked = old.meta.clone();
    marked
        .ari_last_replaced_cert_id
        .clone_from(&marked.ari_cert_id);
    save_renewal_state(&dir.0, &marked, None);
    save_renewal_state(&dir.0, &old.meta, None);
    let (_, meta) = load_warm_cert(&dir.0, "fixture", None).expect("warm after conflict");
    assert!(
        unreplaced_ari_cert_id(&meta).is_none(),
        "observed replacement lost on restart"
    );
}
