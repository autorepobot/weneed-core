// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Compatibility-only coverage for the legacy collection alias and update method.
use super::{
    MAIN, OTHER, SECRET, account, check_collision, encoded, http_api_request, json, list, request,
    start_directory, statuses,
};

const ALIAS: &str = "/api/v1/endpoints/primary/users";
const COMPATIBILITY_ACTIONS: [&str; 6] = ["GET", "HEAD", "PATCH", "PUT", "POST", "DELETE"];

#[test]
fn wg_peer_identity_legacy_users_and_put_follow_the_same_id_while_supported() {
    check_collision(ALIAS, "PUT", COMPATIBILITY_ACTIONS);
}

#[test]
fn wg_peer_identity_legacy_methods_reject_names_public_keys_and_foreign_ids() {
    let core = start_directory();
    let port = core.api_listener_addrs()[0].port();
    let primary = list(port, MAIN);
    let secondary = list(port, OTHER);
    let public = primary[0]["publicKey"].as_str().expect("public key");
    for path in [
        format!("{MAIN}/Alice"),
        format!("{OTHER}/Alice"),
        format!("{ALIAS}/{}", encoded(public)),
    ] {
        assert_eq!(
            statuses(port, &path, COMPATIBILITY_ACTIONS),
            [404; COMPATIBILITY_ACTIONS.len()]
        );
    }
    let foreign = account(&primary[0]);
    let path = format!("{OTHER}/{}", encoded(account(&secondary[0])));
    let body = json!({"name":foreign}).to_string();
    let changed = request(port, "PATCH", &path, Some(1), Some(&body));
    assert_eq!(changed["configGen"], 2);
    let wrong = statuses(
        port,
        &format!("{OTHER}/{}", encoded(foreign)),
        COMPATIBILITY_ACTIONS,
    );
    let retained = request(port, "GET", &path, None, None);
    assert!(core.shutdown().expect("core stopped").is_clean());
    assert_eq!(wrong, [404; COMPATIBILITY_ACTIONS.len()]);
    assert_eq!(retained["configGen"], 2);
    assert_eq!(retained["peer"]["name"], foreign);
}

#[test]
fn wg_peer_name_selection_legacy_path_preserves_filter_results_while_supported() {
    let core = start_directory();
    let port = core.api_listener_addrs()[0].port();
    let current = list(port, &format!("{MAIN}?name=Alice"));
    let legacy = list(port, &format!("{ALIAS}?name=%41lice"));
    let invalid = ["name=Alice&name=Bob", "name=%ZZ", "name=%FF"].map(|query| {
        http_api_request(port, "GET", &format!("{ALIAS}?{query}"), SECRET, None, None).0
    });
    let names = statuses(port, &format!("{ALIAS}/Alice"), COMPATIBILITY_ACTIONS);
    assert!(core.shutdown().expect("core stopped").is_clean());
    assert_eq!(legacy, current);
    assert_eq!(legacy.len(), 1);
    assert_eq!(invalid, [400; 3]);
    assert_eq!(names, [404; COMPATIBILITY_ACTIONS.len()]);
}
