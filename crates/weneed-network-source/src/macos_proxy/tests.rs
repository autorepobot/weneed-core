// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

fn plan(ids: &str, port: u16) -> Values {
    targets(
        ids.split_whitespace().map(str::to_owned),
        ([127, 0, 0, 1], port).into(),
        false,
        vec!["localhost".into()],
    )
}
fn pair(a: Values, b: impl IntoIterator<Item = (Key, Value)>) -> Values {
    a.into_iter().chain(b).collect()
}
fn run(store: &mut Values, old: &Changes, target: Values) -> (Changes, Changes) {
    let (next, undo) = update_services(
        old,
        Some(target),
        |k| Ok(store.get(k).cloned()),
        |_, _| Ok(()),
    )
    .expect("valid service transaction");
    store.extend(
        undo.edits
            .iter()
            .map(|(k, edit)| (k.clone(), edit.written.clone())),
    );
    (next, undo)
}

fn activated(
    ids: &str,
    extra: impl IntoIterator<Item = (Key, Value)>,
) -> (Values, Changes, Values) {
    let original = pair(plan(ids, 3128), extra);
    let mut store = original.clone();
    let (active, _) = run(&mut store, &Changes::default(), plan(ids, 8080));
    (store, active, original)
}

#[test]
fn exit_restores_detached_id_without_touching_a_same_named_replacement() {
    let (mut store, active, _) = activated("old-id", []);
    store.extend(plan("new-id", 8080));
    run(&mut store, &active, Values::new());
    assert_eq!(store, pair(plan("old-id", 3128), plan("new-id", 8080)));
}

#[test]
fn switching_sets_can_roll_back_or_commit_and_preserves_external_edits() {
    let (mut store, first, mut expected) = activated("a", plan("b", 3129));
    let (_, undo) = run(&mut store, &first, plan("b", 9090));
    run(&mut store, &undo, Values::new());
    assert_eq!(store, pair(plan("a", 8080), plan("b", 3129)));
    let (second, _) = run(&mut store, &first, plan("b", 9090));
    let external = Value::Endpoint(Some(0), Some(String::new()), None);
    for state in [&mut store, &mut expected] {
        state.insert(("b".into(), "HTTP"), external.clone());
    }
    run(&mut store, &second, Values::new());
    assert_eq!(store, expected);
}

#[test]
fn failed_reads_abort_handoff_and_deleted_ids_are_never_recreated() {
    let (mut store, old, _) = activated("wifi", []);
    let invalid = |_: &Key| Err(io::ErrorKind::InvalidData.into());
    assert!(update_services(&old, Some(Values::new()), invalid, |_, _| unreachable!()).is_err());
    store.clear();
    run(&mut store, &old, Values::new());
    assert!(store.is_empty());
    assert!(
        update_services(
            &old,
            Some(plan("wifi", 8080)),
            |_| Ok(None),
            |_, _| unreachable!()
        )
        .is_err()
    );
}

#[test]
fn same_id_reload_and_empty_set_release_the_initial_baseline() {
    let (mut store, first, original) = activated(
        "wifi",
        [(
            ("wifi".into(), "ExceptionsList"),
            Value::Bypass(Some(vec![])),
        )],
    );
    let (second, _) = run(&mut store, &first, plan("wifi", 9090));
    let (empty, _) = run(&mut store, &second, Values::new());
    assert!(empty.edits.is_empty());
    assert_eq!(store, original);
}

#[test]
fn switching_from_http_to_socks_releases_only_unchanged_endpoints() {
    let socks = ("a".to_owned(), "SOCKS");
    let (mut store, http, mut expected) =
        activated("a", [(socks.clone(), Value::Endpoint(None, None, None))]);
    let external = Value::Endpoint(Some(1), Some("external".into()), Some(8081));
    for state in [&mut store, &mut expected] {
        state.insert(("a".into(), "HTTP"), external.clone());
    }
    let target = targets(["a".into()], ([127, 0, 0, 1], 1080).into(), true, vec![]);
    let (active, _) = run(&mut store, &http, target);
    assert_eq!(
        store[&socks],
        Value::Endpoint(Some(1), Some("127.0.0.1".into()), Some(1080))
    );
    run(&mut store, &active, Values::new());
    assert_eq!(store, expected);
}

#[test]
fn only_busy_locks_are_retried_and_attempts_are_bounded() {
    use io::ErrorKind::{PermissionDenied, WouldBlock};
    let mut delays = Vec::new();
    let mut attempts = 0;
    let failure = lock_with_retry(
        || {
            attempts += 1;
            Err(WouldBlock.into())
        },
        |delay| delays.push(delay.as_millis()),
    )
    .expect_err("busy preferences");
    assert_eq!((failure.kind(), attempts), (WouldBlock, 6));
    assert_eq!(delays, [10, 20, 40, 80, 100]);
    let mut responses = [Err(WouldBlock.into()), Ok(()), Err(PermissionDenied.into())].into_iter();
    let mut steps = 0;
    let mut retry = || {
        lock_with_retry(
            || responses.next().expect("no retries after denial"),
            |_| steps += 1,
        )
    };
    retry().expect("retry one transient error");
    assert_eq!(
        retry().expect_err("permission denied").kind(),
        PermissionDenied
    );
    assert_eq!(steps, 1);
}

#[test]
fn shutdown_isolates_failed_services_but_handoffs_abort() {
    let (_, changes, _) = activated("a b c", []);
    let prepare = |id: &str, groups: &[Field]| {
        assert_eq!(groups.len(), 2);
        if id == "b" {
            return Err(io::Error::other("missing protocol"));
        }
        Ok(id.to_owned())
    };
    let mut failures = Vec::new();
    assert_eq!(
        stage_services(&changes, Some(&mut failures), prepare)
            .expect("skip only the failed service"),
        ["a", "c"]
    );
    assert_eq!(failures, ["service: missing protocol"]);
    assert!(stage_services(&changes, None, prepare).is_err());
    failures.clear();
    let missing = stage_services::<()>(&changes, Some(&mut failures), |_, _| {
        Err(io::ErrorKind::NotFound.into())
    });
    assert_eq!(
        (
            missing.expect("all service errors collected"),
            failures.len()
        ),
        (Vec::new(), 3)
    );
}

fn failed_restore(ids: &str, save: impl FnOnce() -> Result<()>) -> (Vec<String>, String) {
    let (mut store, active, _) = activated(ids, []);
    let previous = store[&("wifi".into(), "HTTP")].clone();
    let (_, undo) = run(&mut store, &active, plan(ids, 9090));
    store
        .entry(("y-external".into(), "HTTPS"))
        .and_modify(|v| *v = Value::Endpoint(Some(0), None, None));
    let read = |key: &Key| {
        if key.0 == "wifi" && key.1 == "HTTP" {
            return Err(io::Error::other("unreadable"));
        }
        Ok(store.get(key).cloned())
    };
    let mut restored = Vec::new();
    let stage = |id: &str, groups: &[Field]| {
        if id == "x-broken" {
            return Err(io::Error::other("missing protocol"));
        }
        assert!(groups.iter().all(|field| field.value == &previous));
        restored.extend(groups.iter().map(|field| format!("{id}/{}", field.group)));
        Ok(())
    };
    let write = |edits: &Changes, failures: Failures<'_>| {
        stage_services(edits, failures, stage).and_then(|_| save())
    };
    let error = update_services(&undo, None, read, write)
        .map(drop)
        .expect_err("failed restore");
    (restored, error.to_string())
}

#[test]
fn candidate_rollback_restores_the_predecessor_despite_read_and_staging_failures() {
    let (restored, error) = failed_restore("wifi x-broken y-external z", || Ok(()));
    assert_eq!(
        restored,
        ["wifi/HTTPS", "y-external/HTTP", "z/HTTP", "z/HTTPS"]
    );
    assert_eq!(error, "HTTP: unreadable; service: missing protocol");
}

#[test]
fn restore_reports_service_and_publication_failures_together() {
    for phase in ["commit", "apply"] {
        let (restored, error) = failed_restore("wifi", || publication_tests::failed_publish(phase));
        assert_eq!(restored, ["wifi/HTTPS"]);
        assert_eq!(error, format!("HTTP: unreadable; {phase}"));
    }
}

#[test]
fn selection_validates_disabled_ids_and_does_not_invent_missing_members() {
    let entry = |id: &str, enabled| Ok((id.to_owned(), enabled));
    let selected = selected_services(3, [entry("a", false), entry("b", true), entry("c", false)])
        .expect("complete location");
    assert_eq!(selected, ["b"]);
    assert!(selected_services(2, [entry("a", false), entry("a", true)]).is_err());
    assert!(selected_services(2, [entry("a", false), entry("a", false)]).is_err());
    assert!(selected_services(2, [entry("b", true)]).is_err());
    for invalid in ["", "/", "a/b", "a\0b", "a\nb"] {
        assert!(selected_services(1, [entry(invalid, true)]).is_err());
    }
    assert!(selected_services(1, [Err(io::ErrorKind::PermissionDenied.into())]).is_err());
    assert_eq!(
        selected_services(0, []).expect("empty set"),
        Vec::<String>::new()
    );
}

#[test]
fn the_observed_external_value_is_the_next_baseline_and_rollback_target() {
    let (mut store, previous, mut stopped) = activated("a b", []);
    let key = ("b".to_owned(), "HTTP");
    let external = Value::Endpoint(Some(0), Some("manual".into()), Some(9123));
    store.insert(key.clone(), external.clone());
    stopped.insert(key, external);
    let before = store.clone();
    let (_, undo) = run(&mut store, &previous, plan("a b", 8081));
    run(&mut store, &undo, Values::new());
    assert_eq!(store, before);
    let (next, _) = run(&mut store, &previous, plan("a b", 8081));
    run(&mut store, &next, Values::new());
    assert_eq!(store, stopped);
}

#[test]
fn identical_configuration_needs_no_write_but_keeps_existing_ownership() {
    let (mut store, current, original) = activated("a", []);
    let (same, undo) = run(&mut store, &current, plan("a", 8080));
    assert!(undo.is_empty());
    assert!(!same.is_empty());
    run(&mut store, &same, Values::new());
    assert_eq!(store, original);
    let (fresh, unchanged) = run(&mut store, &Changes::default(), original);
    assert!(fresh.is_empty() && unchanged.is_empty());
}

#[test]
fn an_empty_target_has_a_reversible_release_even_if_no_groups_remain_owned() {
    let (mut store, current, original) = activated("a b", []);
    let live = store.clone();
    let (empty, rollback) = run(&mut store, &current, Values::new());
    assert!(empty.is_empty());
    assert!(!rollback.is_empty());
    assert_eq!(store, original);
    run(&mut store, &rollback, Values::new());
    assert_eq!(store, live);
}
