// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Track macOS proxy changes by global service ID, independent of the current location.

use std::{collections::BTreeMap, io::{self, Result}, net::SocketAddr, time::Duration};

#[cfg(target_os = "macos")]
mod preferences;
#[cfg(target_os = "macos")]
pub use preferences::{apply, restore, restore as rollback};

#[derive(Clone, Debug, PartialEq, Eq)]
enum Value {
    Endpoint(Option<i32>, Option<String>, Option<i32>),
    Bypass(Option<Vec<String>>),
}
type Key = (String, &'static str);
type Values = BTreeMap<Key, Value>;
type Failures<'a> = Option<&'a mut Vec<String>>;

/// In-memory, per-group receipts. A proxy endpoint and its enable bit move together.
#[derive(Clone, Default)]
pub struct Changes { edits: BTreeMap<Key, Edit> }
#[derive(Clone)]
struct Edit { before: Value, written: Value }
struct Field<'a> { id: &'a str, group: &'static str, value: &'a Value }

fn targets(ids: impl IntoIterator<Item = String>, endpoint: SocketAddr, socks: bool, bypass: Vec<String>) -> Values {
    let proxy = Value::Endpoint(Some(1), Some(endpoint.ip().to_canonical().to_string()), Some(endpoint.port().into()));
    let exceptions = Value::Bypass((!bypass.is_empty()).then_some(bypass));
    let groups: &[&str] = if socks { &["SOCKS"] } else { &["HTTP", "HTTPS"] };
    let fields = groups.iter().map(|&name| (name, &proxy)).chain([("ExceptionsList", &exceptions)]);
    ids.into_iter().flat_map(|id| std::iter::repeat_n(id, groups.len() + 1).zip(fields.clone()))
        .map(|(id, (group, value))| ((id, group), value.clone())).collect()
}

// A missing error list means this operation must abort on the first failure.
fn checked<T>(result: Result<T>, errors: Failures<'_>, key: impl std::fmt::Display) -> Result<Option<T>> {
    match (result, errors) {
        (Ok(value), _) => Ok(Some(value)),
        (Err(err), None) => Err(err),
        (Err(err), Some(list)) => { list.push(format!("{key}: {err}")); Ok(None) }
    }
}

// Keep the original baseline for shutdown and the immediate predecessor for rollback.
fn update_services(
    previous: &Changes, target: Option<Values>, mut read: impl FnMut(&Key) -> Result<Option<Value>>,
    write: impl FnOnce(&Changes, Failures<'_>) -> Result<()>,
) -> Result<(Changes, Changes)> {
    // Only restore tolerates failures. Applying even an empty target is strict.
    let mut errors = Vec::new();
    let mut failures = target.is_none().then_some(&mut errors);
    let target = target.unwrap_or_default();
    let (mut next, mut undo) = (Changes::default(), Changes::default());
    for (key @ (id, group), old) in &previous.edits {
        if target.contains_key(key) { continue }
        if checked(read(key), failures.as_deref_mut(), format_args!("{id}/{group}"))?.flatten().as_ref() != Some(&old.written) { continue }
        undo.edits.insert(key.clone(), Edit { before: old.written.clone(), written: old.before.clone() });
    }
    for (key, desired) in target {
        let current = read(&key)?.ok_or(io::ErrorKind::NotFound)?;
        let baseline = previous.edits.get(&key).filter(|old| old.written == current).map_or(&current, |old| &old.before);
        if *baseline != desired { next.edits.insert(key.clone(), Edit { before: baseline.clone(), written: desired.clone() }); }
        if current != desired { undo.edits.insert(key, Edit { before: current, written: desired }); }
    }
    let result = write(&undo, failures);
    if errors.is_empty() { return result.map(|()| (next, undo)) }
    errors.extend(result.err().map(|err| err.to_string()));
    Err(io::Error::other(errors.join("; ")))
}

// The receipt is sorted by (service ID, group), so each service occupies one slice.
fn stage_services<T>(changes: &Changes, mut failures: Failures<'_>, mut stage: impl FnMut(&str, &[Field]) -> Result<T>) -> Result<Vec<T>> {
    let fields: Vec<_> = changes.edits.iter().map(|((id, group), edit)| Field { id, group, value: &edit.written }).collect();
    fields.chunk_by(|a, b| a.id == b.id).filter_map(|batch| {
        let id = batch[0].id;
        checked(stage(id, batch), failures.as_deref_mut(), id).transpose()
    }).collect()
}

fn lock_with_retry(mut attempt: impl FnMut() -> Result<()>) -> Result<()> {
    for ms in [10, 20, 40, 80, 100] {
        let result = attempt();
        if !matches!(&result, Err(e) if e.kind() == io::ErrorKind::WouldBlock) { return result }
        std::thread::sleep(Duration::from_millis(ms));
    }
    attempt()
}

// Even a failed commit can have replaced the file before notification failed.
fn publish(mut save: impl FnMut() -> Result<()>, restore: impl FnOnce() -> Result<()>) -> Result<()> {
    let Err(error) = save() else { return Ok(()) };
    match restore().and_then(|()| save()) {
        Ok(()) => Err(error),
        Err(rollback) => Err(io::Error::other(format!("{error}; macOS proxy rollback failed: {rollback}"))),
    }
}

#[cfg(test)] fn plan(ids: &str, port: u16) -> Values {
    targets(ids.split_whitespace().map(str::to_owned), ([127, 0, 0, 1], port).into(), false, vec!["localhost".into()])
}
#[cfg(test)] fn pair(a: Values, b: impl IntoIterator<Item = (Key, Value)>) -> Values { a.into_iter().chain(b).collect() }
#[cfg(test)] fn run(store: &mut Values, old: &Changes, target: Values) -> (Changes, Changes) {
    let (next, undo) = update_services(old, Some(target), |k| Ok(store.get(k).cloned()), |_, _| Ok(())).unwrap();
    store.extend(undo.edits.iter().map(|(k, edit)| (k.clone(), edit.written.clone())));
    (next, undo)
}

#[cfg(test)] fn activated(ids: &str, extra: impl IntoIterator<Item = (Key, Value)>) -> (Values, Changes, Values) {
    let original = pair(plan(ids, 3128), extra);
    let mut store = original.clone();
    let (active, _) = run(&mut store, &Changes::default(), plan(ids, 8080));
    (store, active, original)
}

#[test] fn exit_restores_detached_id_without_touching_a_same_named_replacement() {
    let (mut store, active, _) = activated("old-id", []);
    store.extend(plan("new-id", 8080));
    run(&mut store, &active, Values::new());
    assert_eq!(store, pair(plan("old-id", 3128), plan("new-id", 8080)));
}

#[test] fn switching_sets_can_roll_back_or_commit_and_preserves_external_edits() {
    let (mut store, first, mut expected) = activated("a", plan("b", 3129));
    let (_, undo) = run(&mut store, &first, plan("b", 9090));
    run(&mut store, &undo, Values::new());
    assert_eq!(store, pair(plan("a", 8080), plan("b", 3129)));
    let (second, _) = run(&mut store, &first, plan("b", 9090));
    let external = Value::Endpoint(Some(0), Some(String::new()), None);
    for state in [&mut store, &mut expected] { state.insert(("b".into(), "HTTP"), external.clone()); }
    run(&mut store, &second, Values::new());
    assert_eq!(store, expected);
}

#[test] fn failed_reads_abort_handoff_and_deleted_ids_are_never_recreated() {
    let (mut store, old, _) = activated("wifi", []);
    let invalid = |_: &Key| Err(io::ErrorKind::InvalidData.into());
    assert!(update_services(&old, Some(Values::new()), invalid, |_, _| unreachable!()).is_err());
    store.clear();
    run(&mut store, &old, Values::new());
    assert!(store.is_empty());
    assert!(update_services(&old, Some(plan("wifi", 8080)), |_| Ok(None), |_, _| unreachable!()).is_err());
}

#[test] fn same_id_reload_and_empty_set_release_the_initial_baseline() {
    let (mut store, first, original) = activated("wifi", [(("wifi".into(), "ExceptionsList"), Value::Bypass(Some(vec![])))]);
    let (second, _) = run(&mut store, &first, plan("wifi", 9090));
    let (empty, _) = run(&mut store, &second, Values::new());
    assert!(empty.edits.is_empty());
    assert_eq!(store, original);
}

#[test] fn switching_from_http_to_socks_releases_only_unchanged_endpoints() {
    let socks = ("a".to_owned(), "SOCKS");
    let (mut store, http, mut expected) = activated("a", [(socks.clone(), Value::Endpoint(None, None, None))]);
    let external = Value::Endpoint(Some(1), Some("external".into()), Some(8081));
    for state in [&mut store, &mut expected] { state.insert(("a".into(), "HTTP"), external.clone()); }
    let target = targets(["a".into()], ([127, 0, 0, 1], 1080).into(), true, vec![]);
    let (active, _) = run(&mut store, &http, target);
    assert_eq!(store[&socks], Value::Endpoint(Some(1), Some("127.0.0.1".into()), Some(1080)));
    run(&mut store, &active, Values::new());
    assert_eq!(store, expected);
}

#[cfg(test)] fn failed_publish(failed: &str) -> Result<()> {
    use std::cell::Cell;
    let (staged, disk, live) = (Cell::new("new"), Cell::new("old"), Cell::new("old"));
    let copy = |phase, value, target: &Cell<&'static str>| {
        target.set(value);
        (phase != failed || value != "new").then_some(()).ok_or_else(|| io::Error::other(phase))
    };
    let mut commits = 0;
    let save = || {
        commits += 1;
        copy("commit", staged.get(), &disk)?;
        copy("apply", disk.get(), &live)
    };
    let result = publish(save, || { staged.set("old"); Ok(()) });
    assert_eq!((commits, disk.get(), live.get()), (2, "old", "old"));
    result
}

#[test] fn commit_and_apply_failures_both_restore_the_previous_value() {
    for phase in ["commit", "apply"] { assert_eq!(failed_publish(phase).unwrap_err().to_string(), phase); }
}

#[test] fn compensation_errors_preserve_both_causes() {
    let err = publish(|| Err(io::Error::other("first")), || Err(io::Error::other("second"))).unwrap_err();
    assert_eq!(err.to_string(), "first; macOS proxy rollback failed: second");
}

#[test] fn only_busy_locks_are_retried_and_attempts_are_bounded() {
    use io::ErrorKind::{PermissionDenied, WouldBlock};
    let mut busy = [WouldBlock; 6].into_iter();
    assert_eq!(lock_with_retry(|| Err(busy.next().unwrap().into())).unwrap_err().kind(), WouldBlock);
    assert!(busy.next().is_none());
    let mut attempts = [Err(WouldBlock.into()), Ok(()), Err(PermissionDenied.into())].into_iter();
    let mut retry = || lock_with_retry(|| attempts.next().unwrap());
    assert!(retry().is_ok());
    assert_eq!(retry().unwrap_err().kind(), PermissionDenied);
}

#[test] fn shutdown_isolates_failed_services_but_handoffs_abort() {
    let (_, changes, _) = activated("a b c", []);
    let prepare = |id: &str, groups: &[Field]| {
        assert_eq!(groups.len(), 2);
        if id == "b" { return Err(io::Error::other("missing protocol")); }
        Ok(id.to_owned())
    };
    let mut failures = Vec::new();
    assert_eq!(stage_services(&changes, Some(&mut failures), prepare).unwrap(), ["a", "c"]);
    assert_eq!(failures, ["b: missing protocol"]);
    assert!(stage_services(&changes, None, prepare).is_err());
    failures.clear();
    let missing = stage_services::<()>(&changes, Some(&mut failures), |_, _| Err(io::ErrorKind::NotFound.into()));
    assert_eq!((missing.unwrap(), failures.len()), (Vec::new(), 3));
}

#[cfg(test)] fn failed_restore(ids: &str, save: impl FnOnce() -> Result<()>) -> (Vec<String>, String) {
    let (mut store, active, _) = activated(ids, []);
    let previous = store[&("wifi".into(), "HTTP")].clone();
    let (_, undo) = run(&mut store, &active, plan(ids, 9090));
    store.entry(("y-external".into(), "HTTPS")).and_modify(|v| *v = Value::Endpoint(Some(0), None, None));
    let read = |key: &Key| {
        if key.0 == "wifi" && key.1 == "HTTP" { return Err(io::Error::other("unreadable")) }
        Ok(store.get(key).cloned())
    };
    let mut restored = Vec::new();
    let stage = |id: &str, groups: &[Field]| {
        if id == "x-broken" { return Err(io::Error::other("missing protocol")) }
        assert!(groups.iter().all(|field| field.value == &previous));
        restored.extend(groups.iter().map(|field| format!("{id}/{}", field.group)));
        Ok(())
    };
    let write = |edits: &Changes, failures: Failures<'_>| stage_services(edits, failures, stage).and_then(|_| save());
    let error = update_services(&undo, None, read, write).map(drop).unwrap_err();
    (restored, error.to_string())
}

#[test] fn candidate_rollback_restores_the_predecessor_despite_read_and_staging_failures() {
    let (restored, error) = failed_restore("wifi x-broken y-external z", || Ok(()));
    assert_eq!(restored, ["wifi/HTTPS", "y-external/HTTP", "z/HTTP", "z/HTTPS"]);
    assert_eq!(error, "wifi/HTTP: unreadable; x-broken: missing protocol");
}

#[test] fn restore_reports_service_and_publication_failures_together() {
    for phase in ["commit", "apply"] {
        let (restored, error) = failed_restore("wifi", || failed_publish(phase));
        assert_eq!(restored, ["wifi/HTTPS"]);
        assert_eq!(error, format!("wifi/HTTP: unreadable; {phase}"));
    }
}
