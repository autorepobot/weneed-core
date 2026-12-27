// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{ConfigError, JsonObject, NativeLogPlan};
use std::path::Path;

fn with_sinks(directory: &Path, sinks: &[&str]) -> Result<NativeLogPlan, ConfigError> {
    let outputs: Vec<_> = sinks
        .iter()
        .map(|path| serde_json::json!({"type":"file","path":path}))
        .collect();
    let mut general = JsonObject::from_value(
        serde_json::json!({"log":{
            "runtime":{"outputs":outputs},
            "access":{"enabled":true,"outputs":[
                {"type":"file","path":"app.log","rotation":{"maxFiles":3}}
            ]}
        }}),
        "$.general".to_owned(),
    )?;
    super::parse(&mut general, Some(directory), &mut Vec::new())
}

#[test]
fn log_rotation_counts_kept_and_pruned_slots_but_not_decimal_aliases() {
    let dir = std::env::temp_dir().join(format!("weneed-log-absent-{}", std::process::id()));
    for name in [
        "app.log.1",
        "app.log.2",
        "app.log.3",
        "app.log.7",
        "app.log.1/sub.log",
    ] {
        let err = with_sinks(&dir, &[name]).expect_err("reserved archive or parent");
        assert_eq!(
            err.path(),
            "$.general.log.runtime.outputs[0].path",
            "{name}"
        );
    }
    for name in [
        "app.log.0",
        "app.log.01",
        "app.log.+1",
        "app.log.8",
        "app.log.10",
    ] {
        with_sinks(&dir, &[name]).expect("unreserved log entry");
    }
    if cfg!(any(windows, target_os = "macos")) {
        assert!(with_sinks(&dir, &["APP.LOG.1"]).is_err());
    }
    #[cfg(windows)]
    for name in ["app.log.1.", "app.log.1 ", "app.log.1:stream"] {
        assert!(with_sinks(&dir, &[name]).is_err(), "{name}");
    }
    assert!(!dir.exists(), "validation must not create log directories");
}

#[cfg(unix)]
#[test]
fn log_rotation_validates_each_alias_and_intermediate_link() {
    use std::{fs, os::unix::fs::symlink};
    let dir = super::tests::new_log_directory();
    fs::write(dir.join("other.log"), b"keep").expect("create target");
    symlink("other.log", dir.join("app.log.2")).expect("link archive to a writer");
    symlink("app.log.2", dir.join("via.log")).expect("link through archive");
    for (names, index) in [
        (["other.log", "app.log.2"], 1),
        (["app.log.2", "other.log"], 0),
        (["other.log", "via.log"], 1),
    ] {
        let err = with_sinks(&dir, &names).expect_err("archive alias");
        assert_eq!(
            err.path(),
            format!("$.general.log.runtime.outputs[{index}].path")
        );
    }
    symlink("other.log", dir.join("app.log")).expect("link rotation base");
    let err = with_sinks(&dir, &["unrelated.log"]).expect_err("rotating a symlink");
    assert_eq!(err.path(), "$.general.log.access.outputs[0].path");
    fs::remove_dir_all(dir).expect("remove alias fixture");
}

#[cfg(unix)]
#[test]
fn log_rotation_resolves_linked_parents_and_rejects_unresolved_ones() {
    use std::{fs, os::unix::fs::symlink};
    let dir = super::tests::new_log_directory();
    symlink(".", dir.join("safe")).expect("create directory alias");
    symlink("missing", dir.join("broken")).expect("create unresolved parent");
    symlink("cycle", dir.join("cycle")).expect("create symlink cycle");
    with_sinks(&dir, &["safe/future.log"]).expect("valid parent alias");
    for name in ["safe/app.log.7", "broken/sub/log", "cycle/log"] {
        let err = with_sinks(&dir, &[name]).expect_err("unsafe output path");
        assert_eq!(
            err.path(),
            "$.general.log.runtime.outputs[0].path",
            "{name}"
        );
    }
    fs::create_dir(dir.join("app.log.1")).expect("create reserved directory");
    fs::write(dir.join("target"), b"test").expect("create target");
    symlink("app.log.1/../target", dir.join("via-parent")).expect("traverse reserved directory");
    let err = with_sinks(&dir, &["via-parent"]).expect_err("linked traversal");
    assert_eq!(err.path(), "$.general.log.runtime.outputs[0].path");
    let err = with_sinks(&dir, &["safe/future.log"]).expect_err("archive is a directory");
    assert_eq!(err.path(), "$.general.log.access.outputs[0].path");
    fs::remove_dir_all(dir).expect("remove directory aliases");
}
