// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[test]
fn device_sdk_selects_only_compatible_system_sources() {
    const OLD: &str = "/data/misc/zoneinfo/tzdata";
    const UPDATE: &str = "/data/misc/zoneinfo/current/tzdata";
    const SYSTEM: &str = "/system/usr/share/zoneinfo/tzdata";
    const APEX: &str = "/apex/com.android.tzdata/etc/tz/tzdata";
    const RUNTIME: &str = "/apex/com.android.runtime/etc/tz/tzdata";
    const V8: &str = "/apex/com.android.tzdata/etc/tz/versioned/8/tzdata";
    const V9: &str = "/apex/com.android.tzdata/etc/tz/versioned/9/tzdata";
    const V10: &str = "/apex/com.android.tzdata/etc/tz/versioned/10/tzdata";
    for (sdk, order) in [
        (Some(21), vec![OLD, SYSTEM]),
        (Some(22), vec![SYSTEM]),
        (Some(23), vec![UPDATE, SYSTEM]),
        (Some(26), vec![UPDATE, SYSTEM]),
        (Some(28), vec![UPDATE, SYSTEM]),
        (Some(29), vec![UPDATE, APEX, RUNTIME, SYSTEM]),
        (Some(30), vec![UPDATE, APEX, SYSTEM]),
        (Some(33), vec![UPDATE, APEX, SYSTEM]),
        (Some(34), vec![APEX, SYSTEM]),
        (Some(35), vec![V8, APEX, SYSTEM]),
        (Some(36), vec![V9, APEX, SYSTEM]),
        (Some(37), vec![V10, APEX, SYSTEM]),
        (Some(38), vec![APEX, SYSTEM]),
        (None, vec![APEX, SYSTEM]),
    ] {
        let expected = order.into_iter().map(PathBuf::from).collect::<Vec<_>>();
        assert_eq!(sources::paths(sdk, |_| None), expected, "SDK {sdk:?}");
        for invalid in ["", "relative", "../system"] {
            assert_eq!(sources::paths(sdk, |_| Some(invalid.into())), expected);
        }
    }
}

#[test]
fn relocated_roots_follow_their_own_environment_keys() {
    let home = std::env::temp_dir();
    let env = |key: &str| Some(home.join(key).into_os_string());
    assert_eq!(
        sources::paths(Some(29), env),
        [
            home.join("ANDROID_DATA/misc/zoneinfo/current/tzdata"),
            home.join("ANDROID_TZDATA_ROOT/etc/tz/tzdata"),
            home.join("ANDROID_RUNTIME_ROOT/etc/tz/tzdata"),
            home.join("ANDROID_ROOT/usr/share/zoneinfo/tzdata")
        ]
    );
    assert_eq!(
        sources::paths(Some(36), env),
        [
            home.join("ANDROID_TZDATA_ROOT/etc/tz/versioned/9/tzdata"),
            home.join("ANDROID_TZDATA_ROOT/etc/tz/tzdata"),
            home.join("ANDROID_ROOT/usr/share/zoneinfo/tzdata")
        ]
    );
    let bad = home.join("foo/../override").into_os_string();
    assert_eq!(
        sources::paths(Some(33), |_| Some(bad.clone())),
        sources::paths(Some(33), |_| None)
    );
}

#[test]
fn denied_missing_invalid_and_non_regular_candidates_do_not_block_a_valid_one() {
    let root = Fixture::new();
    let denied = root.0.join("denied");
    let missing = root.0.join("obsolete");
    let bad = root.write("malformed", b"tzdata");
    let good = root.write("apex", &single(EAST));
    let unused = root.write("system", &single(WEST));
    let order = vec![denied.clone(), missing, root.0.clone(), bad, good, unused];
    let mut calls = Vec::new();
    let chosen = select(order.clone(), |path| {
        calls.push(path.to_owned());
        if path == denied {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Archive::open(path)
    })
    .expect("select lower source")
    .expect("available archive");
    assert_eq!(calls, order[..5]);
    let entry = chosen.find("Test/Zone").expect("entry");
    assert_eq!(chosen.read(entry).expect("zone"), zone(EAST));
    let error = select(
        vec![denied],
        |_| Err(io::ErrorKind::PermissionDenied.into()),
    );
    assert!(matches!(error, Err(e) if e.kind()==io::ErrorKind::PermissionDenied));
}

#[test]
fn missing_id_does_not_mix_two_os_packages_within_one_generation() {
    let root = Fixture::new();
    let up = root.write("preferred", &single(EAST));
    let old = root.write("system", &archive(&[("Test/Other", 0)], &[zone(WEST)]));
    for reverse in [false, true] {
        let mut db = database(vec![up.clone(), old.clone()]);
        if reverse {
            assert!(db.named("Test/Other").is_err());
        }
        assert_eq!(
            db.named("Test/Zone").expect("found").offset_secs_at(SAMPLE),
            Some(32_400)
        );
        assert!(db.named("Test/Other").is_err());
    }
}

#[test]
fn absent_packages_and_unusable_indexes_preserve_embedded_rules() {
    let root = Fixture::new();
    let malformed = root.write("bad", b"tzdata2026f");
    for candidates in [vec![root.0.join("missing")], vec![malformed]] {
        let mut db = database(candidates);
        let query = db.named(EAST).expect("embedded zone");
        assert_eq!(query.offset_secs_at(SAMPLE), Some(32_400));
        assert_eq!(
            db.host_zone(EAST)
                .expect("local fallback")
                .offset_secs_at(SAMPLE),
            Some(32_400)
        );
        assert!(db.named("Test/NoSuchZone").is_err());
    }
}

#[test]
fn explicit_directory_is_strict_and_precedes_any_archive_probe() {
    let root = Fixture::new();
    let package = root.write("system", &archive(&[("Overridden", 0)], &[zone(WEST)]));
    let mut db = database(vec![package]);
    db.directory = Some(root.0.clone());
    root.write("Overridden", b"broken override");
    assert!(db.named("Overridden").is_err());
    assert!(db.host_zone("Overridden").is_err());
    root.write("Overridden", zone(EAST));
    let direct = db.named("Overridden").expect("valid override");
    assert_eq!(direct.offset_secs_at(SAMPLE), Some(32_400));
    assert_eq!(
        db.host_zone("Overridden")
            .expect("host override")
            .offset_secs_at(SAMPLE),
        Some(32_400)
    );
    assert!(
        db.android
            .as_ref()
            .expect("Android enabled")
            .selection
            .get()
            .is_none()
    );
}
