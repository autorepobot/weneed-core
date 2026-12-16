// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::unix::{System, probe_at};
use super::*;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

const RIGHT: &[u8] =
    include_bytes!("../../../weneed-routing-core/data/fixtures/new_york_right_2025b.tzif");
const SUMMER: i64 = 1_782_864_000;
const WINTER: i64 = 1_798_000_000;

struct FixtureDirectory(PathBuf);

impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        // Preserve the original test failure if cleanup also fails during unwind.
        if let Err(error) = fs::remove_dir_all(&self.0)
            && !std::thread::panicking()
        {
            panic!(
                "cannot retire timezone fixture {}: {error}",
                self.0.display()
            );
        }
    }
}

fn fixture(test: impl FnOnce(&Path)) {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let root = std::env::temp_dir().join(format!(
        "weneed-local-clock-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&root).expect("exclusive timezone fixture");
    let directory = FixtureDirectory(root);
    fs::create_dir_all(directory.0.join("etc/config")).expect("UCI directory");
    fs::create_dir_all(directory.0.join("var/db")).expect("FreeBSD directory");
    test(&directory.0);
}

#[test]
fn unwinding_removes_a_populated_timezone_fixture() {
    let mut path = PathBuf::new();
    let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        fixture(|root| {
            fs::write(root.join("etc/config/system"), "config system").expect("populate fixture");
            path = root.to_owned();
            panic!("interrupted timezone test");
        });
    }))
    .expect_err("the fixture must propagate the test panic");
    assert_eq!(
        failure.downcast_ref::<&str>(),
        Some(&"interrupted timezone test")
    );
    assert!(!path.try_exists().expect("check retired fixture"));
}

fn resolve(root: &Path, system: System, empty_tz: bool) -> Result<CompiledTimeZone, String> {
    probe_at(&TimeZoneDatabase::new(None), root, system, empty_tz, || {
        Err("unexpected native lookup".into())
    })
}

fn offset(root: &Path, system: System, empty_tz: bool) -> i32 {
    resolve(root, system, empty_tz)
        .expect("timezone")
        .offset_secs_at(SUMMER)
        .expect("known summer")
}

#[test]
fn openwrt_precedence_is_scoped_to_the_distribution() {
    fixture(|root| {
        let etc = root.join("etc");
        fs::write(etc.join("TZ"), "CST-8\n").expect("POSIX setting");
        assert_eq!(offset(root, System::Linux, false), 28_800);
        fs::write(etc.join("timezone"), "Etc/UTC\n").expect("timezone name");
        fs::write(
            etc.join("config/system"),
            "config system\n option timezone 'JST-9'\n",
        )
        .expect("UCI");
        let zone = etc.join("zoneinfo/right/America");
        fs::create_dir_all(&zone).expect("zoneinfo tree");
        fs::write(zone.join("New_York"), RIGHT).expect("leap-aware zone");
        // Use a regular copy to keep the fixture independent of symlink privileges.
        fs::copy(zone.join("New_York"), etc.join("localtime")).expect("copied localtime");
        fs::write(etc.join("timezone"), "America/New_York\n").expect("same zone hint");
        assert_eq!(offset(root, System::Linux, false), -14_400);
        assert_eq!(offset(root, System::Linux, true), 0);
        fs::write(etc.join("openwrt_release"), "DISTRIB_ID='OpenWrt'\n").expect("OpenWrt marker");
        for empty in [false, true] {
            assert_eq!(offset(root, System::Linux, empty), 28_800);
        }
        fs::remove_file(etc.join("TZ")).expect("zoneinfo enabled");
        assert_eq!(offset(root, System::Linux, true), -14_400);
        fs::remove_file(etc.join("localtime")).expect("remove localtime");
        assert_eq!(offset(root, System::Linux, false), -14_400);
        fs::remove_file(etc.join("timezone")).expect("remove timezone");
        assert_eq!(offset(root, System::Linux, false), 32_400);
        fs::remove_file(etc.join("openwrt_release")).expect("ordinary Linux");
        assert!(resolve(root, System::Linux, false).is_err());
    });
}

#[test]
fn uci_limits_reading_to_the_system_section_and_supports_quoted_values() {
    let config = r#"
        config unrelated 'ignored'
            option zonename 'Asia/Shanghai'
        config 'system' "router"
            option timezone 'UTC0'
            option zonename 'America/New York' # normalized by OpenWrt
        config timeserver 'ntp'
            option zonename 'Asia/Tokyo'
    "#;
    let db = TimeZoneDatabase::new(None);
    let zone = openwrt::from_uci(&db, config).expect("preferred name");
    assert_eq!(zone.offset_secs_at(SUMMER), Some(-14_400));
    assert_eq!(zone.offset_secs_at(WINTER), Some(-18_000));
    for text in [
        "config system\n option timezone EST5EDT,M3.2.0,M11.1.0\n",
        "config system\n option zonename Mars/Olympus\n option timezone 'EST5EDT,M3.2.0,M11.1.0'",
        "config system\n option zonename America/New\\ York\n",
    ] {
        assert_eq!(
            openwrt::from_uci(&db, text)
                .expect("UCI fallback")
                .offset_secs_at(SUMMER),
            Some(-14_400)
        );
    }
    for text in [
        "config other\noption timezone UTC0",
        "config system\noption timezone 'UTC0",
        "config system\noption timezone UTC0 extra",
        "config system\noption timezone /etc/localtime",
        "config system\noption timezone '$(invalid)'",
        "config system\noption timezone ",
    ] {
        assert!(openwrt::from_uci(&db, text).is_err(), "{text}");
    }
}

#[test]
fn uci_consumes_whole_statements_even_for_unrelated_options() {
    let db = TimeZoneDatabase::new(None);
    for text in [
        "config system\noption note 'first\noption zonename Asia/Shanghai\n# end'\noption timezone UTC0",
        "config system\noption note 'first\noption zonename Asia/Shanghai\nlast'\noption timezone UTC0",
        "config system\noption note \"first\\\"; #\nconfig fake\nlast\"\noption timezone UTC0",
        "config other\noption note 'x\nconfig system\noption timezone CST-8\nx'\nconfig system\noption timezone UTC0",
        "config system; option note a\\;b\\#c; option timezone 'UT'\"C\"0 # ; option timezone CST-8",
        "config system\noption timezone UT\\\nC0",
        "config system\r\noption timezone \"UT\\\r\nC0\"\r\n",
        "config system\noption note 'literal\\\noption zonename Asia/Shanghai\ntext'\noption timezone UTC0",
        "config system\noption timezone UTC0\n# ignored \\\nconfig other\noption zonename Asia/Shanghai",
    ] {
        let zone = openwrt::from_uci(&db, text).unwrap_or_else(|e| panic!("{text:?}: {e}"));
        assert_eq!(zone.offset_secs_at(SUMMER), Some(0), "{text:?}");
    }
    for text in [
        "config system\noption note 'unfinished\noption timezone UTC0",
        "config system\noption timezone UTC0\noption note \"unfinished",
        "config system\noption timezone UTC0\noption note trailing\\",
        "config system\noption timezone 'UT\nC0'",
    ] {
        assert!(openwrt::from_uci(&db, text).is_err(), "{text:?}");
    }
}

#[test]
fn link_hints_survive_relative_and_absolute_hops_with_a_bounded_walk() {
    fixture(|root| {
        let bytes = root.join("store/opaque");
        fs::create_dir(root.join("store")).expect("create store");
        fs::write(&bytes, RIGHT).expect("write local bytes");
        let start = root.join("etc/localtime");
        let alias = root.join("etc/alias");
        let named = root.join("zoneinfo/right/America/New_York");
        let (file, name) = follow_localtime_links(&start, |path| {
            if path == start {
                Ok(PathBuf::from("alias"))
            } else if path == alias {
                Ok(named.clone())
            } else if path == named {
                Ok(bytes.clone())
            } else {
                Err(std::io::ErrorKind::InvalidInput.into())
            }
        });
        assert_eq!(file, bytes);
        assert_eq!(name.as_deref(), Some("right/America/New_York"));
        let zone = read_local_time_zone(&file, name.as_deref())
            .expect("valid localtime")
            .expect("existing target");
        assert_eq!(zone.offset_secs_at(SUMMER), Some(-14_400));

        let mut hops = 0;
        let (_, hint) = follow_localtime_links(&start, |_| {
            hops += 1;
            assert!(hops <= 10, "link cycle exceeded the hint budget");
            Ok(PathBuf::from("localtime"))
        });
        assert_eq!(hops, 10);
        assert_eq!(hint, None);
    });
}

#[cfg(unix)]
#[test]
fn localtime_chain_keeps_the_file_authoritative_and_rejects_loops() {
    use std::os::unix::fs::symlink;

    fixture(|root| {
        let local = root.join("etc/localtime");
        let target = root.join("store");
        let named = root.join("zoneinfo/right/Asia");
        fs::create_dir_all(&named).expect("zoneinfo directory");
        fs::write(root.join("etc/timezone"), "Etc/UTC").expect("stale system hint");
        symlink("../zoneinfo/right/Asia/Tokyo", &local).expect("relative localtime");
        symlink(&target, named.join("Tokyo")).expect("absolute target");
        assert!(from_file(&local, None).expect("broken link").is_none());
        fs::write(&target, RIGHT).expect("partial localtime");
        let zone = resolve(root, System::Linux, false).expect("linked zone");
        assert_eq!(zone.offset_secs_at(1_710_054_000), Some(-14_400));
        assert_eq!(zone.offset_secs_at(SUMMER), Some(32_400));
        fs::remove_file(&target).expect("retire target");
        symlink(&local, &target).expect("loop back to localtime");
        assert!(from_file(&local, None).is_err());
    });
}

#[test]
fn freebsd_hint_supplements_anonymous_tzif_only_outside_coverage() {
    fixture(|root| {
        let hint = root.join("var/db/zoneinfo");
        let file = root.join("etc/localtime");
        let generic = root.join("etc/timezone");
        fs::write(&generic, "Etc/UTC").expect("secondary hint");
        fs::write(&hint, "Mars/Olympus").expect("obsolete saved ID");
        assert_eq!(offset(root, System::FreeBsd, false), 0);
        fs::write(&hint, "America/New_York\n").expect("saved zone");
        assert_eq!(offset(root, System::FreeBsd, false), -14_400);
        fs::remove_file(&generic).expect("remove generic hint");
        fs::write(&file, RIGHT).expect("copy");
        assert_eq!(offset(root, System::FreeBsd, false), -14_400);
        fs::write(&hint, "Asia/Shanghai\n").expect("different hint");
        let actual = resolve(root, System::FreeBsd, false).expect("localtime remains usable");
        assert_eq!(actual.offset_secs_at(1_710_054_000), Some(-14_400));
        fs::remove_file(&hint).expect("remove hint");
        let unknown = resolve(root, System::FreeBsd, false).expect("partial coverage");
        assert_eq!(unknown.offset_secs_at(SUMMER), None);
    });
}

#[test]
fn explicit_factory_file_cannot_inherit_an_obsolete_name() {
    const FACTORY: &[u8] =
        include_bytes!("../../../weneed-routing-core/data/fixtures/factory_2026f.tzif");
    fixture(|root| {
        fs::write(root.join("etc/localtime"), FACTORY).expect("unspecified local time");
        fs::write(root.join("etc/timezone"), "Asia/Tokyo").expect("stale Linux hint");
        fs::write(root.join("var/db/zoneinfo"), "Etc/UTC").expect("stale FreeBSD hint");
        for system in [System::Linux, System::FreeBsd, System::Ios] {
            let zone = resolve(root, system, false).expect("valid unspecified zone");
            for at in [0, SUMMER, WINTER] {
                assert_eq!(zone.offset_secs_at(at), None, "{system:?} {at}");
            }
        }
    });
}

#[test]
fn ios_fallback_is_lazy_and_only_used_for_os_detection() {
    fixture(|root| {
        let db = TimeZoneDatabase::new(None);
        let read = || probe_at(&db, root, System::Ios, false, || Ok("Asia/Shanghai".into()));
        assert_eq!(
            read().expect("native fallback").offset_secs_at(SUMMER),
            Some(28_800)
        );
        assert!(resolve(root, System::Other, false).is_err());
        assert!(resolve(root, System::Ios, false).is_err());
        fs::create_dir(root.join("etc/localtime")).expect("unavailable localtime file");
        assert_eq!(
            read()
                .expect("fallback on inaccessible localtime")
                .offset_secs_at(SUMMER),
            Some(28_800)
        );
        fs::remove_dir(root.join("etc/localtime")).expect("replace unavailable file");
        fs::write(root.join("etc/timezone"), "Etc/UTC").expect("hint");
        assert_eq!(offset(root, System::Ios, false), 0);
        fs::write(root.join("etc/localtime"), RIGHT).expect("copied file");
        assert_eq!(
            read().expect("prefer file").offset_secs_at(1_710_054_000),
            Some(-14_400)
        );
    });
}

#[test]
fn reject_empty_truncated_or_nonregular_timezone_inputs() {
    fixture(|root| {
        let etc = root.join("etc");
        fs::write(etc.join("openwrt_version"), "25.12.6\n").expect("version marker");
        let file = etc.join("TZ");
        for invalid in [vec![], b"CST-8\0".to_vec(), vec![b' '; 257], vec![0xff]] {
            fs::write(&file, invalid).expect("bad setting");
            assert!(resolve(root, System::Linux, false).is_err());
        }
        fs::remove_file(&file).expect("remove invalid file");
        fs::create_dir(&file).expect("not a regular file");
        assert!(resolve(root, System::Linux, false).is_err());
        fs::remove_dir(&file).expect("remove invalid source");
        let mut large = b"config system\n option timezone UTC0\n".to_vec();
        large.resize(65_537, b' ');
        fs::write(etc.join("config/system"), large).expect("oversized UCI");
        assert!(resolve(root, System::Linux, false).is_err());
    });
}
