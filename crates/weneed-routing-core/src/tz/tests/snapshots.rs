// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::{Condition, Destination, Host, MatchTarget, Network, SharedRouteEnv, Truth};

#[test]
fn embedded_release_handles_annual_exceptions_without_system_files() {
    let utc = days_from_civil(2026, 12, 16) * 86_400 + 9 * 3600 + 30 * 60;
    for (name, hours) in [
        ("Africa/Casablanca", 0),
        ("Africa/El_Aaiun", 0),
        ("America/Vancouver", -7),
        ("America/Edmonton", -6),
        ("America/Winnipeg", -5),
        ("America/Havana", -4),
        ("Asia/Shanghai", 8),
    ] {
        let data = bundle::lookup(name).expect("embedded region");
        let zone = CompiledTimeZone::from_tzif(data, None).expect("valid zone");
        assert_eq!(zone.offset_secs_at(utc), Some(hours * 3600), "{name}");
        if name == "Africa/Casablanca" {
            let window = TimeWindowRule::parse(None, "09:00", "10:00", None).expect("local");
            assert_eq!(
                window.matches_at(RouteTime::new(utc * 1000, Some(&zone))),
                Some(true)
            );
            assert_eq!(
                window.matches_at(RouteTime::new((utc + 1800) * 1000, Some(&zone))),
                Some(false)
            );
        }
    }
}

#[test]
fn legacy_file_uses_type_zero_and_retains_its_last_type() {
    let mut data = b"TZif".to_vec();
    data.resize(32, 0);
    for field in [1_u32, 2, 4] {
        data.extend_from_slice(&field.to_be_bytes());
    }
    data.extend_from_slice(&(-100_i32).to_be_bytes());
    data.push(1);
    for (off, daylight) in [(7200_i32, 1), (3600, 0)] {
        data.extend_from_slice(&off.to_be_bytes());
        data.extend_from_slice(&[daylight, 0]);
    }
    data.extend_from_slice(b"ABC\0");
    let parsed = TzifZone::parse(&data).expect("v1");
    assert_eq!(parsed.offset_secs_at(-101), Some(7200));
    assert_eq!(parsed.offset_secs_at(-100), Some(3600));
    assert_eq!(parsed.offset_secs_at(2_000_000_000), Some(3600));
    assert!(TzifZone::parse(&data[..data.len() - 1]).is_err());
}

#[test]
fn local_unknown_is_preserved_and_decision_time_is_immutable() {
    let env = SharedRouteEnv::default();
    env.require_local_time();
    env.install_unix_ms_clock(|| 3_600_000);
    let window = TimeWindowRule::parse(None, "09:00", "10:00", None).expect("default local");
    let condition = Condition::TimeWindow(Box::new([window.clone()]));
    let dest = Destination::new(
        Network::Tcp,
        Host::Ip(std::net::Ipv4Addr::LOCALHOST.into()),
        443,
    );
    let target = MatchTarget::flow(&dest).with_route_time(env.route_time());
    assert_eq!(condition.evaluate(&target), Truth::Unknown);
    assert_eq!(
        Condition::Not(Box::new(condition.clone())).evaluate(&target),
        Truth::Unknown
    );
    let slot = env.local_time().expect("slot");
    slot.publish(Arc::new(
        CompiledTimeZone::from_posix("CST-8").expect("east"),
    ));
    let original = env.route_time();
    slot.publish(Arc::new(CompiledTimeZone::from_posix("UTC0").expect("UTC")));
    assert_eq!(window.matches_at(original), Some(true));
    assert_eq!(window.matches_at(env.route_time()), Some(false));
}

#[test]
fn calendar_accepts_millisecond_bounds_and_preserves_whole_second_queries() {
    let zone = CompiledTimeZone::from_transitions_ms(
        -2000..1000,
        vec![(-2000, 3600), (-1, 0), (999, 7200)],
    )
    .expect("known offsets");
    for (ms, offset) in [
        (-2001, None),
        (-2000, Some(3600)),
        (-2, Some(3600)),
        (-1, Some(0)),
        (998, Some(0)),
        (999, Some(7200)),
        (1000, None),
    ] {
        assert_eq!(zone.offset_secs_at_ms(ms), offset, "{ms}");
    }
    assert_eq!(zone.offset_secs_at(-1), Some(3600));
    assert_eq!(zone.offset_secs_at(0), Some(0));
    assert_eq!(zone.offset_secs_at(i64::MAX), None);
    assert_eq!(zone.offset_secs_at(i64::MIN), None);
    assert!(CompiledTimeZone::from_transitions_ms(0..1, vec![(0, 0), (1, 1)]).is_err());
    assert!(CompiledTimeZone::from_transitions_ms(0..2, vec![(0, 0), (0, 1)]).is_err());
}

#[test]
fn publication_recovers_from_an_interrupted_writer() {
    let slot = LocalTimeZone::default();
    slot.publish(Arc::new(CompiledTimeZone::from_posix("UTC0").expect("UTC")));
    let interrupted = std::panic::catch_unwind(|| {
        let _writer = slot.0.write().expect("unpoisoned");
        panic!("injected failure while publishing");
    });
    assert!(interrupted.is_err());
    assert_eq!(
        slot.snapshot().expect("retained").offset_secs_at(0),
        Some(0)
    );
    slot.publish(Arc::new(
        CompiledTimeZone::from_posix("CST-8").expect("east"),
    ));
    assert_eq!(
        slot.snapshot().expect("new").offset_secs_at(0),
        Some(28_800)
    );
}

#[test]
fn a_reload_reads_replaced_files_without_mutating_old_rules() -> std::io::Result<()> {
    use std::fs;
    use std::sync::atomic::{AtomicUsize, Ordering};
    static SERIAL: AtomicUsize = AtomicUsize::new(0);
    let root = std::env::temp_dir().join(format!(
        "weneed-zone-{}-{}",
        std::process::id(),
        SERIAL.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&root)?;
    let path = root.join("Custom");
    fs::write(&path, bundle::lookup("Asia/Shanghai").expect("east"))?;
    let mut old = TimeZoneDatabase::new(Some(root.clone()));
    let first = old.named("Custom").expect("initial value");
    let replacement = root.join("Replacement");
    fs::write(&replacement, bundle::lookup("Etc/UTC").expect("UTC"))?;
    fs::rename(&replacement, &path)?;
    let hit = old.named("Custom").expect("existing generation");
    assert!(Arc::ptr_eq(&first, &hit));
    let mut next = TimeZoneDatabase::new(Some(root.clone()));
    let updated = next.named("Custom").expect("new generation");
    assert_eq!(first.offset_secs_at(1_800_000_000), Some(28_800));
    assert_eq!(updated.offset_secs_at(1_800_000_000), Some(0));
    fs::remove_file(path)?;
    fs::remove_dir(root)
}
