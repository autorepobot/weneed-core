// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::calendar::days_from_civil;
use super::tzif::TzifZone;
use super::*;
mod footer;
mod leap;
mod posix_rules;
mod snapshots;

fn at(time: i64) -> RouteTime {
    RouteTime::new(time, None)
}

#[test]
fn validates_time_window_syntax_and_boundaries() {
    assert!(TimeWindowRule::parse(None, "09:00", "09:00", Some("UTC")).is_err());
    assert!(TimeWindowRule::parse(None, "24:00", "01:00", Some("UTC")).is_err());
    assert!(TimeWindowRule::parse(None, "09:00", "18:00", Some("Mars/Olympus")).is_err());
    assert!(TimeWindowRule::parse(None, "09:00", "18:00", Some("../etc/passwd")).is_err());
    assert!(TimeWindowRule::parse(None, "09:00", "18:00", Some("-00:00")).is_err());
    assert!(TimeWindowRule::parse(Some(&[]), "09:00", "18:00", Some("UTC")).is_err());
    assert!(
        TimeWindowRule::parse(
            Some(&["mon".to_owned(), "MON".to_owned()]),
            "09:00",
            "18:00",
            Some("UTC"),
        )
        .is_err()
    );

    let tw = TimeWindowRule::parse(
        Some(&["Mon".to_owned(), "fri".to_owned()]),
        "09:00",
        "18:00",
        Some("+08:00"),
    )
    .expect("valid timeWindow");

    // 2026-11-30 is Monday. 09:00 +08:00 == 01:00 UTC.
    let mon_0859_utc = (days_from_civil(2026, 11, 30) * 86_400 + 59 * 60) * 1000;
    let mon_0900_utc = (days_from_civil(2026, 11, 30) * 86_400 + 3600) * 1000;
    let mon_1759_utc = (days_from_civil(2026, 11, 30) * 86_400 + 9 * 3600 + 59 * 60) * 1000;
    let mon_1800_utc = (days_from_civil(2026, 11, 30) * 86_400 + 10 * 3600) * 1000;
    assert!(!tw.matches_at(at(mon_0859_utc)).expect("clock available"));
    assert!(tw.matches_at(at(mon_0900_utc)).expect("clock available"));
    assert!(tw.matches_at(at(mon_1759_utc)).expect("clock available"));
    assert!(!tw.matches_at(at(mon_1800_utc)).expect("clock available"));

    // Cross-midnight window Fri 22:00..02:00 matches Friday 23:30 and Saturday 01:59, not Saturday 02:00.
    let cross = TimeWindowRule::parse(
        Some(&["fri".to_owned()]),
        "22:00",
        "02:00",
        Some("Asia/Shanghai"),
    )
    .expect("cross midnight window");
    // 2026-12-04 is Friday. 22:00 CST (+08) = 14:00 UTC.
    let fri_2200_cst = (days_from_civil(2026, 12, 4) * 86_400 + 14 * 3600) * 1000;
    // 2026-12-05 is Saturday 01:59 CST = Friday 17:59 UTC.
    let sat_0159_cst = (days_from_civil(2026, 12, 4) * 86_400 + 17 * 3600 + 59 * 60) * 1000;
    let sat_0200_cst = (days_from_civil(2026, 12, 4) * 86_400 + 18 * 3600) * 1000;
    let thu_2300_cst = (days_from_civil(2026, 12, 3) * 86_400 + 15 * 3600) * 1000;
    assert!(cross.matches_at(at(fri_2200_cst)).expect("clock available"));
    assert!(cross.matches_at(at(sat_0159_cst)).expect("clock available"));
    assert!(!cross.matches_at(at(sat_0200_cst)).expect("clock available"));
    assert!(!cross.matches_at(at(thu_2300_cst)).expect("clock available"));
}

#[test]
fn evaluates_dst_transitions() {
    let ny = TimeZoneSpec::parse("America/New_York").expect("New_York exists");
    // 2026-03-08: US DST springs forward at 02:00 EST (07:00 UTC) from -5h to -4h.
    let before_spring = days_from_civil(2026, 3, 8) * 86_400 + 6 * 3600 + 59 * 60;
    let at_spring = days_from_civil(2026, 3, 8) * 86_400 + 7 * 3600;
    assert_eq!(
        ny.offset_at(at(before_spring * 1000))
            .expect("covered transition"),
        -5 * 3600
    );
    assert_eq!(
        ny.offset_at(at(at_spring * 1000))
            .expect("covered transition"),
        -4 * 3600
    );

    // Southern hemisphere: Sydney switches from AEDT (+11h) to AEST (+10h) on first Sunday of April (2026-04-05 03:00 AEDT = 2026-04-04 16:00 UTC).
    let syd = TimeZoneSpec::parse("Australia/Sydney").expect("Sydney exists");
    let before_fall = days_from_civil(2026, 4, 4) * 86_400 + 15 * 3600 + 59 * 60;
    let at_fall = days_from_civil(2026, 4, 4) * 86_400 + 16 * 3600;
    assert_eq!(
        syd.offset_at(at(before_fall * 1000))
            .expect("covered transition"),
        11 * 3600
    );
    assert_eq!(
        syd.offset_at(at(at_fall * 1000))
            .expect("covered transition"),
        10 * 3600
    );
}

#[test]
fn parses_minimal_tzif_v2_stream() {
    // Historical type zero differs from the winter offset in the future rules.
    let mut blob = Vec::new();
    let write_hdr = |buf: &mut Vec<u8>, ver: u8, timecnt: u32, typecnt: u32| {
        buf.extend_from_slice(b"TZif");
        buf.push(ver);
        buf.extend_from_slice(&[0_u8; 15]);
        buf.extend_from_slice(&0_u32.to_be_bytes());
        buf.extend_from_slice(&0_u32.to_be_bytes());
        buf.extend_from_slice(&0_u32.to_be_bytes());
        buf.extend_from_slice(&timecnt.to_be_bytes());
        buf.extend_from_slice(&typecnt.to_be_bytes());
        buf.extend_from_slice(&4_u32.to_be_bytes());
    };
    // v1 compatibility block (0 transitions, 1 type, 4 char)
    write_hdr(&mut blob, b'2', 0, 1);
    blob.extend_from_slice(&3600_i32.to_be_bytes());
    blob.push(0);
    blob.push(0);
    blob.extend_from_slice(b"CET\0");

    // v2 block: 1 transition at t=1000 to type 1 (+7200)
    write_hdr(&mut blob, b'2', 1, 2);
    blob.extend_from_slice(&1000_i64.to_be_bytes());
    blob.push(1);
    blob.extend_from_slice(&7200_i32.to_be_bytes());
    blob.push(1);
    blob.push(0);
    blob.extend_from_slice(&3600_i32.to_be_bytes());
    blob.push(0);
    blob.push(0);
    blob.extend_from_slice(b"CET\0");
    blob.extend_from_slice(b"\nCET-1CEST,M3.5.0,M10.5.0/3\n");

    let parsed = TzifZone::parse(&blob).expect("valid tzif2");
    assert_eq!(parsed.offset_secs_at(999), Some(7200));
    assert_eq!(parsed.offset_secs_at(1000), Some(3600));
    // After t=1000 (1970-01-01 00:16:40 UTC), beyond transitions[0] falls back to POSIX footer.
    let winter_2026 = days_from_civil(2026, 1, 15) * 86_400;
    let summer_2026 = days_from_civil(2026, 7, 15) * 86_400;
    assert_eq!(parsed.offset_secs_at(winter_2026), Some(3600));
    assert_eq!(parsed.offset_secs_at(summer_2026), Some(7200));
}
