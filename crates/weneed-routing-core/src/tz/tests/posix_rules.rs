// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{CompiledTimeZone, days_from_civil};

#[test]
fn julian_intervals_covering_both_year_lengths_stay_on_daylight_time() {
    for (expression, expected) in [
        ("EST5EDT,0/0,J365/25", -14_400),
        ("XXX3EDT4,0/0,J365/23", -14_400),
        ("XXX-2<+01>-1,0/0,J365/23", 3600),
        ("WART4WARST,J1/-4,J365/21", -10_800),
        ("XXX3EDT4,J1/0,365/23", -14_400),
        ("XXX3EDT4,J2/-24,J365/23", -14_400),
        ("XXX3EDT4,J1/-167:59:59,J365/167:59:59", -14_400),
    ] {
        let zone = CompiledTimeZone::from_posix(expression).expect("permanent daylight rule");
        for year in 2000..2400 {
            let jan = days_from_civil(year, 1, 1) * 86_400;
            for delta in [
                -1,
                0,
                1,
                10_799,
                10_800,
                10_801,
                17_999,
                18_000,
                18_001,
                86_400,
                4 * 86_400,
                7 * 86_400,
                9 * 86_400,
                182 * 86_400,
            ] {
                assert_eq!(
                    zone.offset_secs_at(jan + delta),
                    Some(expected),
                    "{expression} {year} {delta}"
                );
            }
        }
    }
}

#[test]
fn even_a_one_second_standard_interval_must_survive() {
    let boundary = days_from_civil(2025, 1, 1) * 86_400 + 3 * 3600;
    for (expression, start) in [
        ("XXX3EDT4,0/0,J365/22:59:59", boundary - 1),
        ("XXX3EDT4,0/0:00:01,J365/23", boundary),
    ] {
        let zone = CompiledTimeZone::from_posix(expression).expect("short standard interval");
        assert_eq!(zone.offset_secs_at(start - 1), Some(-14_400));
        assert_eq!(zone.offset_secs_at(start), Some(-10_800));
        assert_eq!(zone.offset_secs_at(start + 1), Some(-14_400));
    }
    // Day 364 reaches December 31 only in common years.
    let zone = CompiledTimeZone::from_posix("XXX3EDT4,0/0,364/23").expect("year-dependent gap");
    assert_eq!(zone.offset_secs_at(boundary - 1), Some(-10_800));
    assert_eq!(zone.offset_secs_at(boundary), Some(-14_400));
}

#[test]
fn negative_daylight_and_fractional_offsets_keep_their_transition_times() {
    let ireland = CompiledTimeZone::from_posix("IST-1GMT0,M10.5.0,M3.5.0/1").expect("Ireland");
    let spring = days_from_civil(2026, 3, 29) * 86_400 + 3600;
    let autumn = days_from_civil(2026, 10, 25) * 86_400 + 3600;
    for (at, offset) in [
        (spring - 1, 0),
        (spring, 3600),
        (autumn - 1, 3600),
        (autumn, 0),
    ] {
        assert_eq!(ireland.offset_secs_at(at), Some(offset));
    }
    for (rule, january, july) in [
        ("<+1030>-10:30<+11>-11,M10.1.0,M4.1.0", 39_600, 37_800),
        (
            "<+1245>-12:45<+1345>,M9.5.0/2:45,M4.1.0/3:45",
            49_500,
            45_900,
        ),
        ("XXX-24:59:59YYY,M3.2.0,M11.1.0", 89_999, 93_599),
    ] {
        let zone = CompiledTimeZone::from_posix(rule).expect("non-hour offset");
        assert_eq!(
            zone.offset_secs_at(days_from_civil(2026, 1, 1) * 86_400),
            Some(january)
        );
        assert_eq!(
            zone.offset_secs_at(days_from_civil(2026, 7, 1) * 86_400),
            Some(july)
        );
    }
}

#[test]
fn calendar_year_can_reverse_the_order_of_julian_transitions() {
    let zone = CompiledTimeZone::from_posix("STD-15DST-17,J61/0,60/21").expect("mixed dates");
    for (year, month, day, hour, offset) in [
        (2000, 1, 1, 0, 15),
        (2000, 3, 1, 4, 15),
        (2000, 3, 1, 9, 17),
        (2001, 1, 1, 0, 17),
        (2001, 3, 2, 4, 15),
    ] {
        let at = days_from_civil(year, month, day) * 86_400 + hour * 3600;
        assert_eq!(zone.offset_secs_at(at), Some(offset * 3600));
    }
}
