// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Expand local Windows schedules at refresh time, never while matching.
use time::{Date, Month, OffsetDateTime};
use weneed_network_source::windows_timezone::{ChangeDate, WindowsTimeZone, YearSettings};
use weneed_routing_core::CompiledTimeZone;

pub(super) fn probe(unix_ms: i64) -> Result<CompiledTimeZone, String> {
    let zone = WindowsTimeZone::current().map_err(|e| e.to_string())?;
    calendar(unix_ms, |year| zone.year(year).map_err(|e| e.to_string()))
}

fn calendar(
    unix_ms: i64,
    mut settings: impl FnMut(u16) -> Result<YearSettings, String>,
) -> Result<CompiledTimeZone, String> {
    let year = OffsetDateTime::from_unix_timestamp(unix_ms.div_euclid(1000))
        .map_err(|e| e.to_string())?
        .year();
    // The Windows API takes a local year. Cover both sides of a UTC year
    // boundary and refresh the entire calendar with one captured identity.
    let mut entries = Vec::with_capacity(9);
    let mut previous = None;
    for y in year - 1..=year + 1 {
        let rule = settings(u16::try_from(y).map_err(|e| e.to_string())?)?;
        previous = Some(append_year(&mut entries, previous, y, rule)?);
    }
    let start = entries.first().ok_or("empty calendar")?.0;
    let end = january_ms(year + 2)? - offset_ms(previous.ok_or("missing year")?);
    CompiledTimeZone::from_transitions_ms(start..end, entries)
}

fn offset_ms(seconds: i32) -> i64 {
    i64::from(seconds) * 1_000
}

fn january_ms(year: i32) -> Result<i64, String> {
    Ok(Date::from_calendar_date(year, Month::January, 1)
        .map_err(|e| e.to_string())?
        .midnight()
        .assume_utc()
        .unix_timestamp()
        * 1_000)
}

fn offset(bias: i32, adjustment: i32) -> Result<i32, String> {
    bias.checked_add(adjustment)
        .and_then(|m| m.checked_mul(-60))
        .filter(|n| (-86_400..=86_400).contains(n))
        .ok_or_else(|| "invalid Windows timezone bias".into())
}

fn append_year(
    entries: &mut Vec<(i64, i32)>,
    previous: Option<i32>,
    year: i32,
    rule: YearSettings,
) -> Result<i32, String> {
    let jan = january_ms(year)?;
    if rule.standard_date.month == 0 && rule.daylight_date.month == 0 {
        let fixed = offset(rule.bias, 0)?;
        entries.push((jan - offset_ms(previous.unwrap_or(fixed)), fixed));
        return Ok(fixed);
    }
    let standard = offset(rule.bias, rule.standard_bias)?;
    let daylight = offset(rule.bias, rule.daylight_bias)?;
    let enter = transition_ms(rule.daylight_date, year)? - offset_ms(standard);
    let leave = transition_ms(rule.standard_date, year)? - offset_ms(daylight);
    let initial = if enter < leave { standard } else { daylight };
    let start = jan - offset_ms(previous.unwrap_or(initial));
    let mut changes = [(enter, daylight), (leave, standard)];
    changes.sort_unstable_by_key(|entry| entry.0);
    // Some years begin with a January 1 midnight marker for the offset
    // already in effect. Inserting the opposite bias until that marker's
    // nominal UTC time would introduce a spurious clock change.
    let continues_previous =
        previous == Some(changes[0].1) && changes[0].0 + offset_ms(initial) == jan;
    if changes[0].0 > start && !continues_previous {
        entries.push((start, initial));
    }
    entries.extend(changes);
    Ok(initial)
}

fn transition_ms(change: ChangeDate, year: i32) -> Result<i64, String> {
    let month = u8::try_from(change.month)
        .ok()
        .and_then(|m| Month::try_from(m).ok())
        .ok_or("invalid Windows change month")?;
    let day = if change.year == 0 {
        if !(1..=5).contains(&change.day) || change.weekday > 6 {
            return Err("invalid Windows change week".into());
        }
        let first = Date::from_calendar_date(year, month, 1).map_err(|e| e.to_string())?;
        let wd = u16::from(first.weekday().number_days_from_sunday());
        let candidate = 1 + (change.weekday + 7 - wd) % 7 + 7 * (change.day - 1);
        if candidate > u16::from(month.length(year)) {
            candidate - 7
        } else {
            candidate
        }
    } else if year == i32::from(change.year) {
        change.day
    } else {
        return Err("Windows absolute transition has wrong year".into());
    };
    let byte = |v: u16| u8::try_from(v).map_err(|e| e.to_string());
    let date = Date::from_calendar_date(year, month, byte(day)?).map_err(|e| e.to_string())?;
    let wall = date
        .with_hms_milli(
            byte(change.hour)?,
            byte(change.minute)?,
            byte(change.second)?,
            change.millisecond,
        )
        .map_err(|e| e.to_string())?
        .assume_utc();
    Ok(wall.unix_timestamp() * 1_000 + i64::from(wall.millisecond()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn date(month: u16, day: u16) -> ChangeDate {
        ChangeDate {
            year: 0,
            month,
            day,
            weekday: 0,
            hour: 2,
            minute: 0,
            second: 0,
            millisecond: 0,
        }
    }

    #[test]
    fn local_schedules_cover_both_hemispheres_and_frozen_offsets() {
        let mut entries = Vec::new();
        let mut rule = YearSettings {
            bias: 300,
            standard_bias: 0,
            daylight_bias: -60,
            standard_date: date(11, 1),
            daylight_date: date(3, 2),
        };
        assert_eq!(
            append_year(&mut entries, None, 2024, rule).expect("north"),
            -18_000
        );
        assert_eq!(
            entries[1..],
            [(1_710_054_000_000, -14_400), (1_730_613_600_000, -18_000)]
        );
        rule.standard_date = date(4, 1);
        rule.daylight_date = date(10, 1);
        rule.bias = -600;
        entries.clear();
        assert_eq!(
            append_year(&mut entries, None, 2024, rule).expect("south"),
            39_600
        );
        assert_eq!(entries[1].1, 36_000);
        rule.daylight_date.month = 0;
        rule.standard_date.month = 0;
        entries.clear();
        assert_eq!(
            append_year(&mut entries, None, 2024, rule).expect("fixed"),
            36_000
        );
        assert_eq!(entries.len(), 1);
    }

    #[test]
    fn absolute_dates_and_final_week_are_distinct() {
        let last = transition_ms(date(3, 5), 2026).expect("last Sunday");
        let mut absolute = date(3, 29);
        absolute.year = 2026;
        assert_eq!(transition_ms(absolute, 2026).expect("absolute"), last);
        assert!(transition_ms(absolute, 2025).is_err());
    }

    #[test]
    fn windows_season_changes_keep_milliseconds_through_route_matching() {
        use weneed_routing_core::{RouteTime, TimeWindowRule};
        let midnight = ChangeDate {
            weekday: 4,
            hour: 23,
            minute: 59,
            second: 59,
            millisecond: 999,
            ..date(10, 5)
        };
        let egypt = YearSettings {
            bias: -120,
            standard_bias: 0,
            daylight_bias: -60,
            standard_date: midnight,
            daylight_date: ChangeDate {
                weekday: 5,
                hour: 0,
                ..date(4, 5)
            },
        };
        let at = 1_793_307_599_999;
        let zone = calendar(at, |_| Ok(egypt)).expect("Egypt calendar");
        let window = TimeWindowRule::parse(None, "23:59", "00:00", None).expect("midnight");
        for (ms, offset, hit) in [
            (at - 999, 10_800, true),
            (at - 1, 10_800, true),
            (at, 7_200, false),
            (at + 1, 7_200, false),
        ] {
            assert_eq!(zone.offset_secs_at_ms(ms), Some(offset), "{ms}");
            assert_eq!(
                window.matches_at(RouteTime::new(ms, Some(&zone))),
                Some(hit),
                "{ms}"
            );
        }
        let chile = YearSettings {
            bias: 240,
            standard_date: ChangeDate {
                month: 4,
                weekday: 6,
                day: 1,
                ..midnight
            },
            daylight_date: ChangeDate {
                month: 9,
                weekday: 6,
                day: 1,
                ..midnight
            },
            ..egypt
        };
        let zone = calendar(at, |_| Ok(chile)).expect("Chilean calendar");
        for (ms, before, after) in [
            (1_775_357_999_999, -10_800, -14_400),
            (1_788_667_199_999, -14_400, -10_800),
        ] {
            assert_eq!(zone.offset_secs_at_ms(ms - 1), Some(before));
            assert_eq!(zone.offset_secs_at_ms(ms), Some(after));
            assert_eq!(zone.offset_secs_at_ms(ms + 1), Some(after));
        }
    }

    #[test]
    fn january_marker_continues_brazilian_daylight_time_without_a_false_rollback() {
        let jan = 1_546_313_400_000;
        let base = YearSettings {
            bias: 240,
            standard_bias: 0,
            daylight_bias: -60,
            standard_date: date(2, 3),
            daylight_date: date(11, 1),
        };
        let zone = calendar(jan, |year| {
            Ok(match year {
                2018 => base,
                2019 => YearSettings {
                    standard_date: ChangeDate {
                        hour: 0,
                        ..date(2, 3)
                    },
                    daylight_date: ChangeDate {
                        hour: 0,
                        weekday: 2,
                        ..date(1, 1)
                    },
                    ..base
                },
                _ => YearSettings {
                    standard_date: date(0, 0),
                    daylight_date: date(0, 0),
                    ..base
                },
            })
        })
        .expect("2018 to 2020");
        for delta in [-1_800_001, -1_800_000, 0, 1_799_999, 1_800_000] {
            assert_eq!(
                zone.offset_secs_at_ms(jan + delta),
                Some(-10_800),
                "{delta}"
            );
        }
        assert_eq!(zone.offset_secs_at_ms(1_550_372_399_999), Some(-10_800));
        assert_eq!(zone.offset_secs_at_ms(1_550_372_400_000), Some(-14_400));
    }

    #[test]
    fn invalid_milliseconds_are_rejected_and_subsecond_changes_are_not_rounded() {
        let mut change = date(3, 1);
        let initial = transition_ms(change, 2026).expect("whole second");
        change.millisecond = 1;
        assert_eq!(transition_ms(change, 2026).expect("one ms"), initial + 1);
        change.millisecond = 1_000;
        assert!(transition_ms(change, 2026).is_err());
    }

    #[test]
    fn active_windows_calendar_is_available() {
        let now = crate::system_now_unix_ms();
        let zone = probe(now).expect("native Windows timezone");
        assert!(zone.offset_secs_at_ms(now).is_some());
    }
}
