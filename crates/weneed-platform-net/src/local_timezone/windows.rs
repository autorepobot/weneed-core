// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Expand local Windows schedules at refresh time, never while matching.
use time::{Date, Month, OffsetDateTime};
use weneed_network_source::windows_timezone::{ChangeDate, WindowsTimeZone, YearSettings};
use weneed_routing_core::CompiledTimeZone;

pub(super) fn probe(unix_ms: i64) -> Result<CompiledTimeZone, String> {
    let year = OffsetDateTime::from_unix_timestamp(unix_ms.div_euclid(1000))
        .map_err(|e| e.to_string())?
        .year();
    let zone = WindowsTimeZone::current().map_err(|e| e.to_string())?;
    // The Windows API takes a local year. Cover both sides of a UTC year
    // boundary and refresh the entire calendar with one captured identity.
    let mut entries = Vec::with_capacity(9);
    let mut previous = None;
    for y in year - 1..=year + 1 {
        let settings = zone
            .year(u16::try_from(y).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        previous = Some(append_year(&mut entries, previous, y, settings)?);
    }
    let start = entries.first().ok_or("empty calendar")?.0;
    let end = january(year + 2)? - i64::from(previous.ok_or("missing year")?);
    CompiledTimeZone::from_transitions(start..end, entries)
}

fn january(year: i32) -> Result<i64, String> {
    Ok(Date::from_calendar_date(year, Month::January, 1)
        .map_err(|e| e.to_string())?
        .midnight()
        .assume_utc()
        .unix_timestamp())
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
    let jan = january(year)?;
    if rule.standard_date.month == 0 && rule.daylight_date.month == 0 {
        let fixed = offset(rule.bias, 0)?;
        entries.push((jan - i64::from(previous.unwrap_or(fixed)), fixed));
        return Ok(fixed);
    }
    let standard = offset(rule.bias, rule.standard_bias)?;
    let daylight = offset(rule.bias, rule.daylight_bias)?;
    let enter = transition(rule.daylight_date, year)? - i64::from(standard);
    let leave = transition(rule.standard_date, year)? - i64::from(daylight);
    let initial = if enter < leave { standard } else { daylight };
    let start = jan - i64::from(previous.unwrap_or(initial));
    let mut changes = [(enter, daylight), (leave, standard)];
    changes.sort_unstable_by_key(|entry| entry.0);
    if changes[0].0 > start {
        entries.push((start, initial));
    }
    entries.extend(changes);
    Ok(initial)
}

fn transition(change: ChangeDate, year: i32) -> Result<i64, String> {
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
    Ok(date
        .with_hms(
            byte(change.hour)?,
            byte(change.minute)?,
            byte(change.second)?,
        )
        .map_err(|e| e.to_string())?
        .assume_utc()
        .unix_timestamp())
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
            [(1_710_054_000, -14_400), (1_730_613_600, -18_000)]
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
        let last = transition(date(3, 5), 2026).expect("last Sunday");
        let mut absolute = date(3, 29);
        absolute.year = 2026;
        assert_eq!(transition(absolute, 2026).expect("absolute"), last);
        assert!(transition(absolute, 2025).is_err());
    }

    #[test]
    fn active_windows_calendar_is_available() {
        let now = crate::system_now_unix_ms();
        let zone = probe(now).expect("native Windows timezone");
        assert!(zone.offset_secs_at(now.div_euclid(1000)).is_some());
    }
}
