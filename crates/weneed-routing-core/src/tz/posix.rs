// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! POSIX TZ expressions and recurring transition dates.

use super::calendar::{civil_from_days, days_from_civil, days_in_month, is_leap_year};

/// POSIX TZ DST rule date specification (`Mm.n.d`, `Jn`, or `n`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PosixRuleDate {
    /// 1-based Julian day `1..=365`, ignoring Feb 29.
    JulianNoLeap(u16),
    /// 0-based Julian day `0..=365`, counting Feb 29 in leap years.
    JulianZeroBased(u16),
    /// `Mm.n.d`: month `1..=12`, week `1..=5` (`5` = last), weekday `0..=6` (`0` = Sunday).
    MonthWeekDay { month: u32, week: u32, weekday: u8 },
}

/// Single POSIX TZ transition rule (`date[/time]`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PosixTransition {
    date: PosixRuleDate,
    /// Seconds relative to local wall `00:00:00` of the matched day (can be negative or `>= 86400` in `TZif` v3).
    time_secs: i32,
}

/// Only the type and its availability are needed after footer validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Offset {
    seconds: i32,
    daylight: bool,
    unspecified: bool,
}

/// Parsed RFC 9636 POSIX TZ rule string (for fixed zones and DST transitions).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct PosixTzRule {
    base: Offset,
    seasonal: Option<(Offset, PosixTransition, PosixTransition)>,
}

/// Borrow designations during decoding so routes do not retain abbreviation strings.
pub(super) struct ParsedRule<'a> {
    pub(super) rule: PosixTzRule,
    standard: &'a [u8],
    daylight: &'a [u8],
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum TransitionHours {
    Posix,
    Extended,
}

impl<'a> ParsedRule<'a> {
    pub(super) fn parse(input: &'a str, hours: TransitionHours) -> Result<Self, String> {
        let bytes = input.as_bytes();
        let (standard, end) = parse_posix_abbr(bytes, 0)?;
        let (std_offset_secs, mut pos) = parse_posix_offset(bytes, end)?;
        let base = Offset {
            seconds: std_offset_secs,
            daylight: false,
            unspecified: standard == b"-00",
        };

        if pos == bytes.len() {
            return Ok(Self {
                rule: PosixTzRule {
                    base,
                    seasonal: None,
                },
                standard,
                daylight: b"",
            });
        }

        // DST section present
        let (daylight, end) = parse_posix_abbr(bytes, pos)?;
        pos = end;
        let dst_offset_secs = if bytes.get(pos).is_some_and(|&b| b != b',') {
            let (off, after_off) = parse_posix_offset(bytes, pos)?;
            pos = after_off;
            off
        } else {
            std_offset_secs.saturating_add(3600)
        };

        if bytes.get(pos) != Some(&b',') {
            return Err(format!(
                "missing DST transition rules in POSIX TZ {input:?}"
            ));
        }
        pos += 1;
        let rest_bytes = bytes
            .get(pos..)
            .ok_or_else(|| format!("missing DST transition rules in POSIX TZ {input:?}"))?;
        let rest = std::str::from_utf8(rest_bytes)
            .map_err(|_| "non-UTF8 POSIX TZ transition rule".to_owned())?;
        let Some((start_raw, end_raw)) = rest.split_once(',') else {
            return Err(format!("missing end rule in POSIX TZ {input:?}"));
        };
        if end_raw.contains(',') {
            return Err(format!("unexpected extra comma in POSIX TZ {input:?}"));
        }

        let start = parse_posix_transition(start_raw, hours)?;
        let end = parse_posix_transition(end_raw, hours)?;
        let dst = Offset {
            seconds: dst_offset_secs,
            daylight: true,
            unspecified: daylight == b"-00",
        };
        let rule = if covers_full_year(start, end, base.seconds, dst.seconds) {
            PosixTzRule {
                base: dst,
                seasonal: None,
            }
        } else {
            PosixTzRule {
                base,
                seasonal: Some((dst, start, end)),
            }
        };
        Ok(Self {
            rule,
            standard,
            daylight,
        })
    }

    pub(super) fn type_at(&self, posix: i64) -> (i32, bool, &'a [u8]) {
        let active = self.rule.active(posix);
        let name = if active.daylight {
            self.daylight
        } else {
            self.standard
        };
        (active.seconds, active.daylight, name)
    }
}

impl PosixTzRule {
    pub(super) fn parse(input: &str) -> Result<Self, String> {
        Ok(ParsedRule::parse(input, TransitionHours::Extended)?.rule)
    }

    pub(super) fn offset_secs_at(&self, utc_secs: i64) -> i32 {
        self.active(utc_secs).seconds
    }

    pub(super) fn tzif_offset_at(&self, posix: i64) -> Option<i32> {
        let active = self.active(posix);
        (!active.unspecified).then_some(active.seconds)
    }

    fn active(&self, utc_secs: i64) -> Offset {
        let Some((dst, start_rule, end_rule)) = self.seasonal else {
            return self.base;
        };

        // Determine approximate UTC year and scan adjacent years [y-1, y+1] so boundary
        // transitions (including negative/24+/Dec31/Jan1 times) are exact.
        let approx_days = utc_secs.div_euclid(86_400);
        let (approx_year, _, _) = civil_from_days(approx_days);

        let mut transitions = [(0_i64, self.base); 6];
        for (year, pair) in [approx_year - 1, approx_year, approx_year + 1]
            .into_iter()
            .zip(transitions.as_chunks_mut::<2>().0)
        {
            pair[0] = (
                start_rule
                    .local_wall_seconds_in_year(year)
                    .saturating_sub(i64::from(self.base.seconds)),
                dst,
            );
            pair[1] = (
                end_rule
                    .local_wall_seconds_in_year(year)
                    .saturating_sub(i64::from(dst.seconds)),
                self.base,
            );
        }

        transitions.sort_by_key(|(utc, _)| *utc);

        let idx = transitions.partition_point(|(utc, _)| *utc <= utc_secs);
        if let Some(&(_, offset)) = idx.checked_sub(1).and_then(|prev| transitions.get(prev)) {
            offset
        } else if transitions[0].1.daylight {
            self.base
        } else {
            dst
        }
    }
}

fn parse_posix_abbr(bytes: &[u8], start: usize) -> Result<(&[u8], usize), String> {
    let Some(&first) = bytes.get(start) else {
        return Err("missing POSIX TZ abbreviation".to_owned());
    };
    if first == b'<' {
        let mut pos = start + 1;
        while let Some(&byte) = bytes.get(pos) {
            if byte == b'>' {
                break;
            }
            if !matches!(byte, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'-') {
                return Err("invalid character inside quoted POSIX TZ abbreviation".to_owned());
            }
            pos += 1;
        }
        if bytes.get(pos) != Some(&b'>') || pos < start + 4 {
            return Err("unterminated or short quoted POSIX TZ abbreviation".to_owned());
        }
        return Ok((&bytes[start + 1..pos], pos + 1));
    }
    let mut pos = start;
    while bytes.get(pos).is_some_and(u8::is_ascii_alphabetic) {
        pos += 1;
    }
    if pos < start + 3 {
        return Err("POSIX TZ unquoted abbreviation must have at least 3 ASCII letters".to_owned());
    }
    Ok((&bytes[start..pos], pos))
}

fn parse_posix_offset(bytes: &[u8], mut pos: usize) -> Result<(i32, usize), String> {
    let Some(&first) = bytes.get(pos) else {
        return Err("missing POSIX TZ offset".to_owned());
    };
    // POSIX TZ offset sign is west-positive, so east-positive UTC offset negates it.
    let west_sign = match first {
        b'+' => {
            pos += 1;
            1_i32
        }
        b'-' => {
            pos += 1;
            -1_i32
        }
        _ => 1_i32,
    };
    let (secs, next_pos) = parse_hms_duration(bytes, pos, 24)?;
    Ok((-(west_sign * secs), next_pos))
}

fn parse_hms_duration(bytes: &[u8], start: usize, max_hours: i32) -> Result<(i32, usize), String> {
    let mut pos = start;
    let mut hours = 0_i32;
    let h_start = pos;
    while let Some(&byte) = bytes.get(pos) {
        if !byte.is_ascii_digit() {
            break;
        }
        hours = hours
            .checked_mul(10)
            .and_then(|v| v.checked_add(i32::from(byte - b'0')))
            .ok_or_else(|| "POSIX TZ hour overflow".to_owned())?;
        if hours > max_hours {
            return Err("POSIX TZ hour out of range".to_owned());
        }
        pos += 1;
    }
    if pos == h_start {
        return Err("missing hours in POSIX TZ time".to_owned());
    }
    let mut mins = 0_i32;
    let mut secs = 0_i32;
    if bytes.get(pos) == Some(&b':') {
        pos += 1;
        mins = parse_two_digit_lt60(bytes, &mut pos)?;
        if bytes.get(pos) == Some(&b':') {
            pos += 1;
            secs = parse_two_digit_lt60(bytes, &mut pos)?;
        }
    }
    Ok((hours * 3600 + mins * 60 + secs, pos))
}

fn parse_two_digit_lt60(bytes: &[u8], pos: &mut usize) -> Result<i32, String> {
    let start = *pos;
    let mut val = 0_i32;
    while (*pos - start) < 2
        && let Some(&byte) = bytes.get(*pos)
        && byte.is_ascii_digit()
    {
        val = val * 10 + i32::from(byte - b'0');
        *pos += 1;
    }
    if *pos - start != 2 || val >= 60 {
        return Err("invalid minutes/seconds in POSIX TZ".to_owned());
    }
    Ok(val)
}

fn parse_posix_transition(raw: &str, hours: TransitionHours) -> Result<PosixTransition, String> {
    let (date_raw, time_raw) = match raw.split_once('/') {
        Some((d, t)) => (d, Some(t)),
        None => (raw, None),
    };

    let date = if let Some(rest) = date_raw.strip_prefix('M') {
        let mut parts = rest.split('.');
        let month: u32 = parts
            .next()
            .and_then(|v| v.parse().ok())
            .filter(|&m| (1..=12).contains(&m))
            .ok_or_else(|| format!("invalid month in POSIX rule {raw:?}"))?;
        let week: u32 = parts
            .next()
            .and_then(|v| v.parse().ok())
            .filter(|&w| (1..=5).contains(&w))
            .ok_or_else(|| format!("invalid week in POSIX rule {raw:?}"))?;
        let weekday: u8 = parts
            .next()
            .and_then(|v| v.parse().ok())
            .filter(|&d| d <= 6)
            .ok_or_else(|| format!("invalid weekday in POSIX rule {raw:?}"))?;
        if parts.next().is_some() {
            return Err(format!("trailing components in POSIX rule {raw:?}"));
        }
        PosixRuleDate::MonthWeekDay {
            month,
            week,
            weekday,
        }
    } else if let Some(j) = date_raw.strip_prefix('J') {
        let day: u16 = j
            .parse()
            .ok()
            .filter(|&d| (1..=365).contains(&d))
            .ok_or_else(|| format!("invalid Jn day in POSIX rule {raw:?}"))?;
        PosixRuleDate::JulianNoLeap(day)
    } else {
        let day: u16 = date_raw
            .parse()
            .ok()
            .filter(|&d| d <= 365)
            .ok_or_else(|| format!("invalid Julian day in POSIX rule {raw:?}"))?;
        PosixRuleDate::JulianZeroBased(day)
    };

    let time_secs = if let Some(t) = time_raw {
        let tb = t.as_bytes();
        let (sign, start, limit) = match (hours, tb.first()) {
            (TransitionHours::Posix, _) => (1_i32, 0, 24),
            (_, Some(b'+')) => (1, 1, 167),
            (_, Some(b'-')) => (-1, 1, 167),
            _ => (1, 0, 167),
        };
        let (dur, end_pos) = parse_hms_duration(tb, start, limit)?;
        if end_pos != tb.len() {
            return Err(format!("trailing characters in POSIX time {raw:?}"));
        }
        sign * dur
    } else {
        2 * 3600
    };

    Ok(PosixTransition { date, time_secs })
}

// A previous year's end must not override an overlapping start. Julian rules
// have only two calendar shapes. Check both on the UTC timeline, including
// negative daylight adjustments and times outside their nominal day.
fn covers_full_year(
    start: PosixTransition,
    end: PosixTransition,
    standard: i32,
    daylight: i32,
) -> bool {
    if matches!(start.date, PosixRuleDate::MonthWeekDay { .. })
        || matches!(end.date, PosixRuleDate::MonthWeekDay { .. })
    {
        return false;
    }
    [2000, 2001].into_iter().all(|year| {
        let from = start.local_wall_seconds_in_year(year) - i64::from(standard);
        let until = end.local_wall_seconds_in_year(year) - i64::from(daylight);
        let days = if is_leap_year(year) { 366 } else { 365 };
        until - from >= days * 86_400
    })
}

impl PosixTransition {
    fn local_wall_seconds_in_year(self, year: i64) -> i64 {
        let jan1_days = days_from_civil(year, 1, 1);
        let day_in_epoch = match self.date {
            PosixRuleDate::JulianZeroBased(n) => jan1_days + i64::from(n),
            PosixRuleDate::JulianNoLeap(j) => {
                // J60 is always March 1 regardless of leap year.
                let mut offset = i64::from(j - 1);
                if is_leap_year(year) && j >= 60 {
                    offset += 1;
                }
                jan1_days + offset
            }
            PosixRuleDate::MonthWeekDay {
                month,
                week,
                weekday,
            } => {
                let first_day = days_from_civil(year, month, 1);
                // Unix epoch weekday with Sunday = 0 .. Saturday = 6.
                let first_sun0 = (first_day + 4).rem_euclid(7);
                let target_sun0 = i64::from(weekday);
                let first_match = first_day + (target_sun0 - first_sun0).rem_euclid(7);
                if week == 5 {
                    let dim = i64::from(days_in_month(year, month));
                    let month_end = first_day + dim - 1;
                    let mut candidate = first_match;
                    while candidate + 7 <= month_end {
                        candidate += 7;
                    }
                    candidate
                } else {
                    first_match + i64::from(week - 1) * 7
                }
            }
        };
        day_in_epoch
            .saturating_mul(86_400)
            .saturating_add(i64::from(self.time_secs))
    }
}
