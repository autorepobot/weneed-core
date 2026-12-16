// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Time window syntax and matching against a single, immutable POSIX time sample.
mod bundle;
mod calendar;
mod database;
mod leap;
mod posix;
mod tzif;
mod zone;

#[cfg(test)]
mod tests;

pub use database::{TimeZoneDatabase, read_local_time_zone};
use std::sync::{Arc, PoisonError, RwLock};
pub use zone::CompiledTimeZone;

/// Per-generation publication point. Only the owner probes the host.
#[derive(Debug, Default)]
pub struct LocalTimeZone(RwLock<Option<Arc<CompiledTimeZone>>>);

impl LocalTimeZone {
    pub fn publish(&self, zone: Arc<CompiledTimeZone>) {
        let old = self
            .0
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .replace(zone);
        drop(old);
    }

    #[must_use]
    pub fn snapshot(&self) -> Option<Arc<CompiledTimeZone>> {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// Effective POSIX time (including NTP adjustment) and the local offset at that
/// same instant. Missing local data propagates as UNKNOWN even under negation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RouteTime {
    unix_ms: i64,
    local_offset: Option<i32>,
}

impl RouteTime {
    #[must_use]
    pub fn new(unix_ms: i64, zone: Option<&CompiledTimeZone>) -> Self {
        Self {
            unix_ms,
            local_offset: zone.and_then(|zone| zone.offset_secs_at(unix_ms.div_euclid(1000))),
        }
    }
}

/// Day-of-week bit flags (`Mon=0 .. Sun=6`) for `timeWindow.days`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
#[repr(u8)]
pub enum Weekday {
    /// Monday (`"mon"`).
    Mon = 0,
    /// Tuesday (`"tue"`).
    Tue = 1,
    /// Wednesday (`"wed"`).
    Wed = 2,
    /// Thursday (`"thu"`).
    Thu = 3,
    /// Friday (`"fri"`).
    Fri = 4,
    /// Saturday (`"sat"`).
    Sat = 5,
    /// Sunday (`"sun"`).
    Sun = 6,
}

impl Weekday {
    /// All 7 days enabled bitmask (`0b0111_1111`).
    pub const ALL_MASK: u8 = 0x7f;

    /// Parses ASCII case-insensitive `"mon"`..`"sun"`.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        if raw.eq_ignore_ascii_case("mon") {
            Some(Self::Mon)
        } else if raw.eq_ignore_ascii_case("tue") {
            Some(Self::Tue)
        } else if raw.eq_ignore_ascii_case("wed") {
            Some(Self::Wed)
        } else if raw.eq_ignore_ascii_case("thu") {
            Some(Self::Thu)
        } else if raw.eq_ignore_ascii_case("fri") {
            Some(Self::Fri)
        } else if raw.eq_ignore_ascii_case("sat") {
            Some(Self::Sat)
        } else if raw.eq_ignore_ascii_case("sun") {
            Some(Self::Sun)
        } else {
            None
        }
    }

    /// Canonical lowercase configuration string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mon => "mon",
            Self::Tue => "tue",
            Self::Wed => "wed",
            Self::Thu => "thu",
            Self::Fri => "fri",
            Self::Sat => "sat",
            Self::Sun => "sun",
        }
    }

    /// Bit flag in `days_mask`.
    #[must_use]
    pub const fn bit(self) -> u8 {
        1_u8 << (self as u8)
    }

    /// Previous weekday (used for cross-midnight `timeWindow` spillover).
    #[must_use]
    pub const fn prev(self) -> Self {
        match self {
            Self::Mon => Self::Sun,
            Self::Tue => Self::Mon,
            Self::Wed => Self::Tue,
            Self::Thu => Self::Wed,
            Self::Fri => Self::Thu,
            Self::Sat => Self::Fri,
            Self::Sun => Self::Sat,
        }
    }

    /// Computes [`Weekday`] from days since Unix epoch (`1970-01-01` = Thursday).
    #[must_use]
    pub const fn from_unix_days(days: i64) -> Self {
        match (days + 3).rem_euclid(7) {
            0 => Self::Mon,
            1 => Self::Tue,
            2 => Self::Wed,
            3 => Self::Thu,
            4 => Self::Fri,
            5 => Self::Sat,
            _ => Self::Sun,
        }
    }
}

/// Parses `"HH:MM"` (24-hour `00:00..=23:59`) into minute-of-day (`0..1440`).
///
/// # Errors
/// Returns an error message when the format or range is invalid.
pub fn parse_hh_mm(raw: &str) -> Result<u16, String> {
    let Ok([h0, h1, colon, m0, m1]) = <[u8; 5]>::try_from(raw.as_bytes()) else {
        return Err(format!("time must use 24-hour HH:MM format, got {raw:?}"));
    };
    if colon != b':' {
        return Err(format!("time must use 24-hour HH:MM format, got {raw:?}"));
    }
    if !h0.is_ascii_digit() || !h1.is_ascii_digit() || !m0.is_ascii_digit() || !m1.is_ascii_digit()
    {
        return Err(format!("time must use 24-hour HH:MM digits, got {raw:?}"));
    }
    let hh = u16::from(h0 - b'0') * 10 + u16::from(h1 - b'0');
    let mm = u16::from(m0 - b'0') * 10 + u16::from(m1 - b'0');
    if hh > 23 || mm > 59 {
        return Err(format!("time must be between 00:00 and 23:59, got {raw:?}"));
    }
    Ok(hh * 60 + mm)
}

/// Validated `timeWindow[].timezone` specification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TimeZoneSpec {
    /// Uses the host snapshot captured at the beginning of the routing decision.
    Local,
    /// Fixed UTC offset (`"UTC"`, `"+08:00"`, `"-05:30"`).
    Fixed {
        /// Original validated name for diagnostics.
        label: Box<str>,
        /// Offset east of UTC in seconds.
        offset_secs: i32,
    },
    /// Compiled IANA / `TZif` / POSIX timezone.
    Compiled {
        /// Original validated timezone identifier.
        name: Box<str>,
        /// Compiled transition evaluator.
        zone: Arc<CompiledTimeZone>,
    },
}

impl TimeZoneSpec {
    /// Parses and validates `timezone` (`"local"`, `"UTC"`, `"[+-]HH:MM"`, or IANA tzdb name).
    ///
    /// # Errors
    /// Returns a configuration error message when `raw` is empty, malformed, or unknown.
    pub fn parse(raw: &str) -> Result<Self, String> {
        Self::parse_in(raw, &mut TimeZoneDatabase::default())
    }

    fn parse_in(raw: &str, database: &mut TimeZoneDatabase) -> Result<Self, String> {
        if raw.is_empty() {
            return Err("timezone must not be empty".to_owned());
        }
        if raw == "local" {
            return Ok(Self::Local);
        }
        if raw == "UTC" {
            return Ok(Self::Fixed {
                label: raw.into(),
                offset_secs: 0,
            });
        }
        if raw.starts_with('+') || raw.starts_with('-') {
            let secs = parse_fixed_utc_offset(raw)?;
            return Ok(Self::Fixed {
                label: raw.into(),
                offset_secs: secs,
            });
        }

        Ok(Self::Compiled {
            zone: database.named(raw)?,
            name: raw.into(),
        })
    }

    fn offset_at(&self, time: RouteTime) -> Option<i32> {
        match self {
            Self::Local => time.local_offset,
            Self::Fixed { offset_secs, .. } => Some(*offset_secs),
            Self::Compiled { zone, .. } => zone.offset_secs_at(time.unix_ms.div_euclid(1000)),
        }
    }
}

/// Validated `route.rules[].when.timeWindow[]` entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TimeWindowRule {
    /// Bitmask of enabled local weekdays (`Weekday::ALL_MASK` when omitted).
    pub days_mask: u8,
    /// Start minute-of-day (`0..1440`), inclusive.
    pub start_minute: u16,
    /// End minute-of-day (`0..1440`), exclusive (`start_minute != end_minute`).
    pub end_minute: u16,
    /// Timezone used to map UTC clock to local weekday + `HH:MM`.
    pub timezone: TimeZoneSpec,
}

impl TimeWindowRule {
    /// Parses and validates a single `timeWindow` object.
    ///
    /// # Errors
    /// Returns an error string when days, start/end format, `start == end`, or timezone is invalid.
    pub fn parse(
        days: Option<&[String]>,
        start: &str,
        end: &str,
        timezone: Option<&str>,
    ) -> Result<Self, String> {
        Self::parse_in(&mut TimeZoneDatabase::default(), days, start, end, timezone)
    }

    /// Parse using the cache owned by this configuration compilation.
    ///
    /// # Errors
    /// Rejects invalid days, clock intervals and timezone identifiers.
    pub fn parse_in(
        database: &mut TimeZoneDatabase,
        days: Option<&[String]>,
        start: &str,
        end: &str,
        timezone: Option<&str>,
    ) -> Result<Self, String> {
        let days_mask = match days {
            None => Weekday::ALL_MASK,
            Some([]) => return Err("timeWindow.days must not be empty".to_owned()),
            Some(items) => {
                let mut mask = 0_u8;
                for item in items {
                    let Some(wd) = Weekday::parse(item) else {
                        return Err(format!("unknown timeWindow weekday {item:?}"));
                    };
                    if mask & wd.bit() != 0 {
                        return Err(format!("duplicate timeWindow weekday {item:?}"));
                    }
                    mask |= wd.bit();
                }
                mask
            }
        };

        let start_minute = parse_hh_mm(start)?;
        let end_minute = parse_hh_mm(end)?;
        if start_minute == end_minute {
            return Err(format!(
                "timeWindow start ({start}) and end ({end}) must not be equal"
            ));
        }

        let tz_spec = match timezone {
            None => TimeZoneSpec::Local,
            Some(raw) => TimeZoneSpec::parse_in(raw, database)?,
        };

        Ok(Self {
            days_mask,
            start_minute,
            end_minute,
            timezone: tz_spec,
        })
    }

    /// Evaluate a half-open local time window using POSIX milliseconds.
    /// A missing offset is distinct from a non-match.
    #[must_use]
    pub fn matches_at(&self, time: RouteTime) -> Option<bool> {
        let utc_secs = time.unix_ms.div_euclid(1000);
        let offset_secs = self.timezone.offset_at(time)?;
        let local_secs = utc_secs.saturating_add(i64::from(offset_secs));
        let local_days = local_secs.div_euclid(86_400);
        let sec_of_day = local_secs.rem_euclid(86_400);
        let minute_of_day = u16::try_from(sec_of_day / 60).unwrap_or(1439);
        let today = Weekday::from_unix_days(local_days);

        Some(if self.start_minute < self.end_minute {
            (self.days_mask & today.bit() != 0)
                && minute_of_day >= self.start_minute
                && minute_of_day < self.end_minute
        } else {
            let yesterday = today.prev();
            ((self.days_mask & today.bit() != 0) && minute_of_day >= self.start_minute)
                || ((self.days_mask & yesterday.bit() != 0) && minute_of_day < self.end_minute)
        })
    }
}

fn parse_fixed_utc_offset(raw: &str) -> Result<i32, String> {
    if raw == "-00:00" {
        return Err("fixed UTC offset -00:00 is ambiguous; use UTC or +00:00".to_owned());
    }
    let Ok([sign_b, h0, h1, colon, m0, m1]) = <[u8; 6]>::try_from(raw.as_bytes()) else {
        return Err(format!(
            "fixed timezone offset must use ±HH:MM format, got {raw:?}"
        ));
    };
    if colon != b':' {
        return Err(format!(
            "fixed timezone offset must use ±HH:MM format, got {raw:?}"
        ));
    }
    let sign = match sign_b {
        b'+' => 1_i32,
        b'-' => -1_i32,
        _ => {
            return Err(format!(
                "fixed timezone offset must start with + or -, got {raw:?}"
            ));
        }
    };
    if !h0.is_ascii_digit() || !h1.is_ascii_digit() || !m0.is_ascii_digit() || !m1.is_ascii_digit()
    {
        return Err(format!("invalid digits in fixed timezone offset {raw:?}"));
    }
    let hh = i32::from(h0 - b'0') * 10 + i32::from(h1 - b'0');
    let mm = i32::from(m0 - b'0') * 10 + i32::from(m1 - b'0');
    if hh > 23 || mm > 59 {
        return Err(format!("fixed timezone offset out of range: {raw:?}"));
    }
    Ok(sign * (hh * 3600 + mm * 60))
}
