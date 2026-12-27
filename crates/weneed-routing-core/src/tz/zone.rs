// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Immutable time zone evaluators shared by route decisions.

use super::posix::PosixTzRule;
use super::tzif::TzifZone;
use std::ops::Range;
use std::sync::Arc;

#[derive(Debug, Eq, PartialEq)]
enum Rules {
    Posix(PosixTzRule),
    Tzif(TzifZone),
    Partial {
        primary: Arc<TzifZone>,
        supplement: Option<Box<TzifZone>>,
    },
    Calendar(HostCalendar),
}

#[derive(Debug, Eq, PartialEq)]
struct HostCalendar {
    range_ms: Range<i64>,
    entries: Box<[(i64, i32)]>,
}

impl HostCalendar {
    fn offset_secs_at_ms(&self, unix_ms: i64) -> Option<i32> {
        if !self.range_ms.contains(&unix_ms) {
            return None;
        }
        let index = self.entries.partition_point(|&(at_ms, _)| at_ms <= unix_ms);
        Some(self.entries[index.checked_sub(1)?].1)
    }
}

/// An immutable timezone evaluated against the POSIX clock, excluding leap seconds.
#[derive(Debug, Eq, PartialEq)]
pub struct CompiledTimeZone {
    rules: Rules,
}

impl CompiledTimeZone {
    // Android aliases can share every transition in the file. Only the
    // optional supplement outside its coverage depends on the requested ID.
    #[cfg(any(target_os = "android", test))]
    pub(super) fn for_alias(self: &Arc<Self>, name: &str) -> Result<Arc<Self>, String> {
        if let Rules::Partial { primary, .. } = &self.rules {
            return Self::partial(Arc::clone(primary), Some(name)).map(Arc::new);
        }
        Ok(Arc::clone(self))
    }

    /// Parse an explicit POSIX TZ expression from a host setting.
    ///
    /// # Errors
    /// Returns an error for malformed or incomplete expressions.
    pub fn from_posix(text: &str) -> Result<Self, String> {
        Ok(Self {
            rules: Rules::Posix(PosixTzRule::parse(text)?),
        })
    }

    /// Decode host `TZif` data, optionally supplementing unavailable periods by zone ID.
    ///
    /// # Errors
    /// Returns an error for malformed data, including malformed nonempty footers.
    pub fn from_tzif(data: &[u8], name: Option<&str>) -> Result<Self, String> {
        let zone = TzifZone::parse(data)?;
        if zone.partial() {
            return Self::partial(Arc::new(zone), name);
        }
        Ok(Self {
            rules: Rules::Tzif(zone),
        })
    }

    fn partial(primary: Arc<TzifZone>, name: Option<&str>) -> Result<Self, String> {
        let supplement = name
            .and_then(super::bundle::lookup)
            .map(TzifZone::parse)
            .transpose()?
            .map(Box::new);
        Ok(Self {
            rules: Rules::Partial {
                primary,
                supplement,
            },
        })
    }

    /// Build a bounded calendar of (POSIX millisecond, seconds east of UTC)
    /// pairs with an initial entry at the start of the millisecond range.
    ///
    /// # Errors
    /// Rejects unordered, empty and out-of-range input.
    pub fn from_transitions_ms(
        range_ms: Range<i64>,
        entries: Vec<(i64, i32)>,
    ) -> Result<Self, String> {
        if entries.first().map(|entry| entry.0) != Some(range_ms.start)
            || entries.last().is_none_or(|entry| entry.0 >= range_ms.end)
            || entries.windows(2).any(|pair| pair[0].0 >= pair[1].0)
        {
            return Err("invalid host calendar boundaries".into());
        }
        Ok(Self {
            rules: Rules::Calendar(HostCalendar {
                range_ms,
                entries: entries.into_boxed_slice(),
            }),
        })
    }

    /// Look up a POSIX millisecond without rounding host calendar changes.
    #[must_use]
    pub fn offset_secs_at_ms(&self, unix_ms: i64) -> Option<i32> {
        match &self.rules {
            Rules::Calendar(calendar) => calendar.offset_secs_at_ms(unix_ms),
            _ => self.offset_secs_at(unix_ms.div_euclid(1000)),
        }
    }

    /// Return seconds east of UTC at a whole POSIX second, or no offset outside coverage.
    #[must_use]
    pub fn offset_secs_at(&self, posix: i64) -> Option<i32> {
        match &self.rules {
            Rules::Posix(rule) => Some(rule.offset_secs_at(posix)),
            // from_tzif puts every bounded table in Partial.
            Rules::Tzif(zone) => zone.offset_in_coverage(posix),
            Rules::Partial {
                primary,
                supplement,
            } => {
                if primary.covers(posix) {
                    primary.offset_in_coverage(posix)
                } else {
                    supplement.as_ref()?.offset_secs_at(posix)
                }
            }
            Rules::Calendar(calendar) => calendar.offset_secs_at_ms(posix.checked_mul(1000)?),
        }
    }
}
