// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Immutable time zone evaluators shared by route decisions.

use super::posix::PosixTzRule;
use super::tzif::TzifZone;
use std::ops::Range;

#[derive(Debug, Eq, PartialEq)]
enum Rules {
    Posix(PosixTzRule),
    Tzif(TzifZone),
    Calendar {
        range: Range<i64>,
        entries: Box<[(i64, i32)]>,
    },
}

/// An immutable timezone. Every input is a POSIX second, excluding leap seconds.
#[derive(Debug, Eq, PartialEq)]
pub struct CompiledTimeZone {
    primary: Rules,
    supplement: Option<Box<TzifZone>>,
}

impl CompiledTimeZone {
    /// Parse an explicit POSIX TZ expression from a host setting.
    ///
    /// # Errors
    /// Returns an error for malformed or incomplete expressions.
    pub fn from_posix(text: &str) -> Result<Self, String> {
        Ok(Self {
            primary: Rules::Posix(PosixTzRule::parse(text)?),
            supplement: None,
        })
    }

    /// Decode host `TZif` data, optionally supplementing unavailable periods by zone ID.
    ///
    /// # Errors
    /// Returns an error for malformed data, including malformed nonempty footers.
    pub fn from_tzif(data: &[u8], name: Option<&str>) -> Result<Self, String> {
        let zone = TzifZone::parse(data)?;
        let supplement = if zone.partial() {
            name.and_then(super::bundle::lookup)
                .map(TzifZone::parse)
                .transpose()?
                .map(Box::new)
        } else {
            None
        };
        Ok(Self {
            primary: Rules::Tzif(zone),
            supplement,
        })
    }

    /// Build a bounded host calendar with an initial entry at the range start.
    ///
    /// # Errors
    /// Rejects unordered, empty and out-of-range input.
    pub fn from_transitions(range: Range<i64>, entries: Vec<(i64, i32)>) -> Result<Self, String> {
        if entries.first().map(|entry| entry.0) != Some(range.start)
            || entries.last().is_none_or(|entry| entry.0 >= range.end)
            || entries.windows(2).any(|pair| pair[0].0 >= pair[1].0)
        {
            return Err("invalid host calendar boundaries".into());
        }
        Ok(Self {
            primary: Rules::Calendar {
                range,
                entries: entries.into_boxed_slice(),
            },
            supplement: None,
        })
    }

    /// Return seconds east of UTC, or no offset outside known coverage.
    #[must_use]
    pub fn offset_secs_at(&self, posix: i64) -> Option<i32> {
        match &self.primary {
            Rules::Posix(rule) => Some(rule.offset_secs_at(posix)),
            Rules::Tzif(zone) => zone
                .offset_secs_at(posix)
                .or_else(|| self.supplement.as_ref()?.offset_secs_at(posix)),
            Rules::Calendar { range, entries } => {
                if !range.contains(&posix) {
                    return None;
                }
                let index = entries.partition_point(|entry| entry.0 <= posix);
                Some(entries[index.checked_sub(1)?].1)
            }
        }
    }
}
