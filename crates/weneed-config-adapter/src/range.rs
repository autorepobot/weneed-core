// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use serde_json::Value;

use crate::{ConfigError, ConfigErrorKind};

/// Signed 32-bit integer range for transport/padding configuration.
///
/// `left` and `right` preserve source order while `from` and `to` provide the
/// normalized ascending bounds used by runtime policy.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Int32Range {
    left: i32,
    right: i32,
    from: i32,
    to: i32,
}

impl Int32Range {
    pub(crate) const fn fixed(value: i32) -> Self {
        Self {
            left: value,
            right: value,
            from: value,
            to: value,
        }
    }

    pub(crate) fn parse(value: &Value, path: &str) -> Result<Self, ConfigError> {
        let (left, right) = match value {
            Value::Null => (0, 0),
            Value::Number(number) => {
                let raw = number
                    .as_i64()
                    .ok_or_else(|| ConfigError::new(path, ConfigErrorKind::InvalidIntegerRange))?;
                let parsed = i32::try_from(raw).map_err(|_| {
                    ConfigError::new(path, ConfigErrorKind::IntegerOutOfRange { target: "i32" })
                })?;
                (parsed, parsed)
            }
            Value::String(value) => parse_range_string(value)
                .ok_or_else(|| ConfigError::new(path, ConfigErrorKind::InvalidIntegerRange))?,
            _ => {
                return Err(ConfigError::new(path, ConfigErrorKind::InvalidIntegerRange));
            }
        };
        let (from, to) = if left <= right {
            (left, right)
        } else {
            (right, left)
        };
        Ok(Self {
            left,
            right,
            from,
            to,
        })
    }

    /// Returns the first configured endpoint before normalization.
    #[must_use]
    pub const fn left(self) -> i32 {
        self.left
    }

    /// Returns the second configured endpoint before normalization.
    #[must_use]
    pub const fn right(self) -> i32 {
        self.right
    }

    /// Returns the normalized lower bound.
    #[must_use]
    pub const fn from(self) -> i32 {
        self.from
    }

    /// Returns the normalized upper bound.
    #[must_use]
    pub const fn to(self) -> i32 {
        self.to
    }
}

fn parse_range_string(value: &str) -> Option<(i32, i32)> {
    if let Ok(single) = value.parse::<i32>() {
        return Some((single, single));
    }
    if value.is_empty() {
        return Some((0, 0));
    }

    let (left, right) = if let Some(rest) = value.strip_prefix('-') {
        let (first, second) = rest.split_once('-')?;
        (format!("-{first}"), second.to_owned())
    } else {
        let (first, second) = value.split_once('-')?;
        (first.to_owned(), second.to_owned())
    };
    Some((left.parse().ok()?, right.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(source: &str) -> Int32Range {
        let value: Value = serde_json::from_str(source).unwrap();
        Int32Range::parse(&value, "$.range").unwrap()
    }

    #[test]
    fn accepts_integer_string_empty_and_signed_ranges() {
        assert_eq!(
            parse("114"),
            Int32Range {
                left: 114,
                right: 114,
                from: 114,
                to: 114
            }
        );
        assert_eq!(
            parse(r#""-1""#),
            Int32Range {
                left: -1,
                right: -1,
                from: -1,
                to: -1
            }
        );
        assert_eq!(parse(r#""""#), Int32Range::default());
        assert_eq!(
            parse(r#""114-514""#),
            Int32Range {
                left: 114,
                right: 514,
                from: 114,
                to: 514
            }
        );
        assert_eq!(
            parse(r#""-114-514""#),
            Int32Range {
                left: -114,
                right: 514,
                from: -114,
                to: 514
            }
        );
        assert_eq!(
            parse(r#""-1919--810""#),
            Int32Range {
                left: -1919,
                right: -810,
                from: -1919,
                to: -810
            }
        );
    }

    #[test]
    fn preserves_source_order_and_normalizes_runtime_bounds() {
        let parsed = parse(r#""9-3""#);
        assert_eq!((parsed.left(), parsed.right()), (9, 3));
        assert_eq!((parsed.from(), parsed.to()), (3, 9));
    }

    #[test]
    fn rejects_fractional_boolean_overflow_and_malformed_values() {
        for source in ["1.5", "true", "2147483648", r#""1-""#, r#""--1""#] {
            let value: Value = serde_json::from_str(source).unwrap();
            let error = Int32Range::parse(&value, "$.range").unwrap_err();
            assert_eq!(error.path(), "$.range");
        }
    }

    #[test]
    fn null_matches_go_zero_value_deserialization() {
        assert_eq!(parse("null"), Int32Range::default());
    }
}
