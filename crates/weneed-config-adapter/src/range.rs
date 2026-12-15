// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use crate::{ConfigError, ConfigErrorKind};

/// Signed 32-bit integer range with normalized ascending runtime bounds.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Int32Range {
    from: i32,
    to: i32,
}

impl Int32Range {
    pub(crate) fn from_native_bounds(
        left: u32,
        right: u32,
        path: &str,
    ) -> Result<Self, ConfigError> {
        let left = i32::try_from(left)
            .map_err(|_| ConfigError::new(path, ConfigErrorKind::InvalidIntegerRange))?;
        let right = i32::try_from(right)
            .map_err(|_| ConfigError::new(path, ConfigErrorKind::InvalidIntegerRange))?;
        Ok(Self::from_bounds(left, right))
    }

    const fn from_bounds(left: i32, right: i32) -> Self {
        let (from, to) = if left <= right {
            (left, right)
        } else {
            (right, left)
        };
        Self { from, to }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_bounds_normalize_inverted_inputs() {
        let range = Int32Range::from_native_bounds(9, 3, "$.range")
            .expect("inverted native bounds remain valid");
        assert_eq!((range.from(), range.to()), (3, 9));
    }

    #[test]
    fn native_bounds_accept_i32_maximum_and_default_zero() {
        let maximum = u32::try_from(i32::MAX).expect("i32 maximum fits u32");
        let range = Int32Range::from_native_bounds(0, maximum, "$.range")
            .expect("i32 maximum is representable");
        assert_eq!((range.from(), range.to()), (0, i32::MAX));
        assert_eq!(
            Int32Range::from_native_bounds(0, 0, "$.range")
                .expect("zero range is representable"),
            Int32Range::default()
        );
    }

    #[test]
    fn native_bounds_reject_values_beyond_i32() {
        let maximum = u32::try_from(i32::MAX).expect("i32 maximum fits u32");
        let overflow = maximum + 1;
        for (left, right) in [(overflow, 0), (0, overflow)] {
            let error = Int32Range::from_native_bounds(left, right, "$.range")
                .expect_err("native bounds must not truncate to i32");
            assert_eq!(error.path(), "$.range");
            assert!(matches!(
                error.kind(),
                ConfigErrorKind::InvalidIntegerRange
            ));
        }
    }
}
