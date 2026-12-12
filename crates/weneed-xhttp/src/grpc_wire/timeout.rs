// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::{fmt, time::Duration};

const MAX_VALUE: u128 = 99_999_999;
const NANOS_PER_SECOND: u128 = 1_000_000_000;
const UNITS: [(u128, u8); 6] = [
    (1, b'n'),
    (1_000, b'u'),
    (1_000_000, b'm'),
    (NANOS_PER_SECOND, b'S'),
    (60 * NANOS_PER_SECOND, b'M'),
    (3_600 * NANOS_PER_SECOND, b'H'),
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimeoutError {
    InvalidFormat,
    Zero,
    TooLarge,
}

impl fmt::Display for TimeoutError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "invalid grpc-timeout: {self:?}")
    }
}

impl std::error::Error for TimeoutError {}

/// Chooses the finest unit fitting eight digits, rounding upward. The sender
/// must retain its original absolute RPC deadline locally; header rounding is
/// not a new budget. Expired/zero deadlines should fail locally before sending.
///
/// # Errors
///
/// Returns `TimeoutError` if validation, state transition, or transport execution fails.
pub fn encode_timeout(duration: Duration) -> Result<String, TimeoutError> {
    let nanos = duration.as_nanos();
    if nanos == 0 {
        return Err(TimeoutError::Zero);
    }
    for (unit, suffix) in UNITS {
        let value = nanos.div_ceil(unit);
        if value <= MAX_VALUE {
            return Ok(format!("{value}{}", char::from(suffix)));
        }
    }
    Err(TimeoutError::TooLarge)
}

/// # Errors
///
/// Returns `TimeoutError` if validation, state transition, or transport execution fails.
pub fn decode_timeout(value: &[u8]) -> Result<Duration, TimeoutError> {
    if !(2..=9).contains(&value.len()) {
        return Err(TimeoutError::InvalidFormat);
    }
    let (suffix, digits) = value.split_last().ok_or(TimeoutError::InvalidFormat)?;
    let unit = UNITS
        .iter()
        .find_map(|(unit, candidate)| (candidate == suffix).then_some(*unit))
        .ok_or(TimeoutError::InvalidFormat)?;
    let quantity = digits.iter().try_fold(0u128, |total, digit| {
        if !digit.is_ascii_digit() {
            return Err(TimeoutError::InvalidFormat);
        }
        Ok(total * 10 + u128::from(digit - b'0'))
    })?;
    if quantity == 0 {
        return Err(TimeoutError::Zero);
    }
    let nanos = quantity * unit;
    Ok(Duration::new(
        u64::try_from(nanos / NANOS_PER_SECOND).map_err(|_| TimeoutError::TooLarge)?,
        u32::try_from(nanos % NANOS_PER_SECOND).map_err(|_| TimeoutError::TooLarge)?,
    ))
}
