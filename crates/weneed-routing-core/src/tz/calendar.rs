// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Gregorian calendar calculations independent of platform time APIs.

/// Howard Hinnant proleptic Gregorian `days_from_civil` (days since 1970-01-01).
#[must_use]
pub(super) const fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = month as i64;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + (day as i64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Inverse proleptic Gregorian mapping from Unix days to `(year, month 1..=12, day 1..=31)`.
#[must_use]
pub const fn civil_from_days(days: i64) -> (i64, u32, u32) {
    const fn non_negative_i64_to_u32(value: i64) -> u32 {
        if value <= 0 {
            0
        } else if value > u32::MAX as i64 {
            u32::MAX
        } else {
            let [b0, b1, b2, b3, ..] = value.to_le_bytes();
            u32::from_le_bytes([b0, b1, b2, b3])
        }
    }
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, non_negative_i64_to_u32(m), non_negative_i64_to_u32(d))
}

#[must_use]
pub(super) const fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

#[must_use]
pub(super) const fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 30,
    }
}
