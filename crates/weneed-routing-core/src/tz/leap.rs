// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Convert UNIX leap transition times to the POSIX clock used by routing.
//! UTC offsets and POSIX footer rules are already on the correct scale.

use super::calendar::civil_from_days;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct Coverage {
    pub start: Option<i64>,
    pub end: Option<i64>,
}

pub(super) fn normalize(
    transitions: &mut [i64],
    version: u8,
    records: &[u8],
    wide: bool,
) -> Result<Coverage, String> {
    let mut coverage = Coverage::default();
    let width = if wide { 12 } else { 8 };
    let mut previous = None;
    let mut correction = 0_i32;
    let mut pending = transitions.iter_mut().peekable();
    for (index, record) in records.chunks_exact(width).enumerate() {
        let (time, correction_bytes) = record.split_at(width - 4);
        let occurrence = super::tzif::decode_time(time)?;
        let next = i32::from_be_bytes(
            correction_bytes
                .try_into()
                .map_err(|_| "bad leap correction")?,
        );
        if occurrence < 0 || previous.is_some_and(|prev| prev >= occurrence) {
            return Err("unordered TZif leap occurrences".into());
        }
        let delta = i64::from(next) - i64::from(correction);
        if delta == 0 && index > 0 && index + 1 == records.len() / width && version == b'4' {
            // A repeated final correction describes expiration, not another leap.
            coverage.end = Some(to_posix(occurrence, correction)?);
            break;
        }
        // RFC 9636 sections 3.2 and 6.1: only an initial +/-1 establishes
        // zero correction before the first leap. A truncated table may
        // start with a negative leap that brings the correction back to zero.
        let truncated = index == 0 && version == b'4' && !matches!(next, -1 | 1);
        if truncated {
            coverage.start = Some(to_posix(occurrence, next)?);
            if pending.peek().is_some_and(|time| **time < occurrence) {
                return Err("transition predates available leap corrections".into());
            }
        } else if delta.abs() != 1 {
            return Err("invalid TZif leap correction step".into());
        }
        // At an inserted second the previous correction identifies midnight.
        // At a deletion it is the new correction that identifies midnight.
        let positive = if truncated { next > 0 } else { delta > 0 };
        let boundary = to_posix(occurrence, if positive { next - 1 } else { next })?;
        if boundary.rem_euclid(86_400) != 0 || civil_from_days(boundary.div_euclid(86_400)).2 != 1 {
            return Err("TZif leap does not end a UTC month".into());
        }
        while let Some(time) = pending.next_if(|time| **time < occurrence) {
            *time = to_posix(*time, correction)?;
        }
        correction = next;
        previous = Some(occurrence);
    }
    for time in pending {
        *time = to_posix(*time, correction)?;
    }
    if transitions.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err("non-increasing POSIX transitions after TZif leap conversion".into());
    }
    Ok(coverage)
}

fn to_posix(time: i64, correction: i32) -> Result<i64, String> {
    time.checked_sub(i64::from(correction))
        .ok_or_else(|| "TZif leap conversion overflow".to_owned())
}
