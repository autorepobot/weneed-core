// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use crate::{CryptoError, CryptoRandom};

const MAX_TOTAL_PADDING_LEN: u32 = 65_553;

/// One VLESS encryption padding probability and half-open sampling range.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PaddingRange {
    probability_percent: u8,
    from: u32,
    to: u32,
}

impl PaddingRange {
    /// Creates one validated range.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidInput`] when probability exceeds 100 or
    /// the half-open range is reversed.
    pub const fn new(probability_percent: u8, from: u32, to: u32) -> Result<Self, CryptoError> {
        if probability_percent > 100 || from > to {
            return Err(CryptoError::InvalidInput);
        }
        Ok(Self {
            probability_percent,
            from,
            to,
        })
    }

    /// Configured probability threshold.
    #[must_use]
    pub const fn probability_percent(self) -> u8 {
        self.probability_percent
    }

    /// Inclusive lower bound.
    #[must_use]
    pub const fn from(self) -> u32 {
        self.from
    }

    /// Exclusive upper bound unless equal to `from`, matching `RandBetween` semantics.
    #[must_use]
    pub const fn to(self) -> u32 {
        self.to
    }
}

/// Validated custom VLESS encryption padding policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PaddingPolicy {
    lengths: Vec<PaddingRange>,
    gaps_millis: Vec<PaddingRange>,
    closed: bool,
}

impl PaddingPolicy {
    /// Validates the wire size and mandatory first-fragment constraints.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidInput`] for an absent or invalid first
    /// fragment, excess gap entries, or a padding size beyond the wire bound.
    pub fn new(
        lengths: Vec<PaddingRange>,
        gaps_millis: Vec<PaddingRange>,
    ) -> Result<Self, CryptoError> {
        let first = lengths.first().ok_or(CryptoError::InvalidInput)?;
        if first.probability_percent != 100 || first.from < 35 || first.to < 35 {
            return Err(CryptoError::InvalidInput);
        }
        if gaps_millis.len() > lengths.len() {
            return Err(CryptoError::InvalidInput);
        }
        let maximum = lengths.iter().try_fold(0_u32, |sum, range| {
            sum.checked_add(range.to).ok_or(CryptoError::InvalidInput)
        })?;
        if maximum > MAX_TOTAL_PADDING_LEN {
            return Err(CryptoError::InvalidInput);
        }
        Ok(Self {
            lengths,
            gaps_millis,
            closed: false,
        })
    }

    /// Uses native closed intervals and probability percentages.
    #[must_use]
    pub const fn with_closed_sampling(mut self, closed: bool) -> Self {
        self.closed = closed;
        self
    }

    /// Length ranges in send order.
    #[must_use]
    pub fn lengths(&self) -> &[PaddingRange] {
        &self.lengths
    }

    /// Inter-fragment gaps in send order.
    #[must_use]
    pub fn gaps_millis(&self) -> &[PaddingRange] {
        &self.gaps_millis
    }
}

/// One fully sampled, immutable padding schedule.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PaddingSchedule {
    total_length: usize,
    fragment_lengths: Vec<usize>,
    gaps_millis: Vec<u64>,
}

impl PaddingSchedule {
    /// Total padding bytes, including its two AEAD records.
    #[must_use]
    pub const fn total_length(&self) -> usize {
        self.total_length
    }

    /// Exact fragment lengths in send order.
    #[must_use]
    pub fn fragment_lengths(&self) -> &[usize] {
        &self.fragment_lengths
    }

    /// Exact gaps after corresponding fragments.
    #[must_use]
    pub fn gaps_millis(&self) -> &[u64] {
        &self.gaps_millis
    }
}

/// Samples default or configured VLESS encryption padding without performing I/O or sleeping.
///
/// # Errors
///
/// Returns an error when the random source fails, a sampled range is invalid,
/// or the resulting total exceeds the protocol bound.
pub fn sample_padding(
    policy: Option<&PaddingPolicy>,
    random: &mut dyn CryptoRandom,
) -> Result<PaddingSchedule, CryptoError> {
    let default_lengths = [
        PaddingRange::new(100, 111, 1_111)?,
        PaddingRange::new(50, 0, 3_333)?,
    ];
    let default_gaps = [PaddingRange::new(75, 0, 111)?];
    let (lengths, gaps) = policy.map_or(
        (default_lengths.as_slice(), default_gaps.as_slice()),
        |policy| (policy.lengths(), policy.gaps_millis()),
    );
    let closed = policy.is_some_and(|policy| policy.closed);

    let mut total_length = 0_usize;
    let mut fragment_lengths = Vec::with_capacity(lengths.len());
    for range in lengths {
        let length = sample_optional(*range, closed, random)?;
        total_length = total_length
            .checked_add(usize::try_from(length).map_err(|_| CryptoError::InvalidInput)?)
            .ok_or(CryptoError::InvalidInput)?;
        fragment_lengths.push(usize::try_from(length).map_err(|_| CryptoError::InvalidInput)?);
    }
    if total_length > MAX_TOTAL_PADDING_LEN as usize {
        return Err(CryptoError::InvalidInput);
    }

    let gaps_millis = gaps
        .iter()
        .map(|range| sample_optional(*range, closed, random).map(u64::from))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(PaddingSchedule {
        total_length,
        fragment_lengths,
        gaps_millis,
    })
}

fn sample_optional(
    range: PaddingRange,
    closed: bool,
    random: &mut dyn CryptoRandom,
) -> Result<u32, CryptoError> {
    if closed {
        if range.probability_percent == 0 {
            return Ok(0);
        }
        return if range.probability_percent == 100
            || sample_below(100, random)? < u64::from(range.probability_percent)
        {
            sample_closed(range.from, range.to, random)
        } else {
            Ok(0)
        };
    }
    let roll = sample_below(100, random)?;
    if u64::from(range.probability_percent) >= roll {
        sample_half_open(range.from, range.to, random)
    } else {
        Ok(0)
    }
}

pub(crate) fn sample_closed(
    from: u32,
    to: u32,
    random: &mut dyn CryptoRandom,
) -> Result<u32, CryptoError> {
    let width = to.checked_sub(from).ok_or(CryptoError::InvalidInput)?;
    let sampled = u32::try_from(sample_below(u64::from(width) + 1, random)?)
        .map_err(|_| CryptoError::InvalidInput)?;
    from.checked_add(sampled).ok_or(CryptoError::InvalidInput)
}

pub(crate) fn sample_half_open(
    from: u32,
    to: u32,
    random: &mut dyn CryptoRandom,
) -> Result<u32, CryptoError> {
    if from == to {
        return Ok(from);
    }
    let width = to.checked_sub(from).ok_or(CryptoError::InvalidInput)?;
    let sampled = u32::try_from(sample_below(u64::from(width), random)?)
        .map_err(|_| CryptoError::InvalidInput)?;
    from.checked_add(sampled).ok_or(CryptoError::InvalidInput)
}

fn sample_below(max: u64, random: &mut dyn CryptoRandom) -> Result<u64, CryptoError> {
    if max == 0 {
        return Err(CryptoError::InvalidInput);
    }
    let bit_len = 64 - (max - 1).leading_zeros();
    if bit_len == 0 {
        return Ok(0);
    }
    let byte_len = usize::try_from(bit_len.div_ceil(8)).map_err(|_| CryptoError::InvalidInput)?;
    let high_bits = match bit_len % 8 {
        0 => 8,
        bits => bits,
    };
    let mut scratch = [0_u8; 8];
    loop {
        let Some((bytes, _)) = scratch.split_at_mut_checked(byte_len) else {
            return Err(CryptoError::InvalidInput);
        };
        random.fill(bytes)?;
        let high_mask = if high_bits == 8 {
            u8::MAX
        } else {
            (1_u8 << high_bits) - 1
        };
        if let Some(first) = bytes.first_mut() {
            *first &= high_mask;
        }
        let value = bytes
            .iter()
            .fold(0_u64, |value, byte| (value << 8) | u64::from(*byte));
        if value < max {
            return Ok(value);
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn native_padding_samples_the_closed_upper_endpoint_and_omits_zero_probability() {
        struct OnesRandom;
        impl crate::CryptoRandom for OnesRandom {
            fn fill(&mut self, output: &mut [u8]) -> Result<(), crate::RandomError> {
                output.fill(u8::MAX);
                Ok(())
            }
        }
        let policy = super::PaddingPolicy::new(
            vec![
                super::PaddingRange::new(100, 35, 36).unwrap(),
                super::PaddingRange::new(0, 512, 512).unwrap(),
            ],
            Vec::new(),
        )
        .unwrap()
        .with_closed_sampling(true);
        let schedule = super::sample_padding(Some(&policy), &mut OnesRandom).unwrap();
        assert_eq!(schedule.fragment_lengths(), &[36, 0]);
        assert_eq!(schedule.total_length(), 36);
    }

    use super::*;
    use crate::RandomError;

    struct ZeroRandom;

    impl CryptoRandom for ZeroRandom {
        fn fill(&mut self, output: &mut [u8]) -> Result<(), RandomError> {
            output.fill(0);
            Ok(())
        }
    }

    struct FailingRandom;

    impl CryptoRandom for FailingRandom {
        fn fill(&mut self, _output: &mut [u8]) -> Result<(), RandomError> {
            Err(RandomError)
        }
    }

    #[test]
    fn default_schedule_matches_half_open_boundaries() {
        let schedule = sample_padding(None, &mut ZeroRandom).unwrap();
        assert_eq!(schedule.fragment_lengths(), &[111, 0]);
        assert_eq!(schedule.gaps_millis(), &[0]);
        assert_eq!(schedule.total_length(), 111);
    }

    #[test]
    fn zero_probability_preserves_roll_zero_behavior() {
        let policy = PaddingPolicy::new(
            vec![
                PaddingRange::new(100, 35, 35).unwrap(),
                PaddingRange::new(0, 7, 7).unwrap(),
            ],
            Vec::new(),
        )
        .unwrap();
        let schedule = sample_padding(Some(&policy), &mut ZeroRandom).unwrap();
        assert_eq!(schedule.fragment_lengths(), &[35, 7]);
    }

    #[test]
    fn policy_and_random_failures_are_typed() {
        assert_eq!(
            PaddingPolicy::new(Vec::new(), Vec::new()),
            Err(CryptoError::InvalidInput)
        );
        assert_eq!(
            sample_padding(None, &mut FailingRandom),
            Err(CryptoError::RandomSource)
        );
    }
}
