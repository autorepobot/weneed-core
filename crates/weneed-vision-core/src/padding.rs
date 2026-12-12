// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;

use crate::MAX_FRAME_BODY_LEN;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PaddingKind {
    Long,
    Short,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PaddingParameters {
    long_threshold: u32,
    long_range: u32,
    long_base: u32,
    short_range: u32,
}

impl Default for PaddingParameters {
    fn default() -> Self {
        Self {
            long_threshold: 900,
            long_range: 500,
            long_base: 900,
            short_range: 256,
        }
    }
}

impl PaddingParameters {
    /// Validates a Vision four-value padding policy.
    ///
    /// # Errors
    ///
    /// Rejects empty random ranges, a base below the long threshold, and
    /// arithmetic ranges that cannot be represented safely.
    pub fn new(
        long_threshold: u32,
        long_range: u32,
        long_base: u32,
        short_range: u32,
    ) -> Result<Self, PaddingParametersError> {
        if long_range == 0 {
            return Err(PaddingParametersError::EmptyLongRange);
        }
        if short_range == 0 {
            return Err(PaddingParametersError::EmptyShortRange);
        }
        if long_base < long_threshold {
            return Err(PaddingParametersError::BaseBelowThreshold {
                base: long_base,
                threshold: long_threshold,
            });
        }
        long_base
            .checked_add(long_range - 1)
            .ok_or(PaddingParametersError::LongRangeOverflow)?;
        Ok(Self {
            long_threshold,
            long_range,
            long_base,
            short_range,
        })
    }

    #[must_use]
    pub const fn long_threshold(self) -> u32 {
        self.long_threshold
    }

    #[must_use]
    pub const fn long_range(self) -> u32 {
        self.long_range
    }

    #[must_use]
    pub const fn long_base(self) -> u32 {
        self.long_base
    }

    #[must_use]
    pub const fn short_range(self) -> u32 {
        self.short_range
    }

    /// Samples and clamps a padding length for one bounded Vision block.
    ///
    /// # Errors
    ///
    /// Returns an error when content exceeds the Vision body bound or the
    /// injected entropy source fails.
    pub fn padding_length<E: PaddingEntropy>(
        self,
        content_length: usize,
        kind: PaddingKind,
        entropy: &mut E,
    ) -> Result<usize, PaddingError<E::Error>> {
        if content_length > MAX_FRAME_BODY_LEN {
            return Err(PaddingError::ContentTooLarge(content_length));
        }
        let content_u32 = u32::try_from(content_length)
            .map_err(|_| PaddingError::ContentTooLarge(content_length))?;
        let sampled = if kind == PaddingKind::Long && content_u32 < self.long_threshold {
            let sample = entropy
                .below(self.long_range)
                .map_err(PaddingError::Entropy)?;
            if sample >= self.long_range {
                return Err(PaddingError::EntropyOutOfRange {
                    sample,
                    upper_exclusive: self.long_range,
                });
            }
            sample + self.long_base - content_u32
        } else {
            let sample = entropy
                .below(self.short_range)
                .map_err(PaddingError::Entropy)?;
            if sample >= self.short_range {
                return Err(PaddingError::EntropyOutOfRange {
                    sample,
                    upper_exclusive: self.short_range,
                });
            }
            sample
        };
        let available = MAX_FRAME_BODY_LEN - content_length;
        Ok(usize::try_from(sampled)
            .unwrap_or(usize::MAX)
            .min(available))
    }
}

pub trait PaddingEntropy {
    type Error;

    /// Returns a sample in `0..upper_exclusive`.
    ///
    /// # Errors
    ///
    /// Returns an adapter-defined error when entropy is unavailable.
    fn below(&mut self, upper_exclusive: u32) -> Result<u32, Self::Error>;
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PaddingParametersError {
    EmptyLongRange,
    EmptyShortRange,
    BaseBelowThreshold { base: u32, threshold: u32 },
    LongRangeOverflow,
}

impl fmt::Display for PaddingParametersError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyLongRange => formatter.write_str("Vision long padding range is empty"),
            Self::EmptyShortRange => formatter.write_str("Vision short padding range is empty"),
            Self::BaseBelowThreshold { base, threshold } => write!(
                formatter,
                "Vision long padding base {base} is below threshold {threshold}"
            ),
            Self::LongRangeOverflow => formatter.write_str("Vision long padding range overflows"),
        }
    }
}

impl std::error::Error for PaddingParametersError {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PaddingError<E> {
    ContentTooLarge(usize),
    Entropy(E),
    EntropyOutOfRange { sample: u32, upper_exclusive: u32 },
}

impl<E: fmt::Display> fmt::Display for PaddingError<E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ContentTooLarge(length) => {
                write!(
                    formatter,
                    "Vision content length {length} exceeds the frame bound"
                )
            }
            Self::Entropy(error) => write!(formatter, "Vision padding entropy failed: {error}"),
            Self::EntropyOutOfRange {
                sample,
                upper_exclusive,
            } => write!(
                formatter,
                "Vision padding entropy returned {sample}, expected a value below {upper_exclusive}"
            ),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for PaddingError<E> {}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct FixedEntropy {
        samples: Vec<u32>,
        calls: Vec<u32>,
    }

    impl PaddingEntropy for FixedEntropy {
        type Error = &'static str;

        fn below(&mut self, upper_exclusive: u32) -> Result<u32, Self::Error> {
            self.calls.push(upper_exclusive);
            let sample = self.samples.remove(0);
            if sample >= upper_exclusive {
                return Err("out of range fixture");
            }
            Ok(sample)
        }
    }

    struct ContractBreakingEntropy;

    impl PaddingEntropy for ContractBreakingEntropy {
        type Error = &'static str;

        fn below(&mut self, upper_exclusive: u32) -> Result<u32, Self::Error> {
            Ok(upper_exclusive)
        }
    }

    #[test]
    fn default_long_and_short_distributions_match_spec() {
        let parameters = PaddingParameters::default();
        let mut entropy = FixedEntropy {
            samples: vec![123, 45, 7],
            calls: Vec::new(),
        };
        assert_eq!(
            parameters
                .padding_length(500, PaddingKind::Long, &mut entropy)
                .unwrap(),
            523
        );
        assert_eq!(
            parameters
                .padding_length(900, PaddingKind::Long, &mut entropy)
                .unwrap(),
            45
        );
        assert_eq!(
            parameters
                .padding_length(10, PaddingKind::Short, &mut entropy)
                .unwrap(),
            7
        );
        assert_eq!(entropy.calls, [500, 256, 256]);
    }

    #[test]
    fn padding_is_clamped_to_the_exact_frame_budget() {
        let parameters = PaddingParameters::default();
        let mut entropy = FixedEntropy {
            samples: vec![255],
            calls: Vec::new(),
        };
        assert_eq!(
            parameters
                .padding_length(MAX_FRAME_BODY_LEN - 3, PaddingKind::Short, &mut entropy)
                .unwrap(),
            3
        );
    }

    #[test]
    fn invalid_parameters_and_entropy_fail_closed() {
        assert_eq!(
            PaddingParameters::new(900, 0, 900, 256),
            Err(PaddingParametersError::EmptyLongRange)
        );
        assert_eq!(
            PaddingParameters::new(900, 500, 899, 256),
            Err(PaddingParametersError::BaseBelowThreshold {
                base: 899,
                threshold: 900,
            })
        );

        let mut entropy = FixedEntropy {
            samples: vec![500],
            calls: Vec::new(),
        };
        assert_eq!(
            PaddingParameters::default().padding_length(0, PaddingKind::Long, &mut entropy),
            Err(PaddingError::Entropy("out of range fixture"))
        );

        assert_eq!(
            PaddingParameters::default().padding_length(
                0,
                PaddingKind::Long,
                &mut ContractBreakingEntropy,
            ),
            Err(PaddingError::EntropyOutOfRange {
                sample: 500,
                upper_exclusive: 500,
            })
        );
    }
}
