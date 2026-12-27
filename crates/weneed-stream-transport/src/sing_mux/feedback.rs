// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Read-side credit accounting. A grant always covers bytes consumed by
//! the caller. Neither the initial window nor the sender's ability to use
//! a partial window depends on the local carrier's frame size.

use super::frames::Framing;
use super::wire::{SMUX_DEFAULT_WINDOW, YAMUX_INITIAL_WINDOW};

pub(super) enum ReadCredit {
    Unmetered,
    Cumulative {
        position: u32,
        pending: u32,
        advertised: bool,
    },
    Incremental {
        pending: u32,
        remainder: u32,
    },
}

impl ReadCredit {
    pub(super) const fn new(framing: Framing) -> Self {
        match framing {
            Framing::SmuxV1 => Self::Unmetered,
            Framing::SmuxV2 => Self::Cumulative {
                position: 0,
                pending: 0,
                advertised: false,
            },
            Framing::Yamux => Self::Incremental {
                pending: 0,
                remainder: 0,
            },
        }
    }

    pub(super) fn consumed(&mut self, count: u32, payload_hint: usize) -> Option<u32> {
        match self {
            Self::Unmetered => None,
            Self::Cumulative {
                position,
                pending,
                advertised,
            } => {
                *position = position.wrapping_add(count);
                *pending = pending.saturating_add(count);
                if *advertised && *pending < SMUX_DEFAULT_WINDOW / 2 {
                    return None;
                }
                *pending = 0;
                *advertised = true;
                Some(*position)
            }
            Self::Incremental { pending, remainder } => {
                *pending = pending.saturating_add(count);
                // A read can match our local send hint even when the peer
                // used a larger frame. Repeated matches only affect the
                // cadence and the balance retained for the next grant.
                if count != 0 && count as usize == payload_hint {
                    *remainder = YAMUX_INITIAL_WINDOW % count;
                }
                // Send smaller grants earlier so the next update
                // can be in flight while the peer still has credit. Preserve
                // the normal cadence for unaligned reads and exact divisors.
                let threshold = if *remainder == 0 {
                    YAMUX_INITIAL_WINDOW / 2
                } else {
                    YAMUX_INITIAL_WINDOW / 4
                };
                if *pending < threshold {
                    return None;
                }
                // Leave less than one matched read in the unreported
                // balance. This credit is carried exactly once, never lost.
                // The maximum payload (32 KiB) is below either threshold.
                let carry = std::mem::take(remainder);
                let credit = *pending - carry;
                *pending = carry;
                Some(credit)
            }
        }
    }
}
