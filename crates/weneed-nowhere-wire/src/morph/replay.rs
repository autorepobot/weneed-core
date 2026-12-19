// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Portal Morph TCP two-phase replay protection: 16,384-entry Identity FIFO
//! with a 1024-bit sliding counter window per retained Identity.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::morph::prelude::MORPH_MAX_COUNTER;

/// Default maximum number of retained client Identities in FIFO order (`16_384`).
pub const MORPH_REPLAY_MAX_IDENTITIES: usize = 16_384;

/// Width in counters of the per-Identity sliding replay bitmap (`1024`).
pub const MORPH_REPLAY_WINDOW_BITS: u64 = 1024;

const WINDOW_WORDS: usize = 16; // 16 * 64 = 1024 bits

/// Replay check or commit rejection reason.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MorphReplayError {
    /// Counter is zero or exceeds `2^48 - 1`.
    InvalidCounter,
    /// Counter was already committed or has fallen outside the 1024-bit window.
    ReplayedOrOutOfWindow,
}

impl fmt::Display for MorphReplayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCounter => {
                f.write_str("Morph TCP replay counter must be within 1..=281474976710655")
            }
            Self::ReplayedOrOutOfWindow => {
                f.write_str("Morph TCP counter replayed or outside 1024-bit window")
            }
        }
    }
}

impl std::error::Error for MorphReplayError {}

#[derive(Clone, Debug)]
struct IdentityWindow {
    highest: u64,
    /// Bit `delta = highest - counter` (`0..1024`): word `delta / 64`, bit `delta % 64`.
    /// Bit `0` (`highest`) is always set (`1`).
    bitmap: [u64; WINDOW_WORDS],
}

impl IdentityWindow {
    fn new(initial_counter: u64) -> Self {
        let mut bitmap = [0u64; WINDOW_WORDS];
        bitmap[0] = 1;
        Self {
            highest: initial_counter,
            bitmap,
        }
    }

    fn can_accept(&self, counter: u64) -> bool {
        if counter > self.highest {
            return true;
        }
        let delta = self.highest - counter;
        if delta >= MORPH_REPLAY_WINDOW_BITS {
            return false;
        }
        let word_idx = usize::try_from(delta / 64).unwrap_or(WINDOW_WORDS);
        let bit_idx = u32::try_from(delta % 64).unwrap_or(0);
        let Some(&word) = self.bitmap.get(word_idx) else {
            return false;
        };
        (word & (1u64 << bit_idx)) == 0
    }

    fn accept_and_mark(&mut self, counter: u64) -> bool {
        if !self.can_accept(counter) {
            return false;
        }
        if counter > self.highest {
            let shift = counter - self.highest;
            if shift >= MORPH_REPLAY_WINDOW_BITS {
                self.bitmap = [0u64; WINDOW_WORDS];
            } else {
                let word_shift = usize::try_from(shift / 64).unwrap_or(WINDOW_WORDS);
                let bit_shift = u32::try_from(shift % 64).unwrap_or(0);
                for idx in (0..WINDOW_WORDS).rev() {
                    let next_word = if idx < word_shift {
                        0
                    } else if bit_shift == 0 {
                        self.bitmap[idx - word_shift]
                    } else {
                        let hi = self.bitmap[idx - word_shift] << bit_shift;
                        let lo = if idx > word_shift {
                            self.bitmap[idx - word_shift - 1] >> (64 - bit_shift)
                        } else {
                            0
                        };
                        hi | lo
                    };
                    self.bitmap[idx] = next_word;
                }
            }
            self.bitmap[0] |= 1;
            self.highest = counter;
        } else {
            let delta = self.highest - counter;
            let word_idx = usize::try_from(delta / 64).unwrap_or(0);
            let bit_idx = u32::try_from(delta % 64).unwrap_or(0);
            if let Some(word) = self.bitmap.get_mut(word_idx) {
                *word |= 1u64 << bit_idx;
            }
        }
        true
    }
}

#[derive(Debug)]
struct ReplayState {
    max_identities: usize,
    fifo: VecDeque<u64>,
    windows: HashMap<u64, IdentityWindow>,
}

/// Thread-safe Portal Morph TCP replay registry supporting read-only `precheck`
/// (before `ClientHello` parsing) and atomic `recheck_and_commit` (after valid
/// `ClientHello` parsing).
#[derive(Debug)]
pub struct MorphReplayRegistry {
    inner: Mutex<ReplayState>,
}

impl MorphReplayRegistry {
    /// Creates a replay registry with the default 16,384-Identity FIFO capacity.
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(MORPH_REPLAY_MAX_IDENTITIES)
    }

    /// Creates a replay registry with an explicit maximum retained Identity count.
    #[must_use]
    pub fn with_capacity(max_identities: usize) -> Self {
        Self {
            inner: Mutex::new(ReplayState {
                max_identities,
                fifo: VecDeque::new(),
                windows: HashMap::new(),
            }),
        }
    }

    fn lock_state(&self) -> MutexGuard<'_, ReplayState> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Phase 1 (before `ClientHello` parsing): verifies that `(identity, counter)`
    /// is currently admissible **without mutating any replay state**.
    ///
    /// # Errors
    /// Returns [`MorphReplayError::InvalidCounter`] if `counter == 0` or `> 2^48 - 1`,
    /// or [`MorphReplayError::ReplayedOrOutOfWindow`] if already committed / expired.
    pub fn precheck(&self, identity: u64, counter: u64) -> Result<(), MorphReplayError> {
        if counter == 0 || counter > MORPH_MAX_COUNTER {
            return Err(MorphReplayError::InvalidCounter);
        }
        let state = self.lock_state();
        if let Some(window) = state.windows.get(&identity)
            && !window.can_accept(counter)
        {
            return Err(MorphReplayError::ReplayedOrOutOfWindow);
        }
        Ok(())
    }

    /// Phase 2 (after valid `ClientHello` parsing, before any TLS response):
    /// atomically rechecks and commits `(identity, counter)`.
    ///
    /// Concurrent attempts sharing the same `(identity, counter)` can succeed at
    /// most once while `identity` remains in the FIFO registry.
    ///
    /// # Errors
    /// Returns [`MorphReplayError::InvalidCounter`] or [`MorphReplayError::ReplayedOrOutOfWindow`].
    pub fn recheck_and_commit(&self, identity: u64, counter: u64) -> Result<(), MorphReplayError> {
        if counter == 0 || counter > MORPH_MAX_COUNTER {
            return Err(MorphReplayError::InvalidCounter);
        }
        let mut state = self.lock_state();
        if let Some(window) = state.windows.get_mut(&identity) {
            if window.accept_and_mark(counter) {
                return Ok(());
            }
            return Err(MorphReplayError::ReplayedOrOutOfWindow);
        }

        if state.max_identities == 0 {
            return Ok(());
        }
        while state.fifo.len() >= state.max_identities {
            if let Some(evicted) = state.fifo.pop_front() {
                state.windows.remove(&evicted);
            } else {
                break;
            }
        }
        state.fifo.push_back(identity);
        state
            .windows
            .insert(identity, IdentityWindow::new(counter));
        Ok(())
    }

    /// Returns the number of currently retained Identities in the FIFO registry.
    #[must_use]
    pub fn retained_identities(&self) -> usize {
        self.lock_state().windows.len()
    }
}

impl Default for MorphReplayRegistry {
    fn default() -> Self {
        Self::new()
    }
}
