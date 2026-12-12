// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::sync::Mutex;

use zeroize::Zeroizing;

pub(crate) const REALITY_AUTH_KEY_LEN: usize = 32;

enum AuthKeyState {
    Empty,
    Ready(Zeroizing<[u8; REALITY_AUTH_KEY_LEN]>),
    Consumed,
}

/// One connection's hand-off from `ClientHello` authentication to certificate verification.
///
/// This state is deliberately one-shot. Reusing the same client configuration for a second
/// connection fails closed instead of allowing one connection's key to authenticate another.
pub(crate) struct SharedAuthKeyState {
    state: Mutex<AuthKeyState>,
}

impl fmt::Debug for SharedAuthKeyState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedAuthKeyState")
            .field("key", &"[redacted]")
            .finish_non_exhaustive()
    }
}

impl SharedAuthKeyState {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(AuthKeyState::Empty),
        }
    }

    pub(crate) fn publish(
        &self,
        key: Zeroizing<[u8; REALITY_AUTH_KEY_LEN]>,
    ) -> Result<(), AuthKeyStateError> {
        let mut state = self.state.lock().map_err(|_| AuthKeyStateError::Poisoned)?;
        match &*state {
            AuthKeyState::Empty => {
                *state = AuthKeyState::Ready(key);
                Ok(())
            }
            AuthKeyState::Ready(_) => Err(AuthKeyStateError::AlreadyPublished),
            AuthKeyState::Consumed => Err(AuthKeyStateError::Consumed),
        }
    }

    pub(crate) fn take(&self) -> Result<Zeroizing<[u8; REALITY_AUTH_KEY_LEN]>, AuthKeyStateError> {
        let mut state = self.state.lock().map_err(|_| AuthKeyStateError::Poisoned)?;
        match std::mem::replace(&mut *state, AuthKeyState::Consumed) {
            AuthKeyState::Ready(key) => Ok(key),
            AuthKeyState::Empty => {
                *state = AuthKeyState::Empty;
                Err(AuthKeyStateError::Missing)
            }
            AuthKeyState::Consumed => Err(AuthKeyStateError::Consumed),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AuthKeyStateError {
    AlreadyPublished,
    Missing,
    Consumed,
    Poisoned,
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::thread;

    use super::*;

    #[test]
    fn concurrent_consumers_obtain_exactly_one_key() {
        let state = Arc::new(SharedAuthKeyState::new());
        state
            .publish(Zeroizing::new([0x5a; REALITY_AUTH_KEY_LEN]))
            .unwrap();

        let consumers = (0..16)
            .map(|_| {
                let state = Arc::clone(&state);
                thread::spawn(move || state.take())
            })
            .collect::<Vec<_>>();
        let results = consumers
            .into_iter()
            .map(|consumer| consumer.join().unwrap())
            .collect::<Vec<_>>();

        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| matches!(result, Err(AuthKeyStateError::Consumed)))
                .count(),
            15
        );
    }
}
