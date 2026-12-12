// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use crate::{AdapterIdentity, CreationReceipt, adapter_snapshot};
use std::io;
use std::time::{Duration, Instant};

/// One completed read-only observation, including transient snapshot failures.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CloseObservation {
    pub elapsed: Duration,
    pub owned_adapter_absent: Option<bool>,
    pub preexisting_adapter_identities_preserved: Option<bool>,
    pub error_kind: Option<io::ErrorKind>,
    pub raw_os_error: Option<i32>,
    pub error: Option<String>,
}

/// Close confirmation requires two consecutive complete, matching snapshots.
/// Errors and partial observations can never be interpreted as absence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CloseVerification {
    pub stable: bool,
    pub owned_adapter_absent: bool,
    pub preexisting_adapter_identities_preserved: bool,
    pub verification_error: Option<String>,
    pub observations: Vec<CloseObservation>,
}

impl CloseVerification {
    /// Returns `true` when the owned adapter's absence is confirmed either by full
    /// stability (`self.stable`) or by at least two consecutive trailing error-free
    /// observations recording `owned_adapter_absent == Some(true)`, even if unrelated
    /// preexisting host adapter identities changed during close verification.
    #[must_use]
    pub fn owned_adapter_absent_confirmed(&self) -> bool {
        if self.stable {
            return true;
        }
        let mut trailing = self.observations.iter().rev();
        let (Some(last), Some(prev)) = (trailing.next(), trailing.next()) else {
            return false;
        };
        [prev, last].into_iter().all(|obs| {
            obs.error.is_none()
                && obs.error_kind.is_none()
                && obs.raw_os_error.is_none()
                && obs.owned_adapter_absent == Some(true)
        })
    }
}

#[derive(Default)]
struct Stability {
    consecutive: usize,
    observations: Vec<CloseObservation>,
}
impl Stability {
    fn observe(
        &mut self,
        result: io::Result<Vec<AdapterIdentity>>,
        elapsed: Duration,
        receipt: &CreationReceipt,
        before: &[AdapterIdentity],
    ) -> bool {
        let observation = match result {
            Ok(after) => {
                let absent = !after
                    .iter()
                    .any(|item| item.guid == receipt.guid || item.luid == receipt.luid);
                let preserved = before.iter().all(|item| after.contains(item));
                if absent && preserved {
                    self.consecutive += 1;
                } else {
                    self.consecutive = 0;
                }
                CloseObservation {
                    elapsed,
                    owned_adapter_absent: Some(absent),
                    preexisting_adapter_identities_preserved: Some(preserved),
                    error_kind: None,
                    raw_os_error: None,
                    error: None,
                }
            }
            Err(error) => {
                self.consecutive = 0;
                CloseObservation {
                    elapsed,
                    owned_adapter_absent: None,
                    preexisting_adapter_identities_preserved: None,
                    error_kind: Some(error.kind()),
                    raw_os_error: error.raw_os_error(),
                    error: Some(error.to_string()),
                }
            }
        };
        self.observations.push(observation);
        self.consecutive >= 2
    }
    fn finish(self) -> CloseVerification {
        let stable = self.consecutive >= 2;
        let verification_error = (!stable).then(|| {
            self.observations
                .last()
                .and_then(|value| value.error.clone())
                .unwrap_or_else(|| {
                    "adapter close did not reach two consecutive complete matching snapshots".into()
                })
        });
        CloseVerification {
            stable,
            owned_adapter_absent: stable,
            preexisting_adapter_identities_preserved: stable,
            verification_error,
            observations: self.observations,
        }
    }
}

/// Observe close without mutating adapters. Retry transient inventory failures.
///
/// Poll every 25ms for up to three seconds, requiring two complete snapshots.
/// The deadline is checked after each synchronous OS query returns; this does
/// not claim to interrupt an unresponsive Windows system call. Call after the
/// owner has closed its session, outside the running Core's async owner task.
#[must_use]
pub fn verify_adapter_closed(
    receipt: &CreationReceipt,
    before: &[AdapterIdentity],
) -> CloseVerification {
    let began = Instant::now();
    let mut state = Stability::default();
    loop {
        let result = adapter_snapshot();
        if state.observe(result, began.elapsed(), receipt, before)
            || began.elapsed() >= Duration::from_secs(3)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    state.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AdapterGuid;

    fn receipt() -> CreationReceipt {
        CreationReceipt {
            name: "owned".into(),
            guid: AdapterGuid([1; 16]),
            luid: 11,
            interface_index: 3,
            mtu: 1500,
            ring_capacity: 0x2_0000,
        }
    }
    fn original() -> AdapterIdentity {
        AdapterIdentity {
            name: "original".into(),
            guid: AdapterGuid([2; 16]),
            luid: 22,
            interface_index: 4,
        }
    }
    #[test]
    fn snapshot_error_resets_stability_and_is_preserved_after_recovery() {
        let before = vec![original()];
        let mut state = Stability::default();
        assert!(!state.observe(Ok(before.clone()), Duration::ZERO, &receipt(), &before));
        assert!(!state.observe(
            Err(io::Error::from_raw_os_error(2)),
            Duration::ZERO,
            &receipt(),
            &before
        ));
        assert!(!state.observe(Ok(before.clone()), Duration::ZERO, &receipt(), &before));
        assert!(state.observe(Ok(before.clone()), Duration::ZERO, &receipt(), &before));
        let result = state.finish();
        assert!(result.stable && result.owned_adapter_absent);
        assert_eq!(result.observations[1].raw_os_error, Some(2));
        assert_eq!(result.observations[1].owned_adapter_absent, None);
        assert!(result.verification_error.is_none());
    }
    #[test]
    fn incomplete_or_changed_snapshot_never_confirms_absence() {
        let before = vec![original()];
        let mut state = Stability::default();
        assert!(!state.observe(Ok(before.clone()), Duration::ZERO, &receipt(), &before));
        assert!(!state.observe(
            Err(io::Error::from_raw_os_error(2)),
            Duration::ZERO,
            &receipt(),
            &before
        ));
        let result = state.finish();
        assert!(!result.stable && !result.owned_adapter_absent);
        assert!(result.verification_error.is_some());
        let mut changed = Stability::default();
        for _ in 0..3 {
            assert!(!changed.observe(Ok(Vec::new()), Duration::ZERO, &receipt(), &before));
        }
        assert!(!changed.finish().preexisting_adapter_identities_preserved);
    }
    #[test]
    fn matching_guid_or_luid_blocks_absence_even_when_other_identity_changes() {
        let before = vec![original()];
        for by_guid in [true, false] {
            let mut state = Stability::default();
            let mut reused = original();
            if by_guid {
                reused.guid = receipt().guid;
            } else {
                reused.luid = receipt().luid;
            }
            for _ in 0..3 {
                assert!(!state.observe(
                    Ok(vec![original(), reused.clone()]),
                    Duration::ZERO,
                    &receipt(),
                    &before
                ));
            }
            assert!(!state.finish().owned_adapter_absent);
        }
    }

    #[test]
    fn owned_adapter_absent_confirmed_distinguishes_host_drift_from_errors_and_presence() {
        let before = vec![original()];

        // (a) Two consecutive complete observations with absent=true, preserved=false ->
        // strict `stable` remains false, while `owned_adapter_absent_confirmed()` is true.
        let mut host_drift = Stability::default();
        assert!(!host_drift.observe(Ok(Vec::new()), Duration::ZERO, &receipt(), &before));
        assert!(!host_drift.observe(Ok(Vec::new()), Duration::from_millis(25), &receipt(), &before));
        let drift_result = host_drift.finish();
        assert!(!drift_result.stable);
        assert!(!drift_result.preexisting_adapter_identities_preserved);
        assert!(drift_result.owned_adapter_absent_confirmed());

        // Only a single observation is insufficient to confirm absence.
        let mut single_obs = Stability::default();
        assert!(!single_obs.observe(Ok(Vec::new()), Duration::ZERO, &receipt(), &before));
        let single_result = single_obs.finish();
        assert!(!single_result.stable);
        assert!(!single_result.owned_adapter_absent_confirmed());

        // (b) Error in the last observation prevents confirmation even after prior absent snapshots.
        let mut trailing_err = Stability::default();
        assert!(!trailing_err.observe(Ok(Vec::new()), Duration::ZERO, &receipt(), &before));
        assert!(!trailing_err.observe(
            Ok(Vec::new()),
            Duration::from_millis(25),
            &receipt(),
            &before
        ));
        assert!(!trailing_err.observe(
            Err(io::Error::from_raw_os_error(2)),
            Duration::from_millis(50),
            &receipt(),
            &before
        ));
        let err_result = trailing_err.finish();
        assert!(!err_result.stable);
        assert!(!err_result.owned_adapter_absent_confirmed());

        // (c) Owned adapter still present (`absent=false`) never confirms absence.
        let mut still_present = Stability::default();
        let owned = AdapterIdentity {
            name: receipt().name,
            guid: receipt().guid,
            luid: receipt().luid,
            interface_index: receipt().interface_index,
        };
        assert!(!still_present.observe(
            Ok(vec![owned.clone()]),
            Duration::ZERO,
            &receipt(),
            &before
        ));
        assert!(!still_present.observe(
            Ok(vec![owned]),
            Duration::from_millis(25),
            &receipt(),
            &before
        ));
        let present_result = still_present.finish();
        assert!(!present_result.stable);
        assert!(!present_result.owned_adapter_absent_confirmed());
    }
}
