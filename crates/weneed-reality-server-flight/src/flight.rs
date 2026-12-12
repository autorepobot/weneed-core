// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::{self, Read};
use std::time::Instant;

use crate::observer::TargetRecordObserver;
use crate::replay::ReplayPrefix;
use crate::{FallbackReader, FlightError, FlightLifetime, TargetFlightShape};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlightLimits {
    max_replay_bytes: usize,
    max_records: usize,
    max_server_hello_bytes: usize,
    replay_segment_bytes: usize,
}

impl FlightLimits {
    /// Creates explicit per-connection observation limits.
    ///
    /// # Errors
    ///
    /// Returns [`FlightError::InvalidLimits`] when any required bound is zero
    /// or the replay segment size exceeds the replay budget.
    pub fn new(
        max_replay_bytes: usize,
        max_records: usize,
        max_server_hello_bytes: usize,
        replay_segment_bytes: usize,
    ) -> Result<Self, FlightError> {
        if max_replay_bytes == 0 {
            return Err(FlightError::InvalidLimits(
                "max_replay_bytes must be non-zero",
            ));
        }
        if max_records == 0 {
            return Err(FlightError::InvalidLimits("max_records must be non-zero"));
        }
        if max_server_hello_bytes == 0 {
            return Err(FlightError::InvalidLimits(
                "max_server_hello_bytes must be non-zero",
            ));
        }
        if replay_segment_bytes == 0 || replay_segment_bytes > max_replay_bytes {
            return Err(FlightError::InvalidLimits(
                "replay segment size must be within the replay budget",
            ));
        }
        Ok(Self {
            max_replay_bytes,
            max_records,
            max_server_hello_bytes,
            replay_segment_bytes,
        })
    }

    #[must_use]
    pub fn max_replay_bytes(self) -> usize {
        self.max_replay_bytes
    }

    #[must_use]
    pub fn max_records(self) -> usize {
        self.max_records
    }

    #[must_use]
    pub fn max_server_hello_bytes(self) -> usize {
        self.max_server_hello_bytes
    }

    #[must_use]
    pub fn replay_segment_bytes(self) -> usize {
        self.replay_segment_bytes
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IngestReport {
    completed_records: usize,
    total_records: usize,
    server_hello_observed: bool,
    at_record_boundary: bool,
}

impl IngestReport {
    #[must_use]
    pub fn completed_records(self) -> usize {
        self.completed_records
    }

    #[must_use]
    pub fn total_records(self) -> usize {
        self.total_records
    }

    #[must_use]
    pub fn server_hello_observed(self) -> bool {
        self.server_hello_observed
    }

    #[must_use]
    pub fn at_record_boundary(self) -> bool {
        self.at_record_boundary
    }
}

/// Owns every target byte consumed before the authentication/fallback
/// decision. Both terminal decisions consume `self`.
pub struct UndecidedTargetFlight {
    observer: TargetRecordObserver,
    replay: ReplayPrefix,
    lifetime: FlightLifetime,
    poisoned: bool,
}

impl UndecidedTargetFlight {
    #[must_use]
    pub fn new(limits: FlightLimits, lifetime: FlightLifetime) -> Self {
        Self {
            observer: TargetRecordObserver::new(limits.max_records, limits.max_server_hello_bytes),
            replay: ReplayPrefix::new(limits.max_replay_bytes, limits.replay_segment_bytes),
            lifetime,
            poisoned: false,
        }
    }

    /// Adds target bytes to both the exact fallback prefix and the incremental
    /// TLS observer.
    ///
    /// # Errors
    ///
    /// Returns a lifetime, allocation, replay-bound, or TLS-validation error.
    /// Any such failure poisons the state and permanently disables fallback.
    pub fn ingest_at(&mut self, now: Instant, bytes: &[u8]) -> Result<IngestReport, FlightError> {
        if self.poisoned {
            return Err(FlightError::Poisoned);
        }
        if let Err(error) = self.lifetime.check_at(now) {
            self.poisoned = true;
            return Err(error);
        }
        if let Err(error) = self.replay.append(bytes) {
            self.poisoned = true;
            return Err(error);
        }
        let completed_records = match self.observer.push(bytes) {
            Ok(count) => count,
            Err(error) => {
                self.poisoned = true;
                return Err(error);
            }
        };
        Ok(IngestReport {
            completed_records,
            total_records: self.observer.record_count(),
            server_hello_observed: self.observer.has_server_hello(),
            at_record_boundary: self.observer.is_record_boundary(),
        })
    }

    /// Verifies that target EOF did not truncate a record or `ServerHello`.
    ///
    /// # Errors
    ///
    /// Returns a lifetime or truncation error and poisons the state.
    pub fn finish_target_eof_at(&mut self, now: Instant) -> Result<(), FlightError> {
        if self.poisoned {
            return Err(FlightError::Poisoned);
        }
        if let Err(error) = self.lifetime.check_at(now) {
            self.poisoned = true;
            return Err(error);
        }
        if let Err(error) = self.observer.finish_eof() {
            self.poisoned = true;
            return Err(error);
        }
        Ok(())
    }

    /// Consumes the undecided state and publishes immutable target shape.
    ///
    /// # Errors
    ///
    /// Returns a lifetime, poisoned-state, incomplete-record, or missing
    /// `ServerHello` error. Because this method consumes `self`, a failed
    /// authentication decision cannot subsequently fall back.
    pub fn authenticate_at(self, now: Instant) -> Result<AuthenticatedTargetFlight, FlightError> {
        if self.poisoned {
            return Err(FlightError::Poisoned);
        }
        self.lifetime.check_at(now)?;
        let shape = self.observer.into_shape()?;
        Ok(AuthenticatedTargetFlight {
            shape,
            lifetime: self.lifetime,
        })
    }

    /// Consumes the undecided state and transfers exact replay ownership.
    ///
    /// # Errors
    ///
    /// Returns a lifetime or poisoned-state error. A poisoned state is never
    /// allowed to emit a potentially truncated fallback stream.
    pub fn into_fallback_at<R: Read>(
        self,
        now: Instant,
        live_target: R,
    ) -> Result<FallbackTargetFlight<R>, FlightError> {
        if self.poisoned {
            return Err(FlightError::Poisoned);
        }
        self.lifetime.check_at(now)?;
        Ok(FallbackTargetFlight {
            reader: self.replay.into_reader(live_target),
            lifetime: self.lifetime,
        })
    }

    #[must_use]
    pub fn replay_bytes_retained(&self) -> usize {
        self.replay.len()
    }

    #[must_use]
    pub fn completed_records(&self) -> usize {
        self.observer.record_count()
    }

    /// Returns the maximum number of bytes needed to finish the next TLS
    /// record parsing step. Reading no more than this value prevents the
    /// adapter from consuming bytes from a following record before it can
    /// make a routing decision at the current record boundary.
    #[must_use]
    pub fn next_record_read_limit(&self) -> usize {
        self.observer.next_record_read_limit()
    }

    /// Publishes an immutable metadata snapshot without transferring the
    /// undecided state's exact fallback-byte ownership.
    ///
    /// # Errors
    ///
    /// Returns an incomplete-boundary or missing-`ServerHello` error. Unlike
    /// ingestion failures, a premature metadata query does not poison the
    /// state and the caller may continue observing the target.
    pub fn shape_snapshot(&self) -> Result<TargetFlightShape, FlightError> {
        self.observer.shape_snapshot()
    }

    #[must_use]
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// # Errors
    ///
    /// Returns a cancellation or deadline error from the shared lifetime.
    pub fn remaining_at(&self, now: Instant) -> Result<std::time::Duration, FlightError> {
        self.lifetime.remaining_at(now)
    }
}

#[derive(Debug, Clone)]
pub struct AuthenticatedTargetFlight {
    shape: TargetFlightShape,
    lifetime: FlightLifetime,
}

impl AuthenticatedTargetFlight {
    #[must_use]
    pub fn shape(&self) -> &TargetFlightShape {
        &self.shape
    }

    #[must_use]
    pub fn into_shape(self) -> TargetFlightShape {
        self.shape
    }

    #[must_use]
    pub fn lifetime(&self) -> &FlightLifetime {
        &self.lifetime
    }

    /// # Errors
    ///
    /// Returns a cancellation or deadline error from the original lifetime.
    pub fn remaining_at(&self, now: Instant) -> Result<std::time::Duration, FlightError> {
        self.lifetime.remaining_at(now)
    }
}

/// Owns the exact consumed prefix, the still-live target reader, and the same
/// absolute lifetime that governed observation. The eventual fallback adapter
/// can therefore configure its I/O deadline without silently refreshing the
/// connection budget.
pub struct FallbackTargetFlight<R> {
    reader: FallbackReader<R>,
    lifetime: FlightLifetime,
}

impl<R> FallbackTargetFlight<R> {
    #[must_use]
    pub fn reader(&self) -> &FallbackReader<R> {
        &self.reader
    }

    #[must_use]
    pub fn lifetime(&self) -> &FlightLifetime {
        &self.lifetime
    }

    /// # Errors
    ///
    /// Returns a cancellation or deadline error from the original lifetime.
    pub fn remaining_at(&self, now: Instant) -> Result<std::time::Duration, FlightError> {
        self.lifetime.remaining_at(now)
    }

    #[must_use]
    pub fn into_parts(self) -> (FallbackReader<R>, FlightLifetime) {
        (self.reader, self.lifetime)
    }
}

impl<R: Read> Read for FallbackTargetFlight<R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.reader.read(output)
    }
}
