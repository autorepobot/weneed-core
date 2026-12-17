// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded snapshots of regular local files, independent of their format.
//! Notification backends are hints. Metadata equality only postpones verification.

#[cfg(feature = "native-file-watch")]
pub(crate) mod native;
#[cfg(test)]
mod tests;

use std::fs::{self, File, Metadata};
use std::io::Read as _;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FileStamp {
    size: u64,
    modified: Option<SystemTime>,
    created: Option<SystemTime>,
    #[cfg(unix)]
    identity: (u64, u64, i64, i64),
}

impl FileStamp {
    fn inspect(meta: &Metadata, limit: u64) -> Result<Self, ReadFailure> {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt as _;

        if !meta.is_file() {
            return Err(ReadFailure::NotFile);
        }
        if meta.len() > limit {
            return Err(ReadFailure::Oversized);
        }
        Ok(Self {
            size: meta.len(),
            modified: meta.modified().ok(),
            created: meta.created().ok(),
            #[cfg(unix)]
            identity: (meta.dev(), meta.ino(), meta.ctime(), meta.ctime_nsec()),
        })
    }

    fn at(path: &Path, limit: u64) -> Result<Self, ReadFailure> {
        Self::inspect(
            &fs::metadata(path).map_err(|_| ReadFailure::Unavailable)?,
            limit,
        )
    }

    fn opened(file: &File, limit: u64) -> Result<Self, ReadFailure> {
        Self::inspect(
            &file.metadata().map_err(|_| ReadFailure::Unavailable)?,
            limit,
        )
    }

    fn verification_interval(self) -> Duration {
        // A quick metadata check is only an optimization. Even an in-place
        // rewrite restoring the original mtime must eventually be noticed.
        Duration::from_secs(self.size.div_ceil(256 * 1024).clamp(4, 300))
    }

    fn read(self, path: &Path, limit: u64) -> Result<Vec<u8>, ReadFailure> {
        let file = File::open(path).map_err(|_| ReadFailure::Unavailable)?;
        if Self::opened(&file, limit)? != self {
            return Err(ReadFailure::Changed);
        }
        let mut bytes = Vec::new();
        (&file)
            .take(limit.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|_| ReadFailure::Unavailable)?;
        if bytes.len() as u64 != self.size
            || Self::opened(&file, limit)? != self
            || Self::at(path, limit)? != self
        {
            return Err(ReadFailure::Changed);
        }
        Ok(bytes)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ReadFailure {
    Unavailable,
    NotFile,
    Oversized,
    Changed,
}

impl ReadFailure {
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::Unavailable => "unavailable",
            Self::NotFile => "notRegularFile",
            Self::Oversized => "tooLarge",
            Self::Changed => "changedDuringRead",
        }
    }

    pub(crate) const fn message(self) -> &'static str {
        match self {
            Self::Unavailable => "cannot read local rule set",
            Self::NotFile => "local rule set is not a regular file",
            Self::Oversized => "local rule set exceeds maxSizeBytes",
            Self::Changed => "local rule set changed during read",
        }
    }
}

const METADATA_INTERVAL: Duration = Duration::from_millis(500);

#[derive(Clone, Copy, Default)]
pub(crate) struct VerificationBudget {
    available: Option<Instant>,
}

impl VerificationBudget {
    pub(crate) fn ready(self, now: Instant) -> Instant {
        self.available.map_or(now, |next| next.max(now))
    }

    fn account(&mut self, size: u64, now: Instant) {
        // Space full consistency reads at about 16 MiB/s across a worker.
        // A large file is always read in full. Changed files and manual work
        // never wait for this low-priority budget.
        self.available = Some(now + Duration::from_millis(size.div_ceil(16 * 1024).clamp(5, 4000)));
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Check {
    Metadata,
    Verify,
    Requested,
}

/// Holds the state of one configured name. A manual check on a subset of
/// aliases must never suppress verification for the remaining subscribers.
pub(crate) struct Schedule {
    previous: Option<FileStamp>,
    verify: Instant,
    poll: Option<Instant>,
    spread: u32,
}

impl Schedule {
    pub(crate) fn polling(index: usize, count: usize) -> Self {
        let now = Instant::now();
        let fraction = index.saturating_mul(1000).checked_div(count).unwrap_or(0);
        let spread = u32::try_from(fraction).unwrap_or(999).min(999);
        Self {
            previous: None,
            verify: now,
            poll: Some(now),
            spread,
        }
    }

    #[cfg(feature = "native-file-watch")]
    pub(crate) fn use_events(&mut self, enabled: bool) {
        if enabled {
            self.poll = None;
        } else if self.poll.is_none() {
            self.poll = Some(Instant::now());
        }
    }

    pub(crate) fn due(&self, budget: VerificationBudget, now: Instant) -> Instant {
        let verify = self.verify.max(budget.ready(now));
        self.poll.map_or(verify, |t| verify.min(t))
    }

    pub(crate) fn next(&self, budget: VerificationBudget, now: Instant) -> Option<Check> {
        if now >= self.verify && now >= budget.ready(now) {
            return Some(Check::Verify);
        }
        self.poll.filter(|due| *due <= now).map(|_| Check::Metadata)
    }

    pub(crate) fn read(
        &mut self,
        path: &Path,
        limit: u64,
        reason: Check,
        all_automatic: bool,
        budget: &mut VerificationBudget,
    ) -> Result<Option<Vec<u8>>, ReadFailure> {
        let result = self.inspect(path, limit, reason, all_automatic, budget);
        if all_automatic {
            let now = Instant::now();
            if self.poll.is_some() {
                self.poll = Some(now + METADATA_INTERVAL);
            }
            if result.is_err() {
                self.previous = None;
                self.verify = now + METADATA_INTERVAL;
            }
        }
        result
    }

    fn inspect(
        &mut self,
        path: &Path,
        limit: u64,
        reason: Check,
        all_automatic: bool,
        budget: &mut VerificationBudget,
    ) -> Result<Option<Vec<u8>>, ReadFailure> {
        let current = FileStamp::at(path, limit)?;
        if reason == Check::Metadata && self.previous == Some(current) {
            return Ok(None);
        }
        let bytes = current.read(path, limit)?;
        let now = Instant::now();
        if all_automatic {
            self.previous = Some(current);
            let interval = current.verification_interval();
            self.verify = now + interval + (interval / 4000) * self.spread;
            if reason == Check::Verify {
                budget.account(current.size, now);
            }
        }
        Ok(Some(bytes))
    }
}
