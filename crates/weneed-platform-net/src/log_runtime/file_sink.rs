// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One lock orders writes, rotation and policy changes for a shared physical writer.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use weneed_config_adapter::{NativeLogFormat, NativeLogPlan, NativeLogRotationPlan};

mod archive_shift;
use archive_shift::ArchiveShift;

#[derive(Clone, Copy)]
pub(super) struct WriterPolicy {
    pub(super) rotation: Option<NativeLogRotationPlan>,
    pub(super) format: NativeLogFormat,
}

struct LogFileState {
    file: Option<File>,
    policy: WriterPolicy,
    shift: ArchiveShift,
    written_bytes: u64,
    opened_at: Instant,
}

pub(super) struct SharedLogFile {
    path: PathBuf,
    inner: Mutex<LogFileState>,
}

impl SharedLogFile {
    pub(super) fn open_initial(
        path: &Path,
        expected_key: &str,
        policy: WriterPolicy,
    ) -> io::Result<Arc<Self>> {
        let mut anchored = path.to_path_buf();
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
            let name = path.file_name().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "missing log file name")
            })?;
            // A later switch of a configured directory link must not move this
            // writer's rotation or cleanup into the next generation's directory.
            anchored = fs::canonicalize(parent)?.join(name);
        }
        if NativeLogPlan::file_key(&anchored) != expected_key {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "log path changed during activation",
            ));
        }
        if policy.rotation.is_some() {
            NativeLogRotationPlan::regular_entry(&anchored)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&anchored)?;
        let written_bytes = file.metadata()?.len();
        Ok(Arc::new(Self {
            path: anchored,
            inner: Mutex::new(LogFileState {
                file: Some(file),
                policy,
                shift: ArchiveShift::default(),
                written_bytes,
                opened_at: Instant::now(),
            }),
        }))
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn rotation(&self) -> Option<NativeLogRotationPlan> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .policy
            .rotation
    }

    pub(super) fn commit_policy(&self, policy: WriterPolicy) {
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.policy = policy;
    }

    pub(super) fn write_formatted<T: AsRef<[u8]>>(
        &self,
        render: impl FnOnce(NativeLogFormat) -> T,
    ) -> io::Result<()> {
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Choose the format and write under the same lock as policy handoff.
        // A draining generation can keep its masks, but cannot emit stale text.
        let rendered = render(state.policy.format);
        let line = rendered.as_ref();
        if let Some(rot) = state.policy.rotation
            && state.file.is_some()
            && state.written_bytes > 0
            && should_rotate(&state, rot, line.len())
        {
            state.shift.rotate(&self.path, rot)?;
            drop(state.file.take());
        }
        if state.file.is_none() {
            // Never truncate or follow a replacement which appeared after the rename.
            let file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&self.path)?;
            state.file = Some(file);
            state.written_bytes = 0;
            state.opened_at = Instant::now();
        }
        let file = state
            .file
            .as_mut()
            .ok_or_else(|| io::Error::other("log file unavailable"))?;
        file.write_all(line)?;
        file.flush()?;
        state.written_bytes = state.written_bytes.saturating_add(line.len() as u64);
        Ok(())
    }
}

fn should_rotate(state: &LogFileState, rot: NativeLogRotationPlan, next_len: usize) -> bool {
    let size_hit = rot
        .max_bytes
        .is_some_and(|max| state.written_bytes.saturating_add(next_len as u64) > max.get());
    let time_hit = rot
        .interval_secs
        .is_some_and(|iv| state.opened_at.elapsed() >= Duration::from_secs(iv.get()));
    size_hit || time_hit
}

#[cfg(test)]
pub(super) fn suffixed_log_path(base: &Path, index: usize) -> PathBuf {
    NativeLogRotationPlan::archive_path(base, index)
}
