// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A generation keeps an immutable reservation for every enabled directory entry.
//! The same reservation also lives through writes already in flight at shutdown.

use super::file_sink::{SharedLogFile, WriterPolicy};
use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};
use weneed_config_adapter::{
    NativeLogFormat, NativeLogLevel, NativeLogOutputTarget, NativeLogPlan, NativeLogRotationPlan,
};

type Rotation = Option<NativeLogRotationPlan>;

pub(super) type Registry = Mutex<Vec<Weak<ActiveFiles>>>;
pub(super) static REGISTRY: Registry = Mutex::new(Vec::new());

struct Request {
    path: PathBuf,
    writer_key: String,
    output_key: String,
    format: NativeLogFormat,
    rotation: Rotation,
}

fn requests(plan: &NativeLogPlan) -> Vec<Request> {
    let mut entries = Vec::new();
    for (enabled, outputs) in [
        (
            plan.runtime.level != NativeLogLevel::Off,
            &plan.runtime.outputs,
        ),
        (plan.access.enabled, &plan.access.outputs),
        (plan.dns_query.enabled, &plan.dns_query.outputs),
    ] {
        if !enabled {
            continue;
        }
        for output in outputs {
            if let NativeLogOutputTarget::File {
                path,
                canonical_key,
                rotation,
            } = &output.target
            {
                entries.push(Request {
                    path: path.clone(),
                    writer_key: NativeLogPlan::file_key(path),
                    output_key: canonical_key.clone(),
                    format: output.format,
                    rotation: *rotation,
                });
            }
        }
    }
    entries
}

pub(super) struct ActiveFiles {
    outputs: BTreeMap<String, Arc<SharedLogFile>>,
    claims: Vec<Request>,
    pending: Mutex<Vec<(Arc<SharedLogFile>, WriterPolicy)>>,
}

impl ActiveFiles {
    pub(super) fn acquire(
        plan: &NativeLogPlan,
        registry: &Registry,
    ) -> io::Result<Option<Arc<Self>>> {
        // Registry -> file state. Writers never acquire the registry or a generation lock.
        let mut registry = registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let claims = requests(plan);
        if claims.is_empty() {
            return Ok(None);
        }
        let live: Vec<_> = registry.iter().filter_map(Weak::upgrade).collect();
        registry.retain(|entry| entry.strong_count() != 0);
        let mut writers = BTreeMap::new();
        let mut paths = Vec::new();
        for generation in &live {
            for old in &generation.claims {
                let writer = generation
                    .outputs
                    .get(&old.output_key)
                    .ok_or_else(|| io::Error::other("missing active log writer"))?;
                writers.insert(old.writer_key.as_str(), Arc::clone(writer));
                paths.push((old.path.as_path(), old.rotation));
                // A committed policy can outlive the generation which installed it.
                paths.push((writer.path(), writer.rotation()));
            }
        }
        let mut requested = BTreeMap::new();
        let mut output_keys = BTreeMap::new();
        for request in &claims {
            paths.push((request.path.as_path(), request.rotation));
            if let Some(policy) = request.rotation {
                policy.existing_archives(&request.path)?;
            }
            if let Some(writer) = writers.get(request.writer_key.as_str()) {
                // Reuse keeps the old directory entry, including a non-rotating alias.
                paths.push((writer.path(), request.rotation));
                if let Some(policy) = request.rotation
                    && writer.path() != request.path
                {
                    policy.existing_archives(writer.path())?;
                }
            }
            let prior: &&Request = requested
                .entry(request.writer_key.as_str())
                .or_insert(request);
            let key = output_keys
                .entry(request.output_key.as_str())
                .or_insert(request.writer_key.as_str());
            if prior.rotation != request.rotation
                || prior.format != request.format
                || *key != request.writer_key
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "log target changed after validation",
                ));
            }
        }
        NativeLogRotationPlan::validate_reservations(paths)
            .map_err(|(_, reason)| io::Error::new(io::ErrorKind::InvalidInput, reason))?;

        let mut pending = Vec::new();
        for (key, request) in requested {
            let policy = WriterPolicy {
                rotation: request.rotation,
                format: request.format,
            };
            let writer = if let Some(writer) = writers.get(key) {
                Arc::clone(writer)
            } else {
                let writer = SharedLogFile::open_initial(&request.path, key, policy)?;
                writers.insert(key, Arc::clone(&writer));
                writer
            };
            pending.push((writer, policy));
        }
        let outputs = output_keys
            .into_iter()
            .map(|(key, identity)| {
                let writer = writers
                    .get(identity)
                    .ok_or_else(|| io::Error::other("missing prepared log writer"))?;
                Ok((key.to_owned(), Arc::clone(writer)))
            })
            .collect::<io::Result<_>>()?;
        let active = Arc::new(Self {
            outputs,
            claims,
            pending: Mutex::new(pending),
        });
        registry.push(Arc::downgrade(&active));
        Ok(Some(active))
    }

    pub(super) fn commit(&self, registry: &Registry) {
        let _registry = registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (file, policy) in pending.drain(..) {
            file.commit_policy(policy);
        }
    }

    pub(super) fn write_formatted<T: AsRef<[u8]>>(
        &self,
        key: &str,
        render: impl FnOnce(NativeLogFormat) -> T,
    ) -> io::Result<()> {
        self.outputs
            .get(key)
            .ok_or_else(|| io::Error::other("missing log writer"))?
            .write_formatted(render)
    }

    #[cfg(test)]
    pub(super) fn write_line(&self, key: &str, bytes: &[u8]) -> io::Result<()> {
        self.write_formatted(key, |_| bytes)
    }

    #[cfg(test)]
    pub(super) fn rotation(&self, key: &str) -> Rotation {
        self.outputs[key].rotation()
    }
}
