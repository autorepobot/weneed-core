// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use crate::util::{err, redact, unix_millis};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

pub(crate) struct Report {
    path: PathBuf,
    document: Value,
    persistence_error: Option<String>,
}

impl Report {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self {
            path,
            document: json!({
                "schema_version": 1,
                "status": "running",
                "started_at_unix_ms": unix_millis(),
                "peers": [],
                "error": Value::Null,
            }),
            persistence_error: None,
        }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn add_peer(&mut self, name: &str, version: &Value) -> usize {
        let peers = self.document["peers"]
            .as_array_mut()
            .expect("report peers invariant");
        let index = peers.len();
        peers.push(json!({
            "name": name,
            "version": version,
            "cases": [],
            "error": Value::Null,
        }));
        self.persist();
        index
    }

    pub(crate) fn set_startup_log(&mut self, peer: usize, log: &str) {
        self.document["peers"][peer]["version"]["startup_log"] = json!(redact(log));
        self.persist();
    }

    pub(crate) fn set_peer_error(&mut self, peer: usize, error: &str) {
        self.document["peers"][peer]["error"] = json!(redact(error));
        self.persist();
    }

    pub(crate) fn set_top_error(&mut self, error: &str) {
        self.document["error"] = json!(redact(error));
        self.persist();
    }

    pub(crate) fn case<T>(
        &mut self,
        peer: usize,
        name: &str,
        operation: impl FnOnce() -> Result<T, String>,
    ) -> Result<T, String> {
        let started = Instant::now();
        let result = operation().map_err(|error| redact(&error));
        let (status, error) = match &result {
            Ok(_) => ("pass", Value::Null),
            Err(error) => ("fail", json!(error)),
        };
        self.document["peers"][peer]["cases"]
            .as_array_mut()
            .expect("report cases invariant")
            .push(json!({
                "name": name,
                "status": status,
                "error": error,
                "duration_ms": u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            }));
        self.persist();
        result
    }

    pub(crate) fn skip(&mut self, peer: usize, name: &str, reason: &str) {
        self.document["peers"][peer]["cases"]
            .as_array_mut()
            .expect("report cases invariant")
            .push(json!({
                "name": name,
                "status": "skip",
                "error": Value::Null,
                "skip_reason": redact(reason),
                "duration_ms": 0,
            }));
        self.persist();
    }

    pub(crate) fn finish(&mut self) -> Result<usize, String> {
        let failures = self.failure_count();
        self.document["status"] = json!(if failures == 0 { "pass" } else { "fail" });
        self.document["finished_at_unix_ms"] = json!(unix_millis());
        self.persist();
        if let Some(error) = &self.persistence_error {
            return Err(error.clone());
        }
        Ok(failures)
    }

    fn failure_count(&self) -> usize {
        let case_failures = self.document["peers"]
            .as_array()
            .expect("report peers invariant")
            .iter()
            .map(|peer| {
                let peer_failed = usize::from(!peer["error"].is_null());
                let cases_failed = peer["cases"]
                    .as_array()
                    .expect("report cases invariant")
                    .iter()
                    .filter(|case| case["status"] == "fail")
                    .count();
                peer_failed + cases_failed
            })
            .sum::<usize>();
        case_failures + usize::from(!self.document["error"].is_null())
    }

    fn persist(&mut self) {
        if self.persistence_error.is_some() {
            return;
        }
        let result = serde_json::to_vec_pretty(&self.document)
            .map_err(err)
            .and_then(|bytes| fs::write(&self.path, bytes).map_err(err));
        if let Err(error) = result {
            self.persistence_error = Some(format!(
                "cannot write external AnyTLS interop report {}: {error}",
                self.path.display()
            ));
        }
    }
}
