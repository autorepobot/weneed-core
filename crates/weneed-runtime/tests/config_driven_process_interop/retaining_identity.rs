// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! New-case-only adapter. No copied process-creation/time parser or TCP probe.
#[cfg(windows)]
use super::display_error;
use super::{CaseArtifacts, LegacyCase, ManagedChild, redacted_log_tail};
#[cfg(windows)]
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::time::Duration;

/// Exactly one direct child directory for Invoke-H2GoProcessTerminalAudit.
/// This sits outside temporary config cleanup and never overwrites old records.
pub(super) fn create_records(
    artifacts: &CaseArtifacts,
    case: LegacyCase,
) -> Result<PathBuf, String> {
    #[cfg(not(windows))]
    {
        let _ = (artifacts, case);
        Err("retaining process identity qualification requires the existing Windows held-handle mechanism".to_owned())
    }
    #[cfg(windows)]
    {
        let fixture = artifacts.evidence_root.join(format!(
            "{}-process-identities-{}",
            case.name,
            std::process::id()
        ));
        fs::create_dir(&fixture).map_err(|error| {
            format!(
                "refusing to overwrite original process identities {}: {error}",
                fixture.display()
            )
        })?;
        let records = fixture.join("original");
        fs::create_dir(&records).map_err(display_error)?;
        eprintln!(
            "C69_RETAINING_PROCESS_IDENTITIES|test_pid={}|fixture_directory={}|records_directory={}|go_stems=preflight,client|record_mechanism=canonical_ManagedXray_held_handle",
            std::process::id(),
            fixture.display(),
            records.display()
        );
        Ok(records)
    }
}

enum Owner {
    Original(ManagedChild),
    #[cfg(windows)]
    Recorded(super::retaining_identity_fixture::ManagedXray),
}
pub(super) struct CaseProcess {
    owner: Owner,
    log: PathBuf,
    pub(super) reaped: bool,
}
impl CaseProcess {
    pub(super) fn spawn(
        binary: &Path,
        config: &Path,
        log: PathBuf,
        config_test: bool,
        record: Option<PathBuf>,
    ) -> Result<Self, String> {
        let owner = match record {
            None => Owner::Original(ManagedChild::spawn(
                binary,
                config,
                log.clone(),
                config_test,
            )?),
            Some(record) => {
                #[cfg(windows)]
                {
                    Owner::Recorded(super::retaining_identity_fixture::ManagedXray::spawn(
                        binary,
                        config,
                        log.clone(),
                        record,
                        config_test,
                    )?)
                }
                #[cfg(not(windows))]
                {
                    let _ = record;
                    return Err("original held-process recorder is Windows-only".to_owned());
                }
            }
        };
        Ok(Self {
            owner,
            log,
            reaped: false,
        })
    }
    pub(super) fn pid(&self) -> u32 {
        match &self.owner {
            Owner::Original(p) => p.pid(),
            #[cfg(windows)]
            Owner::Recorded(p) => p.pid(),
        }
    }
    pub(super) fn try_status(&mut self) -> Result<Option<ExitStatus>, String> {
        let status = match &mut self.owner {
            Owner::Original(p) => p.try_status(),
            #[cfg(windows)]
            Owner::Recorded(p) => p.try_status(),
        }?;
        self.reaped |= status.is_some();
        Ok(status)
    }
    pub(super) fn wait_for_exit(&mut self, timeout: Duration) -> Result<ExitStatus, String> {
        let status = match &mut self.owner {
            Owner::Original(p) => p.wait_for_exit(timeout),
            #[cfg(windows)]
            Owner::Recorded(p) => p.wait_for_exit(timeout),
        }?;
        self.reaped = true;
        Ok(status)
    }
    pub(super) fn terminate(&mut self) -> Result<ExitStatus, String> {
        let status = match &mut self.owner {
            Owner::Original(p) => p.terminate(),
            #[cfg(windows)]
            Owner::Recorded(p) => p.terminate(),
        }?;
        self.reaped = true;
        Ok(status)
    }
    pub(super) fn log_tail(&self) -> String {
        redacted_log_tail(&self.log)
    }
}
// The original readiness algorithm is unchanged and still returns the ONE
// actual accepted socket used by the test. Do not use wait_for_server_ready:
// that helper would introduce an extra TCP connection for this reverse case.
pub(super) trait ReadyProcess {
    fn try_status(&mut self) -> Result<Option<ExitStatus>, String>;
    fn log_tail(&self) -> String;
}
impl ReadyProcess for ManagedChild {
    fn try_status(&mut self) -> Result<Option<ExitStatus>, String> {
        ManagedChild::try_status(self)
    }
    fn log_tail(&self) -> String {
        ManagedChild::log_tail(self)
    }
}
impl ReadyProcess for CaseProcess {
    fn try_status(&mut self) -> Result<Option<ExitStatus>, String> {
        CaseProcess::try_status(self)
    }
    fn log_tail(&self) -> String {
        CaseProcess::log_tail(self)
    }
}
