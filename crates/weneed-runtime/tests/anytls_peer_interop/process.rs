// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use crate::util::{err, redact, tail_text};
use serde_json::{Value, json};
use std::fs::{self, File, OpenOptions};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const POLL: Duration = Duration::from_millis(25);
const VERSION_TIMEOUT: Duration = Duration::from_secs(10);
const READY_TIMEOUT: Duration = Duration::from_secs(20);

pub(crate) struct ManagedChild {
    child: Option<Child>,
    label: String,
    stdout_path: PathBuf,
    stderr_path: PathBuf,
}

impl ManagedChild {
    pub(crate) fn spawn(
        label: &str,
        binary: &Path,
        args: &[&str],
        current_directory: &Path,
        stdout_path: PathBuf,
        stderr_path: PathBuf,
    ) -> Result<Self, String> {
        let stdout = create_log(&stdout_path)?;
        let stderr = create_log(&stderr_path)?;
        let child = Command::new(binary)
            .args(args)
            .current_dir(current_directory)
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr))
            .spawn()
            .map_err(|error| format!("cannot spawn {label} ({}): {error}", binary.display()))?;
        Ok(Self {
            child: Some(child),
            label: label.to_owned(),
            stdout_path,
            stderr_path,
        })
    }

    pub(crate) fn try_status(&mut self) -> Result<Option<ExitStatus>, String> {
        let Some(child) = &mut self.child else {
            return Ok(None);
        };
        let status = child.try_wait().map_err(err)?;
        if status.is_some() {
            self.child = None;
        }
        Ok(status)
    }

    pub(crate) fn wait_for_exit(&mut self, timeout: Duration) -> Result<ExitStatus, String> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = self.try_status()? {
                return Ok(status);
            }
            if Instant::now() >= deadline {
                let _ = self.terminate();
                return Err(format!(
                    "{} did not exit within {timeout:?}: {}",
                    self.label,
                    self.log_tail()
                ));
            }
            thread::sleep(POLL);
        }
    }

    pub(crate) fn terminate(&mut self) -> Result<ExitStatus, String> {
        if let Some(status) = self.try_status()? {
            return Ok(status);
        }
        let mut child = self
            .child
            .take()
            .ok_or_else(|| format!("{} has no child to terminate", self.label))?;
        let kill_error = child.kill().err();
        let status = child.wait().map_err(|error| {
            format!(
                "cannot wait for killed {} (kill result: {kill_error:?}): {error}",
                self.label
            )
        })?;
        Ok(status)
    }

    pub(crate) fn log_tail(&self) -> String {
        let stdout = read_log(&self.stdout_path);
        let stderr = read_log(&self.stderr_path);
        redact(&format!("stdout:\n{stdout}\nstderr:\n{stderr}"))
    }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

pub(crate) fn probe_version(peer: &str, binary: &Path, directory: &Path) -> Result<Value, String> {
    fs::create_dir_all(directory).map_err(err)?;
    let mut attempts = Vec::new();
    let mut recorded = false;
    let arguments: &[&str] = match peer {
        "sing-box" => &["version"],
        "mihomo" => &["-v"],
        _ => &[],
    };
    for (index, argument) in arguments.iter().copied().enumerate() {
        let stdout_path = directory.join(format!("version-{index}.stdout.log"));
        let stderr_path = directory.join(format!("version-{index}.stderr.log"));
        let mut process = ManagedChild::spawn(
            &format!("{peer} version probe"),
            binary,
            &[argument],
            directory,
            stdout_path,
            stderr_path,
        )?;
        let outcome = process.wait_for_exit(VERSION_TIMEOUT);
        let logs = process.log_tail();
        let (status, error) = match outcome {
            Ok(status) => {
                recorded |= status.success();
                (Some(status.code()), Value::Null)
            }
            Err(error) => (None, json!(redact(&error))),
        };
        let success = status.is_some_and(|code| code == Some(0));
        attempts.push(json!({
            "argument": argument,
            "exit_code": status.flatten(),
            "success": success,
            "error": error,
            "output": logs,
        }));
        if success {
            break;
        }
    }
    Ok(json!({
        "status": if recorded { "recorded" } else { "unavailable" },
        "attempts": attempts,
    }))
}

pub(crate) fn wait_ready(address: SocketAddr, process: &mut ManagedChild) -> Result<(), String> {
    let deadline = Instant::now() + READY_TIMEOUT;
    loop {
        if let Some(status) = process.try_status()? {
            return Err(format!(
                "external peer exited with {status} before {address} became ready: {}",
                process.log_tail()
            ));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(format!(
                "external peer listener {address} was not ready within {READY_TIMEOUT:?}: {}",
                process.log_tail()
            ));
        }
        match std::net::TcpStream::connect_timeout(
            &address,
            remaining.min(Duration::from_millis(200)),
        ) {
            Ok(socket) => {
                drop(socket);
                return Ok(());
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionRefused
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::AddrNotAvailable
                ) =>
            {
                thread::sleep(POLL);
            }
            Err(error) => {
                return Err(format!(
                    "cannot probe external peer listener {address}: {error}: {}",
                    process.log_tail()
                ));
            }
        }
    }
}

fn create_log(path: &Path) -> Result<File, String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(err)?;
    }
    OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)
        .map_err(err)
}

fn read_log(path: &Path) -> String {
    match fs::read(path) {
        Ok(bytes) => tail_text(&String::from_utf8_lossy(&bytes), 8192),
        Err(error) => format!("<cannot read {}: {error}>", path.display()),
    }
}
