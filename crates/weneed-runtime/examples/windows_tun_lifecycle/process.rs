// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::{self, Read};
use std::os::windows::process::CommandExt;
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

const CAPTURE_LIMIT: usize = 64 * 1024;

pub struct CapturedProcess {
    pub pid: u32,
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub discarded_stdout: usize,
    pub discarded_stderr: usize,
    pub timed_out: bool,
}

fn capture(mut stream: impl Read) -> io::Result<(Vec<u8>, usize)> {
    let mut bytes = Vec::new();
    let mut discarded = 0usize;
    let mut buffer = [0u8; 4096];
    loop {
        let count = stream.read(&mut buffer)?;
        if count == 0 {
            return Ok((bytes, discarded));
        }
        let retained = count.min(CAPTURE_LIMIT.saturating_sub(bytes.len()));
        bytes.extend_from_slice(&buffer[..retained]);
        discarded = discarded.saturating_add(count - retained);
    }
}

pub fn run(command: &mut Command, timeout: Duration) -> io::Result<CapturedProcess> {
    command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn()?;
    let pid = child.id();
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("stdout pipe absent"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("stderr pipe absent"))?;
    let output_reader = std::thread::spawn(move || capture(stdout));
    let error_reader = std::thread::spawn(move || capture(stderr));
    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    let outcome = (|| -> io::Result<ExitStatus> {
        loop {
            if let Some(status) = child.try_wait()? {
                return Ok(status);
            }
            if Instant::now() >= deadline {
                timed_out = true;
                if let Err(error) = child.kill()
                    && child.try_wait()?.is_none()
                {
                    return Err(error);
                }
                return child.wait();
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    })();
    if outcome.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let (stdout, discarded_stdout) = output_reader
        .join()
        .map_err(|_| io::Error::other("stdout reader panicked"))??;
    let (stderr, discarded_stderr) = error_reader
        .join()
        .map_err(|_| io::Error::other("stderr reader panicked"))??;
    Ok(CapturedProcess {
        pid,
        status: outcome?,
        stdout,
        stderr,
        discarded_stdout,
        discarded_stderr,
        timed_out,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_capture_is_bounded_and_drains() {
        let input = vec![42u8; CAPTURE_LIMIT + 31];
        let (bytes, discarded) = capture(input.as_slice()).unwrap();
        assert_eq!(bytes.len(), CAPTURE_LIMIT);
        assert_eq!(discarded, 31);
    }
}
