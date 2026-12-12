// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Original process and socket owners for one explicitly selected local case.

use super::*;
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::process::{Child, Command, ExitStatus, Stdio};

pub(super) fn save(path: &Path, value: &Value) -> Result<(), String> {
    let temporary = path.with_extension("writing");
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&temporary)
        .map_err(failure)?;
    file.write_all(&serde_json::to_vec_pretty(value).map_err(failure)?)
        .map_err(failure)?;
    file.sync_all().map_err(failure)?;
    std::fs::rename(temporary, path).map_err(failure)
}

pub(super) fn wait_json(path: &Path, deadline: Instant) -> Result<Value, String> {
    loop {
        match std::fs::read(path) {
            Ok(bytes) => return serde_json::from_slice(&bytes).map_err(failure),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(failure(error)),
        }
        require(Instant::now() < deadline, "child readiness deadline")?;
        thread::sleep(POLL);
    }
}

pub(super) struct ClientProcess {
    child: Option<Child>,
    directory: PathBuf,
    pid: u32,
    killed: bool,
}

impl ClientProcess {
    pub(super) fn start(
        directory: &Path,
        proxy: SocketAddr,
        target: SocketAddr,
        mode: Mode,
    ) -> Result<Self, String> {
        let executable = std::env::current_exe().map_err(failure)?;
        let mut command = Command::new(&executable);
        command
            .args([
                "--exact",
                CHILD_TEST,
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("WENEED_ABNORMAL_CHILD_DIR", directory)
            .env("WENEED_ABNORMAL_PROXY", proxy.to_string())
            .env("WENEED_ABNORMAL_TARGET", target.to_string())
            .env("WENEED_ABNORMAL_MODE", mode.name())
            .stdin(Stdio::piped())
            .stdout(Stdio::from(
                File::create(directory.join("client.stdout.log")).map_err(failure)?,
            ))
            .stderr(Stdio::from(
                File::create(directory.join("client.stderr.log")).map_err(failure)?,
            ));
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW, original Child remains authority.
        }
        let child = command.spawn().map_err(failure)?;
        let pid = child.id();
        let owner = Self {
            child: Some(child),
            directory: directory.to_owned(),
            pid,
            killed: false,
        };
        save(
            &directory.join("client-owner.json"),
            &json!({"pid":pid,"executable":executable,"original_child_handle":true,"pid_reacquisition":false}),
        )?;
        Ok(owner)
    }

    pub(super) fn ready(&mut self) -> Result<Value, String> {
        let deadline = Instant::now() + CASE_IO;
        loop {
            if let Some(status) = self
                .child
                .as_mut()
                .ok_or("child already reaped")?
                .try_wait()
                .map_err(failure)?
            {
                let mut stderr = String::new();
                if let Ok(file) = File::open(self.directory.join("client.stderr.log")) {
                    let _ = file.take(4096).read_to_string(&mut stderr);
                }
                let target = std::fs::read(self.directory.join("target.json"))
                    .ok()
                    .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
                save(
                    &self.directory.join("client-early-exit.json"),
                    &json!({
                        "pid":self.pid,"original_child_handle":true,"code":status.code(),
                        "success":status.success(),"stderr_prefix":stderr,"target":target,
                    }),
                )?;
                return Err(format!(
                    "child exited before readiness: {status}; stderr={stderr}; target={target:?}"
                ));
            }
            match std::fs::read(self.directory.join("client-ready.json")) {
                Ok(bytes) => {
                    let ready: Value = serde_json::from_slice(&bytes).map_err(failure)?;
                    require(
                        ready["pid"].as_u64() == Some(u64::from(self.pid)),
                        "ready PID did not match original Child",
                    )?;
                    return Ok(ready);
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(failure(error)),
            }
            require(
                Instant::now() < deadline,
                "child readiness deadline while original process remained alive",
            )?;
            thread::sleep(POLL);
        }
    }

    pub(super) fn command(&mut self, byte: u8) -> Result<(), String> {
        let input = self
            .child
            .as_mut()
            .ok_or("child already reaped")?
            .stdin
            .as_mut()
            .ok_or("child stdin missing")?;
        input.write_all(&[byte]).map_err(failure)?;
        input.flush().map_err(failure)
    }

    pub(super) fn terminate(&mut self) -> Result<(), String> {
        self.child
            .as_mut()
            .ok_or("child already reaped")?
            .kill()
            .map_err(failure)?;
        self.killed = true;
        Ok(())
    }

    pub(super) fn alive(&mut self) -> Result<bool, String> {
        Ok(self
            .child
            .as_mut()
            .ok_or("child already reaped")?
            .try_wait()
            .map_err(failure)?
            .is_none())
    }

    pub(super) fn finish(&mut self) -> Result<ExitStatus, String> {
        let deadline = Instant::now() + CASE_IO;
        let child = self.child.as_mut().ok_or("child already reaped")?;
        let status = loop {
            if let Some(status) = child.try_wait().map_err(failure)? {
                break status;
            }
            require(Instant::now() < deadline, "original Child exit deadline")?;
            thread::sleep(POLL);
        };
        let waited = child.wait().map_err(failure)?;
        require(waited == status, "original Child wait status changed")?;
        self.child.take();
        save(
            &self.directory.join("client-exit.json"),
            &json!({"pid":self.pid,"killed_through_original_handle":self.killed,"success":status.success(),"code":status.code(),"reaped":true}),
        )?;
        Ok(status)
    }
}

impl Drop for ClientProcess {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let before = child.try_wait();
            let already_exited = matches!(&before, Ok(Some(_)));
            let kill_error = if already_exited {
                None
            } else {
                child.kill().err().map(failure)
            };
            let waited = child.wait();
            let _ = save(
                &self.directory.join("client-cleanup.json"),
                &json!({
                    "pid":self.pid,
                    "original_child_handle":true,
                    "reason":"scope unwound before explicit finish",
                    "already_exited":already_exited,
                    "earlier_case_kill":self.killed,
                    "drop_kill_invoked":!already_exited,
                    "kill_error":kill_error,
                    "wait_error":waited.as_ref().err().map(ToString::to_string),
                    "reaped":waited.is_ok(),
                    "success":waited.as_ref().ok().map(ExitStatus::success),
                    "code":waited.as_ref().ok().and_then(ExitStatus::code),
                }),
            );
        }
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct BridgeFacts {
    pub(super) client_terminal: Option<String>,
    pub(super) server_terminal: Option<String>,
    pub(super) client_wire: Vec<u8>,
    pub(super) server_wire: Vec<u8>,
    pub(super) dropped: usize,
    pub(super) propagated_reset: bool,
}

impl BridgeFacts {
    pub(super) fn json(&self) -> Value {
        json!({"client_terminal":self.client_terminal,"server_terminal":self.server_terminal,"client_wire_bytes":self.client_wire.len(),"server_wire_bytes":self.server_wire.len(),"dropped_bytes":self.dropped,"propagated_reset":self.propagated_reset})
    }
}

#[derive(Default)]
struct Direction {
    pending: VecDeque<u8>,
    eof: bool,
    sent_fin: bool,
}

fn endpoint_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::NotConnected
    )
}

fn flow(
    source: &mut TcpStream,
    destination: &mut TcpStream,
    direction: &mut Direction,
    silent: bool,
    wire: &mut Vec<u8>,
) -> Result<(bool, usize), (bool, io::Error)> {
    let mut progressed = false;
    let mut dropped = 0;
    if !direction.eof && direction.pending.is_empty() {
        let mut bytes = [0; 4096];
        match source.read(&mut bytes) {
            Ok(0) => {
                direction.eof = true;
                progressed = true;
            }
            Ok(read) => {
                if silent {
                    dropped += read;
                } else {
                    direction.pending.extend(&bytes[..read]);
                }
                progressed = true;
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(error) => return Err((true, error)),
        }
    }
    if !direction.pending.is_empty() {
        let front = direction.pending.as_slices().0;
        match destination.write(front) {
            Ok(0) => return Err((false, io::ErrorKind::WriteZero.into())),
            Ok(written) => {
                if wire.len() + written > 64 * 1024 {
                    return Err((
                        false,
                        io::Error::other("bounded fixture wire capture exceeded"),
                    ));
                }
                wire.extend_from_slice(&front[..written]);
                direction.pending.drain(..written);
                progressed = true;
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(error) => return Err((false, error)),
        }
    }
    if direction.eof && direction.pending.is_empty() && !direction.sent_fin && !silent {
        destination
            .shutdown(Shutdown::Write)
            .map_err(|error| (false, error))?;
        direction.sent_fin = true;
        progressed = true;
    }
    Ok((progressed, dropped))
}

pub(super) struct Bridge {
    pub(super) address: SocketAddr,
    pub(super) silent: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    facts: Arc<Mutex<BridgeFacts>>,
    join: Option<thread::JoinHandle<Result<(), String>>>,
    directory: PathBuf,
}

impl Bridge {
    pub(super) fn start(upstream: SocketAddr, directory: &Path) -> Result<Self, String> {
        let listener = bind_local()?;
        let address = listener.local_addr().map_err(failure)?;
        let stop = Arc::new(AtomicBool::new(false));
        let silent = Arc::new(AtomicBool::new(false));
        let facts = Arc::new(Mutex::new(BridgeFacts::default()));
        let (cancel, discard, trace) = (Arc::clone(&stop), Arc::clone(&silent), Arc::clone(&facts));
        let join =
            thread::spawn(move || bridge_loop(&listener, upstream, &cancel, &discard, &trace));
        Ok(Self {
            address,
            silent,
            stop,
            facts,
            join: Some(join),
            directory: directory.to_owned(),
        })
    }

    pub(super) fn facts(&self) -> BridgeFacts {
        self.facts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(super) fn finish(&mut self) -> Result<BridgeFacts, String> {
        self.stop.store(true, Ordering::Release);
        let joined = self
            .join
            .take()
            .ok_or("bridge already joined")?
            .join()
            .map_err(|_| "bridge panic".to_owned())
            .and_then(|result| result);
        let facts = self.facts();
        let recorded = self.record_cleanup(&facts, &joined, "explicit finish");
        joined?;
        recorded?;
        Ok(facts)
    }

    fn record_cleanup(
        &self,
        facts: &BridgeFacts,
        joined: &Result<(), String>,
        reason: &str,
    ) -> Result<(), String> {
        save(
            &self.directory.join("bridge-cleanup.json"),
            &json!({
                "reason":reason,"joined":true,"valid":joined.is_ok(),
                "error":joined.as_ref().err(),"facts":facts.json(),
            }),
        )?;
        std::fs::write(
            self.directory.join("bridge-client-wire.bin"),
            &facts.client_wire,
        )
        .map_err(failure)?;
        std::fs::write(
            self.directory.join("bridge-server-wire.bin"),
            &facts.server_wire,
        )
        .map_err(failure)
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(join) = self.join.take() {
            let joined = join
                .join()
                .map_err(|_| "bridge panic".to_owned())
                .and_then(|result| result);
            let _ = self.record_cleanup(&self.facts(), &joined, "early fixture unwind");
        }
    }
}

fn bridge_loop(
    listener: &TcpListener,
    upstream: SocketAddr,
    stop: &AtomicBool,
    silent: &AtomicBool,
    facts: &Mutex<BridgeFacts>,
) -> Result<(), String> {
    let mut client = accept_local(listener, stop)?;
    let mut server =
        TcpStream::connect_timeout(&upstream, Duration::from_secs(1)).map_err(failure)?;
    client.set_nonblocking(true).map_err(failure)?;
    server.set_nonblocking(true).map_err(failure)?;
    let (mut up, mut down) = (Direction::default(), Direction::default());
    let deadline = Instant::now() + Duration::from_secs(40);
    while !(stop.load(Ordering::Acquire) || up.sent_fin && down.sent_fin) {
        require(Instant::now() < deadline, "bridge total deadline")?;
        let discard = silent.load(Ordering::Acquire);
        let mut trace = facts.lock().unwrap();
        let upload = flow(
            &mut client,
            &mut server,
            &mut up,
            discard,
            &mut trace.client_wire,
        );
        let download = flow(
            &mut server,
            &mut client,
            &mut down,
            discard,
            &mut trace.server_wire,
        );
        if up.eof && trace.client_terminal.is_none() {
            trace.client_terminal = Some("fin".into());
        }
        if down.eof && trace.server_terminal.is_none() {
            trace.server_terminal = Some("fin".into());
        }
        let mut progress = false;
        for (uplink, result) in [(true, upload), (false, download)] {
            match result {
                Ok((changed, dropped)) => {
                    progress |= changed;
                    trace.dropped += dropped;
                }
                Err((reading, error)) if endpoint_error(&error) => {
                    let client_end = uplink == reading;
                    let event = format!("{:?}/os={:?}", error.kind(), error.raw_os_error());
                    let slot = if client_end {
                        &mut trace.client_terminal
                    } else {
                        &mut trace.server_terminal
                    };
                    if slot.is_none() {
                        *slot = Some(event);
                    }
                    if discard {
                        up.eof = true;
                        down.eof = true;
                        continue;
                    }
                    let destination = if client_end { &server } else { &client };
                    socket2::SockRef::from(destination)
                        .set_linger(Some(Duration::ZERO))
                        .map_err(failure)?;
                    trace.propagated_reset = true;
                    return Ok(()); // Dropping the sole destination owner propagates the reset.
                }
                Err((_, error)) => return Err(failure(error)),
            }
        }
        drop(trace);
        if !progress {
            thread::sleep(POLL);
        }
    }
    Ok(())
}
