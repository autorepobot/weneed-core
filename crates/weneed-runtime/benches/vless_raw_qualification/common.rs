// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use serde_json::{Value, json};
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
pub const CAPACITY: usize = 2048;
pub const BUFFER: usize = 16 * 1024;
pub const IO: Duration = Duration::from_secs(30);
pub const UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";

#[derive(Clone)]
pub struct Config {
    pub profile: String,
    pub duration_secs: u64,
    pub role: String,
    pub instance: String,
    pub output: PathBuf,
    pub security: String,
    pub socks: SocketAddr,
    pub peer: SocketAddr,
    pub target: SocketAddr,
    pub observation: SocketAddr,
    pub up: usize,
    pub down: usize,
    /// Body wiring under test: none (plain), vision, or encryption (A01/C/E).
    pub body: String,
    /// Client encryption string when body=encryption (apparatus-registered).
    pub encryption: Option<String>,
}
impl Config {
    pub fn read(path: &Path) -> io::Result<Self> {
        let value: Value =
            serde_json::from_slice(&std::fs::read(path)?).map_err(io::Error::other)?;
        let config = Self {
            profile: value
                .get("profile")
                .and_then(Value::as_str)
                .unwrap_or("resource")
                .to_owned(),
            duration_secs: value
                .get("duration_secs")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            role: text(&value, "role")?.to_owned(),
            instance: text(&value, "instance")?.to_owned(),
            output: PathBuf::from(text(&value, "output")?),
            security: text(&value, "security")?.to_owned(),
            socks: address(&value, "socks")?,
            peer: address(&value, "peer")?,
            target: address(&value, "target")?,
            observation: address(&value, "observation")?,
            up: integer(&value, "up")?,
            down: integer(&value, "down")?,
            body: value
                .get("body")
                .and_then(Value::as_str)
                .unwrap_or("none")
                .to_owned(),
            encryption: value
                .get("encryption")
                .and_then(Value::as_str)
                .map(str::to_owned),
        };
        if !matches!(config.role.as_str(), "client" | "generator" | "target")
            || !matches!(config.security.as_str(), "plain" | "reality")
        {
            return Err(io::Error::other("unsupported apparatus role/security"));
        }
        if !matches!(config.body.as_str(), "none" | "vision" | "encryption") {
            return Err(io::Error::other("unsupported apparatus body"));
        }
        if config.body == "encryption" && config.encryption.is_none() {
            return Err(io::Error::other("encryption body requires its client string"));
        }
        if !(16..=1_048_576).contains(&config.up) || !(16..=1_048_576).contains(&config.down) {
            return Err(io::Error::other("payload outside registered bounds"));
        }
        if !matches!(config.profile.as_str(), "resource" | "persistent")
            || (config.profile == "persistent"
                && (!matches!(config.duration_secs, 65 | 120 | 600)
                    || config.up != 4096
                    || config.down != 4096))
        {
            return Err(io::Error::other("unregistered persistence parameters"));
        }
        if !config.output.is_dir() {
            return Err(io::Error::other("explicit evidence directory must exist"));
        }
        Ok(config)
    }
}
pub fn text<'a>(v: &'a Value, key: &str) -> io::Result<&'a str> {
    v.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| io::Error::other(format!("missing string {key}")))
}
pub fn integer(v: &Value, key: &str) -> io::Result<usize> {
    v.get(key)
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(|| io::Error::other(format!("missing integer {key}")))
}
pub fn address(v: &Value, key: &str) -> io::Result<SocketAddr> {
    let a: SocketAddr = text(v, key)?.parse().map_err(io::Error::other)?;
    if !a.is_ipv4() || !a.ip().is_loopback() || matches!(a.port(), 10808 | 10812 | 10814) {
        return Err(io::Error::other(
            "apparatus addresses must be IPv4 loopback and avoid user proxy ports",
        ));
    }
    Ok(a)
}
#[derive(Clone)]
pub struct EventSink {
    role: String,
    start: Instant,
    lock: Arc<Mutex<()>>,
}
impl EventSink {
    pub fn new(role: String) -> Self {
        Self {
            role,
            start: Instant::now(),
            lock: Arc::new(Mutex::new(())),
        }
    }
    pub fn emit(&self, event: &str, data: Value) {
        let _guard = self
            .lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut record=json!({"schema":1,"role":self.role,"event":event,"elapsed_us":self.start.elapsed().as_micros()});record["data"]=data;println!("{record}");
        let _flushed = io::stdout().flush();
    }
}
pub fn write_json(path: &Path, value: &Value) -> io::Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)?;
    file.write_all(
        serde_json::to_string_pretty(value)
            .map_err(io::Error::other)?
            .as_bytes(),
    )
}
pub fn runtime(name: &str) -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name(name)
        .enable_all()
        .build()
}
pub fn header(id: u64, up: usize, down: usize) -> io::Result<[u8; 16]> {
    let mut out = [0; 16];
    out[..8].copy_from_slice(&id.to_le_bytes());
    out[8..12].copy_from_slice(&u32::try_from(up).map_err(io::Error::other)?.to_le_bytes());
    out[12..].copy_from_slice(&u32::try_from(down).map_err(io::Error::other)?.to_le_bytes());
    Ok(out)
}
pub fn fill(
    out: &mut [u8],
    offset: usize,
    id: u64,
    up: usize,
    down: usize,
    download: bool,
) -> io::Result<()> {
    let prefix = header(id, up, down)?;
    let seed = id.to_le_bytes();
    for (i, b) in out.iter_mut().enumerate() {
        let at = offset + i;
        *b = if at < 16 {
            prefix[at]
        } else {
            seed[at % 8]
                ^ at.to_le_bytes()[0].wrapping_mul(17)
                ^ u8::from(download).wrapping_mul(0x5a)
        };
    }
    Ok(())
}
pub fn verify(
    bytes: &[u8],
    offset: usize,
    id: u64,
    up: usize,
    down: usize,
    download: bool,
) -> io::Result<()> {
    let mut expected = vec![0; bytes.len()];
    fill(&mut expected, offset, id, up, down, download)?;
    if expected != bytes {
        return Err(io::Error::other(
            "application bytes differ from registered pattern",
        ));
    }
    Ok(())
}
