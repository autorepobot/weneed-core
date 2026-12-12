// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

pub const CAPACITY: usize = 64;
pub const BUFFER: usize = 16 * 1024;
pub const IO_TIMEOUT: Duration = Duration::from_secs(15);
pub const UUID: &str = "00000000-0000-0000-0000-000000000001";
pub const TARGET_DOMAIN: &str = "grpc-resource-target.invalid";
pub const TLS_NAME: &str = "grpc-resource.example.test";

#[derive(Clone)]
pub struct Stage {
    pub name: String,
    pub concurrency: usize,
    pub duration_ms: u64,
    pub sessions: usize,
    pub bytes: usize,
    pub cadence_ms: u64,
    pub slow_ms: u64,
    pub anomalies: usize,
}

#[derive(Clone)]
pub struct Config {
    pub role: String,
    pub profile: String,
    pub instance: String,
    pub output: PathBuf,
    pub stop_file: PathBuf,
    pub certificate_file: PathBuf,
    pub key_file: PathBuf,
    pub material_file: PathBuf,
    pub socks: SocketAddr,
    pub server: SocketAddr,
    pub target: SocketAddr,
    pub observation: SocketAddr,
    pub ttl_secs: u64,
    pub byte_cap: u64,
    pub stages: Vec<Stage>,
}

impl Config {
    pub fn read(path: &Path) -> io::Result<Self> {
        let value: Value =
            serde_json::from_slice(&std::fs::read(path)?).map_err(io::Error::other)?;
        let stages = value
            .get("stages")
            .and_then(Value::as_array)
            .ok_or_else(|| fail("missing stages"))?
            .iter()
            .map(|stage| {
                let stage = Stage {
                    name: text(stage, "name")?.to_owned(),
                    concurrency: number(stage, "concurrency")?,
                    duration_ms: number(stage, "duration_ms")?,
                    sessions: number(stage, "sessions")?,
                    bytes: number(stage, "bytes")?,
                    cadence_ms: number(stage, "cadence_ms")?,
                    slow_ms: number(stage, "slow_ms")?,
                    anomalies: number(stage, "anomalies")?,
                };
                if stage.name.is_empty()
                    || stage.concurrency > 32
                    || stage.sessions > 1024
                    || stage.duration_ms > 120_000
                    || stage.bytes > 256 * 1024
                    || stage.slow_ms > 20
                    || stage.cadence_ms > 1000
                    || stage.anomalies > 8
                    || (stage.concurrency != 0
                        && (stage.bytes == 0 || (stage.duration_ms == 0 && stage.sessions == 0)))
                {
                    return Err(fail("stage outside finite registered bounds"));
                }
                Ok(stage)
            })
            .collect::<io::Result<Vec<_>>>()?;
        let config = Self {
            role: text(&value, "role")?.to_owned(),
            profile: text(&value, "profile")?.to_owned(),
            instance: text(&value, "instance")?.to_owned(),
            output: PathBuf::from(text(&value, "output")?),
            stop_file: PathBuf::from(text(&value, "stop_file")?),
            certificate_file: PathBuf::from(text(&value, "certificate_file")?),
            key_file: PathBuf::from(text(&value, "key_file")?),
            material_file: PathBuf::from(text(&value, "material_file")?),
            socks: address(&value, "socks")?,
            server: address(&value, "server")?,
            target: address(&value, "target")?,
            observation: address(&value, "observation")?,
            ttl_secs: number(&value, "ttl_secs")?,
            byte_cap: number(&value, "byte_cap")?,
            stages,
        };
        if !matches!(
            config.role.as_str(),
            "materials" | "server" | "client" | "target" | "generator"
        ) || !matches!(
            config.profile.as_str(),
            "grpc-plain" | "grpc-tls-vision-multi" | "grpc-reality"
        ) || !(30..=300).contains(&config.ttl_secs)
            || config.byte_cap > 512 * 1024 * 1024
            || config.byte_cap == 0
            || !config.output.is_dir()
            || !config.output.is_absolute()
            || config.stages.len() > 16
        {
            return Err(fail("invalid explicit role configuration"));
        }
        for path in [
            &config.stop_file,
            &config.certificate_file,
            &config.key_file,
            &config.material_file,
        ] {
            if !path.is_absolute() || path.parent() != Some(config.output.as_path()) {
                return Err(fail(
                    "task files must be direct children of the explicit output directory",
                ));
            }
        }
        Ok(config)
    }

    pub fn stopped(&self, started: Instant) -> bool {
        started.elapsed() >= Duration::from_secs(self.ttl_secs) || self.stop_file.exists()
    }

    pub fn ready(&self, data: &Value) -> io::Result<()> {
        write_new(&self.output.join(format!("{}.ready.json", self.role)), data)
    }
}

#[derive(Clone)]
pub struct Events {
    role: String,
    profile: String,
    start: Instant,
    lock: Arc<Mutex<()>>,
}

impl Events {
    pub fn new(config: &Config) -> Self {
        Self {
            role: config.role.clone(),
            profile: config.profile.clone(),
            start: Instant::now(),
            lock: Arc::new(Mutex::new(())),
        }
    }
    pub fn emit(&self, event: &str, data: Value) {
        let _held = self
            .lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut row = json!({"schema":1,"role":self.role,"profile":self.profile,"event":event,"unix_ms":unix_ms(),"elapsed_us":self.start.elapsed().as_micros()});
        row["data"] = data;
        println!("{row}");
        let _ = io::stdout().flush();
    }
}

pub fn fail(message: impl Into<String>) -> io::Error {
    io::Error::other(message.into())
}

pub fn text<'a>(value: &'a Value, key: &str) -> io::Result<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| fail(format!("missing string {key}")))
}

fn number<T: TryFrom<u64>>(value: &Value, key: &str) -> io::Result<T> {
    value
        .get(key)
        .and_then(Value::as_u64)
        .and_then(|value| T::try_from(value).ok())
        .ok_or_else(|| fail(format!("missing bounded integer {key}")))
}

fn address(value: &Value, key: &str) -> io::Result<SocketAddr> {
    let address: SocketAddr = text(value, key)?.parse().map_err(io::Error::other)?;
    if !address.is_ipv4()
        || !address.ip().is_loopback()
        || address.port() == 0
        || matches!(address.port(), 10808 | 10812 | 10814)
    {
        return Err(fail("roles require fresh IPv4 loopback ports"));
    }
    Ok(address)
}

pub fn unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

pub fn write_new(path: &Path, value: &Value) -> io::Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)?;
    file.write_all(&serde_json::to_vec_pretty(value).map_err(io::Error::other)?)
}

pub fn phase(config: &Config, stage: &Stage) -> io::Result<()> {
    let temporary = config.output.join("phase.tmp");
    std::fs::write(
        &temporary,
        serde_json::to_vec(&json!({"phase":stage.name,"unix_ms":unix_ms()}))
            .map_err(io::Error::other)?,
    )?;
    std::fs::rename(temporary, config.output.join("phase.json"))
}

pub fn runtime(name: &str) -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name(name)
        .enable_all()
        .build()
}

pub async fn bounded<F: std::future::Future<Output = io::Result<T>>, T>(
    future: F,
) -> io::Result<T> {
    tokio::time::timeout(IO_TIMEOUT, future)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "role network operation deadline"))?
}
