// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::config::CONTROL_SCHEMA;
#[allow(clippy::wildcard_imports, reason = "submodule inherits shared Windows TUN lifecycle types and helpers from parent example module")]
use super::*;
use std::fs::File;
use weneed_windows_tun::exclusive_file;

/// This persistent guard path is never unlinked. The Windows handle provides
/// exclusivity across both runtime and independent recovery, including crashes.
pub fn instance_guard(config: &ServiceConfig) -> Result<File, Box<dyn Error>> {
    Ok(exclusive_file(&config.directory.join("instance.guard"))?)
}

pub struct OwnerGuard {
    _guard: File,
    path: PathBuf,
    instance_id: String,
    generation: u64,
    pid: u32,
    started: SystemTime,
}
impl OwnerGuard {
    pub fn acquire(config: &ServiceConfig) -> Result<Self, Box<dyn Error>> {
        let owner = Self::acquire_named(config, "owner.lock", false)?;
        if config.directory.join("state.json").exists() {
            return Err(
                "instance state appeared during startup; existing generation is preserved".into(),
            );
        }
        Ok(owner)
    }
    pub fn recovery(config: &ServiceConfig) -> Result<Self, Box<dyn Error>> {
        Self::acquire_named(config, "recovery.lock", true)
    }
    fn acquire_named(
        config: &ServiceConfig,
        name: &str,
        allow_stale: bool,
    ) -> Result<Self, Box<dyn Error>> {
        let guard = instance_guard(config)?;
        let path = config.directory.join(name);
        if path.exists() {
            let owner = read_json(&path)?;
            if owner.get("instance_id").and_then(Value::as_str) != Some(&config.instance_id)
                || owner.get("generation").and_then(Value::as_u64) != Some(config.generation)
            {
                return Err("existing owner identity or generation differs".into());
            }
            let live = process_matches(
                u32::try_from(
                    owner
                        .get("pid")
                        .and_then(Value::as_u64)
                        .ok_or("owner PID absent")?,
                )?,
                UNIX_EPOCH
                    + Duration::from_nanos(
                        owner
                            .get("process_start_unix_nanos")
                            .and_then(Value::as_u64)
                            .ok_or("owner start identity absent")?,
                    ),
            )?;
            if live {
                return Err("instance is already running; stop it before a new start".into());
            }
            if !allow_stale {
                return Err(
                    "stale owner record requires independent --recover before start".into(),
                );
            }
            fs::remove_file(&path)?;
        }
        let started = current_process_start()?;
        let owner = Self {
            _guard: guard,
            path,
            instance_id: config.instance_id.clone(),
            generation: config.generation,
            pid: std::process::id(),
            started,
        };
        create_json(
            &owner.path,
            &json!({"instance_id":owner.instance_id,"generation":owner.generation,"pid":owner.pid,"process_start_unix_nanos":nanos(started)}),
        )?;
        Ok(owner)
    }
}
impl Drop for OwnerGuard {
    fn drop(&mut self) {
        let matches = read_json(&self.path).is_ok_and(|owner| {
            owner.get("instance_id").and_then(Value::as_str) == Some(&self.instance_id)
                && owner.get("generation").and_then(Value::as_u64) == Some(self.generation)
                && owner.get("pid").and_then(Value::as_u64) == Some(u64::from(self.pid))
                && owner
                    .get("process_start_unix_nanos")
                    .and_then(Value::as_u64)
                    == Some(nanos(self.started))
        });
        if matches {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub struct Control {
    config: ServiceConfig,
}
impl Control {
    pub fn new(config: &ServiceConfig) -> Result<Self, Box<dyn Error>> {
        fs::create_dir_all(config.directory.join("requests"))?;
        fs::create_dir_all(config.directory.join("responses"))?;
        Ok(Self {
            config: config.clone(),
        })
    }
    pub fn complete(
        &self,
        request: &Value,
        outcome: &str,
        detail: &str,
    ) -> Result<(), Box<dyn Error>> {
        let id = request
            .get("request_id")
            .and_then(Value::as_str)
            .ok_or("request ID absent")?;
        atomic_json(
            &self
                .config
                .directory
                .join("responses")
                .join(format!("{id}.json")),
            &json!({"request_id":id,"instance_id":self.config.instance_id,"generation":self.config.generation,"outcome":outcome,"detail":detail,"recorded_at_unix_nanos":now_nanos()}),
        )?;
        let active = self
            .config
            .directory
            .join("requests")
            .join(format!("{id}.active"));
        if active.exists() {
            fs::remove_file(active)?;
        }
        Ok(())
    }
    pub fn take(&self) -> Result<Option<Value>, Box<dyn Error>> {
        let mut paths = fs::read_dir(self.config.directory.join("requests"))?
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "request"))
            .collect::<Vec<_>>();
        paths.sort();
        for path in paths {
            let Ok(request) = read_json(&path) else {
                fs::rename(&path, path.with_extension("invalid"))?;
                continue;
            };
            let id = request.get("request_id").and_then(Value::as_str);
            if !id.is_some_and(|id| {
                !id.is_empty()
                    && id.len() <= 100
                    && id
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                    && path.file_stem().and_then(|name| name.to_str()) == Some(id)
            }) {
                fs::rename(&path, path.with_extension("invalid"))?;
                continue;
            }
            let active = path.with_extension("active");
            fs::rename(&path, &active)?;
            let valid = request.get("action").and_then(Value::as_str) == Some("stop")
                && request.get("instance_id").and_then(Value::as_str)
                    == Some(&self.config.instance_id)
                && request.get("generation").and_then(Value::as_u64)
                    == Some(self.config.generation);
            if valid {
                return Ok(Some(request));
            }
            self.complete(
                &request,
                "stale",
                "request instance, generation, or action does not match",
            )?;
        }
        Ok(None)
    }
    pub fn finish_remaining(&self, outcome: &str, detail: &str) {
        while let Ok(Some(request)) = self.take() {
            let _ = self.complete(&request, outcome, detail);
        }
    }
}

pub fn stop_client(directory: &Path) -> Result<(), Box<dyn Error>> {
    let state = read_json(&directory.join("state.json"))?;
    if state.get("schema").and_then(Value::as_str) != Some(CONTROL_SCHEMA) {
        return Err("control state schema differs".into());
    }
    let phase = state
        .get("phase")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    if phase == "stopped" {
        println!("instance already stopped");
        return Ok(());
    }
    let pid = u32::try_from(
        state
            .get("pid")
            .and_then(Value::as_u64)
            .ok_or("state PID absent")?,
    )?;
    let started = UNIX_EPOCH
        + Duration::from_nanos(
            state
                .get("process_start_unix_nanos")
                .and_then(Value::as_u64)
                .ok_or("state start identity absent")?,
        );
    if !process_matches(pid, started)? {
        return Err("runtime owner is absent; use independent recovery".into());
    }
    if phase == "recovery_pending" {
        let owner = read_json(&directory.join("owner.lock"))?;
        if owner.get("pid") != state.get("pid")
            || owner.get("process_start_unix_nanos") != state.get("process_start_unix_nanos")
        {
            return Err("independent recovery is in progress".into());
        }
    }
    let id = request_id();
    let request = json!({"request_id":id,"action":"stop","instance_id":state.get("instance_id"),"generation":state.get("generation")});
    let requests = directory.join("requests");
    fs::create_dir_all(&requests)?;
    fs::create_dir_all(directory.join("responses"))?;
    let temp = requests.join(format!("{id}.tmp"));
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        file.write_all(serde_json::to_string_pretty(&request)?.as_bytes())?;
        file.sync_all()?;
    }
    fs::rename(&temp, requests.join(format!("{id}.request")))?;
    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        let response_path = directory.join("responses").join(format!("{id}.json"));
        if response_path.exists() {
            let response = read_json(&response_path)?;
            println!("{}", serde_json::to_string_pretty(&response)?);
            if response.get("outcome").and_then(Value::as_str) == Some("stopped") {
                return Ok(());
            }
            return Err("stop did not reach a clean stopped state".into());
        }
        if Instant::now() >= deadline {
            return Err(
                "stop response deadline expired; inspect state and recover if required".into(),
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}
pub fn status_client(directory: &Path) -> Result<(), Box<dyn Error>> {
    let state = read_json(&directory.join("state.json"))?;
    let pid = u32::try_from(state.get("pid").and_then(Value::as_u64).unwrap_or(0)).unwrap_or(0);
    let started = UNIX_EPOCH
        + Duration::from_nanos(
            state
                .get("process_start_unix_nanos")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        );
    let live = process_matches(pid, started);
    let stored_phase = state
        .get("phase")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let phase = if matches!(live, Ok(false))
        && matches!(stored_phase, "starting" | "running" | "stopping")
    {
        "recovery_pending"
    } else {
        stored_phase
    };
    let summary = json!({"schema":state.get("schema"),"phase":phase,"stored_phase":stored_phase,"instance_id":state.get("instance_id"),"generation":state.get("generation"),"pid":pid,"process_start_unix_nanos":state.get("process_start_unix_nanos"),"process_alive":live.as_ref().ok(),"process_check_error":live.as_ref().err().map(ToString::to_string),"tun":state.get("tun"),"core_finished":state.get("core_finished"),"snapshot_stage":state.get("snapshot_stage"),"stack":state.get("stack"),"udp":state.get("udp"),"drop_diagnostics":state.get("drop_diagnostics").and_then(|drops|drops.get("by_reason").cloned()),"network_recovery":state.get("network_recovery"),"error":state.get("error")});
    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn directory() -> PathBuf {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        std::env::temp_dir().join(format!(
            ".lifecycle-control-{}-{}-{}",
            std::process::id(),
            now_nanos(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    }
    fn config(directory: &Path, generation: u64) -> ServiceConfig {
        ServiceConfig {
            directory: directory.to_owned(),
            instance_id: "test-instance".into(),
            generation,
            address: Ipv4Addr::new(198, 18, 240, 1),
            routes: Vec::new(),
            dns_servers: Vec::new(),
            helper: PathBuf::from("C:/unused"),
            tcp: TunTcpConfig::default(),
            approval: json!({}),
        }
    }
    #[test]
    fn requests_are_atomic_scoped_and_idempotent() {
        let directory = directory();
        fs::create_dir(&directory).unwrap();
        let service = config(&directory, 2);
        let control = Control::new(&service).unwrap();
        let request = json!({"request_id":"stop-1","action":"stop","instance_id":"test-instance","generation":2});
        fs::write(
            directory.join("requests/stop-1.request"),
            serde_json::to_vec(&request).unwrap(),
        )
        .unwrap();
        let taken = control.take().unwrap().unwrap();
        control.complete(&taken, "stopped", "test").unwrap();
        assert!(control.take().unwrap().is_none());
        assert_eq!(
            read_json(&directory.join("responses/stop-1.json"))
                .unwrap()
                .get("outcome")
                .and_then(Value::as_str),
            Some("stopped")
        );
        let stale = json!({"request_id":"stop-old","action":"stop","instance_id":"test-instance","generation":1});
        fs::write(
            directory.join("requests/stop-old.request"),
            serde_json::to_vec(&stale).unwrap(),
        )
        .unwrap();
        assert!(control.take().unwrap().is_none());
        assert_eq!(
            read_json(&directory.join("responses/stop-old.json"))
                .unwrap()
                .get("outcome")
                .and_then(Value::as_str),
            Some("stale")
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn terminal_drain_skips_stale_and_invalid_requests() {
        let directory = directory();
        fs::create_dir(&directory).unwrap();
        let service = config(&directory, 2);
        let control = Control::new(&service).unwrap();
        fs::write(directory.join("requests/00-broken.request"), b"{").unwrap();
        for (file, id, generation) in [
            ("01-escape", "../outside", 2),
            ("02-stale", "02-stale", 1),
            ("03-current", "03-current", 2),
        ] {
            atomic_json(&directory.join("requests").join(format!("{file}.request")), &json!({"request_id":id,"action":"stop","instance_id":"test-instance","generation":generation})).unwrap();
        }
        control.finish_remaining("stopped", "terminal regression");
        assert_eq!(
            read_json(&directory.join("responses/02-stale.json")).unwrap()["outcome"],
            "stale"
        );
        assert_eq!(
            read_json(&directory.join("responses/03-current.json")).unwrap()["outcome"],
            "stopped"
        );
        assert!(directory.join("requests/00-broken.invalid").exists());
        assert!(directory.join("requests/01-escape.invalid").exists());
        assert!(!directory.join("outside.json").exists());
        assert!(
            directory
                .canonicalize()
                .unwrap()
                .starts_with(std::env::temp_dir().canonicalize().expect("resolve test root"))
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn recovery_guard_serializes_stale_metadata_takeover() {
        let directory = directory();
        fs::create_dir(&directory).unwrap();
        let service = config(&directory, 2);
        atomic_json(&directory.join("recovery.lock"), &json!({"instance_id":"test-instance","generation":2,"pid":0,"process_start_unix_nanos":0})).unwrap();
        let first = OwnerGuard::recovery(&service).unwrap();
        let before = fs::read(directory.join("recovery.lock")).unwrap();
        let contender = service.clone();
        assert!(
            std::thread::spawn(move || OwnerGuard::recovery(&contender).is_err())
                .join()
                .unwrap()
        );
        assert_eq!(fs::read(directory.join("recovery.lock")).unwrap(), before);
        assert!(fs::remove_file(directory.join("instance.guard")).is_err());
        drop(first);
        let second = OwnerGuard::recovery(&service).unwrap();
        drop(second);
        assert!(!directory.join("recovery.lock").exists());
        fs::remove_file(directory.join("instance.guard")).unwrap();
        fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn late_starter_preserves_the_completed_generation_after_guard_acquisition() {
        let directory = directory();
        fs::create_dir(&directory).unwrap();
        let service = config(&directory, 2);
        assert!(!directory.join("state.json").exists());
        let first = OwnerGuard::acquire(&service).unwrap();
        atomic_json(
            &directory.join("state.json"),
            &json!({"phase":"stopped","instance_id":"test-instance","generation":2}),
        )
        .unwrap();
        drop(first);
        let completed = fs::read(directory.join("state.json")).unwrap();
        assert!(OwnerGuard::acquire(&service).is_err());
        assert_eq!(fs::read(directory.join("state.json")).unwrap(), completed);
        assert!(!directory.join("owner.lock").exists());
        assert!(!directory.join("RUN_INPUT.json").exists());
        fs::remove_file(directory.join("state.json")).unwrap();
        fs::remove_file(directory.join("instance.guard")).unwrap();
        fs::remove_dir(directory).unwrap();
    }
}
