// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One fresh process for each optional logger and standard error configuration.
use super::*;
use crate::cert_manager::fixtures::warning_log;
use std::process::{Command, Stdio};
use std::time::Instant;
use weneed_config_adapter::{
    NativeLogFormat, NativeLogLevel, NativeLogOutputPlan, NativeLogOutputTarget, NativeLogPlan,
    NativeRuntimeLogPlan,
};
use weneed_platform_net::log_runtime::{LogRuntime, set_active_log_runtime};

const TEST: &str = "cert_manager::generation::tests::legacy_migration::activation::notice::a_warning_requires_an_observed_output_from_the_owner_or_usable_fallback";
const SCENARIO: &str = "WENEED_LEGACY_NOTICE_CASE";
const PROMPT: &str = "no longer receive updates";

fn unactivated(file: &Path) -> Arc<LogRuntime> {
    LogRuntime::new_prepared(&NativeLogPlan {
        runtime: NativeRuntimeLogPlan {
            level: NativeLogLevel::Warn,
            outputs: vec![NativeLogOutputPlan {
                target: NativeLogOutputTarget::File {
                    path: file.to_path_buf(),
                    canonical_key: file.to_string_lossy().into_owned(),
                    rotation: None,
                },
                format: NativeLogFormat::Text,
                timestamp: false,
            }]
            .into_boxed_slice(),
            ..NativeRuntimeLogPlan::default()
        },
        ..NativeLogPlan::default()
    })
}

fn has_prompt(path: &Path) -> bool {
    match fs::read_to_string(path) {
        Ok(log) => log.contains(PROMPT),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => panic!("cannot inspect synthetic log: {error}"),
    }
}

async fn observe(case: &str) {
    let dir = TestDirectory::new("issuer-notice");
    let local = dir.0.join("owner.log");
    let other = dir.0.join("other.log");
    let global = match case {
        "foreign-enabled" => Some(warning_log(&other)),
        "global-disabled" | "owned" => Some(LogRuntime::disabled()),
        "expired-global" => {
            set_active_log_runtime(&LogRuntime::disabled());
            None
        }
        _ => None,
    };
    if let Some(log) = global.as_ref() {
        set_active_log_runtime(log);
    }
    let owner = match case {
        "explicit-off" => Some(LogRuntime::disabled()),
        "unopened" => Some(unactivated(&local)),
        "owned" => Some(warning_log(&local)),
        _ => None,
    };
    let authority = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("local authority");
    authority.set_nonblocking(true).expect("local observation");
    let live = pending_registry();
    set_time(&live, START);
    let provider = prepare_with_policy(
        &dir,
        &live,
        authority.local_addr().expect("local URL"),
        true,
        case == "configured-off",
    );
    let plan = provider.acme_entries[0].plan.clone();
    let root = plan
        .data_dir
        .join(weneed_config_adapter::ISSUED_CERTIFICATE_DIRECTORY);
    let manager = provider
        .start(owner, CancellationToken::new())
        .expect("direct manager entry");
    let first = tokio::time::timeout(Duration::from_secs(45), async {
        let mut poll = tokio::time::interval(Duration::from_millis(20));
        loop {
            poll.tick().await;
            let _guard = match Guard::inspect(&root) {
                Ok(Some(guard)) => guard,
                Ok(None) | Err(Fault::Busy) => continue,
                Err(e) => panic!("cannot observe initial selection: {e}"),
            };
            if let Some(record) = files::read_record::<serde_json::Value>(&root.join("current"))
                .expect("first selection")
                && record["legacy_migration"]["window"]["state"].is_string()
            {
                break record;
            }
        }
    })
    .await
    .expect("first verified read-back must finish");
    assert!(manager.finish(), "join automatic worker");
    assert!(matches!(authority.accept(),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock));
    let notified = has_prompt(&local);
    let foreign = has_prompt(&other);
    let stage = first["legacy_migration"]["window"]["state"]
        .as_str()
        .expect("notice status");
    let later = registry();
    set_time(&later, START + RETENTION + 3600);
    let log = warning_log(&dir.0.join("late.log"));
    let fp = fingerprint_acme(&plan);
    let store = Store::acme(&plan, &fp)
        .for_registry(&later)
        .with_log(Some(&log));
    assert!(
        store
            .reconcile(START, &CancellationToken::new())
            .expect("later owner")
            .active
            .is_some()
    );
    assert_eq!(
        first["legacy_migration"]["window"]["deadline_ms"],
        journal(&store)["window"]["deadline_ms"]
    );
    let retained = dir.0.join("cert.pem").try_exists().expect("original");
    check_files(&dir, [retained; 3]);
    println!(
        "notice_owner case={case} local={notified} foreign={foreign} state={stage} retained={retained}"
    );
}

fn scenario(case: &str) -> bool {
    let dir = TestDirectory::new("notice-observation");
    let stdout = dir.0.join("stdout");
    let stderr = dir.0.join("stderr");
    let stream = if case == "null" {
        Stdio::null()
    } else {
        Stdio::from(fs::File::create_new(&stderr).expect("new error stream"))
    };
    let mut child = Command::new(std::env::current_exe().expect("test program"))
        .args(["--exact", TEST, "--nocapture"])
        .env(SCENARIO, case)
        .stdin(Stdio::null())
        .stdout(fs::File::create_new(&stdout).expect("private observation"))
        .stderr(stream)
        .spawn()
        .expect("run private logger scenario");
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        if let Some(status) = child.try_wait().expect("observe child") {
            assert!(status.success(), "notice case {case}: {status}");
            break;
        }
        if Instant::now() >= deadline {
            child.kill().expect("terminate stalled case");
            child.wait().expect("join stalled case");
            panic!("no notice completion: {case}");
        }
        std::thread::park_timeout(Duration::from_millis(20));
    }
    let output = fs::read_to_string(&stdout).expect("case receipt");
    let row = output
        .lines()
        .find_map(|line| line.find("notice_owner ").map(|index| &line[index..]))
        .expect("worker receipt");
    let fallback = has_prompt(&stderr);
    let expects_stderr = matches!(case, "stderr" | "expired-global");
    let owns = case == "owned";
    let expected = if owns || expects_stderr {
        if cfg!(windows) {
            "scheduled"
        } else {
            "preserved"
        }
    } else {
        "awaiting_notice"
    };
    let retained = !(cfg!(windows) && (owns || expects_stderr));
    println!("{row} stderr={fallback}");
    row == format!(
        "notice_owner case={case} local={owns} foreign=false state={expected} retained={retained}"
    ) && fallback == expects_stderr
}

#[test]
fn a_warning_requires_an_observed_output_from_the_owner_or_usable_fallback() {
    if let Ok(case) = std::env::var(SCENARIO) {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("local observer runtime")
            .block_on(observe(&case));
        return;
    }
    let mut failures = Vec::new();
    for case in [
        "explicit-off",
        "configured-off",
        "stderr",
        "global-disabled",
        "expired-global",
        "foreign-enabled",
        "owned",
        "unopened",
        "null",
    ] {
        if !scenario(case) {
            failures.push(case);
        }
    }
    assert_eq!(
        failures,
        Vec::<&str>::new(),
        "notice authorization did not match delivery"
    );
}

#[cfg(windows)]
#[test]
fn a_failed_owner_write_defers_the_notice_until_the_writer_succeeds() {
    let dir = TestDirectory::new("legacy-locked-log");
    let live = registry();
    set_time(&live, START);
    seed(&dir);
    let path = dir.0.join("owner.log");
    let log = warning_log(&path);
    let store = Store::fixture(&dir.0, "fixture")
        .for_registry(&live)
        .with_log(Some(&log));
    let stop = CancellationToken::new();
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .expect("lock fixture");
    lock.try_lock().expect("exclusive writer conflict");
    store
        .reconcile(START, &stop)
        .expect("successful import despite logging failure");
    let initial = times(&store);
    assert_eq!(journal(&store)["window"]["state"], "awaiting_notice");
    assert!(journal(&store)["window"]["notified_ms"].is_null());
    drop(lock);
    assert!(!has_prompt(&path));
    check_files(&dir, [true; 3]);
    set_time(&live, START + 3600);
    store.reconcile(START, &stop).expect("writer available");
    let notice = journal(&store)["window"]["notified_ms"]
        .as_u64()
        .expect("recorded delivery");
    assert!(((START + 3600) * 1000..initial.1).contains(&notice));
    assert_eq!(times(&store), initial);
    assert!(has_prompt(&path));
    set_time(&live, START + RETENTION + 1800);
    store
        .reconcile(START, &stop)
        .expect("expire at initial deadline");
    check_files(&dir, [false; 3]);
    println!("notice_write_conflict deferred=true retry_delivered=true deadline_unchanged=true");
}

#[cfg(windows)]
#[test]
fn a_schedule_from_an_older_build_does_not_prove_advance_notice() {
    for state in ["scheduled", "removing"] {
        let dir = TestDirectory::new("legacy-unproven-notice");
        let live = registry();
        set_time(&live, START);
        seed(&dir);
        let log = warning_log(&dir.0.join("real-notice.log"));
        let store = Store::fixture(&dir.0, "fixture")
            .for_registry(&live)
            .with_log(Some(&log));
        let stop = CancellationToken::new();
        store.reconcile(START, &stop).expect("baseline");
        let path = store.root.join("current");
        let mut head: serde_json::Value =
            files::read_record(&path).expect("read").expect("selected");
        let window = head["legacy_migration"]["window"]
            .as_object_mut()
            .expect("verification window");
        assert!(window.remove("notified_ms").is_some());
        if state == "removing" {
            assert!(
                window
                    .insert("state".into(), serde_json::json!({"removing":"metadata"}))
                    .is_some()
            );
        }
        files::write_record(&path, &head).expect("represent older, unconfirmed warning");
        set_time(&live, START + RETENTION + 3600);
        store
            .reconcile(START, &stop)
            .expect("fail closed on old evidence");
        check_files(&dir, [true; 3]);
        assert_eq!(journal(&store)["window"]["state"], "preserved");
    }
}

#[test]
fn multiple_owner_outputs_keep_their_formats_and_each_receive_the_warning() {
    let dir = TestDirectory::new("legacy-multiple-sinks");
    let live = registry();
    set_time(&live, START);
    seed(&dir);
    let text = dir.0.join("human.log");
    let machine = dir.0.join("automation.log");
    let file = |path: &Path, format| NativeLogOutputPlan {
        target: NativeLogOutputTarget::File {
            path: path.to_path_buf(),
            canonical_key: NativeLogPlan::file_key(path),
            rotation: None,
        },
        format,
        timestamp: false,
    };
    let log = LogRuntime::new_prepared(&NativeLogPlan {
        runtime: NativeRuntimeLogPlan {
            level: NativeLogLevel::Warn,
            outputs: vec![
                file(&text, NativeLogFormat::Text),
                file(&machine, NativeLogFormat::Json),
            ]
            .into_boxed_slice(),
            ..NativeRuntimeLogPlan::default()
        },
        ..NativeLogPlan::default()
    });
    log.activate().expect("activate two writers");
    log.commit_activated();
    let store = Store::fixture(&dir.0, "fixture")
        .for_registry(&live)
        .with_log(Some(&log));
    let stop = CancellationToken::new();
    store.reconcile(START, &stop).expect("initial notice");
    store.reconcile(START, &stop).expect("repeat inspection");
    let first = fs::read_to_string(&text).expect("text warning");
    let second = fs::read_to_string(&machine).expect("structured warning");
    assert_eq!(first.matches(PROMPT).count(), 1);
    let event: serde_json::Value = serde_json::from_str(&second).expect("one JSON line");
    assert_eq!(event["level"], "warn");
    assert_eq!(event["module"], "certificates");
    assert!(event["msg"].as_str().is_some_and(|msg| first.contains(msg)));
}
