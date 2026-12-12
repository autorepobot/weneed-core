// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Runtime wire & module alignment checks (thread-name scan and wire defaults).

#![forbid(unsafe_code)]
#![cfg(all(
    feature = "experimental-vless-raw-async",
    feature = "transport-anytls"
))]

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::json;
use weneed_anytls_session::{DEFAULT_CLIENT_VERSION, PaddingScheme, Settings};
use weneed_config_adapter::{
    NativeIpMask, NativeLogFormat, NativeLogLevel, NativeLogOutputPlan, NativeLogOutputTarget,
    NativeLogPlan, NativeRuntimeLogPlan, load_core_config_json_at,
};
use weneed_routing_core::FirstAddress;
use weneed_runtime::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreVlessClientConfig,
    LogRuntime, PlatformNetwork, PlatformNetworkCoverage, SocksHandshakePolicy, SocksListenerPolicy,
    SocksSessionPolicy,
};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "weneed_d6_{name}_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn free_v4_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn start_sync_core(cfg_json: &str, dir: &Path) -> weneed_runtime::CoreInstance {
    let plan = load_core_config_json_at(cfg_json, dir).unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    let poll = Duration::from_millis(15);
    let session = SocksSessionPolicy::new(
        SocksHandshakePolicy::new(Duration::from_secs(5), poll).unwrap(),
        Duration::from_secs(10),
        poll,
    )
    .unwrap();
    let listener = SocksListenerPolicy::new(32, 32, poll, Duration::from_secs(5), session).unwrap();
    let policy = CoreHostPolicy::new(32, listener, poll, poll, Duration::from_secs(5)).unwrap();
    let client_cfg = CoreVlessClientConfig::standard(None).unwrap();
    ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, policy)
        .with_vless_client(client_cfg)
        .prepare()
        .unwrap()
        .start()
        .unwrap()
}

#[test]
fn w3_w4_anytls_empty_client_and_http_407_proxy_realm() {
    // W3: weneed-anytls-session defaults to empty client and serializes `client=`
    assert_eq!(DEFAULT_CLIENT_VERSION, "");
    let scheme = PaddingScheme::default_scheme().unwrap();
    let encoded = Settings::new(DEFAULT_CLIENT_VERSION, &scheme).unwrap().encode().unwrap();
    let encoded_text = String::from_utf8(encoded).unwrap();
    assert!(encoded_text.contains("\nclient=\n"), "{encoded_text:?}");

    // W4: HTTP & Mixed proxy 407 Proxy-Authenticate uses Basic realm="proxy", charset="UTF-8"
    let dir = TempDirGuard::new("w4_407");
    let p_http = free_v4_port();
    let p_mixed = free_v4_port();
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "http-auth",
                "protocol": "http",
                "listen": {"address": "127.0.0.1", "port": p_http},
                "settings": {"users": [{"username": "alice", "password": "secret"}]}
            },
            {
                "tag": "mixed-auth",
                "protocol": "mixed",
                "listen": {"address": "127.0.0.1", "port": p_mixed},
                "settings": {"udpRelay": false, "users": [{"username": "alice", "password": "secret"}]}
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    })
    .to_string();
    let core = start_sync_core(&cfg, &dir.0);

    for (label, port) in [("http", p_http), ("mixed", p_mixed)] {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut stream = loop {
            match TcpStream::connect((Ipv4Addr::LOCALHOST, port)) {
                Ok(s) => break s,
                Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
                Err(err) => panic!("{label} connect failed: {err}"),
            }
        };
        stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        stream.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
        stream
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .unwrap();
        stream.flush().unwrap();
        let mut resp = Vec::new();
        let _ = stream.read_to_end(&mut resp);
        let text = String::from_utf8_lossy(&resp);
        assert!(text.contains("407 Proxy Authentication Required"), "{label}: {text}");
        assert!(
            text.to_ascii_lowercase()
                .contains("proxy-authenticate: basic realm=\"proxy\", charset=\"utf-8\"")
                && text.contains("Basic realm=\"proxy\", charset=\"UTF-8\""),
            "{label}: {text}"
        );
        assert!(!text.contains("Weneed"), "{label}: {text}");
    }

    let _ = core.shutdown();
}

#[test]
fn runtime_log_modules_and_no_xray_thread_names() {
    let dir = TempDirGuard::new("log_roots");
    let log_path = dir.0.join("runtime.jsonl");
    let plan = NativeLogPlan {
        runtime: NativeRuntimeLogPlan {
            level: NativeLogLevel::Debug,
            ip_mask: NativeIpMask::None,
            modules: BTreeMap::new(),
            outputs: Box::new([NativeLogOutputPlan {
                target: NativeLogOutputTarget::File {
                    path: log_path.clone(),
                    canonical_key: format!("d6-log-{}", std::process::id()),
                    rotation: None,
                },
                format: NativeLogFormat::Json,
                timestamp: false,
            }]),
        },
        ..NativeLogPlan::default()
    };
    let rt = LogRuntime::new_prepared(&plan);
    rt.activate().unwrap();
    rt.emit_runtime(NativeLogLevel::Warn, "reload", "reloaded");
    rt.emit_runtime(NativeLogLevel::Warn, "systemProxy", "restored");
    rt.emit_runtime(NativeLogLevel::Warn, "tun", "route sync");
    rt.emit_runtime(NativeLogLevel::Warn, "sniRouter", "proxy v2");
    rt.emit_runtime(NativeLogLevel::Warn, "hysteriaRealm", "acl check");
    rt.emit_runtime(NativeLogLevel::Info, "endpoints.tailscale", "up");
    drop(rt);

    let jsonl = fs::read_to_string(&log_path).unwrap();
    for expected in [
        "\"module\":\"core.reload\"",
        "\"module\":\"core.systemProxy\"",
        "\"module\":\"network.tun\"",
        "\"module\":\"inbound.sniRouter\"",
        "\"module\":\"inbound.hysteriaRealm\"",
        "\"module\":\"endpoints.tailscale\"",
    ] {
        assert!(jsonl.contains(expected), "missing {expected} in {jsonl}");
    }

    // Verify zero internal thread-builder names still carry "xray-" under crates/*/src/
    let crates_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut stack = vec![crates_root.to_path_buf()];
    while let Some(dir_path) = stack.pop() {
        for entry in fs::read_dir(&dir_path).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "rs")
                && path.components().any(|c| c.as_os_str() == "src")
            {
                let text = fs::read_to_string(&path).unwrap();
                for (line_idx, line) in text.lines().enumerate() {
                    if (line.contains("thread_name(") || line.contains(".name(") || line.contains("OWNER_THREAD_NAME"))
                        && line.contains("xray-")
                    {
                        panic!(
                            "residual xray- thread name in {}:{}: {line}",
                            path.display(),
                            line_idx + 1
                        );
                    }
                }
            }
        }
    }
}
