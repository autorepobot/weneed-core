// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::OnceLock;

use http::header::ORIGIN;
use http::{HeaderMap, Method, StatusCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use weneed_config_adapter::load_core_config_json;

use crate::event_bus::EventBus;
use crate::stats_runtime::StatsCollector;

use super::handlers::verify_credentials;
use super::http_wire::{ParsedHttpRequest, validate_loopback_host};
use super::listener_io::{check_write_csrf_gate, evaluate_origin_and_cors};
use super::*;

#[derive(Default)]
struct SelectionCounter(AtomicU64);

impl crate::ApiOutboundGroupController for SelectionCounter {
    fn snapshots(&self) -> Vec<crate::OutboundGroupSnapshot> {
        Vec::new()
    }

    fn select_member(&self, _: &str, _: &str) -> Result<bool, crate::OutboundGroupSelectError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(true)
    }
}

impl crate::ApiRouteModeController for SelectionCounter {
    fn snapshot(&self) -> crate::RouteModeSnapshot {
        crate::RouteModeSnapshot::default()
    }

    fn select(&self, mode: &str) -> Result<(String, bool), crate::RouteModeSelectError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok((mode.to_owned(), true))
    }
}

fn selection_status(outcome: handlers::DispatchOutcome) -> Option<StatusCode> {
    match outcome {
        handlers::DispatchOutcome::Immediate(response) => Some(response.status),
        handlers::DispatchOutcome::Stream(..) => None,
    }
}

async fn queued_selection_case(expected: StatusCode) {
    let state = test_state(false, Some("selection-test-only-0123"), &[]);
    let old = Arc::new(SelectionCounter::default());
    let current = Arc::new(SelectionCounter::default());
    let mut handles = state.bridge.handles();
    handles.outbound_groups = Some(old.clone());
    handles.route_mode = Some(old.clone());
    state.bridge.update_handles(handles);

    let bound = Duration::from_secs(30);
    let bridge = Arc::clone(&state.bridge);
    let (release, blocked) = std::sync::mpsc::channel();
    let (started, ready) = tokio::sync::oneshot::channel();
    let first_request = tokio::spawn(async move {
        bridge.run_selection(&CancellationToken::new(), move |_| {
            started.send(()).expect("notify permit acquired");
            blocked.recv_timeout(bound).expect("release first selection");
        }).await
    });
    tokio::time::timeout(bound, ready).await.expect("worker deadline").expect("worker started");
    let group = handlers::handle_group_select(&state, "sel", "a", true, Vec::new());
    let mode = handlers::handle_mode_select(&state, "Rule", true, Vec::new());
    tokio::pin!(group, mode);
    std::future::poll_fn(|cx| {
        assert!(std::future::Future::poll(group.as_mut(), cx).is_pending());
        assert!(std::future::Future::poll(mode.as_mut(), cx).is_pending());
        std::task::Poll::Ready(())
    }).await;
    let mut handles = state.bridge.handles();
    handles.outbound_groups = None;
    handles.route_mode = None;
    if expected != StatusCode::NOT_FOUND {
        handles.outbound_groups = Some(current.clone());
        handles.route_mode = Some(current.clone());
    }
    if expected == StatusCode::UNAUTHORIZED {
        state.auth_revoke.cancel();
    }
    state.bridge.update_handles(handles);
    if expected != StatusCode::UNAUTHORIZED {
        release.send(()).expect("unblock selection queue");
    }
    let outcomes = tokio::time::timeout(bound, async { [group.await, mode.await] })
        .await.expect("queued selections must complete");
    if expected == StatusCode::UNAUTHORIZED {
        // Revoked callers must complete while the original job still owns the permit.
        release.send(()).expect("release blocker after revocation");
    }
    first_request.await.expect("join blocker").expect("first selection");
    for outcome in outcomes {
        assert_eq!(selection_status(outcome), Some(expected));
    }
    assert_eq!(old.0.load(Ordering::SeqCst), 0);
    assert_eq!(current.0.load(Ordering::SeqCst), if expected == StatusCode::OK { 2 } else { 0 });
}

#[tokio::test]
async fn queued_selections_follow_the_current_backend() {
    queued_selection_case(StatusCode::OK).await;
    queued_selection_case(StatusCode::NOT_FOUND).await;
}

#[tokio::test]
async fn queued_selections_respect_revocation() {
    queued_selection_case(StatusCode::UNAUTHORIZED).await;
}

#[test]
fn selection_rechecks_revocation_after_blocking_pool_admission() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .expect("single blocking worker runtime");
    rt.block_on(async {
        let state = test_state(false, Some("selection-test-only-0123"), &[]);
        let counter = Arc::new(SelectionCounter::default());
        let mut handles = state.bridge.handles();
        handles.route_mode = Some(counter.clone());
        state.bridge.update_handles(handles);
        let bound = Duration::from_secs(30);
        let (release, blocked) = std::sync::mpsc::channel();
        let (started, ready) = tokio::sync::oneshot::channel();
        let pool_job = tokio::task::spawn_blocking(move || {
            started.send(()).expect("occupy blocking pool");
            blocked.recv_timeout(bound).expect("blocking pool release");
        });
        tokio::time::timeout(bound, ready).await.expect("pool deadline").expect("pool occupied");
        let request = handlers::handle_mode_select(&state, "Rule", true, Vec::new());
        tokio::pin!(request);
        std::future::poll_fn(|cx| {
            assert!(std::future::Future::poll(request.as_mut(), cx).is_pending());
            std::task::Poll::Ready(())
        }).await;
        state.auth_revoke.cancel();
        release.send(()).expect("release blocking pool");
        pool_job.await.expect("join blocking worker");
        let outcome = tokio::time::timeout(bound, request).await.expect("revocation deadline");
        assert_eq!(selection_status(outcome), Some(StatusCode::UNAUTHORIZED));
        assert_eq!(counter.0.load(Ordering::SeqCst), 0);
    });
}

#[tokio::test(flavor = "current_thread")]
async fn selection_job_outlives_disconnected_waiter_without_blocking_api_thread() {
    let state = test_state(false, Some("selection-test-only-0123"), &[]);
    let bridge = Arc::clone(&state.bridge);
    let inherited = {
        let _scope = enter_reload_prepare_scope(None, Some(Arc::clone(&bridge)));
        ApiControlBridge::new_inheriting(Arc::clone(&bridge.event_bus), bridge.handles())
    };
    let bound = Duration::from_secs(30);
    let (started, ready) = tokio::sync::oneshot::channel();
    let (release, blocked) = std::sync::mpsc::channel();
    let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let completion = Arc::clone(&finished);
    let request = tokio::spawn(async move {
        bridge.run_selection(&CancellationToken::new(), move |_| {
            started.send(std::thread::current().id()).expect("notify API thread");
            blocked.recv_timeout(bound).expect("release selection job");
            completion.store(true, std::sync::atomic::Ordering::Release);
        }).await
    });
    let worker = tokio::time::timeout(bound, ready).await.expect("selection start deadline")
        .expect("selection job started");
    assert_ne!(worker, std::thread::current().id());
    request.abort();
    assert!(request.await.expect_err("waiter aborted").is_cancelled());
    let revoke = CancellationToken::new();
    let next = inherited.run_selection(&revoke, move |_| finished.load(std::sync::atomic::Ordering::Acquire));
    tokio::pin!(next);
    std::future::poll_fn(|cx| {
        assert!(std::future::Future::poll(next.as_mut(), cx).is_pending());
        std::task::Poll::Ready(())
    }).await;
    release.send(()).expect("release first selection");
    assert!(tokio::time::timeout(bound, next).await.expect("selection completion deadline")
        .expect("second selection"));
}

fn test_state(read_only: bool, secret: Option<&str>, allow_origins: &[&str]) -> Arc<ApiEndpointState> {
    let origins_json: Vec<String> = allow_origins.iter().map(|o| format!("\"{o}\"")).collect();
    let secret_part = match secret {
        Some(sec) => format!("\"secret\":\"{sec}\","),
        None => String::new(),
    };
    let s = format!(
        "{{\"general\":{{\"schema\":{{\"major\":1,\"minor\":0}},\"api\":{{\"enabled\":true,{secret_part}\"readOnly\":{read_only},\"cors\":{{\"allowOrigins\":[{}]}},\"listen\":{{\"address\":\"127.0.0.1\",\"port\":19123}}}}}}}}",
        origins_json.join(",")
    );
    let plan = load_core_config_json(&s).unwrap();
    let api = plan.api().clone();
    let bus = Arc::new(EventBus::new());
    let bridge = ApiControlBridge::new(
        bus,
        ApiBackendHandles {
            stats: Arc::new(StatsCollector::disabled()),
            route_mode: None,
            outbound_groups: None,
            ntp_clock: None,
            live_reload: None,
            rule_sets: Box::new([]),
            inbound_accounts: None,
            outbounds: ApiOutboundCatalog::from_config(&plan),
            clash_summary: ApiClashConfigSummary::from_config(&plan),
            dns_observer: Arc::new(OnceLock::new()),
            log_runtime: None,
            ui_network: None,
            resource_budgets: None,
        },
    );
    Arc::new(ApiEndpointState {
        listener_id: 1,
        auth_gen: 1,
        auth_revoke: CancellationToken::new(),
        acl_revoked: false,
        bridge,
        protocols: api.protocols,
        read_only,
        secret: api.secret,
        cors: api.cors,
        ui: api.ui,
        ui_bundle: None,
        transport: EndpointTransportFlags {
            is_tcp: true,
            is_loopback: true,
            reject_unknown_sni: false,
        },

        listen_port: 19123,

        tls: None,

        client_auth: ClientAuthPolicy {

            strong: false,

            required: false,

            configured: false,

        },
        server_client_auth_gen_handle: None,
        ws_tickets: Arc::new(WsTicketStore::new()),
        shutdown_drain: Duration::from_secs(plan.lifecycle().shutdown_drain_secs),
        auth_fingerprint: AuthFingerprint {
            secret_digest: None,
            client_auth: ClientAuthPolicy {

                strong: false,

                required: false,

                configured: false,

            },
            server_client_auth_gen: 1,
            read_only,
        },
        #[cfg(unix)]
        unix_path: None,
        #[cfg(unix)]
        unix_is_abstract: false,
        #[cfg(unix)]
        unix_identity: Arc::new(Mutex::new(None)),
    })
}

#[test]
fn api_security_gates_and_ws_tickets() {
    // 1. Constant-time secret compare.
    assert!(constant_time_eq(b"super-secret-key-1234", b"super-secret-key-1234"));
    assert!(!constant_time_eq(b"super-secret-key-1234", b"super-secret-key-1235"));
    assert!(!constant_time_eq(b"short", b"short1"));

    // 2. Loopback Host check (DNS rebinding guard).
    assert!(validate_loopback_host(Some("127.0.0.1:19123"), 19123).is_ok());
    assert!(validate_loopback_host(Some("[::1]:19123"), 19123).is_ok());
    assert!(validate_loopback_host(Some("LOCALHOST:19123"), 19123).is_ok());
    assert!(validate_loopback_host(Some("evil.example:19123"), 19123).is_err());
    assert!(validate_loopback_host(Some("127.0.0.1:9999"), 19123).is_err());

    // 3. Single-use WS ticket bound to (auth_gen, listener_id, read_only).
    let store = WsTicketStore::new();
    let t_bad_gen = store.issue(2, 10, false);
    assert!(!store.consume(&t_bad_gen, 1, 10, false), "wrong auth_gen must fail");
    assert!(!store.consume(&t_bad_gen, 2, 10, false), "burned mismatched ticket must fail");
    let t_bad_listener = store.issue(2, 10, false);
    assert!(!store.consume(&t_bad_listener, 2, 11, false), "wrong listener_id must fail");
    let t_bad_ro = store.issue(2, 10, false);
    assert!(!store.consume(&t_bad_ro, 2, 10, true), "wrong read_only scope must fail");
    let ticket = store.issue(2, 10, false);
    assert!(store.consume(&ticket, 2, 10, false), "exact binding must succeed once");
    assert!(!store.consume(&ticket, 2, 10, false), "ticket replay must fail");

    // 4. Check Origin before dispatch, enforce CSRF protection on writes, and reject ?token=.
    let st = test_state(false, Some("0123456789abcdef"), &["https://panel.example"]);
    let mut h_bad_origin = HeaderMap::new();
    h_bad_origin.insert(ORIGIN, "https://attacker.example".parse().unwrap());
    assert!(!evaluate_origin_and_cors(&h_bad_origin, &st, Some("127.0.0.1:19123"), false).1);

    let mut h_good_origin = HeaderMap::new();
    h_good_origin.insert(ORIGIN, "HTTPS://Panel.Example".parse().unwrap());
    let (cors_hdrs, ok, norm) = evaluate_origin_and_cors(&h_good_origin, &st, Some("127.0.0.1:19123"), false);
    assert!(ok);
    assert_eq!(norm.as_deref(), Some("https://panel.example"));
    assert_ne!(cors_hdrs, Vec::<(String, String)>::new());

    let bodyless_csrf = ParsedHttpRequest {
        method: Method::POST,
        path: "/api/v1/reload".to_owned(),
        query: None,
        headers: HeaderMap::new(),
        body: Vec::new(),
        keep_alive: true,
        is_ws_upgrade: false,
        ws_key: None,
    };
    assert!(check_write_csrf_gate(&bodyless_csrf, &st, None).is_err());

    let mut bodyless_ok_hdrs = HeaderMap::new();
    bodyless_ok_hdrs.insert("x-weneed-api", "1".parse().unwrap());
    let bodyless_ok = ParsedHttpRequest {
        method: Method::POST,
        path: "/api/v1/reload".to_owned(),
        query: None,
        headers: bodyless_ok_hdrs,
        body: Vec::new(),
        keep_alive: true,
        is_ws_upgrade: false,
        ws_key: None,
    };
    assert!(check_write_csrf_gate(&bodyless_ok, &st, None).is_ok());

    let token_query_req = ParsedHttpRequest {
        method: Method::GET,
        path: "/api/v1/events".to_owned(),
        query: Some("token=0123456789abcdef".to_owned()),
        headers: HeaderMap::new(),
        body: Vec::new(),
        keep_alive: true,
        is_ws_upgrade: true,
        ws_key: Some("dGhlIHNhbXBsZSBub25jZQ==".to_owned()),
    };
    let meta = ConnSessionMeta {
        conn_auth_gen: 1,
        initial_client_auth_gen: 1,
        mtls_admission: ClientCertificateAdmission::default(),
        has_client_cert: false,
        is_tls: false,
    };
    assert_eq!(verify_credentials(&token_query_req, &st, &meta).unwrap_err().0, StatusCode::BAD_REQUEST);
}


fn crc32_test(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let m = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & m);
        }
    }
    !crc
}

fn make_tar_bytes(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for &(name, data) in files {
        let mut hdr = [0u8; 512];
        hdr[..name.len()].copy_from_slice(name.as_bytes());
        hdr[100..108].copy_from_slice(b"0000644\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        let sz_str = format!("{:011o}\0", data.len());
        hdr[124..136].copy_from_slice(sz_str.as_bytes());
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[148..156].fill(b' ');
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        let csum = format!("{sum:06o}\0 ");
        hdr[148..156].copy_from_slice(csum.as_bytes());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            out.resize(out.len() + (512 - rem), 0);
        }
    }
    out.resize(out.len() + 1024, 0);
    out
}

fn make_targz_bytes(tar: &[u8]) -> Vec<u8> {
    let mut gz = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
    let mut pos = 0usize;
    while pos < tar.len() || pos == 0 {
        let end = (pos + 65535).min(tar.len());
        let chunk = &tar[pos..end];
        let is_last = u8::from(end == tar.len());
        gz.push(is_last);
        let l = u16::try_from(chunk.len()).unwrap();
        gz.extend_from_slice(&l.to_le_bytes());
        gz.extend_from_slice(&(!l).to_le_bytes());
        gz.extend_from_slice(chunk);
        pos = end;
        if end == tar.len() {
            break;
        }
    }
    gz.extend_from_slice(&crc32_test(tar).to_le_bytes());
    gz.extend_from_slice(&u32::try_from(tar.len()).unwrap().to_le_bytes());
    gz
}

fn make_zip_bytes(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut cd = Vec::new();
    for &(name, data) in files {
        let local_off = u32::try_from(buf.len()).unwrap();
        let crc = crc32_test(data);
        let sz = u32::try_from(data.len()).unwrap();
        let nl = u16::try_from(name.len()).unwrap();
        buf.extend_from_slice(b"PK\x03\x04");
        buf.extend_from_slice(&20u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&crc.to_le_bytes());
        buf.extend_from_slice(&sz.to_le_bytes());
        buf.extend_from_slice(&sz.to_le_bytes());
        buf.extend_from_slice(&nl.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(name.as_bytes());
        buf.extend_from_slice(data);

        cd.extend_from_slice(b"PK\x01\x02");
        cd.extend_from_slice(&0x031Eu16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&sz.to_le_bytes());
        cd.extend_from_slice(&sz.to_le_bytes());
        cd.extend_from_slice(&nl.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&local_off.to_le_bytes());
        cd.extend_from_slice(name.as_bytes());
    }
    let cd_off = u32::try_from(buf.len()).unwrap();
    let cd_sz = u32::try_from(cd.len()).unwrap();
    buf.extend_from_slice(&cd);
    let cnt = u16::try_from(files.len()).unwrap();
    buf.extend_from_slice(b"PK\x05\x06");
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&cnt.to_le_bytes());
    buf.extend_from_slice(&cnt.to_le_bytes());
    buf.extend_from_slice(&cd_sz.to_le_bytes());
    buf.extend_from_slice(&cd_off.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf
}

#[test]
fn ui_download_url_atomic_releases_security_and_lease_pinning() {
    let dir = std::env::temp_dir().join(format!("weneed-ui-dl-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let v1_targz = make_targz_bytes(&make_tar_bytes(&[("dist/index.html", b"<h1>v1-ui</h1>")]));
    let v2_zip = make_zip_bytes(&[("index.html", b"<h1>v2-zip-ui</h1>")]);
    let bad_traversal = make_zip_bytes(&[("../evil.txt", b"escape")]);
    let bad_big = make_zip_bytes(&[("big.bin", &[b'A'; 4096])]);

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let srv_port = listener.local_addr().unwrap().port();
        let stop = CancellationToken::new();
        let srv_stop = stop.clone();

        let p1 = v1_targz.clone();
        let p2 = v2_zip.clone();
        let p_bad = bad_traversal.clone();
        let p_big = bad_big.clone();
        let srv = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    () = srv_stop.cancelled() => break,
                    res = listener.accept() => res,
                };
                let Ok((mut s, _)) = accepted else { break; };
                let p1 = p1.clone();
                let p2 = p2.clone();
                let p_bad = p_bad.clone();
                let p_big = p_big.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("/");
                    let body = match path {
                        "/v1.tar.gz" => p1,
                        "/v2.zip" => p2,
                        "/bad.zip" => p_bad,
                        "/big.zip" => p_big,
                        _ => return,
                    };
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = s.write_all(hdr.as_bytes()).await;
                    let _ = s.write_all(&body).await;
                });
            }
        });

        let ui_dir = dir.join("ui");
        let mgr = Arc::new(UiBundleManager::new(ui_dir.clone()));

        let mk_ui_plan = |url: String, max_sz: u64| weneed_config_adapter::NativeApiUiPlan {
            dir: ui_dir.clone(),
            download_url: Some(url.into_boxed_str()),
            download_origin: None,
            allow_insecure_http: true,
            detour: None,
            detour_index: None,
            domain_resolver: None,
            timeout_secs: 10,
            max_size_bytes: max_sz,
        };

        // 1. Download v1 .tar.gz and publish atomically.
        let plan1 = mk_ui_plan(format!("http://127.0.0.1:{srv_port}/v1.tar.gz"), 64 * 1024);
        let rel1 = mgr.ensure_downloaded(&plan1, None, None, None, &stop).await.unwrap().unwrap();
        assert_eq!(std::fs::read_to_string(ui_dir.join(".current")).unwrap().trim(), rel1);

        // Pin v1 release like an in-flight GET /ui/ reader!
        let lease_v1 = mgr.acquire_root();
        assert!(lease_v1.root.ends_with(&rel1));
        assert_eq!(
            std::fs::read_to_string(lease_v1.root.join("index.html")).unwrap(),
            "<h1>v1-ui</h1>"
        );

        // 2. Download v2 .zip while lease_v1 is held -> .current swaps to v2, YET v1 dir stays alive!
        let plan2 = mk_ui_plan(format!("http://127.0.0.1:{srv_port}/v2.zip"), 64 * 1024);
        let rel2 = mgr.ensure_downloaded(&plan2, None, None, None, &stop).await.unwrap().unwrap();
        assert_ne!(rel1, rel2);
        assert!(ui_dir.join(".releases").join(&rel1).is_dir(), "pinned v1 dir deleted prematurely");
        assert_eq!(
            std::fs::read_to_string(mgr.acquire_root().root.join("index.html")).unwrap(),
            "<h1>v2-zip-ui</h1>"
        );

        // Drop v1 reader lease -> deferred GC cleans up v1 dir!
        drop(lease_v1);
        assert_eq!(mgr.gc_old_releases(), 1);
        assert!(!ui_dir.join(".releases").join(&rel1).exists());

        // 3. Reject Zip-Slip & oversized bundles while preserving v2 .current untouched!
        let plan_bad = mk_ui_plan(format!("http://127.0.0.1:{srv_port}/bad.zip"), 64 * 1024);
        assert!(mgr.ensure_downloaded(&plan_bad, None, None, None, &stop).await.is_err());
        let plan_big = mk_ui_plan(format!("http://127.0.0.1:{srv_port}/big.zip"), 2048);
        assert!(mgr.ensure_downloaded(&plan_big, None, None, None, &stop).await.is_err());
        assert_eq!(std::fs::read_to_string(ui_dir.join(".current")).unwrap().trim(), rel2);

        stop.cancel();
        let _ = srv.await;
    });
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn clash_compat_live_fields_and_prometheus_metrics_and_unix_acl() {
    use weneed_config_adapter::load_core_config_json;
    let cfg = r#"{
        "general": {
            "schema": {"major": 1, "minor": 0},
            "log": {"runtime": {"level": "debug"}},
            "stats": {"enabled": true, "inbound": true, "outbound": true, "connections": false},
            "api": {
                "enabled": true,
                "readOnly": true,
                "protocols": ["clashCompat", "prometheus"],
                "listen": {"address": "127.0.0.1", "port": 19129}
            }
        },
        "inbound": [
            {"tag": "socks-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 10808}, "settings": {"versions": ["5"], "udpRelay": false}}
        ],
        "outbound": [
            {"tag": "direct", "protocol": "direct"}
        ],
        "route": {"final": "direct"}
    }"#;
    let plan = load_core_config_json(cfg).unwrap();

    let stats = Arc::new(StatsCollector::from_plan(plan.stats()));
    let bridge = ApiControlBridge::new(
        Arc::new(EventBus::new()),
        ApiBackendHandles {
            stats,
            route_mode: None,
            outbound_groups: None,
            ntp_clock: None,
            live_reload: None,
            rule_sets: Box::new([]),
            inbound_accounts: None,
            outbounds: ApiOutboundCatalog::from_config(&plan),
            clash_summary: ApiClashConfigSummary::from_config(&plan),
            dns_observer: Arc::new(OnceLock::new()),
            log_runtime: None,
            ui_network: None,
            resource_budgets: None,
        },
    );
    let endpoint = Arc::new(ApiEndpointState {
        listener_id: 2,
        auth_gen: 1,
        auth_revoke: CancellationToken::new(),
        acl_revoked: false,
        bridge,
        protocols: plan.api().protocols.clone(),
        read_only: true,
        secret: None,
        cors: plan.api().cors.clone(),
        ui: None,
        ui_bundle: None,
        transport: EndpointTransportFlags {
            is_tcp: true,
            is_loopback: true,
            reject_unknown_sni: false,
        },

        listen_port: 19129,

        tls: None,

        client_auth: ClientAuthPolicy {

            strong: false,

            required: false,

            configured: false,

        },
        server_client_auth_gen_handle: None,
        ws_tickets: Arc::new(WsTicketStore::new()),
        shutdown_drain: Duration::from_secs(plan.lifecycle().shutdown_drain_secs),
        auth_fingerprint: AuthFingerprint {
            secret_digest: None,
            client_auth: ClientAuthPolicy {

                strong: false,

                required: false,

                configured: false,

            },
            server_client_auth_gen: 1,
            read_only: true,
        },
        #[cfg(unix)]
        unix_path: None,
        #[cfg(unix)]
        unix_is_abstract: false,
        #[cfg(unix)]
        unix_identity: Arc::new(Mutex::new(None)),
    });

    let clash_cfg = handlers::render_clash_configs(&endpoint);
    assert!(clash_cfg.contains("\"socks-port\":10808"), "{clash_cfg}");
    assert!(clash_cfg.contains("\"log-level\":\"debug\""), "{clash_cfg}");
    assert!(clash_cfg.contains("\"ipv6\":true"), "{clash_cfg}");
    let clash_proxies = handlers::render_clash_proxies(&endpoint);
    assert!(clash_proxies.contains("\"direct\""), "{clash_proxies}");

    // Disabled connection tracking must omit weneed_active_streams.
    let metrics = handlers::render_prometheus_metrics(&endpoint);
    assert!(metrics.contains("weneed_up 1"), "{metrics}");
    assert!(!metrics.contains("weneed_active_streams"), "{metrics}");

    // Check Unix socket ACL mode validation.
    assert!(unix_acl_mode_is_safe(0o600, 0o600, true, Some(0o700)));
    assert!(!unix_acl_mode_is_safe(0o666, 0o600, true, Some(0o700)));
    assert!(!unix_acl_mode_is_safe(0o600, 0o600, true, Some(0o777)));
    assert!(unix_acl_mode_is_safe(0o640, 0o640, false, Some(0o750)));
    assert!(!unix_acl_mode_is_safe(0o644, 0o600, false, Some(0o755)));
}

#[cfg(windows)]
#[test]
fn windows_passwordless_writable_pipe_enforces_strict_dacl_and_serves_http() {
    use std::io::{Read as _, Write as _};
    use std::os::windows::io::AsHandle as _;
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let pipe_name = format!("weneed-api-pipe-test-{}-{uniq}", std::process::id());
    let pipe_device = format!(r"\\.\pipe\{pipe_name}");
    let cfg = format!(
        r#"{{"general":{{"schema":{{"major":1,"minor":0}},"api":{{"enabled":true,"readOnly":false,"protocols":["weneedHttp"],"listen":[{{"pipeName":"{pipe_name}","readOnly":false}}]}}}}}}"#,
    );
    let plan = load_core_config_json(&cfg).unwrap();
    let bridge = ApiControlBridge::new(
        Arc::new(EventBus::new()),
        ApiBackendHandles {
            stats: Arc::new(StatsCollector::disabled()),
            route_mode: None,
            outbound_groups: None,
            ntp_clock: None,
            live_reload: None,
            rule_sets: Box::new([]),
            inbound_accounts: None,
            outbounds: ApiOutboundCatalog::from_config(&plan),
            clash_summary: ApiClashConfigSummary::from_config(&plan),
            dns_observer: Arc::new(OnceLock::new()),
            log_runtime: None,
            ui_network: None,
            resource_budgets: None,
        },
    );
    let prepared = PreparedApiServer::prepare(&plan, bridge).unwrap();
    let stop = CancellationToken::new();
    let owner = prepared.start(stop.clone()).unwrap();

    let mut pipe_file = {
        let mut opened = None;
        let mut last_error = None;
        for _ in 0..40 {
            match std::fs::OpenOptions::new().read(true).write(true).open(&pipe_device) {
                Ok(f) => {
                    opened = Some(f);
                    break;
                }
                Err(error) => {
                    last_error = Some(error);
                    thread::sleep(Duration::from_millis(25));
                }
            }
        }
        match opened {
            Some(file) => file,
            None => panic!(
                "open passwordless writable API named pipe {pipe_device}: last error: {last_error:?}"
            ),
        }
    };
    let report =
        weneed_network_source::inspect_pipe_dacl_allowed_sids(pipe_file.as_handle()).unwrap();
    assert!(
        report.dacl_present
            && report.dacl_protected
            && report.non_null_dacl
            && report.all_sids_strictly_allowed
            && report.ace_count >= 1,
        "{report:?}"
    );
    pipe_file
        .write_all(b"GET /api/v1/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    pipe_file.flush().unwrap();
    let mut resp = String::new();
    pipe_file.read_to_string(&mut resp).unwrap();
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");

    stop.cancel();
    drop(owner);
}

#[test]
fn prometheus_active_streams_tracks_live_stream_budget_independently_of_connections() {
    let cfg = r#"{
        "general": {
            "schema": {"major": 1, "minor": 0},
            "stats": {"enabled": true, "connections": true},
            "api": {
                "enabled": true,
                "readOnly": true,
                "protocols": ["weneedHttp"],
                "listen": {"address": "127.0.0.1", "port": 19131}
            }
        }
    }"#;
    let plan = load_core_config_json(cfg).unwrap();
    let stats = Arc::new(StatsCollector::from_plan(plan.stats()));
    let budgets = weneed_platform_net::connection_budget::CoreResourceBudgets::from_limits(
        plan.limits(),
    );
    let _conn_guard = stats
        .open_connection(crate::NewConnectionMetadata {
            inbound_tag: Some("in".into()),
            outbound_tag: Some("direct".into()),
            network: "tcp",
            source: Some("127.0.0.1:40000".parse().unwrap()),
            target: "example.test:443".into(),
            account_id: None,
            account_name: None,
            matched_asn: None,
        })
        .expect("connection tracking enabled");

    let bridge = ApiControlBridge::new(
        Arc::new(EventBus::new()),
        ApiBackendHandles {
            stats,
            route_mode: None,
            outbound_groups: None,
            ntp_clock: None,
            live_reload: None,
            rule_sets: Box::new([]),
            inbound_accounts: None,
            outbounds: ApiOutboundCatalog::from_config(&plan),
            clash_summary: ApiClashConfigSummary::from_config(&plan),
            dns_observer: Arc::new(OnceLock::new()),
            log_runtime: None,
            ui_network: None,
            resource_budgets: Some(Arc::clone(&budgets)),
        },
    );
    let endpoint = Arc::new(ApiEndpointState {
        listener_id: 3,
        auth_gen: 1,
        auth_revoke: CancellationToken::new(),
        acl_revoked: false,
        bridge,
        protocols: plan.api().protocols.clone(),
        read_only: true,
        secret: None,
        cors: plan.api().cors.clone(),
        ui: None,
        ui_bundle: None,
        transport: EndpointTransportFlags {
            is_tcp: true,
            is_loopback: true,
            reject_unknown_sni: false,
        },

        listen_port: 19131,
        tls: None,
        client_auth: ClientAuthPolicy::default(),
        server_client_auth_gen_handle: None,
        ws_tickets: Arc::new(WsTicketStore::new()),
        shutdown_drain: Duration::from_secs(plan.lifecycle().shutdown_drain_secs),
        auth_fingerprint: AuthFingerprint {
            secret_digest: None,
            client_auth: ClientAuthPolicy::default(),
            server_client_auth_gen: 1,
            read_only: true,
        },
        #[cfg(unix)]
        unix_path: None,
        #[cfg(unix)]
        unix_is_abstract: false,
        #[cfg(unix)]
        unix_identity: Arc::new(Mutex::new(None)),
    });

    let p1 = budgets.streams.reserve().unwrap().unwrap();
    let p2 = budgets.streams.reserve().unwrap().unwrap();
    let p3 = budgets.streams.reserve().unwrap().unwrap();

    let metrics = handlers::render_prometheus_metrics(&endpoint);
    assert!(metrics.contains("weneed_active_connections 1\n"), "{metrics}");
    assert!(metrics.contains("weneed_active_streams 3\n"), "{metrics}");

    drop((p2, p3));
    let metrics = handlers::render_prometheus_metrics(&endpoint);
    assert!(metrics.contains("weneed_active_connections 1\n"), "{metrics}");
    assert!(metrics.contains("weneed_active_streams 1\n"), "{metrics}");

    drop(p1);
    let metrics = handlers::render_prometheus_metrics(&endpoint);
    assert!(metrics.contains("weneed_active_connections 1\n"), "{metrics}");
    assert!(metrics.contains("weneed_active_streams 0\n"), "{metrics}");
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "verifies A-04 outbound group UI hidden/icon serialization across weneedHttp and clashCompat endpoints"
)]
fn outbound_group_ui_hidden_and_icon_exposed_in_weneed_and_clash_api() {
    struct StaticGroups(Vec<crate::OutboundGroupSnapshot>);

    impl crate::ApiOutboundGroupController for StaticGroups {
        fn snapshots(&self) -> Vec<crate::OutboundGroupSnapshot> {
            self.0.clone()
        }

        fn select_member(
            &self,
            _group_tag: &str,
            _member_tag: &str,
        ) -> Result<bool, crate::OutboundGroupSelectError> {
            Ok(false)
        }
    }

    let cfg = r#"{"general":{"schema":{"major":1,"minor":0},"api":{"enabled":true,"readOnly":true,"protocols":["weneedHttp","clashCompat"],"listen":{"address":"127.0.0.1","port":19132}}}}"#;
    let plan = load_core_config_json(cfg).unwrap();
    let groups = Arc::new(StaticGroups(vec![
        crate::OutboundGroupSnapshot {
            tag: "aux-hidden".to_owned(),
            kind: weneed_config_adapter::NativeOutboundGroupKind::Selector,
            selected: "direct".to_owned(),
            supports_tcp: true,
            supports_udp: true,
            ui_icon: Some("https://cdn.example/icons/shield.svg".to_owned()),
            ui_hidden: true,
            members: vec![crate::OutboundGroupMemberSnapshot {
                tag: "direct".to_owned(),
                healthy: true,
                last_rtt_ms: Some(12),
                consecutive_failures: 0,
            }],
        },
        crate::OutboundGroupSnapshot {
            tag: "main-visible".to_owned(),
            kind: weneed_config_adapter::NativeOutboundGroupKind::Fallback,
            selected: "direct".to_owned(),
            supports_tcp: true,
            supports_udp: false,
            ui_icon: None,
            ui_hidden: false,
            members: vec![crate::OutboundGroupMemberSnapshot {
                tag: "direct".to_owned(),
                healthy: true,
                last_rtt_ms: None,
                consecutive_failures: 0,
            }],
        },
    ]));
    let bridge = ApiControlBridge::new(
        Arc::new(EventBus::new()),
        ApiBackendHandles {
            stats: Arc::new(StatsCollector::disabled()),
            route_mode: None,
            outbound_groups: Some(groups),
            ntp_clock: None,
            live_reload: None,
            rule_sets: Box::new([]),
            inbound_accounts: None,
            outbounds: ApiOutboundCatalog::from_config(&plan),
            clash_summary: ApiClashConfigSummary::from_config(&plan),
            dns_observer: Arc::new(OnceLock::new()),
            log_runtime: None,
            ui_network: None,
            resource_budgets: None,
        },
    );
    let endpoint = Arc::new(ApiEndpointState {
        listener_id: 4,
        auth_gen: 1,
        auth_revoke: CancellationToken::new(),
        acl_revoked: false,
        bridge,
        protocols: plan.api().protocols.clone(),
        read_only: true,
        secret: None,
        cors: plan.api().cors.clone(),
        ui: None,
        ui_bundle: None,
        transport: EndpointTransportFlags {
            is_tcp: true,
            is_loopback: true,
            reject_unknown_sni: false,
        },

        listen_port: 19132,

        tls: None,

        client_auth: ClientAuthPolicy {

            strong: false,

            required: false,

            configured: false,

        },
        server_client_auth_gen_handle: None,
        ws_tickets: Arc::new(WsTicketStore::new()),
        shutdown_drain: Duration::from_secs(plan.lifecycle().shutdown_drain_secs),
        auth_fingerprint: AuthFingerprint {
            secret_digest: None,
            client_auth: ClientAuthPolicy {

                strong: false,

                required: false,

                configured: false,

            },
            server_client_auth_gen: 1,
            read_only: true,
        },
        #[cfg(unix)]
        unix_path: None,
        #[cfg(unix)]
        unix_is_abstract: false,
        #[cfg(unix)]
        unix_identity: Arc::new(Mutex::new(None)),
    });

    let weneed_json: serde_json::Value =
        serde_json::from_str(&handlers::render_weneed_groups(&endpoint)).unwrap();
    let wgroups = weneed_json["groups"].as_array().unwrap();
    assert_eq!(wgroups.len(), 2);
    assert_eq!(wgroups[0]["tag"], "aux-hidden");
    assert_eq!(wgroups[0]["ui"]["hidden"], true);
    assert_eq!(
        wgroups[0]["ui"]["icon"],
        "https://cdn.example/icons/shield.svg"
    );
    assert_eq!(wgroups[1]["tag"], "main-visible");
    assert_eq!(wgroups[1]["ui"]["hidden"], false);
    assert!(wgroups[1]["ui"]["icon"].is_null());

    let clash_json: serde_json::Value =
        serde_json::from_str(&handlers::render_clash_proxies(&endpoint)).unwrap();
    assert_eq!(clash_json["proxies"]["aux-hidden"]["hidden"], true);
    assert_eq!(
        clash_json["proxies"]["aux-hidden"]["icon"],
        "https://cdn.example/icons/shield.svg"
    );
    assert_eq!(clash_json["proxies"]["main-visible"]["hidden"], false);
    assert_eq!(clash_json["proxies"]["main-visible"]["icon"], "");
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "verifies A-13 live auth revocation across both idle HTTP chunked and WebSocket /logs streams"
)]
async fn idle_clash_logs_http_and_ws_streams_disconnect_on_live_auth_gen_revocation() {
    for ws_key in [None, Some("dGhlIHNhbXBsZSBub25jZQ==".to_owned())] {
        let cfg = r#"{"general":{"schema":{"major":1,"minor":0},"api":{"enabled":true,"readOnly":true,"protocols":["clashCompat"],"listen":{"address":"127.0.0.1","port":19133}}}}"#;
        let plan = load_core_config_json(cfg).unwrap();
        let auth_gen_handle = Arc::new(std::sync::atomic::AtomicU64::new(7));
        let bridge = ApiControlBridge::new(
            Arc::new(EventBus::new()),
            ApiBackendHandles {
                stats: Arc::new(StatsCollector::disabled()),
                route_mode: None,
                outbound_groups: None,
                ntp_clock: None,
                live_reload: None,
                rule_sets: Box::new([]),
                inbound_accounts: None,
                outbounds: ApiOutboundCatalog::from_config(&plan),
                clash_summary: ApiClashConfigSummary::from_config(&plan),
                dns_observer: Arc::new(OnceLock::new()),
                log_runtime: None,
                ui_network: None,
                resource_budgets: None,
            },
        );
        let endpoint = Arc::new(ApiEndpointState {
            listener_id: 5,
            auth_gen: 1,
            auth_revoke: CancellationToken::new(),
            acl_revoked: false,
            bridge,
            protocols: plan.api().protocols.clone(),
            read_only: true,
            secret: None,
            cors: plan.api().cors.clone(),
            ui: None,
            ui_bundle: None,
            transport: EndpointTransportFlags {

                is_tcp: true,

                is_loopback: true,

                reject_unknown_sni: false,

            },

            listen_port: 19133,

            tls: None,

            client_auth: ClientAuthPolicy {

                strong: false,

                required: false,

                configured: false,

            },
            server_client_auth_gen_handle: Some(Arc::clone(&auth_gen_handle)),
            ws_tickets: Arc::new(WsTicketStore::new()),
            shutdown_drain: Duration::from_secs(plan.lifecycle().shutdown_drain_secs),
            auth_fingerprint: AuthFingerprint {
                secret_digest: None,
                client_auth: ClientAuthPolicy {

                    strong: false,

                    required: false,

                    configured: false,

                },
                server_client_auth_gen: 7,
                read_only: true,
            },
            #[cfg(unix)]
            unix_path: None,
            #[cfg(unix)]
            unix_is_abstract: false,
            #[cfg(unix)]
            unix_identity: Arc::new(Mutex::new(None)),
        });
        let conn_meta = ConnSessionMeta {
            conn_auth_gen: 1,
            initial_client_auth_gen: 7,
            mtls_admission: ClientCertificateAdmission::default(),
            has_client_cert: true,
            is_tls: true,
        };
        let (mut server_io, mut client_io) = tokio::io::duplex(4096);
        let stop = CancellationToken::new();
        let kind = handlers::StreamKind::ClashLogs {
            ws_key: ws_key.clone(),
        };
        let handle = tokio::spawn({
            let ep = Arc::clone(&endpoint);
            let stop_c = stop.clone();
            async move {
                let mut prebuf = Vec::new();
                handlers::run_stream(
                    &mut server_io,
                    &mut prebuf,
                    kind,
                    Vec::new(),
                    ep,
                    &conn_meta,
                    stop_c,
                )
                .await;
            }
        });

        // Read initial response headers (101 Switching Protocols or 200 OK).
        let mut hdr = [0u8; 512];
        let n = tokio::time::timeout(Duration::from_secs(2), client_io.read(&mut hdr))
            .await
            .expect("headers timeout")
            .expect("headers read");
        assert!(n > 0);

        // Stream MUST remain open while idle and generation matches.
        tokio::time::sleep(Duration::from_millis(320)).await;
        assert!(
            !handle.is_finished(),
            "idle /logs stream closed prematurely before revocation"
        );

        // Advance serverClientAuthGen while zero events are emitted -> idle poll_auth revokes!
        auth_gen_handle.store(8, std::sync::atomic::Ordering::Release);
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("idle /logs stream failed to terminate after auth_gen revocation")
            .expect("stream task panicked");
    }
}
