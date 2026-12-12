// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::Arc;

use crate::system_proxy::{
    DEFAULT_WINDOWS_SYSTEM_PROXY_BYPASS, SystemProxyBackend as _, WindowsRegistryProxyBackend,
};

#[cfg(windows)]
#[test]
#[ignore = "Executes real WinINet, Named Pipe DACL, System Cert Store, and System Clock inside Windows Sandbox only"]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end Windows Sandbox control plane verification test"
)]
fn wsb_live_windows_control_plane_verify() {
    use std::io::{Read as _, Write as _};
    use std::net::{Ipv4Addr, TcpListener, UdpSocket};
    use std::os::windows::io::AsHandle as _;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    assert_eq!(
        std::env::var("WENEED_IN_WSB").as_deref(),
        Ok("1"),
        "refusing to run destructive OS verification outside Windows Sandbox (set WENEED_IN_WSB=1 inside .wsb only)"
    );

    let now_unix_ms = || -> i64 {
        i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
        )
        .unwrap()
    };
    let encode_ntp_ts = |unix_ms: i64| -> [u8; 8] {
        let total_ms = u64::try_from(unix_ms).unwrap_or(0) + 2_208_988_800_000;
        let secs = u32::try_from((total_ms / 1000) % (1_u64 << 32)).unwrap_or(0);
        let frac_ms = total_ms % 1000;
        let frac = u32::try_from((frac_ms << 32) / 1000).unwrap_or(0);
        let mut out = [0u8; 8];
        out[..4].copy_from_slice(&secs.to_be_bytes());
        out[4..].copy_from_slice(&frac.to_be_bytes());
        out
    };

    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("weneed-wsb-{uniq}"));
    std::fs::create_dir_all(&dir).unwrap();

    let http_probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let http_port = http_probe.local_addr().unwrap().port();
    drop(http_probe);

    let ntp_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let ntp_port = ntp_sock.local_addr().unwrap().port();
    let shift_ms = 2_500_i64;
    let ntp_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let ntp_stop_bg = Arc::clone(&ntp_stop);
    let _ = ntp_sock.set_read_timeout(Some(Duration::from_millis(200)));
    let ntp_srv = std::thread::spawn(move || {
        let mut req = [0u8; 48];
        while !ntp_stop_bg.load(std::sync::atomic::Ordering::Acquire) {
            if let Ok((n, peer)) = ntp_sock.recv_from(&mut req)
                && n == 48
            {
                let srv_ms = i64::try_from(
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_millis(),
                )
                .unwrap()
                    + shift_ms;
                let ts = encode_ntp_ts(srv_ms);
                let mut rep = [0u8; 48];
                rep[0] = 0x24;
                rep[1] = 2;
                rep[2] = 6;
                rep[3] = 0xEC;
                rep[24..32].copy_from_slice(&req[40..48]);
                rep[32..40].copy_from_slice(&ts);
                rep[40..48].copy_from_slice(&ts);
                let _ = ntp_sock.send_to(&rep, peer);
            }
        }
    });

    let reg_backend = WindowsRegistryProxyBackend::for_process_default();
    let baseline = reg_backend.read_state().unwrap();

    let pipe_name = format!("weneed-wsb-gap-a-{}", std::process::id());
    let pipe_device = format!(r"\\.\pipe\{pipe_name}");
    let cfg = format!(
        r#"{{
            "general": {{
                "schema": {{"major": 1, "minor": 0}},
                "trust": {{"store": "system"}},
                "ntp": {{
                    "enabled": true,
                    "server": "127.0.0.1",
                    "port": {ntp_port},
                    "intervalSecs": 3600,
                    "timeoutSecs": 2,
                    "writeToSystem": true
                }},
                "systemProxy": {{
                    "enabled": true,
                    "inbound": "http-in"
                }},
                "api": {{
                    "enabled": true,
                    "readOnly": false,
                    "protocols": ["weneedHttp"],
                    "listen": [{{"pipeName": "{pipe_name}", "readOnly": false}}]
                }}
            }},
            "dns": {{
                "resolvers": [{{"tag": "h", "type": "hosts", "settings": {{"entries": {{"host.test": "127.0.0.1"}}}}}}],
                "final": "h"
            }},
            "inbound": [{{
                "tag": "http-in",
                "protocol": "http",
                "listen": {{"address": "127.0.0.1", "port": {http_port}}}
            }}],
            "outbound": [{{"tag": "direct", "protocol": "direct"}}],
            "route": {{"final": "direct"}}
        }}"#
    );

    let plan = weneed_config_adapter::load_core_config_json_at(&cfg, &dir).unwrap();
    let sys_raw_certs = weneed_network_source::load_windows_system_root_certs()
        .unwrap()
        .len();
    assert!(sys_raw_certs > 0, "expected Windows Root store certificates");
    let built_roots = crate::live_reload::build_trust_root_store(plan.trust()).unwrap();
    assert!(
        !built_roots.roots.is_empty(),
        "expected non-empty trust root store"
    );

    let poll = Duration::from_millis(10);
    let hs = crate::SocksHandshakePolicy::new(Duration::from_secs(4), poll).unwrap();
    let ss = crate::SocksSessionPolicy::new(hs, Duration::from_secs(6), poll).unwrap();
    let lp = crate::SocksListenerPolicy::new(32, 32, poll, Duration::from_secs(6), ss).unwrap();
    let policy = crate::CoreHostPolicy::new(32, lp, poll, poll, Duration::from_secs(8)).unwrap();
    let platform = crate::PlatformNetwork::new(
        Arc::new(crate::AllowAllSocketPolicy),
        crate::PlatformNetworkCoverage::all(),
    );

    let clock_before_ms = now_unix_ms();
    let inst = crate::ConfiguredCoreInstanceBuilder::new(
        plan,
        weneed_routing_core::FirstAddress,
        platform,
        policy,
    )
    .prepare()
    .unwrap()
    .start()
    .unwrap();

    // 1. Assert WinINet systemProxy applied with default LAN bypass list.
    let active_wininet = reg_backend.read_state().unwrap();
    assert_eq!(active_wininet.proxy_enable, Some(1));
    assert_eq!(
        active_wininet.proxy_server.as_deref(),
        Some(format!("127.0.0.1:{http_port}").as_str())
    );
    assert_eq!(
        active_wininet.proxy_override.as_deref(),
        Some(DEFAULT_WINDOWS_SYSTEM_PROXY_BYPASS)
    );

    // 2. Assert passwordless writable Named Pipe DACL strictness + live HTTP API request.
    let pipe_file = {
        let mut opened = None;
        for _ in 0..40 {
            match std::fs::OpenOptions::new().read(true).write(true).open(&pipe_device) {
                Ok(f) => {
                    opened = Some(f);
                    break;
                }
                Err(_) => std::thread::sleep(Duration::from_millis(50)),
            }
        }
        opened.expect("open passwordless writable API named pipe")
    };
    weneed_network_source::verify_strict_pipe_dacl(pipe_file.as_handle()).unwrap();
    let dacl_report =
        weneed_network_source::inspect_pipe_dacl_allowed_sids(pipe_file.as_handle())
            .unwrap();
    assert!(
        dacl_report.dacl_present
            && dacl_report.non_null_dacl
            && dacl_report.all_sids_strictly_allowed
            && dacl_report.ace_count >= 1,
        "{dacl_report:?}"
    );
    let mut pipe_stream = pipe_file;
    pipe_stream
        .write_all(b"GET /api/v1/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    pipe_stream.flush().unwrap();
    let mut pipe_resp = String::new();
    pipe_stream.read_to_string(&mut pipe_resp).unwrap();
    assert!(pipe_resp.starts_with("HTTP/1.1 200 OK"), "{pipe_resp}");

    // 3. Wait for real `general.ntp` sync + OS clock write (`writeToSystem: true`).
    let ntp_clk = inst
        .control()
        .ntp_clock()
        .expect("expected enabled NtpClock");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !ntp_clk.snapshot().synced && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    let ntp_snap = ntp_clk.snapshot();
    assert!(ntp_snap.synced, "expected NTP sync: {ntp_snap:?}");
    let clock_after_sync_ms = now_unix_ms();
    let observed_shift_ms = clock_after_sync_ms - clock_before_ms;
    assert!(
        observed_shift_ms >= 1_500,
        "expected OS clock shifted forward by writeToSystem (~+2500ms), got {observed_shift_ms}ms"
    );
    // Restore Sandbox clock neatly.
    let _ = weneed_network_source::set_system_clock_unix_ms(
        clock_after_sync_ms - shift_ms,
    );

    // 4. Shutdown Core -> assert WinINet cleanly restored to baseline.
    drop(inst.shutdown());
    let restored_wininet = reg_backend.read_state().unwrap();
    assert_eq!(restored_wininet, baseline);

    ntp_stop.store(true, std::sync::atomic::Ordering::Release);
    let _ = ntp_srv.join();
    let _ = std::fs::remove_dir_all(&dir);

    if let Ok(out_path) = std::env::var("WENEED_WSB_OUT_JSON") {
        let receipt = format!(
            concat!(
                "{{\n",
                "  \"system_proxy_applied_and_restored\": true,\n",
                "  \"system_proxy_bypass_default_len\": {},\n",
                "  \"pipe_dacl_present\": {},\n",
                "  \"pipe_dacl_protected\": {},\n",
                "  \"pipe_dacl_ace_count\": {},\n",
                "  \"pipe_dacl_strict_sids_only\": {},\n",
                "  \"pipe_api_http_200\": true,\n",
                "  \"windows_system_root_certs\": {},\n",
                "  \"ntp_write_to_system_observed_shift_ms\": {}\n",
                "}}\n"
            ),
            DEFAULT_WINDOWS_SYSTEM_PROXY_BYPASS.len(),
            dacl_report.dacl_present,
            dacl_report.dacl_protected,
            dacl_report.ace_count,
            dacl_report.all_sids_strictly_allowed,
            sys_raw_certs,
            observed_shift_ms,
        );
        std::fs::write(out_path, receipt).unwrap();
    }
}
