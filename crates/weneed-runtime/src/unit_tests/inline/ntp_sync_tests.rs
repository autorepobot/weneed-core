// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use super::*;

fn encode_ntp_ts(unix_ms: i64) -> [u8; 8] {
    let secs = unix_ms.div_euclid(1000);
    let rem_ms = unix_ms.rem_euclid(1000);
    let ntp_secs = u32::try_from(
        (secs + i64::try_from(NTP_UNIX_OFFSET_SECS).unwrap())
            .rem_euclid(1_i64 << 32),
    )
    .unwrap();
    let frac = u32::try_from((u64::try_from(rem_ms).unwrap() << 32) / 1000).unwrap();
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&ntp_secs.to_be_bytes());
    out[4..8].copy_from_slice(&frac.to_be_bytes());
    out
}

#[test]
fn sntp_codec_offset_kod_and_cookie_validation() {
    let (req, cookie) = build_sntp_request();
    assert_eq!(req[0], 0x23);

    let t1_ms = 1_760_000_000_000_i64;
    let t4_ms = t1_ms + 20;
    let shift_ms = 7_200_000_i64; // +2 hours
    let server_ts = encode_ntp_ts(t1_ms + 10 + shift_ms);

    let mut reply = [0u8; 48];
    reply[0] = 0x24; // LI=0, VN=4, Mode=4 (Server)
    reply[1] = 2; // Stratum 2
    reply[24..32].copy_from_slice(&cookie);
    reply[32..40].copy_from_slice(&server_ts);
    reply[40..48].copy_from_slice(&server_ts);

    let (offset_ms, rtt_ms) = parse_sntp_reply(&reply, &cookie, t1_ms, t4_ms).unwrap();
    assert!((offset_ms - shift_ms).abs() <= 2, "offset={offset_ms}");
    assert_eq!(rtt_ms, 20);

    // RFC 4330 Stratum 0 KoD must reject (caller fails open).
    let mut kod = reply;
    kod[1] = 0;
    assert!(parse_sntp_reply(&kod, &cookie, t1_ms, t4_ms).is_err());

    // Mismatched originate cookie must reject.
    let bad_cookie = [0xffu8; 8];
    assert!(parse_sntp_reply(&reply, &bad_cookie, t1_ms, t4_ms).is_err());
}

#[test]
fn sntp_codec_handles_era_rollover() {
    const ERA_MS: i64 = (1_i64 << 32) * 1000;
    const ROLLOVER_MS: i64 = 2_085_978_496_000;
    let cookie = [0x42; 8];

    for rollover in [ROLLOVER_MS, ROLLOVER_MS + ERA_MS] {
        for (receive, transmit) in [
            (-2000, -1000),
            (-1000, 1000),
            (1000, 2000),
        ] {
            let t2 = rollover + receive;
            let t3 = rollover + transmit;
            let t1 = t2 - 3000;
            let t4 = t3 - 1000;

            let mut reply = [0u8; 48];
            reply[0] = 0x24;
            reply[1] = 2;
            reply[24..32].copy_from_slice(&cookie);
            reply[32..40].copy_from_slice(&encode_ntp_ts(t2));
            reply[40..48].copy_from_slice(&encode_ntp_ts(t3));

            let (offset, rtt) =
                parse_sntp_reply(&reply, &cookie, t1, t4).unwrap();
            assert_eq!(offset, 2000);
            assert_eq!(rtt, u64::try_from(t4 - t1).unwrap());
        }
    }
}

#[test]
fn sntp_codec_handles_1970_cold_boot_across_2036_and_2038() {
    let cookie = [0x5a; 8];
    // 2036-02-07T06:28:17Z (Era 1 start + 1s), 2038-01-20T00:00:00Z, 2050-01-01T00:00:00Z
    for server_ms in [
        2_085_978_497_000_i64,
        2_147_558_400_000_i64,
        2_524_608_000_000_i64,
    ] {
        let t1_ms = 0_i64; // Cold-boot device with reset 1970 RTC
        let t4_ms = 20_i64;
        let mut reply = [0u8; 48];
        reply[0] = 0x24;
        reply[1] = 2;
        reply[24..32].copy_from_slice(&cookie);
        reply[32..40].copy_from_slice(&encode_ntp_ts(server_ms));
        reply[40..48].copy_from_slice(&encode_ntp_ts(server_ms + 10));
        let (offset, rtt) = parse_sntp_reply(&reply, &cookie, t1_ms, t4_ms).unwrap();
        let expected_offset = server_ms - 5;
        assert!(
            (offset - expected_offset).abs() <= 2,
            "server_ms={server_ms} offset={offset} expected={expected_offset}"
        );
        assert_eq!(rtt, 20);
    }
}

#[test]
fn ntp_live_udp_loop_fail_open() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap();
    rt.block_on(async {
        let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = srv.local_addr().unwrap();
        let srv_task = tokio::spawn(async move {
            let mut buf = [0u8; 48];
            let (n, peer) = srv.recv_from(&mut buf).await.unwrap();
            assert_eq!(n, 48);
            let shifted = encode_ntp_ts(system_now_unix_ms() + 7_200_000);
            let mut rep = [0u8; 48];
            rep[0] = 0x24;
            rep[1] = 2;
            rep[24..32].copy_from_slice(&buf[40..48]);
            rep[32..40].copy_from_slice(&shifted);
            rep[40..48].copy_from_slice(&shifted);
            srv.send_to(&rep, peer).await.unwrap();

            // Second request returns KoD -> clock must keep +7200s sample cleanly!
            let (n2, peer2) = srv.recv_from(&mut buf).await.unwrap();
            assert_eq!(n2, 48);
            let mut kod = [0u8; 48];
            kod[0] = 0x24;
            kod[1] = 0;
            kod[24..32].copy_from_slice(&buf[40..48]);
            srv.send_to(&kod, peer2).await.unwrap();
        });

        let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        client.set_nonblocking(true).unwrap();
        let client = UdpSocket::from_std(client).unwrap();

        let clock = Arc::new(NtpClock::new(true));
        let (req, cookie) = build_sntp_request();
        let t1 = system_now_unix_ms();
        client.send_to(&req, addr).await.unwrap();
        let mut rep = [0u8; 48];
        let n = client.recv(&mut rep).await.unwrap();
        let t4 = system_now_unix_ms();
        let (off, rtt) = parse_sntp_reply(&rep[..n], &cookie, t1, t4).unwrap();
        clock.apply_sample(off, t4, rtt);
        assert!(clock.offset_ms() > 7_190_000);

        let (req2, cookie2) = build_sntp_request();
        client.send_to(&req2, addr).await.unwrap();
        let n2 = client.recv(&mut rep).await.unwrap();
        assert!(parse_sntp_reply(&rep[..n2], &cookie2, t1, t4).is_err());
        clock.record_failure();
        // Retained prior valid offset!
        assert!(clock.offset_ms() > 7_190_000);
        assert_eq!(clock.snapshot().failure_count, 1);

        srv_task.await.unwrap();
    });
}

pub(super) fn build_ntp_reply(req: &[u8], server_unix_ms: i64) -> [u8; 48] {
    let ts = encode_ntp_ts(server_unix_ms);
    let mut rep = [0u8; 48];
    rep[0] = 0x24;
    rep[1] = 2;
    rep[24..32].copy_from_slice(&req[40..48]);
    rep[32..40].copy_from_slice(&ts);
    rep[40..48].copy_from_slice(&ts);
    rep
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end NTP writeToSystem success and permission-denied fallback test"
)]
fn write_to_system_residual_offset_and_permission_denied_log() {
    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let temp_root = std::env::temp_dir().join(format!("weneed-ntp-writetosys-{uniq}"));
    let cfg = serde_json::json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "log": {
                "runtime": {
                    "level": "info",
                    "outputs": [{"type": "file", "path": "ntp-warn.log", "format": "json"}]
                }
            }
        },
        "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 10921}, "settings": {"versions": ["5"], "udpRelay": false}}],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    let config_plan = weneed_config_adapter::load_core_config_json_at(&cfg.to_string(), &temp_root).unwrap();
    let log_rt = LogRuntime::new_prepared(config_plan.log());
    log_rt.activate().unwrap();

    // Case A: successful writeToSystem recomputes residual offset cleanly without double-offset.
    let srv_a = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr_a = srv_a.local_addr().unwrap();
    let base_host_ms = 1_760_000_000_000_i64;
    let shift_ms = 7_200_000_i64;
    let srv_a_thread = thread::spawn(move || {
        let mut buf = [0u8; 48];
        let (n, peer) = srv_a.recv_from(&mut buf).unwrap();
        assert_eq!(n, 48);
        let rep = build_ntp_reply(&buf, base_host_ms + shift_ms);
        srv_a.send_to(&rep, peer).unwrap();
    });

    let fake_os_clock_ms = Arc::new(AtomicI64::new(base_host_ms));
    let written_ms = Arc::new(AtomicI64::new(0));
    let fake_os_for_read = Arc::clone(&fake_os_clock_ms);
    let fake_os_for_write = Arc::clone(&fake_os_clock_ms);
    let written_for_hook = Arc::clone(&written_ms);

    let clock_a = Arc::new(NtpClock::new(true));
    let plan_a = NativeNtpPlan {
        enabled: true,
        server: addr_a.ip().to_string().into(),
        port: addr_a.port(),
        timeout_secs: 2,
        interval_secs: 60,
        write_to_system: true,
        detour: None,
        detour_index: None,
        domain_resolver: None,
    };
    let prepared_a = PreparedNtpSync {
        plan: plan_a,
        clock: Arc::clone(&clock_a),
        groups: None,
        leaves: Box::new([]),
        platform: PlatformNetwork::default(),
        fallback_resolver: None,
        dns_slot: None,
        log_runtime: Some(Arc::clone(&log_rt)),
        os_clock_writer: None,
        host_now_ms_fn: None,
    }
    .with_test_clock_hooks(
        Arc::new(move |unix_ms| {
            written_for_hook.store(unix_ms, Ordering::Release);
            fake_os_for_write.store(unix_ms, Ordering::Release);
            Ok(())
        }),
        Arc::new(move || fake_os_for_read.load(Ordering::Acquire)),
    );
    prepared_a.clock.set_enabled(true);

    let cancel_a = CancellationToken::new();
    let mgr_a = NtpSyncManager::start(prepared_a, cancel_a.clone()).unwrap();
    srv_a_thread.join().unwrap();
    let deadline_wait = Instant::now() + Duration::from_secs(2);
    while !clock_a.snapshot().synced && Instant::now() < deadline_wait {
        thread::sleep(Duration::from_millis(10));
    }
    mgr_a.finish().expect("join NTP worker");
    assert!(clock_a.snapshot().synced);
    let written_val = written_ms.load(Ordering::Acquire);
    assert!(
        (written_val - (base_host_ms + shift_ms)).abs() < 1000,
        "unexpected written system time: {written_val}"
    );
    assert!(
        clock_a.offset_ms().abs() < 100,
        "residual offset should be near zero after OS clock write, got {}",
        clock_a.offset_ms()
    );

    // Case B: PermissionDenied falls back to in-memory offset + LogRuntime module="ntp" warn.
    let srv_b = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr_b = srv_b.local_addr().unwrap();
    let denied_server_thread = thread::spawn(move || {
        let mut buf = [0u8; 48];
        let (n, peer) = srv_b.recv_from(&mut buf).unwrap();
        assert_eq!(n, 48);
        let rep = build_ntp_reply(&buf, base_host_ms + shift_ms);
        srv_b.send_to(&rep, peer).unwrap();
    });

    let clock_b = Arc::new(NtpClock::new(true));
    let plan_b = NativeNtpPlan {
        enabled: true,
        server: addr_b.ip().to_string().into(),
        port: addr_b.port(),
        timeout_secs: 2,
        interval_secs: 60,
        write_to_system: true,
        detour: None,
        detour_index: None,
        domain_resolver: None,
    };
    let prepared_b = PreparedNtpSync {
        plan: plan_b,
        clock: Arc::clone(&clock_b),
        groups: None,
        leaves: Box::new([]),
        platform: PlatformNetwork::default(),
        fallback_resolver: None,
        dns_slot: None,
        log_runtime: Some(Arc::clone(&log_rt)),
        os_clock_writer: None,
        host_now_ms_fn: None,
    }
    .with_test_clock_hooks(
        Arc::new(|_| Err(io::Error::from(io::ErrorKind::PermissionDenied))),
        Arc::new(move || base_host_ms),
    );
    let cancel_b = CancellationToken::new();
    let mgr_b = NtpSyncManager::start(prepared_b, cancel_b.clone()).unwrap();
    denied_server_thread.join().unwrap();
    let deadline_wait = Instant::now() + Duration::from_secs(2);
    while !clock_b.snapshot().synced && Instant::now() < deadline_wait {
        thread::sleep(Duration::from_millis(10));
    }
    mgr_b.finish().expect("join NTP worker");
    drop(log_rt);

    assert!(clock_b.snapshot().synced);
    assert!(
        clock_b.offset_ms() > 7_190_000,
        "expected retained in-memory offset, got {}",
        clock_b.offset_ms()
    );
    let log_body = std::fs::read_to_string(temp_root.join("ntp-warn.log")).unwrap();
    assert!(log_body.contains("\"module\":\"ntp\""), "log={log_body}");
    assert!(log_body.contains("\"level\":\"warn\""), "log={log_body}");
    assert!(log_body.contains("writeToSystem failed"), "log={log_body}");
    let _ = std::fs::remove_dir_all(&temp_root);
}

#[test]
fn time_provider_and_reality_time_source_track_ntp_clock() {
    use rustls::time_provider::TimeProvider as _;
    use weneed_reality_wire::UnixTimeSource as _;

    let clock = Arc::new(NtpClock::new(true));
    let host_now = system_now_unix_ms();
    clock.apply_sample(7_200_000, host_now, 5);

    let tls_time = NtpTimeProvider(Arc::clone(&clock));
    let reality_time = NtpRealityTimeSource(Arc::clone(&clock));
    let tls_secs = tls_time.current_time().unwrap().as_secs();
    let reality_secs = reality_time.unix_seconds().unwrap();
    let host_secs = u64::try_from(host_now.div_euclid(1000)).unwrap();
    assert!(
        tls_secs >= host_secs + 7190 && tls_secs <= host_secs + 7210,
        "tls_secs={tls_secs} host_secs={host_secs}"
    );
    assert!(
        reality_secs >= host_secs + 7190 && reality_secs <= host_secs + 7210,
        "reality_secs={reality_secs} host_secs={host_secs}"
    );

    clock.set_enabled(false);
    let disabled_tls_secs = tls_time.current_time().unwrap().as_secs();
    let disabled_reality_secs = reality_time.unix_seconds().unwrap();
    assert!((i128::from(disabled_tls_secs) - i128::from(host_secs)).abs() <= 5);
    assert!((i128::from(disabled_reality_secs) - i128::from(host_secs)).abs() <= 5);
}

#[cfg(feature = "udp-relay")]
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end NTP proxy UDP detour domain preservation test"
)]
fn proxy_udp_detour_domain_skips_local_dns() {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;

    struct PanicFreeCountingResolver {
        calls: AtomicUsize,
    }

    impl Resolver for PanicFreeCountingResolver {
        fn lookup(
            &self,
            _domain: &DomainName,
            _query: ResolveQuery,
        ) -> Result<Vec<IpAddr>, weneed_routing_core::ResolveError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Err(weneed_routing_core::ResolveError::failed(
                "local DNS must not be called for proxy detour without domainResolver",
            ))
        }

        fn lookup_named(
            &self,
            _: DnsResolverId,
            _: &DomainName,
            _: ResolveQuery,
        ) -> Result<Vec<IpAddr>, weneed_routing_core::ResolveError> {
            Ok(vec![Ipv6Addr::LOCALHOST.into(), Ipv4Addr::LOCALHOST.into()])
        }
    }

    struct MockNtpDetourBackend {
        platform: PlatformNetwork,
        server_addr: SocketAddr,
        stalled: Mutex<Vec<(Instant, CancellationToken)>>,
        fallback: Mutex<Option<weneed_protocols::udp_hooks::UdpConnection>>,
        seen: Mutex<Vec<(usize, weneed_routing_core::Destination)>>,
    }

    impl crate::dial_detour::DetourBackend for MockNtpDetourBackend {
        fn connect_tcp<'a>(
            &'a self,
            _outbound_index: usize,
            _target: SocketAddr,
            _deadline: Instant,
            _cancel: CancellationToken,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<tokio::net::TcpStream, crate::PlatformNetworkError>>
                    + Send
                    + 'a,
            >,
        > {
            Box::pin(async { Err(crate::PlatformNetworkError::Cancelled) })
        }

        fn open_udp<'a>(
            &'a self,
            outbound_index: usize,
            target: weneed_routing_core::Destination,
            deadline: Instant,
            cancel: CancellationToken,
        ) -> Pin<
            Box<
                dyn Future<
                        Output = Result<
                            weneed_protocols::udp_hooks::UdpOpen,
                            crate::PlatformNetworkError,
                        >,
                    > + Send
                    + 'a,
            >,
        > {
            Box::pin(async move {
                if let Host::Ip(ip) = target.host() {
                    assert!(!cancel.is_cancelled());
                    self.stalled
                        .lock()
                        .expect("detour attempts")
                        .push((deadline, cancel));
                    if ip.is_ipv4()
                        && let Some(connection) = self.fallback.lock().expect("second candidate").take()
                    {
                        return Ok(weneed_protocols::udp_hooks::UdpOpen {
                            outbound_index,
                            connection: Some(connection),
                            stream: None,
                            udp_timeout_secs_override: None,
                        });
                    }
                    return std::future::pending().await;
                }
                self.seen
                    .lock()
                    .unwrap()
                    .push((outbound_index, target));
                let leased = self.platform.connect_udp_with_lease(
                    PlatformNetworkPurpose::FreedomUdp,
                    self.server_addr,
                    None,
                    deadline,
                    &cancel,
                    None,
                )?;
                Ok(weneed_protocols::udp_hooks::UdpOpen {
                    outbound_index,
                    connection: Some(crate::udp_outbound::RuntimeUdpConnection::Direct(
                        Arc::new(leased),
                    ).into()),
                    stream: None,
                    udp_timeout_secs_override: None,
                })
            })
        }
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap();
    rt.block_on(async {
        let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv.local_addr().unwrap();
        let shift_ms = 3_600_000_i64;
        let srv_task = tokio::spawn(async move {
            let mut buf = [0u8; 48];
            let (n, peer) = srv.recv_from(&mut buf).await.unwrap();
            assert_eq!(n, 48);
            let rep = build_ntp_reply(&buf, system_now_unix_ms() + shift_ms);
            srv.send_to(&rep, peer).await.unwrap();
        });

        let hub = crate::dial_detour::DetourHub::new();
        let backend = Arc::new(MockNtpDetourBackend {
            platform: PlatformNetwork::default(),
            server_addr: srv_addr,
            stalled: Mutex::new(Vec::new()),
            fallback: Mutex::new(None),
            seen: Mutex::new(Vec::new()),
        });
        let backend_trait: Arc<dyn crate::dial_detour::DetourBackend> = backend.clone();
        hub.install(&backend_trait);

        let resolver = Arc::new(PanicFreeCountingResolver {
            calls: AtomicUsize::new(0),
        });
        let platform = PlatformNetwork::default().with_detour_hub(Some(hub));
        let clock = Arc::new(NtpClock::new(true));
        let mut prepared = PreparedNtpSync {
            plan: NativeNtpPlan {
                enabled: true,
                server: "ntp.example.test".into(),
                port: 123,
                timeout_secs: 2,
                interval_secs: 60,
                write_to_system: false,
                detour: Some("proxy-out".into()),
                detour_index: Some(0),
                domain_resolver: None,
            },
            clock,
            groups: None,
            leaves: Box::new([NtpDetourLeaf::Proxy { outbound_index: 0 }]),
            platform,
            fallback_resolver: Some(resolver.clone()),
            dns_slot: None,
            log_runtime: None,
            os_clock_writer: None,
            host_now_ms_fn: None,
        };

        let cancel = CancellationToken::new();
        let (offset_ms, _rtt_ms) = sync_once(&prepared, &cancel).await.unwrap();
        assert!((offset_ms - shift_ms).abs() < 2_000, "offset={offset_ms}");
        assert_eq!(resolver.calls.load(Ordering::Relaxed), 0);
        {
            let seen = backend.seen.lock().unwrap();
            assert_eq!(seen.len(), 1);
            assert_eq!(seen[0].0, 0);
            assert_eq!(seen[0].1.port(), 123);
            let Host::Domain(domain) = seen[0].1.host() else {
                panic!("unexpected detour host: {:?}", seen[0].1.host());
            };
            assert_eq!(
                domain.as_str(),
                "ntp.example.test",
                "detour destination must preserve un-resolved domain host"
            );
        }
        srv_task.await.unwrap();

        tokio::time::pause();
        prepared.plan.domain_resolver = Some(DnsResolverId::from_index(0));
        let start = tokio::time::Instant::now().into_std();
        let err = tokio::time::timeout(Duration::from_secs(8), sync_once(&prepared, &cancel))
            .await
            .expect("silent detours must honor the round deadline")
            .expect_err("neither candidate answered");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        {
            let mut stalled = backend.stalled.lock().expect("attempts");
            assert_eq!(stalled.len(), 2);
            assert!(!stalled[0].1.same_authority(&stalled[1].1));
            assert_eq!(stalled[0].0, start + Duration::from_secs(1));
            assert_eq!(stalled[1].0, start + Duration::from_secs(2));
            assert!(stalled.iter().all(|(_, token)| token.is_cancelled()));
            stalled.clear();
        }
        assert!(!cancel.is_cancelled());

        // A silent first address must not prevent an actual second exchange.
        let (request_tx, mut requests) = tokio::sync::mpsc::channel(1);
        let (replies, response_rx) = tokio::sync::mpsc::channel(1);
        *backend.fallback.lock().expect("install second candidate") =
            Some(weneed_protocols::udp_hooks::UdpConnection::from_channel(response_rx, request_tx));
        let serve = async {
            let request = requests.recv().await.expect("fallback request");
            assert_eq!(request.len(), NTP_PACKET_BYTES);
            let answer = build_ntp_reply(&request, system_now_unix_ms());
            replies.send(answer.to_vec()).await.expect("fallback response");
            assert_eq!(requests.recv().await, None, "the attempt must close its writer");
        };
        let begin = tokio::time::Instant::now().into_std();
        let (sample, ()) = tokio::time::timeout(Duration::from_secs(8), async {
            tokio::join!(sync_once(&prepared, &cancel), serve)
        })
        .await
        .expect("fallback dispatch and cleanup");
        sample.expect("the second candidate should succeed");
        let calls = backend.stalled.lock().expect("fallback calls");
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].0, begin + Duration::from_secs(1));
        assert_eq!(calls[1].0, begin + Duration::from_secs(2));
        assert!(calls.iter().all(|(_, token)| token.is_cancelled()));
        assert!(!cancel.is_cancelled());
    });
}
