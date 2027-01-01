// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Local host activation, reload and retirement with isolated synthetic authorities.

#[path = "replacement_handoff_tests.rs"]
mod replacement_handoff;
use super::{
    AllowAllSocketPolicy, CoreReloadHost, CoreReloadOptions, FirstAddress, NoDns, PlatformNetwork,
    PlatformNetworkCoverage, load_core_config_json_at, temp_dir, test_policy,
};
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn authority() -> TcpListener {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("synthetic directory");
    listener.set_nonblocking(true).expect("observable listener");
    listener
}

fn observe_activation(ca: &TcpListener) {
    let deadline = Instant::now() + Duration::from_secs(30);
    let stream = loop {
        match ca.accept() {
            Ok((stream, peer)) => {
                assert!(peer.ip().is_loopback());
                break stream;
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock && Instant::now() < deadline => {
                std::thread::park_timeout(Duration::from_millis(10));
            }
            Err(error) => panic!("committed issuer did not reach its local CA: {error}"),
        }
    };
    serve_directory(stream, deadline);
}

fn serve_directory(mut stream: std::net::TcpStream, deadline: Instant) {
    stream
        .set_nonblocking(false)
        .expect("blocking fixture read");
    stream
        .set_write_timeout(Some(Duration::from_secs(15)))
        .expect("response deadline");
    let mut request = Vec::new();
    let mut bytes = [0; 512];
    while !request.windows(4).any(|v| v == b"\r\n\r\n") {
        stream
            .set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))
            .expect("remaining request budget");
        let count = stream.read(&mut bytes).expect("read directory request");
        assert_ne!(count, 0, "incomplete directory request");
        request.extend_from_slice(&bytes[..count]);
        assert!(request.len() <= 16384);
    }
    assert!(request.starts_with(b"GET /directory HTTP/1.1\r\n"));
    stream
        .write_all(
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .expect("close a controlled first order without issuing credentials");
}

fn local_plan(
    ca: &TcpListener,
    directory: &std::path::Path,
    inbound: &serde_json::Value,
) -> serde_json::Value {
    let key = rcgen::KeyPair::generate().expect("synthetic anchor");
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("test CA");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let root = params.self_signed(&key).expect("test root");
    let pem = weneed_tls_certs::cert_crypto::pem_encode("CERTIFICATE", root.der());
    let challenge = crate::test_ports::reserve_v4_tcp().expect("challenge reservation");
    serde_json::json!({
        "general":{"schema":{"major":1,"minor":0},
            "trust":{"store":"none","caCerts":[pem]},
            "lifecycle":{"startupTimeoutSecs":30,"shutdownDrainSecs":1,"reloadDrainSecs":0}},
        "certificates":[{"tag":"auto","type":"acme","settings":{
            "domains":["synthetic.example.test"],
            "ca":format!("http://{}/directory",ca.local_addr().expect("local directory")),
            "dataDir":directory,
            "challenge":{"type":"http01","settings":{"listen":{
                "address":"127.0.0.1","port":challenge.local_addr().expect("challenge").port()
            }}}
        }}],
        "inbound":[inbound],
        "outbound":[{"tag":"direct","protocol":"direct"}],"route":{"final":"direct"}
    })
}

#[test]
fn only_a_committed_host_may_start_its_automatic_issuer() {
    let dir = temp_dir("issued-publication-owner");
    let prepare = |ca: &TcpListener, folder: &str| {
        let port = crate::test_ports::reserve_v4_tcp().expect("inbound reservation");
        let input = local_plan(
            ca,
            &dir.join(folder),
            &serde_json::json!({"tag":"local","protocol":"socks",
                "listen":{"address":"127.0.0.1","port":port.local_addr().expect("inbound").port()},
                "settings":{"versions":["5"],"udpRelay":false},
                "security":{"type":"tls","settings":{"certificates":[{"provider":"auto"}]}}}),
        );
        let plan = load_core_config_json_at(&input.to_string(), &dir)
            .expect("prepare local-only configuration");
        let lifecycle = plan.lifecycle();
        let platform = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::all(),
        );
        crate::CoreInstanceBuilder::new(plan, NoDns, FirstAddress, platform, test_policy())
            .prepare()
            .map(|prepared| (prepared, lifecycle))
    };
    let inactive = authority();
    let (prepared, _) = prepare(&inactive, "discarded").expect("candidate");
    let staged = prepared.start_for_reload().expect("bind candidate");
    let stopped = staged
        .instance
        .shutdown()
        .expect("discard before promotion");
    assert!(stopped.is_clean());
    assert!(matches!(inactive.accept(),Err(error) if error.kind()==ErrorKind::WouldBlock));
    let state = weneed_config_adapter::ISSUED_CERTIFICATE_DIRECTORY;
    assert!(
        !dir.join("discarded")
            .join(state)
            .try_exists()
            .expect("no staged writes")
    );

    let first = authority();
    let (prepared, lifecycle) = prepare(&first, "first").expect("initial host");
    let mut host = CoreReloadHost::new(prepared.start().expect("start host"), lifecycle);
    observe_activation(&first);
    let next = authority();
    host.reload_with(CoreReloadOptions::default(), || prepare(&next, "second"))
        .expect("promote next host");
    observe_activation(&next);
    let (_, result) = host.shutdown_and_take_control();
    let report = result.expect("host shutdown").expect("active host");
    assert!(report.is_clean(), "{:?}", report.cleanup_failures());
    for name in ["first", "second"] {
        let lock = dir.join(name).join(state).join("issuance.lock");
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(lock)
            .expect("activated issuer");
        file.try_lock().expect("shutdown released issuance");
    }
    fs::remove_dir_all(dir).expect("retire local fixture");
}

#[cfg(all(feature = "tun-tcp", any(windows, unix)))]
mod packet {
    use super::{
        AllowAllSocketPolicy, FirstAddress, NoDns, PlatformNetwork, PlatformNetworkCoverage,
        authority, load_core_config_json_at, local_plan, serve_directory, temp_dir, test_policy,
    };
    use crate::tun_core::{
        PreparedTunCore, TunDeviceRuntimeOverrides, TunDeviceRuntimeSpec, TunDnsConfig,
        TunUdpConfig,
    };
    use std::fs;
    use std::io::ErrorKind;
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use tokio::time::timeout;
    use weneed_tun_platform::tun_hooks::{PreparedSystemTunCore, StartedSystemTunCore};
    use weneed_tun_tcp::{MemoryPacketIo, TunTcpConfig};

    #[derive(Clone, Copy, Debug)]
    enum Launch {
        Standalone,
        StandaloneDevices,
        Staged,
        Promoted,
        StagedOverrides,
        PromotedOverrides,
    }

    async fn receive_activation(ca: &std::net::TcpListener) -> Result<(), &'static str> {
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut tick = tokio::time::interval(Duration::from_millis(20));
        let stream = loop {
            tick.tick().await;
            match ca.accept() {
                Ok((client, peer)) => {
                    assert!(peer.ip().is_loopback());
                    break client;
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return Err("no directory request from the running owner");
                    }
                }
                Err(error) => panic!("local directory accept: {error}"),
            }
        };
        tokio::task::spawn_blocking(move || serve_directory(stream, deadline))
            .await
            .expect("answer local directory");
        Ok(())
    }

    fn prepare_owner(
        ca: &std::net::TcpListener,
        dir: &std::path::Path,
    ) -> (weneed_config_adapter::CoreConfigPlan, PreparedTunCore) {
        let inbound = serde_json::json!({
            "tag": "memory", "protocol": "tun",
            "settings": {
                "address": ["198.18.0.1/16"], "mtu": 1500, "stack": "weneed", "udpEnabled": false,
                "route": {"autoRoute": false}, "dns": {"mode": "disabled"}, "icmp": {"forwarding": false}
            }
        });
        let folder = dir.join("packet");
        let input = local_plan(ca, &folder, &inbound);
        let plan =
            load_core_config_json_at(&input.to_string(), dir).expect("local packet configuration");
        let platform = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::all(),
        );
        let prepared =
            PreparedTunCore::prepare(&plan, NoDns, FirstAddress, platform, test_policy(), None)
                .expect("local packet plan");
        (plan, prepared)
    }

    #[tokio::test]
    async fn failed_or_unpolled_start_never_activates_the_independent_issuer() {
        for poll in [false, true] {
            let dir = temp_dir("rollback-issuer");
            let ca = authority();
            let (_, mut prepared) = prepare_owner(&ca, &dir);
            let authority = prepared.network_authority();
            prepared.fail_before_tun_stacks_for_test();
            let (backend, peer) = MemoryPacketIo::pair(1500, 8).expect("memory link");
            let start = prepared.start(backend, TunTcpConfig::default());
            if poll {
                let failure = timeout(Duration::from_secs(45), start)
                    .await
                    .expect("bounded startup rollback")
                    .err()
                    .expect("injected startup failure");
                assert_eq!(
                    failure.to_string(),
                    "injected failure before TUN stack start"
                );
            } else {
                drop(start);
            }
            drop(peer);
            assert!(authority.snapshot().stopped, "packet owner remained active");
            assert!(matches!(ca.accept(),Err(error) if error.kind()==ErrorKind::WouldBlock));
            assert!(
                !dir.join("packet")
                    .join(weneed_config_adapter::ISSUED_CERTIFICATE_DIRECTORY)
                    .try_exists()
                    .expect("no issuer storage after failed startup")
            );
            fs::remove_dir_all(dir).expect("retire rollback fixture");
        }
    }

    async fn check_publication(mode: Launch) {
        const OVERRIDE_MTU: u16 = 1400;
        let dir = temp_dir("standalone-issuer");
        let ca = authority();
        let (plan, prepared) = prepare_owner(&ca, &dir);
        let folder = dir.join("packet");
        let geometry = match mode {
            Launch::StagedOverrides | Launch::PromotedOverrides => usize::from(OVERRIDE_MTU),
            _ => 1500,
        };
        let (backend, peer) = MemoryPacketIo::pair(geometry, 8).expect("memory link");

        let registry = prepared.live_reload_arc();
        let devices = |io| {
            vec![TunDeviceRuntimeSpec {
                io: Box::new(io),
                tun: plan.tuns()[0].clone(),
                tcp_config: TunTcpConfig::default(),
                udp_config: TunUdpConfig::default(),
                dns_config: TunDnsConfig::default(),
            }]
        };
        let owner: Box<dyn StartedSystemTunCore> = match mode {
            Launch::Standalone => Box::new(
                prepared
                    .start(backend, TunTcpConfig::default())
                    .await
                    .expect("independent packet owner"),
            ),
            Launch::StandaloneDevices => Box::new(
                prepared
                    .start_multi_tun(devices(backend))
                    .await
                    .expect("independent device batch"),
            ),
            Launch::Staged | Launch::Promoted => {
                PreparedSystemTunCore::start_multi_tun(Box::new(prepared), devices(backend))
                    .await
                    .expect("uncommitted system owner")
            }
            Launch::StagedOverrides | Launch::PromotedOverrides => {
                let configured = devices(backend)
                    .into_iter()
                    .map(|device| {
                        let overrides = TunDeviceRuntimeOverrides {
                            runtime_mtu: Some(OVERRIDE_MTU),
                            ..TunDeviceRuntimeOverrides::default()
                        };
                        (device, overrides)
                    })
                    .collect();
                PreparedSystemTunCore::start_multi_tun_with_overrides(
                    Box::new(prepared),
                    configured,
                )
                .await
                .expect("system owner with runtime overrides")
            }
        };
        let state = folder.join(weneed_config_adapter::ISSUED_CERTIFICATE_DIRECTORY);
        let standalone = matches!(mode, Launch::Standalone | Launch::StandaloneDevices);
        let promote = matches!(mode, Launch::Promoted | Launch::PromotedOverrides);
        let host = if standalone {
            None
        } else {
            assert!(!state.try_exists().expect("storage before promotion"));
            let candidate = crate::PreparedCorePlan::stage_packet_issuer(Arc::clone(&registry));
            assert!(!state.try_exists().expect("staged certificate store"));
            Some(if promote {
                candidate.commit_generation()
            } else {
                candidate.instance
            })
        };
        let observed = if !standalone && !promote {
            None
        } else {
            Some(receive_activation(&ca).await)
        };
        let report = timeout(Duration::from_secs(45), owner.stop())
            .await
            .expect("bounded packet owner shutdown")
            .expect("packet owner shutdown");
        drop(peer);
        if let Some(instance) = host {
            let joined = instance.shutdown().expect("join synthetic host");
            assert!(joined.is_clean(), "unclean host for {mode:?}");
        }
        assert!(report.cleanup_clean, "unclean shutdown for {mode:?}");
        if let Some(result) = observed {
            result.unwrap_or_else(|reason| panic!("{mode:?}: {reason}"));
            assert!(
                state.join("storage.lock").is_file(),
                "missing store for {mode:?}"
            );
        } else {
            assert!(matches!(ca.accept(), Err(error) if error.kind() == ErrorKind::WouldBlock));
            assert!(!state.try_exists().expect("no storage while staged"));
        }
        println!(
            "packet_entry={mode:?} independent={standalone} promoted={promote} issuer={}",
            standalone || promote
        );
        fs::remove_dir_all(dir).expect("retire packet fixture");
    }

    #[tokio::test]
    async fn independent_packet_owner_activates_after_successful_startup() {
        check_publication(Launch::Standalone).await;
    }

    #[tokio::test]
    async fn independent_device_batch_activates_after_successful_startup() {
        check_publication(Launch::StandaloneDevices).await;
    }

    #[tokio::test]
    async fn system_packet_owner_waits_for_host_commit() {
        check_publication(Launch::Staged).await;
        check_publication(Launch::Promoted).await;
    }

    #[tokio::test]
    async fn system_packet_overrides_wait_for_host_commit() {
        check_publication(Launch::StagedOverrides).await;
        check_publication(Launch::PromotedOverrides).await;
    }
}
