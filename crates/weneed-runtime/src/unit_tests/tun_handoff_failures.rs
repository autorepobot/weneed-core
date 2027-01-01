// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Inject errors at the real handoff points. All network services are local,
//! the monitor is a fact source, and both packet devices live in memory.
use super::*;
use crate::tun_runtime_bridge::StartupFault;
use std::io::Write;

struct LocalRules(std::path::PathBuf);

impl LocalRules {
    fn create() -> Self {
        let root = std::env::temp_dir();
        for serial in 0..64 {
            let path = root.join(format!(
                "tun-owned-rules-{}-{serial}.txt",
                std::process::id()
            ));
            let mut file = match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("create rules fixture: {error}"),
            };
            let rules = Self(path);
            file.write_all(b"198.51.100.0/24\n").expect("test rule");
            file.sync_all().expect("finish writing before prepare");
            return rules;
        }
        panic!("no isolated local rule path available");
    }
}

impl Drop for LocalRules {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_file(&self.0) {
            eprintln!("test rule cleanup: {error}");
        }
    }
}

fn fixture(
    rules: &LocalRules,
    management: SocketAddr,
    socks: SocketAddr,
    dns: SocketAddr,
    clock: SocketAddr,
    target: SocketAddr,
) -> Value {
    let mut config = direct_config();
    let mut sibling = config["inbound"][0].clone();
    sibling["tag"] = json!("secondary");
    sibling["settings"]["address"] = json!(["198.19.0.1/16"]);
    sibling["settings"]["stack"] = json!("smoltcp");
    config["inbound"]
        .as_array_mut()
        .expect("inbound list")
        .extend([
            sibling,
            json!({"tag":"dns-local","protocol":"dns",
            "listen":{"address":"127.0.0.1","port":dns.port(),"networks":["udp"]}}),
            json!({"tag":"socks-local","protocol":"socks",
            "listen":{"address":"127.0.0.1","port":socks.port()},
            "settings":{"versions":["5"],"udpRelay":false}}),
        ]);
    config["general"]["api"] = json!({
        "enabled":true, "readOnly":true, "protocols":["weneedHttp"],
        "listen":{"address":"127.0.0.1","port":management.port()}
    });
    config["general"]["ntp"] = json!({"enabled":true,"server":"127.0.0.1","port":clock.port()});
    config["dns"] = json!({
        "ipStrategy":"ipv4Only", "resolvers":[{"tag":"local","type":"hosts",
            "settings":{"entries":{"owner.test":"127.0.0.1"}}}],"final":"local"
    });
    config["outbound"] = json!([
        {"tag":"direct","protocol":"direct"},{"tag":"alternate","protocol":"direct"},
        {"tag":"tested","group":"fallback","settings":{"members":["direct","alternate"],
            "healthCheck":{"url":format!("http://{target}/status"),"intervalSecs":60,
                "timeoutSecs":20,"maxFailedTimes":1,"expectedStatus":"204"}}}
    ]);
    config["ruleSets"] = json!([{"tag":"local","type":"local",
        "settings":{"path":rules.0,"format":"textIp","autoReload":true}}]);
    config["route"]["rules"] = json!([{
        "when":{"all":[{"ruleSet":["local"]},{"timeWindow":[{"start":"09:00","end":"10:00"}]}]},
        "action":{"type":"route","outbound":"tested"}
    }]);
    config
}

async fn exercise(fault: StartupFault, rules: &LocalRules) {
    let management = crate::test_ports::reserve_v4_tcp().expect("reserve management address");
    let socks = crate::test_ports::reserve_v4_tcp().expect("reserve co-hosted address");
    let dns = crate::test_ports::reserve_v4_udp();
    let clock = crate::test_ports::reserve_v4_udp();
    let target = crate::test_ports::reserve_v4_tcp().expect("local probe target");
    let api_addr = management.local_addr().expect("management address");
    let socks_addr = socks.local_addr().expect("SOCKS address");
    let dns_addr = dns.local_addr().expect("DNS address");
    let config = fixture(
        rules,
        api_addr,
        socks_addr,
        dns_addr,
        clock.local_addr().expect("clock address"),
        target.local_addr().expect("probe address"),
    );
    let plan = Arc::new(parse_native_config_json(&config.to_string()).expect("mixed host plan"));
    let source = Facts::new();
    let mut prepared = PreparedTunCore::prepare_shared_observed(
        &plan,
        NoDns,
        FirstAddress,
        PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::all(),
        ),
        crate::loopback::core_policy().with_config_limits(&plan),
        None,
        source.clone(),
    )
    .expect("prepare owned host");
    let authority = prepared.network_authority();
    prepared.fail_at_for_test(fault);
    let probes = [
        Arc::new(PacketProbe::default()),
        Arc::new(PacketProbe::default()),
    ];
    let devices = plan
        .tuns()
        .iter()
        .zip(&probes)
        .map(|(tun, probe)| TunDeviceRuntimeSpec {
            io: Box::new(TestDevice(Arc::clone(probe))),
            tun: tun.clone(),
            tcp_config: TunTcpConfig::default(),
            udp_config: TunUdpConfig::default(),
            dns_config: TunDnsConfig::default(),
        })
        .collect();
    drop((management, socks, dns));
    let result = prepared.start_multi_tun(devices).await;
    let err = match result {
        Ok(core) => {
            let receipt = core.stop().await;
            panic!("startup skipped {fault:?}, shutdown: {receipt:?}");
        }
        Err(error) => error,
    };
    if fault == StartupFault::StopAuthority {
        assert_eq!(err.kind(), io::ErrorKind::Interrupted, "{err}");
        assert!(!err.to_string().contains("rollback"), "{err}");
    } else {
        assert_eq!(err.to_string(), fault.message(), "{fault:?}");
    }
    assert!(authority.snapshot().stopped, "{fault:?}");
    assert_eq!(authority.snapshot().active_leases, 0, "{fault:?}");
    assert_eq!(source.pending_registrations(), 0, "{fault:?}");
    assert_eq!(source.stops.load(Ordering::Acquire), 1, "{fault:?}");
    for probe in &probes {
        assert_eq!(probe.closes.load(Ordering::Acquire), 1, "{fault:?}");
        assert_eq!(probe.access.load(Ordering::Acquire), 0, "{fault:?}");
        assert_eq!(Arc::strong_count(probe), 1, "{fault:?}");
    }
    let _management = std::net::TcpListener::bind(api_addr).expect("released API listener");
    let _socks = std::net::TcpListener::bind(socks_addr).expect("released SOCKS listener");
    let _dns = std::net::UdpSocket::bind(dns_addr).expect("released DNS socket");
}

#[tokio::test(flavor = "current_thread")]
async fn failed_host_handoffs_withdraw_both_devices_before_returning() {
    use StartupFault as F;
    let rules = LocalRules::create();
    for fault in [
        F::Monitor,
        F::Dns,
        F::Ingress,
        F::Rules,
        F::Clock,
        F::Resources,
        F::Certificates,
        F::Management,
        F::BeforePackets,
        F::PacketOwner,
        F::Listeners,
        F::HealthChecks,
        F::TimeZone,
        F::BeforePublication,
        F::StopAuthority,
    ] {
        tokio::time::timeout(BOUND * 3, Box::pin(exercise(fault, &rules)))
            .await
            .unwrap_or_else(|_| panic!("host did not roll back after {fault:?}"));
    }
}
