// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::net::{IpAddr, SocketAddrV4};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use weneed_routing_core::{DomainName, ResolveError, ResolveQuery, Resolver};
use weneed_runtime::tun_core::{PreparedTunCore, TunFlowOutcome};
use weneed_tun_platform::tun_udp::TunUdpConfig;
use weneed_tun_tcp::test_support::spawn_client;
use weneed_tun_tcp::{MemoryPacketIo, TunTcpConfig};

struct LiteralResolver;
impl Resolver for LiteralResolver {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        panic!("XHTTP TUN loopback case issued an unexpected DNS query")
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "memory TUN matrix verifies every XHTTP mode and independent flow identity through one lifecycle"
)]
fn memory_tun_dispatches_all_xhttp_modes_with_independent_flow_identity() {
    let dir = TempDirGuard::new("tun_xhttp");
    let pki = self_signed_pki(&["tun.test", "127.0.0.1"]);
    let ca = dir.0.join("ca.pem");
    std::fs::write(&ca, &pki.ca_pem).unwrap();
    let echo = EchoTcpServer::start();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    for version in ["h1", "h2", "h3"] {
        let port = if version == "h3" {
            free_v4_udp_port()
        } else {
            free_v4_port()
        };
        let server_security = if version == "h3" {
            json!({"type":"tls","settings":{"certificates":[{"cert":pki.srv_cert_pem,"key":pki.srv_key_pem}]}})
        } else {
            json!({"type":"none"})
        };
        let server = json!({
            "general":{"schema":{"major":1,"minor":0}},
            "inbound":[{"tag":"peer","protocol":"vless","listen":{"address":"127.0.0.1","port":port},
                "settings":{"users":[{"uuid":TEST_UUID}]},"security":server_security,
                "transport":{"type":"xhttp","settings":{"path":"/tun/","host":"tun.test","mode":"auto","httpVersions":[version]}}}],
            "outbound":[{"tag":"direct","protocol":"direct"}],"route":{"final":"direct"}
        });
        let peer = start_core(&server.to_string(), &dir.0);
        for mode in ["packet-up", "stream-up", "stream-one"] {
            let security = if version == "h3" {
                json!({"type":"tls","settings":{"serverName":"tun.test"}})
            } else {
                json!({"type":"none"})
            };
            let client = json!({
                "general":{"schema":{"major":1,"minor":0},"trust":{"caCertFiles":[ca]}},
                "inbound":[{"tag":"tun-in","protocol":"tun","settings":{"address":["172.19.0.1/30"],"mtu":1500,
                    "stack":"weneed","udpEnabled":false,"route":{"autoRoute":false},"dns":{"mode":"disabled"}}}],
                "outbound":[{"tag":"xhttp","protocol":"vless","server":{"address":"127.0.0.1","port":port},
                    "settings":{"uuid":TEST_UUID},"security":security,"transport":{"type":"xhttp","settings":{
                        "host":"tun.test","path":"/tun/","mode":mode,"httpVersion":version
                    }}}],
                "route":{"final":"xhttp"}
            });
            let plan = load_core_config_json_at(&client.to_string(), &dir.0).unwrap();
            let tun = PreparedTunCore::prepare(
                &plan,
                LiteralResolver,
                FirstAddress,
                PlatformNetwork::new(
                    Arc::new(AllowAllSocketPolicy),
                    PlatformNetworkCoverage::all(),
                ),
                test_policy(),
                None,
            )
            .unwrap();
            eprintln!("MemoryPacketIo XHTTP/{version} {mode}");
            rt.block_on(async {
                let (device, app) = MemoryPacketIo::pair(1500, 64).unwrap();
                let core = tun
                    .start_with_udp(device, TunTcpConfig::default(), TunUdpConfig::default())
                    .await
                    .unwrap();
                let source = SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 1), 40101);
                let dest = SocketAddrV4::new(Ipv4Addr::LOCALHOST, echo.port);
                let (stack, mut stream, _) =
                    spawn_client(app, TunTcpConfig::default(), source, dest).unwrap();
                tokio::time::timeout(Duration::from_secs(10), async {
                    let payload = format!("native-tun-{version}-{mode}");
                    stream.write_all(payload.as_bytes()).await.unwrap();
                    stream.flush().await.unwrap();
                    let mut received = vec![0; payload.len()];
                    stream.read_exact(&mut received).await.unwrap();
                    assert_eq!(received, payload.as_bytes());
                    stream.shutdown().await.unwrap();
                    let mut extra = Vec::new();
                    stream.read_to_end(&mut extra).await.unwrap();
                    assert_eq!(extra, Vec::<u8>::new());
                    while core.snapshot().tasks_joined == 0 {
                        tokio::time::sleep(Duration::from_millis(2)).await;
                    }
                })
                .await
                .expect("XHTTP TUN relay did not complete naturally");
                let report = core.stop().await.unwrap();
                stack.stop().await.unwrap();
                assert!(report.cleanup_clean, "{report:?}");
                assert_eq!(report.network_active_leases, 0);
                assert_eq!(report.registry_entries, 0);
                assert_eq!(report.raw_io, 0);
                assert_eq!(report.dispatcher.established(), 1);
                let [record] = report.records.as_slice() else {
                    panic!("expected one TUN flow")
                };
                assert_eq!(record.destination, dest.into());
                assert_eq!(record.outbound_index, Some(0));
                assert_eq!(
                    record
                        .protocol_session_id
                        .as_deref()
                        .is_some_and(|id| !id.is_empty()),
                    mode != "stream-one"
                );
                let TunFlowOutcome::Relayed(relay) = &record.outcome else {
                    panic!("XHTTP TUN relay failed")
                };
                assert!(relay.result.is_ok(), "{relay:?}");
                assert!(relay.io.response_validated_at.is_some());
                assert_eq!(relay.protocol_session_id, record.protocol_session_id);
                assert!(!relay.protocol_session_id_omitted);
                assert_eq!(relay.close_error, None);
            });
        }
        assert!(peer.shutdown().unwrap().is_clean());
    }
}
