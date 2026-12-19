// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! TUIC v5 (`protocol: "tuic"`) client outbound runtime.
//!
//! Supports connection pooling (`quic.maxOpenStreams`) with `u16` `assoc_id` rollover,
//! RFC 5705 `TLS_ExportKeyingMaterial` authentication, optional 0-RTT early data bounded by
//! `tlsAuthGen` and certificate `notAfter` (`L12-02`), atomic `UniStream` [`CommandWriter`]
//! immune to caller cancellation, active-only `Heartbeat(0x04)`, `HoppingUdpSocket`
//! (ports/IPs and local source-port rotation), and all 4 UDP modes (`native`, `quic`,
//! `sing-UoTv2`, `sing-UoTv1`).
#[cfg(feature = "udp-relay")]
use crate::dial_detour_hooks::PlatformNetworkDetourExt as _;

#[cfg(feature = "udp-relay")]
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
#[cfg(feature = "udp-relay")]
use std::sync::atomic::AtomicU16;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use rustls::ClientConfig;
use rustls::pki_types::CertificateDer;
#[cfg(feature = "udp-relay")]
use tokio::io::AsyncWriteExt;
use tokio::sync::Semaphore;
#[cfg(feature = "udp-relay")]
use tokio::sync::mpsc;
use weneed_config_adapter::{
    AddressPlan, DirectDialSources, GeneralQuicLimits, NativeQuicCongestion,
    NativeQuicGeneralPlan, NativeTuicOutboundPlan,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::Destination;
#[cfg(feature = "udp-relay")]
use weneed_config_adapter::TuicUdpEncoding;
#[cfg(feature = "udp-relay")]
use weneed_routing_core::Network;

use super::protocol::{
    CLOSE_ERR_CODE_OK, TuicAddress, derive_ekm_token, encode_authenticate, encode_connect,
    encode_heartbeat,
};
#[cfg(feature = "udp-relay")]
use super::protocol::{
    CMD_PACKET, DEFAULT_MAX_DATAGRAM_FRAME_SIZE, InboundDatagram, TUIC_VERSION, UdpFragments,
    decode_datagram, encode_dissociate, encode_packet_datagrams, encode_packet_uni,
    read_packet_uni_after_cmd,
};
#[cfg(feature = "udp-relay")]
use super::uot::{
    QuicBiIo, UOT_V1_MAGIC_DOMAIN, UOT_V2_MAGIC_DOMAIN, encode_addr_parser_dest,
    encode_socks5_addr,
};
#[cfg(feature = "udp-relay")]
use crate::anytls_uot::{TokioUotIo, UotLengthReader, UotMultiReader};
use weneed_tls_certs::ech_client::PreparedClientEch;
use weneed_tls_certs::live_reload::{GenerationClientSessionStore, LiveClientCertResolver};
use crate::native_socks_transport::{
    CaptureNativeWrite, NativeSocksRead, NativeSocksWrite,
    NativeStreamingWrite, StreamingRelayReport,
};
use weneed_platform_net::ntp_clock::{NtpClock, system_now_unix_ms};
use weneed_platform_net::platform_network::PreparedUdpSocket;
use weneed_quic_transport::{
    HopDialFn, HoppingController, QuicMemoryBudget, QuicTransportSpec,
    QuicWindowDefaults, build_transport_windows, congestion_factory, sample_hop_destination,
};
use weneed_tls_certs::raw_tls_config::{cert_not_after_unix_secs, load_client_identity};
use crate::tls_bridge::{
    RemoteTlsClientOptions, build_remote_ech_outer_verifier, build_remote_tls_client_config,
};
use crate::socks_raw_async_session::AsyncRawSocksSessionReport;
#[cfg(feature = "udp-relay")]
use crate::udp_hooks::{UdpConnection, UdpDispatchError};
use weneed_quic_transport::runtime::{
    STOP_BUDGET, SessionIo, SessionPool, SessionResources, SocketTracker, Tasks as SessionTasks,
};
use crate::QuicTransportSnapshot;
use crate::vless_raw_io::VlessRawUploadEnd;
use crate::vless_raw_native::VlessRawPrepareError;
use crate::vless_raw_state::{
    RawCounters, RawSessionFacts, VlessRawFailure, VlessRawFailureKind as Kind,
    VlessRawPhase as Phase,
};
use crate::{PlatformNetwork, PlatformNetworkError, PlatformNetworkPurpose};

const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const COMMAND_WRITER_CONCURRENCY: usize = 32;
const COMMAND_WRITE_DEADLINE: Duration = Duration::from_secs(3);

struct TuicDialedTransport {
    remote: SocketAddr,
    endpoint_socket: Arc<dyn quinn::AsyncUdpSocket>,
    initial_lease: crate::PathLease,
    hopping_guard: Option<Arc<HoppingController>>,
}

struct TuicEstablishedCandidate {
    endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    zero_rtt_accepted: Option<quinn::ZeroRttAccepted>,
    initial_lease: crate::PathLease,
    hopping_guard: Option<Arc<HoppingController>>,
    drivers: Arc<SessionTasks>,
    memory_guard: weneed_quic_transport::QuicMemoryGuard,
}

struct TuicRaceAttemptError {
    failure: VlessRawFailure,
    denial: Option<weneed_platform_net::quic_memory_budget::QuicMemoryDenial>,
}

struct TuicDirectDialContext<'a> {
    sock_quic: NativeQuicGeneralPlan,
    authority: &'a crate::NetworkAuthority,
    transport: &'a Arc<quinn::TransportConfig>,
    chrome_parrot: bool,
    known_expired: bool,
    cost: u64,
    deadline: Instant,
    hs_timeout: Option<Duration>,
    scope: Option<crate::ResolverScope>,
    driver_tasks: &'a Arc<SessionTasks>,
    resources: &'a Arc<SessionResources>,
}

impl TuicDirectDialContext<'_> {
    fn attempt_hs_deadline(&self) -> Instant {
        self.hs_timeout
            .map_or(self.deadline, |dur| {
                weneed_stream_transport::deadline::constrain_deadline(self.deadline, Instant::now(), dur)
            })
    }
}

struct TuicHandshakeCtx<'a> {
    endpoint: &'a quinn::Endpoint,
    remote: SocketAddr,
    sni: &'a str,
    path: &'a crate::PathLease,
    hs_deadline: Instant,
    cancel: &'a CancellationToken,
}

pub struct ActiveOpGuard {
    flow: weneed_quic_transport::runtime::StreamLease<PooledSession>,
}

impl ActiveOpGuard {
    fn acquire(flow: weneed_quic_transport::runtime::StreamLease<PooledSession>) -> Arc<Self> {
        flow.session().active_ops.fetch_add(1, Ordering::AcqRel);
        Arc::new(Self { flow })
    }
}

impl Drop for ActiveOpGuard {
    fn drop(&mut self) {
        self.flow.session().active_ops.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Bounded-concurrency atomic `UniStream` command writer (`Authenticate` / `Packet` / `Dissociate`).
/// Once a command acquires admission, caller cancellation cannot abort a partial write + FIN.
#[derive(Clone)]
struct CommandWriter {
    conn: quinn::Connection,
    tasks: std::sync::Weak<SessionTasks>,
    sem: Arc<Semaphore>,
}

impl CommandWriter {
    fn new(conn: quinn::Connection, tasks: &Arc<SessionTasks>) -> Self {
        Self {
            conn,
            tasks: Arc::downgrade(tasks),
            sem: Arc::new(Semaphore::new(COMMAND_WRITER_CONCURRENCY)),
        }
    }

    fn spawn_send(&self, data: Vec<u8>) {
        let conn = self.conn.clone();
        let sem = Arc::clone(&self.sem);
        let Some(tasks) = self.tasks.upgrade() else {
            return;
        };
        tasks.spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return;
            };
            let _ = tokio::time::timeout(COMMAND_WRITE_DEADLINE, async {
                if let Ok(mut send) = conn.open_uni().await
                    && send.write_all(&data).await.is_ok()
                {
                    let _ = send.finish();
                }
            })
            .await;
        });
    }

    async fn send_await(&self, data: Vec<u8>) -> io::Result<()> {
        let conn = self.conn.clone();
        let sem = Arc::clone(&self.sem);
        let (tx, rx) = tokio::sync::oneshot::channel();
        let tasks = self.tasks.upgrade().ok_or(io::ErrorKind::BrokenPipe)?;
        tasks.spawn(async move {
            let result = async move {
                let Ok(_permit) = sem.acquire_owned().await else {
                    return Err(io::Error::from(io::ErrorKind::BrokenPipe));
                };
                tokio::time::timeout(COMMAND_WRITE_DEADLINE, async {
                    let mut send = conn
                        .open_uni()
                        .await
                        .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
                    send.write_all(&data)
                        .await
                        .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
                    let _ = send.finish();
                    Ok(())
                })
                .await
                .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
            }
            .await;
            let _ = tx.send(result);
        });
        drop(tasks);
        rx.await
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?
    }
}

#[cfg(feature = "udp-relay")]
type TuicUdpSessionMap = Arc<Mutex<HashMap<u16, mpsc::Sender<(TuicAddress, Vec<u8>)>>>>;

#[cfg(feature = "udp-relay")]
fn start_packet_receivers(
    conn: &quinn::Connection,
    owner: &Arc<SessionTasks>,
) -> TuicUdpSessionMap {
    let defrag = Arc::new(Mutex::new(UdpFragments::default()));
    let sessions: TuicUdpSessionMap = Arc::new(Mutex::new(HashMap::new()));
    let dg_conn = conn.clone();
    let dg_defrag = Arc::clone(&defrag);
    let dg_map = Arc::clone(&sessions);
    owner.spawn(async move {
        while let Ok(raw) = dg_conn.read_datagram().await {
            if let Ok(InboundDatagram::Packet(header, payload)) = decode_datagram(&raw) {
                deliver_packet(&dg_defrag, &dg_map, header, payload);
            }
        }
    });

    let uni_conn = conn.clone();
    let uni_map = Arc::clone(&sessions);
    let children = Arc::downgrade(owner);
    owner.spawn(async move {
        while let Ok(mut recv) = uni_conn.accept_uni().await {
            let Some(tasks) = children.upgrade() else {
                break;
            };
            let fragments = Arc::clone(&defrag);
            let sessions = Arc::clone(&uni_map);
            tasks.spawn(async move {
                let packet = async {
                    let mut hdr = [0u8; 2];
                    recv.read_exact(&mut hdr).await.ok()?;
                    if hdr != [TUIC_VERSION, CMD_PACKET] {
                        return None;
                    }
                    read_packet_uni_after_cmd(&mut recv).await.ok()
                };
                if let Ok(Some((header, payload))) =
                    tokio::time::timeout(Duration::from_secs(3), packet).await
                {
                    deliver_packet(&fragments, &sessions, header, payload);
                }
            });
        }
    });
    sessions
}

#[cfg(feature = "udp-relay")]
fn deliver_packet(
    fragments: &Mutex<UdpFragments>,
    sessions: &TuicUdpSessionMap,
    header: super::protocol::PacketHeader,
    payload: Bytes,
) {
    let packet = fragments
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(header, payload);
    let Some((id, address, data)) = packet else {
        return;
    };
    let sender = sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&id)
        .cloned();
    if let Some(sender) = sender {
        // One slow or closed association must not block unrelated datagrams.
        match sender.try_send((address, data.to_vec())) {
            Ok(()) | Err(mpsc::error::TrySendError::Full(_) | mpsc::error::TrySendError::Closed(_)) => {}
        }
    }
}

pub struct PooledSession {
    conn: quinn::Connection,
    released: CancellationToken,
    #[cfg(feature = "udp-relay")]
    cmd_writer: CommandWriter,
    #[cfg(feature = "udp-relay")]
    udp_sessions: TuicUdpSessionMap,
    active_ops: Arc<AtomicU32>,
    next_assoc_id: AtomicU32,
    #[cfg(feature = "udp-relay")]
    next_packet_id: AtomicU16,
    tls_auth_gen: Option<(Arc<AtomicU64>, u64)>,
    cert_not_after_unix_secs: Arc<AtomicI64>,
    retired: AtomicBool,
}

impl PooledSession {
    fn auth_gen_stale(&self) -> bool {
        self.tls_auth_gen
            .as_ref()
            .is_some_and(|(handle, snap)| handle.load(Ordering::Acquire) != *snap)
    }

    fn cert_expired(&self, now_secs: i64) -> bool {
        is_cert_not_after_expired(self.cert_not_after_unix_secs.load(Ordering::Acquire), now_secs)
    }

    fn assoc_exhausted(&self) -> bool {
        self.next_assoc_id.load(Ordering::Acquire) > u32::from(u16::MAX)
    }

    fn is_usable(&self, for_udp_native_or_quic: bool, now_secs: i64) -> bool {
        !self.retired.load(Ordering::Acquire)
            && self.conn.close_reason().is_none()
            && !self.auth_gen_stale()
            && !self.cert_expired(now_secs)
            && (!for_udp_native_or_quic || !self.assoc_exhausted())
    }

    #[cfg(feature = "udp-relay")]
    fn alloc_assoc_id(&self) -> Option<u16> {
        let mut cur = self.next_assoc_id.load(Ordering::Acquire);
        loop {
            let id = u16::try_from(cur).ok()?;
            match self.next_assoc_id.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(id),
                Err(actual) => cur = actual,
            }
        }
    }

}

impl Drop for PooledSession {
    fn drop(&mut self) {
        self.released.cancel();
    }
}

const fn is_cert_not_after_expired(not_after_secs: i64, now_secs: i64) -> bool {
    not_after_secs != i64::MAX && now_secs >= not_after_secs
}

#[cfg(test)]
mod tuic_ntp_clock_tests {
    use super::*;
    use serde_json::json;
    use weneed_config_adapter::{OutboundProtocolPlan, parse_native_config_json};

    #[test]
    fn tuic_cert_expiry_and_endpoint_clock_react_to_ntp_offset() {
        let cfg = parse_native_config_json(
            &json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "s-in",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": 1080},
                    "settings": {"udpRelay": false}
                }],
                "outbound": [{
                    "tag": "tuic-test",
                    "protocol": "tuic",
                    "server": {"address": "127.0.0.1", "port": 443},
                    "security": {
                        "type": "tls",
                        "settings": {"serverName": "example.com", "insecure": true}
                    },
                    "settings": {
                        "uuid": "11111111-2222-3333-4444-555555555555",
                        "password": "pw"
                    }
                }],
                "route": {"final": "tuic-test"}
            })
            .to_string(),
        )
        .unwrap();
        let OutboundProtocolPlan::Tuic(plan) = cfg.outbounds()[0].protocol() else {
            unreachable!();
        };
        let ep = TuicOutboundEndpoint::prepare(
            plan,
            crate::quic_endpoint::QuicEndpointPrepareContext {
                dial_options: None,
                platform: PlatformNetwork::default(),
                counters: Arc::new(RawCounters::default()),
                resolution_backend: None,
                selector: Arc::new(weneed_routing_core::FirstAddress),
                general_quic: NativeQuicGeneralPlan::default(),
                quic_limits: GeneralQuicLimits::default(),
            },
        )
        .unwrap();

        let host_secs = system_now_unix_ms().div_euclid(1000);
        let cert_not_after = host_secs + 600;
        assert!(!is_cert_not_after_expired(cert_not_after, ep.now_unix_secs()));

        // Positive NTP offset (+3600s) marks a future-by-host cert expired.
        let clock = Arc::new(NtpClock::new(true));
        clock.apply_sample(3_600_000, host_secs * 1000, 3);
        ep.set_ntp_clock(Some(Arc::clone(&clock)));
        assert!(is_cert_not_after_expired(cert_not_after, ep.now_unix_secs()));

        // Negative NTP offset (-3600s) keeps a host-expired cert valid.
        clock.apply_sample(-3_600_000, host_secs * 1000, 3);
        assert!(!is_cert_not_after_expired(host_secs - 600, ep.now_unix_secs()));
    }

    #[test]
    fn tuic_select_sni_host_never_uses_verify_server_names_as_wire_sni() {
        use weneed_config_adapter::{OutboundProtocolPlan, parse_native_config_json};

        let make_ep = |server_addr: &str, tls_extra: serde_json::Value| {
            let mut tls_settings = serde_json::json!({"verifyServerNames": ["pinned-san.example"]});
            if let Some(obj) = tls_extra.as_object() {
                for (k, v) in obj {
                    tls_settings[k] = v.clone();
                }
            }
            let cfg = parse_native_config_json(
                &serde_json::json!({
                    "general": {"schema": {"major": 1, "minor": 0}},
                    "inbound": [{
                        "tag": "in-s",
                        "protocol": "socks",
                        "listen": {"address": "127.0.0.1", "port": 10891},
                        "settings": {"versions": ["5"], "udpRelay": false}
                    }],
                    "outbound": [{
                        "tag": "tuic-sni",
                        "protocol": "tuic",
                        "server": {"address": server_addr, "port": 443},
                        "security": {"type": "tls", "settings": tls_settings},
                        "settings": {
                            "uuid": "11111111-2222-4333-8444-555555555555",
                            "password": "secret"
                        }
                    }],
                    "route": {"final": "tuic-sni"}
                })
                .to_string(),
            )
            .unwrap();
            let OutboundProtocolPlan::Tuic(plan) = cfg.outbounds()[0].protocol() else {
                unreachable!();
            };
            TuicOutboundEndpoint::prepare(
                plan,
                crate::quic_endpoint::QuicEndpointPrepareContext {
                    dial_options: None,
                    platform: PlatformNetwork::default(),
                    counters: Arc::new(RawCounters::default()),
                    resolution_backend: None,
                    selector: Arc::new(weneed_routing_core::FirstAddress),
                    general_quic: NativeQuicGeneralPlan::default(),
                    quic_limits: GeneralQuicLimits::default(),
                },
            )
            .unwrap()
        };

        let remote: SocketAddr = "203.0.113.10:443".parse().unwrap();

        // 1. Omitted serverName with domain endpoint -> uses server.address domain, NOT verifyServerNames[0].
        let ep_domain = make_ep("connect-host.example", serde_json::json!({}));
        assert_eq!(ep_domain.select_sni_host(&remote), "connect-host.example");

        // 2. Omitted serverName with IP endpoint -> uses IP (omits wire SNI), NOT verifyServerNames[0].
        let ep_ip = make_ep("203.0.113.10", serde_json::json!({}));
        assert_eq!(ep_ip.select_sni_host(&remote), "203.0.113.10");

        // 3. Explicit serverName still takes precedence.
        let ep_explicit = make_ep(
            "203.0.113.10",
            serde_json::json!({"serverName": "explicit-sni.example"}),
        );
        assert_eq!(ep_explicit.select_sni_host(&remote), "explicit-sni.example");
    }

    #[test]
    fn tuic_client_cert_auto_reload_updates_live_not_after_without_recreating_endpoint() {
        use base64ct::{Base64, Encoding as _};
        use std::fmt::Write as _;
        use std::sync::atomic::AtomicU64 as TestAtomicU64;
        use weneed_config_adapter::{OutboundProtocolPlan, parse_native_config_json};

        static NEXT_ID: TestAtomicU64 = TestAtomicU64::new(1);

        let dir = std::env::temp_dir().join(format!(
            "weneed-tuic-a10-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_path = dir.join("client.crt");
        let key_path = dir.join("client.key");

        let der_to_pem = |label: &str, der: &[u8]| -> String {
            let b64 = Base64::encode_string(der);
            let mut out = format!("-----BEGIN {label}-----\n");
            for chunk in b64.as_bytes().chunks(64) {
                out.push_str(std::str::from_utf8(chunk).expect("base64 ascii"));
                out.push('\n');
            }
            let _ = writeln!(out, "-----END {label}-----");
            out
        };

        let make_cert = |end_year: i32| -> (String, String) {
            let mut params = rcgen::CertificateParams::new(vec!["tuic-client.test".to_owned()]).unwrap();
            params.not_before = rcgen::date_time_ymd(2025, 1, 1);
            params.not_after = rcgen::date_time_ymd(end_year, 1, 1);
            let kp = rcgen::KeyPair::generate().unwrap();
            let cert = params.self_signed(&kp).unwrap();
            (
                der_to_pem("CERTIFICATE", cert.der().as_ref()),
                der_to_pem("PRIVATE KEY", &kp.serialize_der()),
            )
        };

        let (c1, k1) = make_cert(2030);
        std::fs::write(&cert_path, &c1).unwrap();
        std::fs::write(&key_path, &k1).unwrap();

        let reg = weneed_tls_certs::live_reload::LiveReloadRegistry::new(
            &weneed_config_adapter::NativeTrustPlan::default(),
        )
        .unwrap();
        let _reg_guard = weneed_tls_certs::live_reload::enter_prepare_scope(&reg);

        let cfg = parse_native_config_json(
            &serde_json::json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "in-s",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": 10892},
                    "settings": {"versions": ["5"], "udpRelay": false}
                }],
                "outbound": [{
                    "tag": "tuic-a10",
                    "protocol": "tuic",
                    "server": {"address": "127.0.0.1", "port": 443},
                    "security": {
                        "type": "tls",
                        "settings": {
                            "insecure": true,
                            "clientCert": {
                                "certFile": cert_path.to_str().unwrap(),
                                "keyFile": key_path.to_str().unwrap(),
                                "autoReload": true
                            }
                        }
                    },
                    "settings": {
                        "uuid": "11111111-2222-4333-8444-555555555555",
                        "password": "secret"
                    }
                }],
                "route": {"final": "tuic-a10"}
            })
            .to_string(),
        )
        .unwrap();
        let OutboundProtocolPlan::Tuic(plan) = cfg.outbounds()[0].protocol() else {
            unreachable!();
        };
        let ep = TuicOutboundEndpoint::prepare(
            plan,
            crate::quic_endpoint::QuicEndpointPrepareContext {
                dial_options: None,
                platform: PlatformNetwork::default(),
                counters: Arc::new(RawCounters::default()),
                resolution_backend: None,
                selector: Arc::new(weneed_routing_core::FirstAddress),
                general_quic: NativeQuicGeneralPlan::default(),
                quic_limits: GeneralQuicLimits::default(),
            },
        )
        .unwrap();

        let na1 = ep.current_client_cert_not_after().expect("initial notAfter");

        let (c2, k2) = make_cert(2035);
        std::fs::write(&cert_path, &c2).unwrap();
        std::fs::write(&key_path, &k2).unwrap();
        let _ = reg.poll_once();

        let na2 = ep.current_client_cert_not_after().expect("rotated notAfter");
        assert!(
            na2 > na1 + 365 * 86_400,
            "expected live TUIC notAfter to advance after rotation: before={na1} after={na2}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

struct EndpointInner {
    plan: NativeTuicOutboundPlan,
    platform: PlatformNetwork,
    counters: Arc<RawCounters>,
    resolution_backend: Option<crate::server_resolution::ServerResolutionBackend>,
    server_resolver: crate::server_resolution::ServerEndpointResolver,
    ip_strategy: Option<weneed_config_adapter::NativeDnsIpStrategy>,
    dial_sources: DirectDialSources,
    base_tls_config: Arc<ClientConfig>,
    ech: Option<PreparedClientEch>,
    general_quic: NativeQuicGeneralPlan,
    memory_budget: Arc<QuicMemoryBudget>,
    quic_limits: GeneralQuicLimits,
    tls_auth_gen: Option<Arc<AtomicU64>>,
    local_resumption: Option<Arc<GenerationClientSessionStore>>,
    client_cert_resolver: Option<Arc<LiveClientCertResolver>>,
    static_client_cert_not_after: Option<i64>,
    peer_expiry_policy: weneed_tls_certs::raw_tls_config::PeerCertExpiryPolicy,
    earliest_peer_not_after: Arc<AtomicI64>,
    ntp_clock: Mutex<Option<Arc<NtpClock>>>,
    pool: Arc<SessionPool<PooledSession>>,
}

/// Prepared `protocol: "tuic"` outbound dispatcher endpoint.
#[derive(Clone)]
pub struct TuicOutboundEndpoint {
    inner: Arc<EndpointInner>,
}

impl TuicOutboundEndpoint {
    /// Prepares the endpoint with the caller's dial plan and QUIC resource limits.
    ///
    /// # Errors
    /// Returns [`VlessRawPrepareError`] if TLS or ECH client configuration fails.
    pub fn prepare(
        plan: &NativeTuicOutboundPlan,
        context: crate::quic_endpoint::QuicEndpointPrepareContext<'_>,
    ) -> Result<Self, VlessRawPrepareError> {
        let crate::quic_endpoint::QuicEndpointPrepareContext {
            dial_options,
            platform,
            counters,
            resolution_backend,
            selector,
            general_quic,
            quic_limits,
        } = context;
        let explicit_empty_alpn = plan.tls().alpn.as_ref().is_some_and(|a| a.is_empty());
        let base_tls_config = build_remote_tls_client_config(
            Some(plan.tls()),
            &RemoteTlsClientOptions {
                is_initial_origin: true,
                force_tls13: true,
                default_alpn: if explicit_empty_alpn {
                    Vec::new()
                } else {
                    vec![b"h3".to_vec()]
                },
                disable_sni: plan.disable_sni(),
                apply_http1_browser_profile: false,
            },
        )
        .map_err(|_| VlessRawPrepareError::Unsupported("TUIC client TLS config failed"))?;

        let ech = if let Some(ech_plan) = plan.tls().ech.as_ref() {
            let outer_verifier = build_remote_ech_outer_verifier(Some(plan.tls()))
                .map_err(|_| VlessRawPrepareError::Unsupported("TUIC ECH verifier failed"))?;
            Some(
                PreparedClientEch::prepare_remote(ech_plan, outer_verifier, plan.tls().insecure)
                    .with_quic(true),
            )
        } else {
            None
        };

        let registry = weneed_tls_certs::live_reload::current_registry();
        let tls_auth_gen = registry.as_ref().map(|reg| reg.tls_auth_gen_handle());
        let ntp_clock = registry.as_ref().map(|reg| reg.ntp_clock());
        let chrome_parrot =
            plan.tls().fingerprint == Some(weneed_config_adapter::BrowserFingerprint::Chrome133);
        let local_resumption = if registry.is_none() && plan.session_tickets() && !chrome_parrot {
            Some(Arc::new(GenerationClientSessionStore::new(
                Arc::new(AtomicU64::new(0)),
                None,
            )))
        } else {
            None
        };

        let (client_cert_resolver, static_client_cert_not_after) =
            match plan.tls().client_cert.as_ref() {
                Some(mat) if mat.auto_reload() => {
                    if let Some(reg) = registry.as_ref() {
                        match reg.client_cert_resolver(mat, base_tls_config.crypto_provider()) {
                            Ok(resolver) => (Some(resolver), None),
                            Err(_) => (
                                None,
                                load_client_identity(mat).ok().and_then(|(chain, _)| {
                                    chain
                                        .iter()
                                        .filter_map(|der| cert_not_after_unix_secs(der.as_ref()))
                                        .min()
                                }),
                            ),
                        }
                    } else {
                        (
                            None,
                            load_client_identity(mat).ok().and_then(|(chain, _)| {
                                chain
                                    .iter()
                                    .filter_map(|der| cert_not_after_unix_secs(der.as_ref()))
                                    .min()
                            }),
                        )
                    }
                }
                Some(mat) => (
                    None,
                    load_client_identity(mat).ok().and_then(|(chain, _)| {
                        chain
                            .iter()
                            .filter_map(|der| cert_not_after_unix_secs(der.as_ref()))
                            .min()
                    }),
                ),
                None => (None, None),
            };

        let ep = plan.endpoint();
        let pass_domain_to_detour = dial_options
            .is_some_and(|opts| opts.detour.is_some() && !opts.has_explicit_domain_resolver);
        let ip_strategy = dial_options.and_then(|opts| opts.ip_strategy);
        let server_resolver = crate::server_resolution::ServerEndpointResolver::new(
            ep.address.clone(),
            ep.port,
            plan.discovery().cloned(),
            plan.domain_resolver(),
            pass_domain_to_detour,
            true,
            ip_strategy,
            resolution_backend.clone(),
            selector,
            platform.network_authority().clone(),
        );

        Ok(Self {
            inner: Arc::new(EndpointInner {
                plan: plan.clone(),
                platform,
                counters,
                resolution_backend,
                server_resolver,
                ip_strategy,
                dial_sources: plan.dial_sources(),
                base_tls_config,
                ech,
                general_quic,
                memory_budget: weneed_platform_net::connection_budget::current_resource_budgets().map_or_else(
                    || QuicMemoryBudget::new(quic_limits.max_memory_bytes),
                    |budgets| Arc::clone(&budgets.quic_memory),
                ),
                quic_limits,
                tls_auth_gen,
                local_resumption,
                client_cert_resolver,
                static_client_cert_not_after,
                peer_expiry_policy:
                    weneed_tls_certs::raw_tls_config::PeerCertExpiryPolicy::from_remote_tls_plan(
                        Some(plan.tls()),
                    ),
                earliest_peer_not_after: Arc::new(AtomicI64::new(i64::MAX)),
                ntp_clock: Mutex::new(ntp_clock),
                pool: SessionPool::new(),
            }),
        })
    }

    /// Bind this session pool to the single generation that prepares it.
    ///
    /// # Errors
    /// Rejects a second owner or an endpoint already stopping.
    pub fn register_pool(
        &self,
        owners: &mut weneed_quic_transport::runtime::SessionOwners,
    ) -> Result<(), VlessRawPrepareError> {
        owners.register(&self.inner.pool).map_err(|_| {
            VlessRawPrepareError::Configuration("QUIC session pool already owned or stopped")
        })
    }

    #[must_use]
    pub fn supports_udp(&self) -> bool {
        self.inner.plan.udp_relay()
    }

    pub fn set_ntp_clock(&self, clock: Option<Arc<NtpClock>>) {
        *self
            .inner
            .ntp_clock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = clock;
    }

    fn current_client_cert_not_after(&self) -> Option<i64> {
        resolve_client_cert_not_after(
            self.inner.client_cert_resolver.as_deref(),
            self.inner.static_client_cert_not_after,
        )
    }

    fn now_unix_secs(&self) -> i64 {
        let clock = self
            .inner
            .ntp_clock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(clock) = clock {
            clock.now_unix_ms().div_euclid(1000)
        } else {
            system_now_unix_ms().div_euclid(1000)
        }
    }

    pub async fn shutdown(&self) {
        self.inner.pool.shutdown(Instant::now() + STOP_BUDGET).await;
    }

    #[must_use]
    pub fn transport_snapshot(&self) -> QuicTransportSnapshot {
        self.inner.pool.snapshot()
    }

    async fn get_or_connect(
        &self,
        for_udp_native_or_quic: bool,
        deadline: Instant,
        cancel: &CancellationToken,
        scope: Option<crate::ResolverScope>,
    ) -> Result<Arc<PooledSession>, VlessRawFailure> {
        let ep = self.clone();
        let dial_cancel = cancel.clone();
        self.inner
            .pool
            .acquire(
                deadline,
                cancel,
                |sessions| {
                    let now = self.now_unix_secs();
                    sessions.retain(|s| s.is_usable(for_udp_native_or_quic, now));
                    let limit = self.inner.plan.quic().max_open_streams;
                    sessions
                        .iter()
                        .filter(|s| limit == 0 || s.active_ops.load(Ordering::Acquire) < limit)
                        .min_by_key(|s| s.active_ops.load(Ordering::Acquire))
                        .cloned()
                },
                move |drivers, resources| async move {
                    ep.establish_session(deadline, &dial_cancel, scope, drivers, resources)
                        .await
                },
            )
            .await
    }

    fn build_quinn_client_cfg(
        &self,
        tls_base: &Arc<ClientConfig>,
        transport: Arc<quinn::TransportConfig>,
        known_expired: bool,
    ) -> Result<(quinn::ClientConfig, bool), VlessRawFailure> {
        let mut tls_mut = (**tls_base).clone();
        let chrome_parrot = self.inner.plan.tls().fingerprint
            == Some(weneed_config_adapter::BrowserFingerprint::Chrome133);
        if chrome_parrot || !self.inner.plan.session_tickets() || known_expired {
            tls_mut.resumption = rustls::client::Resumption::disabled();
            tls_mut.enable_early_data = false;
            if known_expired {
                self.inner
                    .earliest_peer_not_after
                    .store(i64::MAX, Ordering::Release);
            }
        } else {
            if let Some(ref local_store) = self.inner.local_resumption {
                tls_mut.resumption = Arc::clone(local_store).into_resumption();
            }
            tls_mut.enable_early_data = self.inner.plan.zero_rtt_handshake();
        }
        let allow_0rtt = tls_mut.enable_early_data;
        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_mut)
            .map_err(|_| failure(Phase::Connect, Kind::Tls))?;
        let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
        client_cfg.transport_config(transport);
        Ok((client_cfg, allow_0rtt))
    }

    #[allow(
        clippy::too_many_lines,
        reason = "session establishment coordinates QUIC config, ECH retry, socket hopping, 0-RTT auth, and demux tasks"
    )]
    async fn establish_session(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        scope: Option<crate::ResolverScope>,
        driver_tasks: Arc<SessionTasks>,
        resources: Arc<SessionResources>,
    ) -> Result<(Arc<PooledSession>, SessionIo), VlessRawFailure> {
        if self.inner.pool.stop_signal().is_cancelled() || cancel.is_cancelled() {
            return Err(failure(Phase::Connect, Kind::Cancelled));
        }

        let q = self.inner.plan.quic();
        let normalized_congestion = match self.inner.plan.congestion() {
            NativeQuicCongestion::Brutal { .. } => NativeQuicCongestion::Bbr {
                profile: weneed_config_adapter::NativeBbrProfile::Standard,
                initial_cwnd_packets: std::num::NonZeroU32::MIN.saturating_add(31),
            },
            other => other,
        };
        let factory = congestion_factory(&normalized_congestion);
        let (mut transport, windows) = build_transport_windows(&QuicTransportSpec {
            congestion: &normalized_congestion,
            windows: q.windows,
            max_idle_timeout: Duration::from_secs(u64::from(q.max_idle_timeout_secs.get())),
            keep_alive_interval: (q.keep_alive_secs > 0)
                .then(|| Duration::from_secs(u64::from(q.keep_alive_secs))),
            initial_packet_size_bytes: q.initial_packet_size_bytes,
            disable_path_mtu_discovery: q.disable_path_mtu_discovery,
            node_gso: q.gso,
            general_quic: self.inner.general_quic,
            limits: self.inner.quic_limits,
            window_defaults: QuicWindowDefaults::client(),
            default_send_window: weneed_config_adapter::DEFAULT_QUIC_PROXY_SEND_WINDOW,
            max_concurrent_bidi_streams: Some(256),
            max_concurrent_uni_streams: Some(256),
            congestion_override: Some(factory),
        });
        // Match Quinn's transport-or-crypto decision before reserving and resolving ECH.
        let chrome_parrot = self.inner.plan.tls().fingerprint
            == Some(weneed_config_adapter::BrowserFingerprint::Chrome133)
            || self.inner.base_tls_config.client_hello_profile()
                == Some(rustls::client::ClientHelloProfile::Chrome133);
        transport.chrome_parrot(chrome_parrot);
        let cost = weneed_quic_transport::runtime::configure_datagram_budget(
            &mut transport, windows, self.inner.plan.datagram_queues(),
        );
        let transport = Arc::new(transport);
        let auth_gen_snapshot = self
            .inner
            .tls_auth_gen
            .as_ref()
            .map(|h| (Arc::clone(h), h.load(Ordering::Acquire)));

        let now_secs = self.now_unix_secs();
        let peer_not_after_cached = self.inner.earliest_peer_not_after.load(Ordering::Acquire);
        let client_not_after = self.current_client_cert_not_after().unwrap_or(i64::MAX);
        let known_expired = peer_not_after_cached != i64::MAX && now_secs >= peer_not_after_cached
            || (client_not_after != i64::MAX && now_secs >= client_not_after);

        let sock_quic = NativeQuicGeneralPlan {
            gso: self.inner.general_quic.gso && q.gso,
            ecn: self.inner.general_quic.ecn,
        };
        let authority = self.inner.platform.network_authority().clone();
        let hs_timeout = self
            .inner
            .plan
            .handshake_timeout_secs()
            .map(Duration::from_secs)
            .or_else(|| self.inner.platform.handshake_timeout());

        let direct_ctx = TuicDirectDialContext {
            sock_quic,
            authority: &authority,
            transport: &transport,
            chrome_parrot,
            known_expired,
            cost,
            deadline,
            hs_timeout,
            scope,
            driver_tasks: &driver_tasks,
            resources: &resources,
        };
        let (endpoint, conn, zero_rtt_accepted, initial_lease, winning_drivers) =
            self.establish_direct_quic(&direct_ctx, cancel).await?;

        let cmd_writer = CommandWriter::new(conn.clone(), resources.auxiliary());
        let initial_client_not_after = self.current_client_cert_not_after();
        let cert_not_after = Arc::new(AtomicI64::new(initial_client_not_after.unwrap_or(i64::MAX)));
        let endpoint_not_after = Arc::clone(&self.inner.earliest_peer_not_after);
        let client_resolver = self.inner.client_cert_resolver.clone();
        let static_client_not_after = self.inner.static_client_cert_not_after;
        let uuid = self.inner.plan.uuid();
        let password_bytes = self.inner.plan.password().as_bytes().to_vec();

        let aux_tasks = resources.auxiliary();

        if let Some(zrtt) = zero_rtt_accepted {
            let cw = cmd_writer.clone();
            let c_conn = conn.clone();
            let c_not_after = Arc::clone(&cert_not_after);
            let peer_expiry_policy = self.inner.peer_expiry_policy.clone();
            aux_tasks.spawn(async move {
                let _accepted = zrtt.await;
                let live_client_not_after = resolve_client_cert_not_after(
                    client_resolver.as_deref(),
                    static_client_not_after,
                );
                update_cert_not_after(
                    &c_conn,
                    &peer_expiry_policy,
                    live_client_not_after,
                    &c_not_after,
                    &endpoint_not_after,
                );
                if let Ok(token) = derive_ekm_token(&c_conn, &uuid, &password_bytes) {
                    let frame = encode_authenticate(&uuid, &token);
                    let _ = cw.send_await(frame.to_vec()).await;
                }
            });
        } else {
            update_cert_not_after(
                &conn,
                &self.inner.peer_expiry_policy,
                initial_client_not_after,
                &cert_not_after,
                &endpoint_not_after,
            );
            let token = derive_ekm_token(&conn, &uuid, &password_bytes)
                .map_err(|_| failure(Phase::Authentication, Kind::Tls))?;
            let frame = encode_authenticate(&uuid, &token);
            cmd_writer.spawn_send(frame.to_vec());
        }

        let active_ops = Arc::new(AtomicU32::new(0));
        #[cfg(feature = "udp-relay")]
        let udp_sessions = if self.supports_udp() {
            start_packet_receivers(&conn, aux_tasks)
        } else {
            TuicUdpSessionMap::default()
        };

        let hb_conn = conn.clone();
        let hb_ops = Arc::clone(&active_ops);
        let hb_secs = self.inner.plan.heartbeat_secs();
        if hb_secs > 0 {
            aux_tasks.spawn(async move {
                let interval_dur = Duration::from_secs(hb_secs);
                let mut ticker = tokio::time::interval(interval_dur);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                ticker.tick().await;
                loop {
                    ticker.tick().await;
                    if hb_conn.close_reason().is_some() {
                        break;
                    }
                    if hb_ops.load(Ordering::Acquire) == 0 {
                        continue;
                    }
                    if hb_conn.max_datagram_size().is_none() {
                        break;
                    }
                    match hb_conn.send_datagram(Bytes::copy_from_slice(&encode_heartbeat())) {
                        Ok(()) => {}
                        Err(
                            quinn::SendDatagramError::Disabled
                            | quinn::SendDatagramError::UnsupportedByPeer
                            | quinn::SendDatagramError::TooLarge
                            | quinn::SendDatagramError::ConnectionLost(_),
                        ) => break,
                    }
                }
            });
        }

        let released = CancellationToken::new();
        if let Some(ref drivers) = winning_drivers {
            resources.unregister_race_drivers(drivers);
        }
        let io = SessionIo {
            endpoint,
            conn: conn.clone(),
            code: CLOSE_ERR_CODE_OK,
            released: released.clone(),
            lease: initial_lease,
            resources,
            drivers: winning_drivers,
        };
        let session = Arc::new(PooledSession {
            conn,
            released,
            #[cfg(feature = "udp-relay")]
            cmd_writer,
            #[cfg(feature = "udp-relay")]
            udp_sessions,
            active_ops,
            next_assoc_id: AtomicU32::new(0),
            #[cfg(feature = "udp-relay")]
            next_packet_id: AtomicU16::new(1),
            tls_auth_gen: auth_gen_snapshot,
            cert_not_after_unix_secs: cert_not_after,
            retired: AtomicBool::new(false),
        });
        Ok((session, io))
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "TUIC candidate socket setup requires peer, detour domain, quic options, authority, deadlines, cancellation, scope, and driver tracker"
    )]
    async fn dial_direct_candidate_socket(
        &self,
        seed_remote: SocketAddr,
        #[cfg_attr(
            not(feature = "udp-relay"),
            allow(
                unused_variables,
                reason = "detour domain is only forwarded when UDP detour dialing is enabled"
            )
        )]
        detour_domain: Option<&weneed_routing_core::DomainName>,
        sock_quic: NativeQuicGeneralPlan,
        authority: &crate::NetworkAuthority,
        deadline: Instant,
        cancel: &CancellationToken,
        scope: Option<crate::ResolverScope>,
        driver_tasks: &Arc<SessionTasks>,
    ) -> Result<TuicDialedTransport, VlessRawFailure> {
        let socket_tracker = driver_tasks.socket_tracker();
        let initial_remote = match self.inner.plan.hopping() {
            Some(hopping) => sample_hop_destination(seed_remote, hopping).unwrap_or(seed_remote),
            None => seed_remote,
        };
        let (wrapped_sock, initial_lease) = self
            .open_initial_udp_socket(
                initial_remote,
                detour_domain,
                sock_quic,
                authority,
                deadline,
                cancel,
                scope,
                &socket_tracker,
            )
            .await?;
        let (endpoint_socket, hopping_guard) = self.wrap_hopping_socket(
            initial_remote,
            wrapped_sock,
            detour_domain,
            sock_quic,
            authority,
            socket_tracker,
        );
        Ok(TuicDialedTransport {
            remote: initial_remote,
            endpoint_socket,
            initial_lease,
            hopping_guard,
        })
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "initial TUIC UDP socket setup requires destination, optional detour domain, quic options, authority, deadline, cancellation, scope, and tracker"
    )]
    async fn open_initial_udp_socket(
        &self,
        initial_remote: SocketAddr,
        #[cfg_attr(
            not(feature = "udp-relay"),
            allow(
                unused_variables,
                reason = "detour domain is only forwarded when UDP detour dialing is enabled"
            )
        )]
        detour_domain: Option<&weneed_routing_core::DomainName>,
        sock_quic: NativeQuicGeneralPlan,
        authority: &crate::NetworkAuthority,
        deadline: Instant,
        cancel: &CancellationToken,
        scope: Option<crate::ResolverScope>,
        socket_tracker: &SocketTracker,
    ) -> Result<(Arc<dyn quinn::AsyncUdpSocket>, crate::PathLease), VlessRawFailure> {
        #[cfg(feature = "udp-relay")]
        if let Some(detour) = self.inner.platform.detour_dialer() {
            let (detour_sock, lease) = if let Some(domain) = detour_domain {
                let target = weneed_routing_core::Destination::new(
                    weneed_routing_core::Network::Udp,
                    weneed_routing_core::Host::Domain(domain.clone()),
                    initial_remote.port(),
                );
                detour
                    .open_quinn_udp_destination(
                        target,
                        initial_remote,
                        deadline,
                        cancel,
                        authority.clone(),
                    )
                    .await
                    .map_err(platform_error)?
            } else {
                detour
                    .open_quinn_udp_socket(initial_remote, deadline, cancel, authority.clone())
                    .await
                    .map_err(platform_error)?
            };
            return Ok((socket_tracker.track_udp_socket(detour_sock), lease));
        }

        let mut prepared_sock = self.prepare_udp_socket(initial_remote, deadline, cancel, scope)?;
        tokio::select! {
            biased;
            () = self.inner.pool.stop_signal().cancelled() => {
                return Err(failure(Phase::Connect, Kind::Cancelled));
            }
            () = cancel.cancelled() => {
                return Err(failure(Phase::Connect, Kind::Cancelled));
            }
            res = prepared_sock.emit_initial_udp_noise() => {
                res.map_err(platform_error)?;
            }
        }
        crate::quic_socket::wrap_session_udp_socket(
            prepared_sock,
            authority.clone(),
            sock_quic,
            socket_tracker,
        )
        .map_err(platform_error)
    }

    fn wrap_hopping_socket(
        &self,
        initial_remote: SocketAddr,
        wrapped_sock: Arc<dyn quinn::AsyncUdpSocket>,
        detour_domain: Option<&weneed_routing_core::DomainName>,
        sock_quic: NativeQuicGeneralPlan,
        authority: &crate::NetworkAuthority,
        socket_tracker: SocketTracker,
    ) -> (
        Arc<dyn quinn::AsyncUdpSocket>,
        Option<Arc<HoppingController>>,
    ) {
        let Some(hopping) = self.inner.plan.hopping() else {
            return (wrapped_sock, None);
        };
        let inner_c = Arc::downgrade(&self.inner);
        let hop_detour_domain = detour_domain.cloned();
        let authority_c = authority.clone();
        let dialer: HopDialFn = Arc::new(move |next_dest| {
            let inner_d = inner_c.clone();
            let auth_d = authority_c.clone();
            let hop_domain = hop_detour_domain.clone();
            let hop_tracker = socket_tracker.clone();
            Box::pin(async move {
                let inner = inner_d.upgrade().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::Interrupted, "QUIC endpoint stopped")
                })?;
                let ep = TuicOutboundEndpoint { inner };
                ep.dial_hop_udp_socket(
                    next_dest,
                    hop_domain.as_ref(),
                    sock_quic,
                    auth_d,
                    &hop_tracker,
                )
                .await
            })
        });
        let (sock_dyn, hopper) = HoppingController::bind_initial(
            initial_remote,
            initial_remote,
            wrapped_sock,
            hopping.clone(),
            dialer,
        );
        (sock_dyn, Some(hopper))
    }

    async fn dial_hop_udp_socket(
        &self,
        next_dest: SocketAddr,
        #[cfg_attr(
            not(feature = "udp-relay"),
            allow(
                unused_variables,
                reason = "detour domain is only forwarded when UDP detour dialing is enabled"
            )
        )]
        hop_domain: Option<&weneed_routing_core::DomainName>,
        sock_quic: NativeQuicGeneralPlan,
        auth_d: crate::NetworkAuthority,
        hop_tracker: &SocketTracker,
    ) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
        let hop_deadline = Instant::now()
            + self
                .inner
                .platform
                .connect_timeout()
                .unwrap_or(DEFAULT_HANDSHAKE_TIMEOUT);
        let cancel_token = self.inner.pool.stop_signal().clone();
        #[cfg(feature = "udp-relay")]
        if let Some(detour) = self.inner.platform.detour_dialer() {
            let (wrapped, _hop_lease) = if let Some(domain) = hop_domain {
                let target = weneed_routing_core::Destination::new(
                    weneed_routing_core::Network::Udp,
                    weneed_routing_core::Host::Domain(domain.clone()),
                    next_dest.port(),
                );
                detour
                    .open_quinn_udp_destination(
                        target,
                        next_dest,
                        hop_deadline,
                        &cancel_token,
                        auth_d,
                    )
                    .await
            } else {
                detour
                    .open_quinn_udp_socket(next_dest, hop_deadline, &cancel_token, auth_d)
                    .await
            }
            .map_err(|_| io::Error::other("hopping detour UDP prepare failed"))?;
            return Ok(hop_tracker.track_udp_socket(wrapped));
        }
        let mut prep = self
            .prepare_udp_socket(next_dest, hop_deadline, &cancel_token, None)
            .map_err(|_| io::Error::other("hopping UDP prepare failed"))?;
        prep.emit_initial_udp_noise()
            .await
            .map_err(|_| io::Error::other("hopping UDP noise emit failed"))?;
        let (wrapped, _hop_lease) = crate::quic_socket::wrap_session_udp_socket(
            prep,
            auth_d,
            sock_quic,
            hop_tracker,
        )
        .map_err(|_| io::Error::other("hopping UDP lease failed"))?;
        Ok(wrapped)
    }

    async fn connect_quic_once(
        &self,
        ctx: &TuicHandshakeCtx<'_>,
        cfg: quinn::ClientConfig,
        allow_early: bool,
    ) -> Result<(quinn::Connection, Option<quinn::ZeroRttAccepted>), VlessRawFailure> {
        let connecting = ctx
            .endpoint
            .connect_with(cfg, ctx.remote, ctx.sni)
            .map_err(|_| failure(Phase::Connect, Kind::Tls))?;
        let connecting_1rtt = if allow_early {
            match connecting.into_0rtt() {
                Ok((conn, zrtt)) => return Ok((conn, Some(zrtt))),
                Err(connecting_1rtt) => connecting_1rtt,
            }
        } else {
            connecting
        };
        let conn = tokio::select! {
            biased;
            () = self.inner.pool.stop_signal().cancelled() => return Err(failure(Phase::Connect, Kind::Cancelled)),
            () = ctx.cancel.cancelled() => return Err(failure(Phase::Connect, Kind::Cancelled)),
            () = ctx.path.cancelled() => return Err(failure(Phase::Connect, Kind::Cancelled)),
            res = tokio::time::timeout_at(ctx.hs_deadline.into(), connecting_1rtt) => match res {
                Ok(Ok(c)) => c,
                Ok(Err(conn_err)) => {
                    let io_err: io::Error = conn_err.into();
                    if crate::dial_failover::is_local_unreachable_io_error(&io_err) {
                        return Err(VlessRawFailure::io(Phase::Connect, &io_err));
                    }
                    return Err(failure(Phase::Connect, Kind::Tls));
                }
                Err(_) => return Err(failure(Phase::Connect, Kind::Deadline)),
            },
        };
        Ok((conn, None))
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "TUIC QUIC handshake coordinates endpoint, peer, lease, transport, expiry flag, 0-RTT gate, deadline, and cancellation"
    )]
    async fn handshake_candidate_quic(
        &self,
        endpoint: &quinn::Endpoint,
        remote: SocketAddr,
        initial_lease: &crate::PathLease,
        transport: &Arc<quinn::TransportConfig>,
        known_expired: bool,
        allow_early_fast_return: bool,
        hs_deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<(quinn::Connection, Option<quinn::ZeroRttAccepted>), VlessRawFailure> {
        let ech_attempt = match &self.inner.ech {
            Some(ech) => Some(tokio::select! {
                biased;
                () = self.inner.pool.stop_signal().cancelled() => {
                    return Err(failure(Phase::Connect, Kind::Cancelled));
                }
                () = cancel.cancelled() => {
                    return Err(failure(Phase::Connect, Kind::Cancelled));
                }
                resolved = ech.resolve_async(&self.inner.base_tls_config, hs_deadline) => {
                    resolved.map_err(|_| failure(Phase::Connect, Kind::Tls))?
                }
            }),
            None => None,
        };
        let effective_tls = ech_attempt
            .as_ref()
            .map_or_else(|| Arc::clone(&self.inner.base_tls_config), |a| Arc::clone(&a.config));
        let (client_cfg, allow_0rtt) =
            self.build_quinn_client_cfg(&effective_tls, Arc::clone(transport), known_expired)?;
        let sni = self.select_sni_host(&remote);
        let ctx = TuicHandshakeCtx {
            endpoint,
            remote,
            sni: &sni,
            path: initial_lease,
            hs_deadline,
            cancel,
        };

        let effective_early = allow_0rtt && allow_early_fast_return;
        match self.connect_quic_once(&ctx, client_cfg, effective_early).await {
            Ok(pair) => {
                if let Some(ref attempt1) = ech_attempt {
                    attempt1.mark_authenticated();
                }
                Ok(pair)
            }
            Err(err) => {
                if !self.inner.pool.stop_signal().is_cancelled()
                    && !cancel.is_cancelled()
                    && Instant::now() < hs_deadline
                    && let (Some(ech_ref), Some(attempt1)) =
                        (&self.inner.ech, ech_attempt.as_ref())
                    && let Some(retry_bytes) = attempt1.take_retry_configs()
                {
                    let Ok(attempt2) = ech_ref.build_retry_attempt(
                        &self.inner.base_tls_config,
                        &retry_bytes,
                        hs_deadline,
                    ) else {
                        attempt1.mark_failed();
                        return Err(failure(Phase::Connect, Kind::Tls));
                    };
                    let (cfg2, allow_0rtt_2) = match self.build_quinn_client_cfg(
                        &attempt2.config,
                        Arc::clone(transport),
                        known_expired,
                    ) {
                        Ok(pair) => pair,
                        Err(e2) => {
                            attempt2.mark_failed();
                            return Err(e2);
                        }
                    };
                    match self
                        .connect_quic_once(&ctx, cfg2, allow_0rtt_2 && allow_early_fast_return)
                        .await
                    {
                        Ok(pair) => {
                            attempt2.mark_authenticated();
                            Ok(pair)
                        }
                        Err(err2) => {
                            attempt2.mark_failed();
                            Err(err2)
                        }
                    }
                } else {
                    if let Some(ref attempt1) = ech_attempt {
                        attempt1.mark_failed();
                    }
                    Err(err)
                }
            }
        }
    }

    async fn cleanup_tuic_candidate(
        resources: &SessionResources,
        conn: Option<quinn::Connection>,
        endpoint: Option<quinn::Endpoint>,
        hopping_guard: Option<Arc<HoppingController>>,
        drivers: &Arc<SessionTasks>,
        memory_guard: weneed_quic_transport::QuicMemoryGuard,
    ) {
        if let Some(hopper) = hopping_guard {
            hopper.mark_closed();
            resources.unregister_race_hopper(&hopper);
        }
        if let Some(conn) = conn {
            conn.close(CLOSE_ERR_CODE_OK.into(), b"");
            drop(conn);
        }
        if let Some(endpoint) = endpoint {
            endpoint.close(CLOSE_ERR_CODE_OK.into(), b"");
            drop(endpoint);
        }
        resources.finish_race_drivers(drivers, Instant::now()).await;
        drop(memory_guard);
    }

    #[allow(
        clippy::too_many_lines,
        reason = "direct TUIC establishment selects single-target preservation vs Q1 staggered Happy Eyeballs racing with deterministic loser teardown"
    )]
    async fn establish_direct_quic(
        &self,
        ctx: &TuicDirectDialContext<'_>,
        cancel: &CancellationToken,
    ) -> Result<
        (
            quinn::Endpoint,
            quinn::Connection,
            Option<quinn::ZeroRttAccepted>,
            crate::PathLease,
            Option<Arc<SessionTasks>>,
        ),
        VlessRawFailure,
    > {
        let seed_target = self
            .resolve_initial_server(ctx.deadline, cancel, ctx.scope)
            .await?;
        let seed_remote = seed_target.pool_or_peer_socket_addr();
        let detour_domain = seed_target.detour_domain();
        let has_static_hopping_ips = self
            .inner
            .plan
            .hopping()
            .is_some_and(|hopping| !hopping.ips.is_empty());

        let candidates = if detour_domain.is_some() || has_static_hopping_ips {
            vec![seed_remote]
        } else {
            let raw_candidates: &[SocketAddr] = match &seed_target {
                crate::server_resolution::ResolvedServerTarget::Socket { candidates, .. }
                    if !candidates.is_empty() =>
                {
                    candidates
                }
                _ => std::slice::from_ref(&seed_remote),
            };
            let selected = crate::dial_failover::select_failover_socket_addrs_with_strategy(
                raw_candidates,
                self.inner.ip_strategy,
            );
            if selected.is_empty() {
                vec![seed_remote]
            } else {
                selected
            }
        };

        if candidates.len() <= 1 {
            let target_remote = candidates.first().copied().unwrap_or(seed_remote);
            ctx.resources
                .reserve_window(
                    &self.inner.memory_budget,
                    ctx.cost,
                    "tuic",
                    self.inner.platform.outbound_tag(),
                )
                .await?;
            let TuicDialedTransport {
                remote,
                endpoint_socket,
                initial_lease,
                hopping_guard,
            } = self
                .dial_direct_candidate_socket(
                    target_remote,
                    detour_domain.as_ref(),
                    ctx.sock_quic,
                    ctx.authority,
                    ctx.deadline,
                    cancel,
                    ctx.scope,
                    ctx.driver_tasks,
                )
                .await?;
            if let Some(hopper) = hopping_guard
                && ctx.resources.install_hopper(hopper).is_err()
            {
                return Err(failure(Phase::Connect, Kind::Internal));
            }
            let endpoint_config = if ctx.chrome_parrot {
                quinn::EndpointConfig::chrome_parrot()
            } else {
                quinn::EndpointConfig::default()
            };
            let endpoint = quinn::Endpoint::new_with_abstract_socket(
                endpoint_config,
                None,
                endpoint_socket,
                ctx.driver_tasks.clone(),
            )
            .map_err(|e| VlessRawFailure::io(Phase::Connect, &e))?;
            let (conn, zero_rtt_accepted) = self
                .handshake_candidate_quic(
                    &endpoint,
                    remote,
                    &initial_lease,
                    ctx.transport,
                    ctx.known_expired,
                    true,
                    ctx.attempt_hs_deadline(),
                    cancel,
                )
                .await?;
            return Ok((endpoint, conn, zero_rtt_accepted, initial_lease, None));
        }

        let policy = crate::quic_happy_eyeballs::QuicHappyEyeballsPolicy::default();
        let detour_domain_ref = detour_domain.as_ref();
        let race_result = crate::quic_happy_eyeballs::race_quic_candidates(
            candidates,
            policy,
            ctx.deadline,
            cancel,
            self.inner.pool.stop_signal(),
            |cand_remote, attempt_cancel, is_staggered| async move {
                let memory_guard = if is_staggered {
                    let Some(guard) = self.inner.memory_budget.try_reserve(ctx.cost) else {
                        return Err(TuicRaceAttemptError {
                            failure: failure(
                                Phase::Connect,
                                Kind::Platform(PlatformNetworkError::QuicMemoryLimit),
                            ),
                            denial: None,
                        });
                    };
                    guard
                } else {
                    let handoff = tokio::select! {
                        biased;
                        () = self.inner.pool.stop_signal().cancelled() => {
                            Err(failure(Phase::Connect, Kind::Cancelled))
                        }
                        () = attempt_cancel.cancelled() => {
                            Err(failure(Phase::Connect, Kind::Cancelled))
                        }
                        res = ctx
                            .resources
                            .claim_window_handoff(&self.inner.memory_budget, ctx.cost) => res.map_err(VlessRawFailure::from),
                    };
                    if let Err(err) = handoff {
                        return Err(TuicRaceAttemptError {
                            failure: err,
                            denial: None,
                        });
                    }
                    match self.inner.memory_budget.reserve(ctx.cost) {
                        Ok(guard) => guard,
                        Err(denial) => {
                            return Err(TuicRaceAttemptError {
                                failure: failure(
                                    Phase::Connect,
                                    Kind::Platform(PlatformNetworkError::QuicMemoryLimit),
                                ),
                                denial: Some(denial),
                            });
                        }
                    }
                };

                let attempt_drivers = ctx.resources.spawn_race_drivers();

                let dialed = match self
                    .dial_direct_candidate_socket(
                        cand_remote,
                        detour_domain_ref,
                        ctx.sock_quic,
                        ctx.authority,
                        ctx.deadline,
                        &attempt_cancel,
                        ctx.scope,
                        &attempt_drivers,
                    )
                    .await
                {
                    Ok(dialed) => dialed,
                    Err(err) => {
                        Self::cleanup_tuic_candidate(
                            ctx.resources,
                            None,
                            None,
                            None,
                            &attempt_drivers,
                            memory_guard,
                        )
                        .await;
                        return Err(TuicRaceAttemptError {
                            failure: err,
                            denial: None,
                        });
                    }
                };

                let TuicDialedTransport {
                    remote,
                    endpoint_socket,
                    initial_lease,
                    hopping_guard,
                } = dialed;
                if let Some(ref hopper) = hopping_guard {
                    ctx.resources.register_race_hopper(hopper);
                }

                let endpoint_config = if ctx.chrome_parrot {
                    quinn::EndpointConfig::chrome_parrot()
                } else {
                    quinn::EndpointConfig::default()
                };
                let endpoint = match quinn::Endpoint::new_with_abstract_socket(
                    endpoint_config,
                    None,
                    endpoint_socket,
                    attempt_drivers.clone(),
                ) {
                    Ok(endpoint) => endpoint,
                    Err(err) => {
                        Self::cleanup_tuic_candidate(
                            ctx.resources,
                            None,
                            None,
                            hopping_guard,
                            &attempt_drivers,
                            memory_guard,
                        )
                        .await;
                        return Err(TuicRaceAttemptError {
                            failure: VlessRawFailure::io(Phase::Connect, &err),
                            denial: None,
                        });
                    }
                };

                // Require real QUIC+TLS handshake completion while racing multiple candidates
                // so a cached 0-RTT session ticket cannot falsely elect a blackholed address.
                match self
                    .handshake_candidate_quic(
                        &endpoint,
                        remote,
                        &initial_lease,
                        ctx.transport,
                        ctx.known_expired,
                        false,
                        ctx.attempt_hs_deadline(),
                        &attempt_cancel,
                    )
                    .await
                {
                    Ok((conn, zero_rtt_accepted))
                        if !attempt_cancel.is_cancelled()
                            && !cancel.is_cancelled()
                            && !self.inner.pool.stop_signal().is_cancelled() =>
                    {
                        Ok(TuicEstablishedCandidate {
                            endpoint,
                            conn,
                            zero_rtt_accepted,
                            initial_lease,
                            hopping_guard,
                            drivers: attempt_drivers,
                            memory_guard,
                        })
                    }
                    Ok((conn, _)) => {
                        Self::cleanup_tuic_candidate(
                            ctx.resources,
                            Some(conn),
                            Some(endpoint),
                            hopping_guard,
                            &attempt_drivers,
                            memory_guard,
                        )
                        .await;
                        Err(TuicRaceAttemptError {
                            failure: failure(Phase::Connect, Kind::Cancelled),
                            denial: None,
                        })
                    }
                    Err(err) => {
                        Self::cleanup_tuic_candidate(
                            ctx.resources,
                            None,
                            Some(endpoint),
                            hopping_guard,
                            &attempt_drivers,
                            memory_guard,
                        )
                        .await;
                        Err(TuicRaceAttemptError {
                            failure: err,
                            denial: None,
                        })
                    }
                }
            },
            |err: &TuicRaceAttemptError| {
                crate::quic_happy_eyeballs::classify_vless_quic_failure(&err.failure)
            },
            |extra: TuicEstablishedCandidate| async move {
                Self::cleanup_tuic_candidate(
                    ctx.resources,
                    Some(extra.conn),
                    Some(extra.endpoint),
                    extra.hopping_guard,
                    &extra.drivers,
                    extra.memory_guard,
                )
                .await;
            },
        )
        .await;

        match race_result {
            Ok(winner) => {
                ctx.resources
                    .install_window(&self.inner.memory_budget, ctx.cost, winner.memory_guard)?;
                if let Some(hopper) = winner.hopping_guard {
                    ctx.resources.unregister_race_hopper(&hopper);
                    if ctx.resources.install_hopper(hopper).is_err() {
                        return Err(failure(Phase::Connect, Kind::Internal));
                    }
                }
                Ok((
                    winner.endpoint,
                    winner.conn,
                    winner.zero_rtt_accepted,
                    winner.initial_lease,
                    Some(winner.drivers),
                ))
            }
            Err(crate::quic_happy_eyeballs::QuicRaceError::Cancelled) => {
                Err(failure(Phase::Connect, Kind::Cancelled))
            }
            Err(crate::quic_happy_eyeballs::QuicRaceError::Deadline) => {
                Err(failure(Phase::Connect, Kind::Deadline))
            }
            Err(crate::quic_happy_eyeballs::QuicRaceError::NoCandidates) => {
                Err(failure(Phase::Connect, Kind::Internal))
            }
            Err(crate::quic_happy_eyeballs::QuicRaceError::Attempt(err)) => {
                if err.failure.kind == Kind::Platform(PlatformNetworkError::QuicMemoryLimit)
                    && let Some(denial) = err.denial
                {
                    self.inner.memory_budget.record_rejection(
                        denial,
                        "tuic",
                        "client",
                        self.inner.platform.outbound_tag(),
                    );
                }
                Err(err.failure)
            }
        }
    }

    async fn resolve_initial_server(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        scope: Option<crate::ResolverScope>,
    ) -> Result<crate::server_resolution::ResolvedServerTarget, VlessRawFailure> {
        let ep = self.inner.plan.endpoint();
        match self.inner.server_resolver.resolve_target(deadline, cancel, scope).await {
            Ok(target) => Ok(target),
            Err(crate::TcpDispatchError::DnsFailure)
                if self.inner.resolution_backend.is_none()
                    && self.inner.plan.discovery().is_none() =>
            {
                let AddressPlan::Domain(domain) = &ep.address else {
                    return Err(failure(Phase::Connect, Kind::Internal));
                };
                let dom_s = domain.as_str().to_owned();
                let dom_name = weneed_routing_core::DomainName::new(domain.clone())
                    .map_err(|_| failure(Phase::Connect, Kind::Internal))?;
                let raw_addrs: Vec<SocketAddr> = tokio::select! {
                    biased;
                    () = self.inner.pool.stop_signal().cancelled() => {
                        return Err(failure(Phase::Connect, Kind::Cancelled));
                    }
                    () = cancel.cancelled() => {
                        return Err(failure(Phase::Connect, Kind::Cancelled));
                    }
                    () = tokio::time::sleep_until(deadline.into()) => {
                        return Err(failure(Phase::Connect, Kind::Deadline));
                    }
                    res = tokio::net::lookup_host((dom_s, ep.port)) => {
                        res.map_err(|e| VlessRawFailure::io(Phase::Connect, &e))?.collect()
                    }
                };
                let candidates: Box<[SocketAddr]> =
                    crate::dial_failover::select_failover_socket_addrs_with_strategy(
                        &raw_addrs,
                        self.inner.ip_strategy,
                    )
                    .into_boxed_slice();
                let addr = candidates
                    .first()
                    .copied()
                    .ok_or_else(|| failure(Phase::Connect, Kind::Internal))?;
                Ok(crate::server_resolution::ResolvedServerTarget::Socket {
                    addr,
                    candidates,
                    effective_host: weneed_routing_core::Host::Domain(dom_name),
                    scope,
                })
            }
            Err(crate::TcpDispatchError::Cancelled) => Err(failure(Phase::Connect, Kind::Cancelled)),
            Err(crate::TcpDispatchError::DeadlineExceeded) => {
                Err(failure(Phase::Connect, Kind::Deadline))
            }
            Err(crate::TcpDispatchError::Platform(err)) => Err(platform_error(err)),
            Err(_) => Err(failure(Phase::Connect, Kind::Internal)),
        }
    }

    fn select_sni_host(&self, remote: &SocketAddr) -> String {
        if let Some(sni) = self
            .inner
            .plan
            .tls()
            .server_name
            .as_deref()
            .filter(|s| !s.is_empty())
        {
            return sni.to_owned();
        }
        if let AddressPlan::Domain(domain) = &self.inner.plan.endpoint().address {
            return domain.as_str().to_owned();
        }
        remote.ip().to_string()
    }

    fn prepare_udp_socket(
        &self,
        remote: SocketAddr,
        deadline: Instant,
        cancel: &CancellationToken,
        scope: Option<crate::ResolverScope>,
    ) -> Result<PreparedUdpSocket, VlessRawFailure> {
        self.inner
            .platform
            .prepare_shared_quic_udp(
                PlatformNetworkPurpose::TuicUdp,
                remote,
                self.inner.dial_sources.for_address(remote.ip()),
                deadline,
                cancel,
                scope,
            )
            .map_err(platform_error)
    }

    /// Opens a proxied TUIC TCP stream to `target`.
    ///
    /// # Errors
    /// Returns [`VlessRawFailure`] if TCP relay is disabled, establishing/opening the QUIC stream fails,
    /// or writing the TUIC `Connect` header fails.
    pub async fn begin_scoped(
        &self,
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: Arc<RawSessionFacts>,
        scope: Option<crate::ResolverScope>,
    ) -> Result<TuicUploadReady, VlessRawFailure> {
        let err_facts = Arc::clone(&facts);
        async move {
            if !self.inner.plan.tcp_relay() {
                return Err(failure(Phase::Connect, Kind::Internal));
            }
            let session = self.get_or_connect(false, deadline, cancel, scope).await?;
            let (session, (mut send, recv)) = if let Ok(pair) = session.conn.open_bi().await {
                (session, pair)
            } else {
                session.retired.store(true, Ordering::Release);
                let retry = self.get_or_connect(false, deadline, cancel, scope).await?;
                let pair = retry.conn.open_bi().await.map_err(|e| {
                    VlessRawFailure::io(Phase::Connect, &io::Error::other(e.to_string()))
                })?;
                (retry, pair)
            };
            let addr = TuicAddress::from_destination(target)
                .map_err(|e| VlessRawFailure::io(Phase::Connect, &e))?;
            let header =
                encode_connect(&addr).map_err(|e| VlessRawFailure::io(Phase::Connect, &e))?;
            send.write_all(&header)
                .await
                .map_err(|e| VlessRawFailure::io(Phase::Connect, &io::Error::other(e.to_string())))?;

            let op_guard = ActiveOpGuard::acquire(self.inner.pool.retain_stream(Arc::clone(&session)));
            let sid = send.id().index();
            Ok(TuicUploadReady {
                reader: TuicClientReader {
                    recv,
                    facts: Arc::clone(&facts),
                    counters: Arc::clone(&self.inner.counters),
                    _op_guard: Arc::clone(&op_guard),
                },
                writer: TuicClientWriter {
                    send,
                    session_id: format!("tuic-{sid}"),
                    facts,
                    counters: Arc::clone(&self.inner.counters),
                    finished_upload: None,
                    closed: false,
                    _op_guard: op_guard,
                },
                network_lease_id: None,
            })
        }
        .await
        .map_err(|err| crate::vless_raw_state::record_protocol_failure(&err_facts, err, "tuic"))
    }

    #[cfg(feature = "udp-relay")]
    /// Opens a TUIC UDP connection targeting `target`.
    ///
    /// # Errors
    /// Returns [`UdpDispatchError`] if UDP relay is disabled or setting up the association fails.
    pub async fn open_udp(
        &self,
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        scope: Option<crate::ResolverScope>,
    ) -> Result<UdpConnection, UdpDispatchError> {
        self.open_udp_with_mode(target, false, deadline, cancel, scope)
            .await
    }

    #[cfg(feature = "udp-relay")]
    /// Opens a TUIC UDP connection with optional multi-target Full-Cone mode.
    ///
    /// # Errors
    /// Returns [`UdpDispatchError`] if UDP relay is unsupported or opening the TUIC/UoT association fails.
    #[allow(
        clippy::too_many_lines,
        reason = "handles Native/Quic association setup and SingUotV1/V2 bidirectional framing setup"
    )]
    pub async fn open_udp_with_mode(
        &self,
        target: &Destination,
        allow_multi_target: bool,
        deadline: Instant,
        cancel: &CancellationToken,
        scope: Option<crate::ResolverScope>,
    ) -> Result<UdpConnection, UdpDispatchError> {
        if !self.inner.plan.udp_relay() {
            return Err(UdpDispatchError::Unsupported);
        }
        let mode = self.inner.plan.udp_encoding();
        let target_dest = Destination::new(Network::Udp, target.host().clone(), target.port());
        match mode {
            TuicUdpEncoding::Native | TuicUdpEncoding::Quic => {
                let target_addr =
                    TuicAddress::from_destination(&target_dest).map_err(|_| UdpDispatchError::Wire)?;
                let session = self
                    .get_or_connect(true, deadline, cancel, scope)
                    .await
                    .map_err(UdpDispatchError::from_carrier_failure)?;
                let (session, assoc_id) = if let Some(id) = session.alloc_assoc_id() {
                    (session, id)
                } else {
                    session.retired.store(true, Ordering::Release);
                    let fresh = self
                        .get_or_connect(true, deadline, cancel, scope)
                        .await
                        .map_err(UdpDispatchError::from_carrier_failure)?;
                    let aid = fresh.alloc_assoc_id().ok_or(UdpDispatchError::Wire)?;
                    (fresh, aid)
                };
                if mode == TuicUdpEncoding::Native && session.conn.max_datagram_size().is_none() {
                    return Err(UdpDispatchError::Unsupported);
                }
                let (tx, rx) = mpsc::channel(128);
                session
                    .udp_sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(assoc_id, tx);
                let op_guard = ActiveOpGuard::acquire(self.inner.pool.retain_stream(Arc::clone(&session)));
                let dissociated = Arc::new(AtomicBool::new(false));
                let reader = TuicUdpReader::Packet {
                    assoc_id,
                    rx,
                    session: Arc::clone(&session),
                    dissociated: Arc::clone(&dissociated),
                    _op_guard: Arc::clone(&op_guard),
                };
                let writer = TuicUdpWriter::Packet {
                    assoc_id,
                    target_addr,
                    mode,
                    configured_payload_cap: self.inner.plan.max_udp_payload_bytes(),
                    session,
                    dissociated,
                    _op_guard: op_guard,
                };
                Ok(tuic_udp_connection(reader, writer, allow_multi_target))
            }
            TuicUdpEncoding::SingUotV2 | TuicUdpEncoding::SingUotV1 => {
                let session = self
                    .get_or_connect(false, deadline, cancel, scope)
                    .await
                    .map_err(UdpDispatchError::from_carrier_failure)?;
                let (mut send, recv) = session
                    .conn
                    .open_bi()
                    .await
                    .map_err(|_| UdpDispatchError::Wire)?;
                let use_multi = mode == TuicUdpEncoding::SingUotV1 || allow_multi_target;
                let magic_dom = if mode == TuicUdpEncoding::SingUotV2 {
                    UOT_V2_MAGIC_DOMAIN
                } else {
                    UOT_V1_MAGIC_DOMAIN
                };
                let mut init = encode_connect(&TuicAddress::Domain(magic_dom.to_owned(), 0))
                    .map_err(|_| UdpDispatchError::Wire)?;
                let mut fixed_addr = Vec::new();
                if mode == TuicUdpEncoding::SingUotV2 {
                    if use_multi {
                        init.push(0x00); // isConnect = 0 (multi-target Full-Cone datagram mode)
                        let dummy = Destination::new(
                            Network::Udp,
                            weneed_routing_core::Host::Ip(std::net::IpAddr::V4(
                                std::net::Ipv4Addr::UNSPECIFIED,
                            )),
                            0,
                        );
                        encode_socks5_addr(&mut init, &dummy).map_err(|_| UdpDispatchError::Wire)?;
                        encode_addr_parser_dest(&mut fixed_addr, &target_dest)
                            .map_err(|_| UdpDispatchError::Wire)?;
                    } else {
                        init.push(0x01); // isConnect = 1
                        encode_socks5_addr(&mut init, &target_dest)
                            .map_err(|_| UdpDispatchError::Wire)?;
                    }
                } else {
                    encode_addr_parser_dest(&mut fixed_addr, &target_dest)
                        .map_err(|_| UdpDispatchError::Wire)?;
                }
                send.write_all(&init).await.map_err(|_| UdpDispatchError::Wire)?;
                let op_guard = ActiveOpGuard::acquire(self.inner.pool.retain_stream(Arc::clone(&session)));
                let (rd_half, wr_half) = tokio::io::split(QuicBiIo { recv, send });
                let (reader, writer) = if use_multi {
                    (
                        TuicUdpReader::UotMulti {
                            reader: UotMultiReader::new(TokioUotIo(rd_half)),
                            _op_guard: Arc::clone(&op_guard),
                        },
                        TuicUdpWriter::UotMulti {
                            io: wr_half,
                            fixed_addr,
                            _op_guard: op_guard,
                        },
                    )
                } else {
                    (
                        TuicUdpReader::UotV2Connect {
                            reader: UotLengthReader::new(TokioUotIo(rd_half)),
                            _op_guard: Arc::clone(&op_guard),
                        },
                        TuicUdpWriter::UotV2Connect {
                            io: wr_half,
                            _op_guard: op_guard,
                        },
                    )
                };
                Ok(tuic_udp_connection(reader, writer, allow_multi_target && use_multi))
            }
        }
    }
}

#[cfg(feature = "udp-relay")]
struct TuicUdpReaderAdapter(TuicUdpReader);

#[cfg(feature = "udp-relay")]
impl crate::udp_hooks::ProtocolUdpReader for TuicUdpReaderAdapter {
    fn recv(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<
        '_,
        Result<Vec<u8>, crate::udp_hooks::UdpDispatchError>,
    > {
        Box::pin(async move { self.0.recv().await.map_err(Into::into) })
    }
}

#[cfg(feature = "udp-relay")]
struct TuicUdpWriterAdapter(TuicUdpWriter);

#[cfg(feature = "udp-relay")]
impl crate::udp_hooks::ProtocolUdpWriter for TuicUdpWriterAdapter {
    fn send<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> crate::native_socks_transport::NativeFuture<
        'a,
        Result<(), crate::udp_hooks::UdpDispatchError>,
    > {
        Box::pin(async move { self.0.send(payload).await.map_err(Into::into) })
    }
    fn close(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<
        '_,
        Result<(), crate::udp_hooks::UdpDispatchError>,
    > {
        Box::pin(async move { self.0.close().await.map_err(Into::into) })
    }
    fn finish(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<
        '_,
        Result<(), crate::udp_hooks::UdpDispatchError>,
    > {
        Box::pin(async move { self.0.close().await.map_err(Into::into) })
    }
}

#[cfg(feature = "udp-relay")]
struct TuicMultiReaderAdapter(TuicUdpReader);

#[cfg(feature = "udp-relay")]
impl crate::udp_hooks::ProtocolMultiTargetUdpReader for TuicMultiReaderAdapter {
    fn recv_with_addr(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<
        '_,
        Result<(Destination, Vec<u8>), crate::udp_hooks::UdpDispatchError>,
    > {
        Box::pin(async move { self.0.recv_with_addr().await.map_err(Into::into) })
    }
}

#[cfg(feature = "udp-relay")]
struct TuicMultiWriterAdapter(TuicUdpWriter);

#[cfg(feature = "udp-relay")]
impl crate::udp_hooks::ProtocolMultiTargetUdpWriter for TuicMultiWriterAdapter {
    fn send_to<'a>(
        &'a mut self,
        target: &'a Destination,
        payload: &'a [u8],
    ) -> crate::native_socks_transport::NativeFuture<
        'a,
        Result<(), crate::udp_hooks::UdpDispatchError>,
    > {
        Box::pin(async move { self.0.send_to(target, payload).await.map_err(Into::into) })
    }
    fn close(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<
        '_,
        Result<(), crate::udp_hooks::UdpDispatchError>,
    > {
        Box::pin(async move { self.0.close().await.map_err(Into::into) })
    }
}

#[cfg(feature = "udp-relay")]
struct TuicUdpConnectionAdapter {
    reader: TuicUdpReader,
    writer: TuicUdpWriter,
    allow_multi_target: bool,
}

#[cfg(feature = "udp-relay")]
impl crate::udp_hooks::ProtocolUdpConnection for TuicUdpConnectionAdapter {
    fn lease(&self) -> Option<crate::PathLease> {
        None
    }
    fn split_boxed(
        self: Box<Self>,
    ) -> (crate::udp_hooks::UdpReader, crate::udp_hooks::UdpWriter) {
        let conn = *self;
        (
            crate::udp_hooks::UdpReader::new(Box::new(TuicUdpReaderAdapter(conn.reader))),
            crate::udp_hooks::UdpWriter::new(Box::new(TuicUdpWriterAdapter(conn.writer))),
        )
    }
    fn try_into_multi_target(
        self: Box<Self>,
    ) -> Result<
        (
            Box<dyn crate::udp_hooks::ProtocolMultiTargetUdpReader>,
            Box<dyn crate::udp_hooks::ProtocolMultiTargetUdpWriter>,
        ),
        Box<dyn crate::udp_hooks::ProtocolUdpConnection>,
    > {
        if self.allow_multi_target && self.reader.supports_multi_target() {
            let conn = *self;
            Ok((
                Box::new(TuicMultiReaderAdapter(conn.reader)),
                Box::new(TuicMultiWriterAdapter(conn.writer)),
            ))
        } else {
            Err(self)
        }
    }
    fn as_any(&self) -> &(dyn std::any::Any + Send) {
        self
    }
    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any + Send> {
        self
    }
}

#[cfg(feature = "udp-relay")]
fn tuic_udp_connection(
    reader: TuicUdpReader,
    writer: TuicUdpWriter,
    allow_multi_target: bool,
) -> crate::udp_hooks::UdpConnection {
    crate::udp_hooks::UdpConnection::from_boxed(Box::new(TuicUdpConnectionAdapter {
        reader,
        writer,
        allow_multi_target,
    }))
}

fn resolve_client_cert_not_after(
    resolver: Option<&LiveClientCertResolver>,
    static_not_after: Option<i64>,
) -> Option<i64> {
    if let Some(resolver) = resolver {
        use rustls::client::ResolvesClientCert as _;
        if let Some(certified) = resolver.resolve(&[], &[]) {
            return certified
                .cert
                .iter()
                .filter_map(|der| cert_not_after_unix_secs(der.as_ref()))
                .min();
        }
    }
    static_not_after
}

fn update_cert_not_after(
    conn: &quinn::Connection,
    peer_expiry_policy: &weneed_tls_certs::raw_tls_config::PeerCertExpiryPolicy,
    client_not_after: Option<i64>,
    session_not_after: &AtomicI64,
    endpoint_not_after: &AtomicI64,
) {
    let peer_certs = conn
        .peer_identity()
        .and_then(|any| any.downcast::<Vec<CertificateDer<'static>>>().ok());
    let peer_slice = peer_certs.as_deref().map(Vec::as_slice);
    let server_min = peer_expiry_policy
        .enforces_peer_expiry(peer_slice)
        .then(|| {
            peer_slice.and_then(
                weneed_tls_certs::raw_tls_config::min_cert_chain_not_after_unix_secs,
            )
        })
        .flatten();
    let combined = match (server_min, client_not_after) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    if let Some(val) = combined {
        session_not_after.store(val, Ordering::Release);
    }
    // Store only server peer notAfter on the shared endpoint so live clientCert rotation
    // is never poisoned by an old client cert's expiry snapshot.
    if let Some(val) = server_min {
        endpoint_not_after.store(val, Ordering::Release);
    }
}

pub struct TuicUploadReady {
    pub reader: TuicClientReader,
    pub writer: TuicClientWriter,
    network_lease_id: Option<u64>,
}

impl TuicUploadReady {
    #[must_use]
    pub const fn network_lease_id(&self) -> Option<u64> {
        self.network_lease_id
    }
}

pub struct TuicClientReader {
    recv: quinn::RecvStream,
    facts: Arc<RawSessionFacts>,
    counters: Arc<RawCounters>,
    _op_guard: Arc<ActiveOpGuard>,
}

impl NativeSocksRead for TuicClientReader {
    async fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        match crate::vless_raw_io::observed(self.recv.read(output), &self.counters.reads).await {
            Ok(Some(n)) => {
                self.facts.update(|s| {
                    s.payload_read_bytes += n as u64;
                });
                Ok(n)
            }
            Ok(None) => Ok(0),
            Err(err) => Err(io::Error::other(format!("TUIC QUIC recv error: {err}"))),
        }
    }
}

pub struct TuicClientWriter {
    send: quinn::SendStream,
    session_id: String,
    facts: Arc<RawSessionFacts>,
    counters: Arc<RawCounters>,
    finished_upload: Option<VlessRawUploadEnd>,
    closed: bool,
    _op_guard: Arc<ActiveOpGuard>,
}

impl TuicClientWriter {
    fn send_fin(&mut self) -> VlessRawUploadEnd {
        if let Some(obs) = self.finished_upload {
            return obs;
        }
        let _ = self.send.finish();
        let at = Instant::now();
        self.facts.update(|s| s.write_shutdown_at = Some(at));
        let obs = VlessRawUploadEnd::TuicStreamClosed { at };
        self.finished_upload = Some(obs);
        obs
    }
}

impl NativeSocksWrite for TuicClientWriter {
    fn session_id(&self) -> Option<&str> {
        Some(&self.session_id)
    }

    async fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.is_empty() {
            return Ok(0);
        }
        if self.closed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let n = crate::vless_raw_io::observed(self.send.write(input), &self.counters.writes)
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
        self.facts.update(|s| {
            s.payload_write_accepted_bytes += n as u64;
            s.payload_write_uncertain_bytes = None;
            if s.first_payload_write_at.is_none() {
                s.first_payload_write_at = Some(Instant::now());
            }
        });
        Ok(n)
    }


    #[allow(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        reason = "NativeSocksWrite trait requires async fn; closing a QUIC send stream is synchronous"
    )]
    async fn close_session(&mut self) -> io::Result<()> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        let _ = self.send_fin();
        Ok(())
    }

    fn abort_session(&self) {
        self.facts.cancellation.cancel();
    }
}

impl NativeStreamingWrite for TuicClientWriter {
    type EndObservation = VlessRawUploadEnd;

    fn whole_connection_close(&self) -> bool {
        false
    }

    fn response_end_stops_upload(&self) -> bool {
        false
    }

    #[allow(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        reason = "NativeStreamingWrite trait requires async fn; finishing a QUIC send stream is synchronous"
    )]
    async fn finish_upload(&mut self) -> io::Result<VlessRawUploadEnd> {
        Ok(self.send_fin())
    }
}

impl CaptureNativeWrite<TuicClientWriter> for AsyncRawSocksSessionReport {
    fn capture_write(
        &mut self,
        writer: &TuicClientWriter,
        admitted_at: Instant,
    ) -> Option<Instant> {
        self.capture_writer_facts(&writer.facts, admitted_at)
    }
}

impl StreamingRelayReport<TuicClientWriter> for AsyncRawSocksSessionReport {
    fn upload_eof(&mut self, at: Instant, admitted_at: Instant) {
        self.upload_eof = Some(at.saturating_duration_since(admitted_at));
    }

    fn upload_finished(&mut self, observation: VlessRawUploadEnd, _admitted_at: Instant) {
        self.upload_end = Some(observation);
    }

    fn streaming_closed() -> Self::End {
        Self::End::DirectionsClosed
    }
}

#[cfg(feature = "udp-relay")]
pub enum TuicUdpReader {
    Packet {
        assoc_id: u16,
        rx: mpsc::Receiver<(TuicAddress, Vec<u8>)>,
        session: Arc<PooledSession>,
        dissociated: Arc<AtomicBool>,
        _op_guard: Arc<ActiveOpGuard>,
    },
    UotV2Connect {
        reader: UotLengthReader<TokioUotIo<tokio::io::ReadHalf<QuicBiIo>>>,
        _op_guard: Arc<ActiveOpGuard>,
    },
    UotMulti {
        reader: UotMultiReader<TokioUotIo<tokio::io::ReadHalf<QuicBiIo>>>,
        _op_guard: Arc<ActiveOpGuard>,
    },
}

#[cfg(feature = "udp-relay")]
impl TuicUdpReader {
    #[must_use]
    pub const fn supports_multi_target(&self) -> bool {
        matches!(self, Self::Packet { .. } | Self::UotMulti { .. })
    }

    /// Receives one UDP payload from this TUIC association or `UoT` stream.
    ///
    /// # Errors
    /// Returns an error if the underlying association closes or reading fails.
    pub async fn recv(&mut self) -> io::Result<Vec<u8>> {
        match self {
            Self::Packet { rx, session, .. } => weneed_quic_transport::runtime::receive_packet(&session.conn, rx)
                .await
                .map(|(_, data)| data),
            Self::UotV2Connect { reader, .. } => reader.recv().await,
            Self::UotMulti { reader, .. } => reader.recv().await.map(|(_, data)| data),
        }
    }

    /// Receives one packet preserving its original source [`Destination`] for shared
    /// multi-target Full-Cone / `udpAssociationMode` handling.
    ///
    /// # Errors
    /// Returns an error if the association closes, reading fails, or the stream is connected `sing-UoTv2`.
    pub async fn recv_with_addr(&mut self) -> io::Result<(Destination, Vec<u8>)> {
        match self {
            Self::Packet { rx, session, .. } => loop {
                let (addr, data) = weneed_quic_transport::runtime::receive_packet(&session.conn, rx).await?;
                if let Some(dest) = addr.to_destination(Network::Udp) {
                    return Ok((dest, data));
                }
            },
            Self::UotMulti { reader, .. } => reader.recv().await,
            Self::UotV2Connect { .. } => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "connected TUIC sing-UoTv2 does not support multi-target framing",
            )),
        }
    }
}

#[cfg(feature = "udp-relay")]
impl Drop for TuicUdpReader {
    fn drop(&mut self) {
        if let Self::Packet {
            assoc_id,
            session,
            dissociated,
            ..
        } = self
        {
            session
                .udp_sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(assoc_id);
            if !dissociated.swap(true, Ordering::AcqRel) {
                session
                    .cmd_writer
                    .spawn_send(encode_dissociate(*assoc_id).to_vec());
            }
        }
    }
}

#[cfg(feature = "udp-relay")]
pub enum TuicUdpWriter {
    Packet {
        assoc_id: u16,
        target_addr: TuicAddress,
        mode: TuicUdpEncoding,
        configured_payload_cap: Option<u16>,
        session: Arc<PooledSession>,
        dissociated: Arc<AtomicBool>,
        _op_guard: Arc<ActiveOpGuard>,
    },
    UotV2Connect {
        io: tokio::io::WriteHalf<QuicBiIo>,
        _op_guard: Arc<ActiveOpGuard>,
    },
    UotMulti {
        io: tokio::io::WriteHalf<QuicBiIo>,
        fixed_addr: Vec<u8>,
        _op_guard: Arc<ActiveOpGuard>,
    },
}

#[cfg(feature = "udp-relay")]
impl TuicUdpWriter {
    async fn send_packet_to(
        assoc_id: u16,
        target_addr: &TuicAddress,
        mode: TuicUdpEncoding,
        configured_payload_cap: Option<u16>,
        session: &PooledSession,
        payload: &[u8],
    ) -> io::Result<()> {
        let pid = session.next_packet_id.fetch_add(1, Ordering::Relaxed);
        match mode {
            TuicUdpEncoding::Native => {
                let max_dgram = session
                    .conn
                    .max_datagram_size()
                    .unwrap_or(DEFAULT_MAX_DATAGRAM_FRAME_SIZE);
                let chunks = encode_packet_datagrams(
                    assoc_id,
                    pid,
                    target_addr,
                    payload,
                    max_dgram,
                    configured_payload_cap,
                )?;
                for chunk in chunks {
                    session
                        .conn
                        .send_datagram(chunk)
                        .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
                }
                Ok(())
            }
            TuicUdpEncoding::Quic => {
                let frame = encode_packet_uni(assoc_id, pid, target_addr, payload)?;
                session.cmd_writer.send_await(frame).await
            }
            TuicUdpEncoding::SingUotV2 | TuicUdpEncoding::SingUotV1 => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid TUIC packet encoding mode",
            )),
        }
    }

    /// Sends one UDP payload to the default target of this TUIC association or `UoT` stream.
    ///
    /// # Errors
    /// Returns an error if the payload exceeds 64 KiB or writing to the QUIC session fails.
    pub async fn send(&mut self, payload: &[u8]) -> io::Result<()> {
        match self {
            Self::Packet {
                assoc_id,
                target_addr,
                mode,
                configured_payload_cap,
                session,
                ..
            } => {
                Self::send_packet_to(
                    *assoc_id,
                    target_addr,
                    *mode,
                    *configured_payload_cap,
                    session,
                    payload,
                )
                .await
            }
            Self::UotV2Connect { io, .. } => {
                let plen = u16::try_from(payload.len())
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "UDP payload > 64KiB"))?;
                let mut buf = Vec::with_capacity(2 + payload.len());
                buf.extend_from_slice(&plen.to_be_bytes());
                buf.extend_from_slice(payload);
                io.write_all(&buf).await?;
                io.flush().await
            }
            Self::UotMulti { io, fixed_addr, .. } => {
                let plen = u16::try_from(payload.len())
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "UDP payload > 64KiB"))?;
                let mut buf = Vec::with_capacity(fixed_addr.len() + 2 + payload.len());
                buf.extend_from_slice(fixed_addr);
                buf.extend_from_slice(&plen.to_be_bytes());
                buf.extend_from_slice(payload);
                io.write_all(&buf).await?;
                io.flush().await
            }
        }
    }

    /// Sends one UDP packet addressed to `target` over this shared TUIC association or `UoT` stream.
    ///
    /// # Errors
    /// Returns an error if the stream does not support multi-target framing, the payload exceeds 64 KiB,
    /// or writing to the QUIC session fails.
    pub async fn send_to(&mut self, target: &Destination, payload: &[u8]) -> io::Result<()> {
        match self {
            Self::Packet {
                assoc_id,
                mode,
                configured_payload_cap,
                session,
                ..
            } => {
                let wire_addr = TuicAddress::from_destination(target)?;
                Self::send_packet_to(
                    *assoc_id,
                    &wire_addr,
                    *mode,
                    *configured_payload_cap,
                    session,
                    payload,
                )
                .await
            }
            Self::UotMulti { io, .. } => {
                let plen = u16::try_from(payload.len())
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "UDP payload > 64KiB"))?;
                let mut buf = Vec::with_capacity(64 + 2 + payload.len());
                encode_addr_parser_dest(&mut buf, target)?;
                buf.extend_from_slice(&plen.to_be_bytes());
                buf.extend_from_slice(payload);
                io.write_all(&buf).await?;
                io.flush().await
            }
            Self::UotV2Connect { .. } => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "connected TUIC sing-UoTv2 does not support multi-target framing",
            )),
        }
    }

    /// Dissociates the UDP association or shuts down the `UoT` write half.
    ///
    /// # Errors
    /// Returns an error if shutting down the underlying `UoT` stream fails.
    pub async fn close(&mut self) -> io::Result<()> {
        match self {
            Self::Packet {
                assoc_id,
                session,
                dissociated,
                ..
            } => {
                session
                    .udp_sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(assoc_id);
                if !dissociated.swap(true, Ordering::AcqRel) {
                    let _ = session
                        .cmd_writer
                        .send_await(encode_dissociate(*assoc_id).to_vec())
                        .await;
                }
                Ok(())
            }
            Self::UotV2Connect { io, .. } | Self::UotMulti { io, .. } => io.shutdown().await,
        }
    }
}

fn failure(phase: Phase, kind: Kind) -> VlessRawFailure {
    VlessRawFailure::new(phase, kind).with_protocol("tuic")
}

fn platform_error(err: PlatformNetworkError) -> VlessRawFailure {
    failure(Phase::Connect, Kind::Platform(err))
}

#[cfg(test)]
#[path = "happy_eyeballs_tests.rs"]
mod happy_eyeballs_tests;
