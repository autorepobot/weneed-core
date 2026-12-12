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
use crate::dial_detour::PlatformNetworkDetourExt as _;

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use rustls::ClientConfig;
use rustls::pki_types::CertificateDer;
#[cfg(feature = "tun-tcp")]
use tokio::io::AsyncWriteExt;
use tokio::sync::{Mutex as AsyncMutex, Semaphore, mpsc};
use tokio::task::JoinSet;
use weneed_config_adapter::{
    AddressPlan, DirectDialSources, GeneralQuicLimits, NativeQuicCongestion,
    NativeQuicGeneralPlan, NativeTuicOutboundPlan, TuicUdpEncoding,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{AddressSelector, Destination, Network};

use super::protocol::{
    CLOSE_ERR_CODE_OK, CMD_HEARTBEAT, CMD_PACKET, DEFAULT_MAX_DATAGRAM_FRAME_SIZE,
    InboundDatagram, TUIC_VERSION, TuicAddress, UdpFragments, decode_datagram,
    derive_ekm_token, encode_authenticate, encode_connect, encode_dissociate, encode_heartbeat,
    encode_packet_datagrams, encode_packet_uni, read_packet_uni_after_cmd,
};
use super::uot::{
    QuicBiIo, UOT_V1_MAGIC_DOMAIN, UOT_V2_MAGIC_DOMAIN, encode_addr_parser_dest,
    encode_socks5_addr,
};
#[cfg(feature = "tun-tcp")]
use crate::anytls_uot::{TokioUotIo, UotLengthReader, UotMultiReader};
use crate::ech_client::PreparedClientEch;
use crate::live_reload::{GenerationClientSessionStore, LiveClientCertResolver};
use crate::native_socks_transport::{
    CaptureNativeWrite, NativeSocksRead, NativeSocksWrite,
    NativeStreamingWrite, StreamingRelayReport,
};
use crate::ntp_sync::{NtpClock, system_now_unix_ms};
use crate::platform_network::PreparedUdpSocket;
use crate::quic_shared::{
    HopDialFn, HoppingUdpSocket, QuicMemoryBudget, QuicMemoryGuard, QuicTransportSpec,
    QuicWindowDefaults, build_transport_config, congestion_factory, sample_hop_destination,
};
use crate::raw_tls_config::{cert_not_after_unix_secs, load_client_identity};
use crate::rule_set_fetcher::{
    RemoteTlsClientOptions, build_remote_ech_outer_verifier, build_remote_tls_client_config,
};
use crate::socks_raw_async_session::AsyncRawSocksSessionReport;
#[cfg(feature = "tun-tcp")]
use crate::tun_udp_outbound::{TunUdpConnection, TunUdpError};
use crate::vless_raw_io::VlessRawUploadEnd;
use crate::vless_raw_native::VlessRawPrepareError;
use crate::vless_raw_state::{
    RawCounters, RawSessionFacts, VlessRawFailure, VlessRawFailureKind as Kind,
    VlessRawPhase as Phase,
};
use crate::{PlatformNetwork, PlatformNetworkError, PlatformNetworkPurpose};

const DEFAULT_DATAGRAM_BUFFER_BYTES: usize = 1_048_576;
const HEARTBEAT_DATAGRAM_BUFFER_BYTES: usize = 64 * 1024;
const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_SEND_WINDOW: u64 = 10_000_000;
const COMMAND_WRITER_CONCURRENCY: usize = 32;
const COMMAND_WRITE_DEADLINE: Duration = Duration::from_secs(3);

/// Global registry tracking active `TUIC` client outbound instances for orderly shutdown.
#[derive(Clone, Default)]
pub struct TuicRegistry {
    clients: Vec<(usize, TuicOutboundEndpoint)>,
}

impl TuicRegistry {
    pub fn register(&mut self, outbound_index: usize, endpoint: TuicOutboundEndpoint) {
        self.clients.push((outbound_index, endpoint));
    }

    pub async fn shutdown(&self) {
        for (_, ep) in &self.clients {
            ep.shutdown().await;
        }
    }
}

pub struct ActiveOpGuard {
    counter: Arc<AtomicU32>,
}

impl ActiveOpGuard {
    fn acquire(counter: &Arc<AtomicU32>) -> Arc<Self> {
        counter.fetch_add(1, Ordering::AcqRel);
        Arc::new(Self {
            counter: Arc::clone(counter),
        })
    }
}

impl Drop for ActiveOpGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Bounded-concurrency atomic `UniStream` command writer (`Authenticate` / `Packet` / `Dissociate`).
/// Once a command acquires admission, caller cancellation cannot abort a partial write + FIN.
#[derive(Clone)]
struct CommandWriter {
    conn: quinn::Connection,
    sem: Arc<Semaphore>,
}

impl CommandWriter {
    fn new(conn: quinn::Connection) -> Self {
        Self {
            conn,
            sem: Arc::new(Semaphore::new(COMMAND_WRITER_CONCURRENCY)),
        }
    }

    fn spawn_send(&self, data: Vec<u8>) {
        let conn = self.conn.clone();
        let sem = Arc::clone(&self.sem);
        tokio::spawn(async move {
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
        let handle = tokio::spawn(async move {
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
        });
        handle
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?
    }
}

struct TuicQuicRuntime {
    tasks: Mutex<JoinSet<()>>,
}

impl TuicQuicRuntime {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            tasks: Mutex::new(JoinSet::new()),
        })
    }

    fn abort_all(&self) {
        self.tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .abort_all();
    }

    async fn drain(&self, timeout: Duration) {
        let mut tasks = std::mem::take(
            &mut *self
                .tasks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        if tasks.is_empty() {
            return;
        }
        if tokio::time::timeout(timeout, async {
            while tasks.join_next().await.is_some() {}
        })
        .await
        .is_err()
        {
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
        }
    }
}

impl std::fmt::Debug for TuicQuicRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TuicQuicRuntime").finish_non_exhaustive()
    }
}

impl quinn::Runtime for TuicQuicRuntime {
    fn new_timer(&self, i: Instant) -> std::pin::Pin<Box<dyn quinn::AsyncTimer>> {
        quinn::Runtime::new_timer(&quinn::TokioRuntime, i)
    }

    fn spawn(&self, future: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>) {
        let mut tasks = self
            .tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while tasks.try_join_next().is_some() {}
        tasks.spawn(future);
    }

    fn wrap_udp_socket(
        &self,
        sock: std::net::UdpSocket,
    ) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
        quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, sock)
    }
}

type TuicUdpSessionMap = Arc<Mutex<HashMap<u16, mpsc::Sender<(TuicAddress, Vec<u8>)>>>>;

pub struct PooledSession {
    conn: quinn::Connection,
    endpoint: quinn::Endpoint,
    cmd_writer: CommandWriter,
    driver_tasks: Arc<TuicQuicRuntime>,
    aux_tasks: Mutex<JoinSet<()>>,
    _lease: crate::PathLease,
    hopping_guard: Option<Arc<HoppingUdpSocket>>,
    _mem_guard: QuicMemoryGuard,
    defrag: Arc<Mutex<UdpFragments>>,
    udp_sessions: TuicUdpSessionMap,
    active_ops: Arc<AtomicU32>,
    next_assoc_id: AtomicU32,
    next_packet_id: AtomicU16,
    tls_auth_gen: Option<(Arc<AtomicU64>, u64)>,
    cert_not_after_unix_secs: Arc<AtomicI64>,
    retired: AtomicBool,
    closed: AtomicBool,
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
            && !self.closed.load(Ordering::Acquire)
            && self.conn.close_reason().is_none()
            && !self.auth_gen_stale()
            && !self.cert_expired(now_secs)
            && (!for_udp_native_or_quic || !self.assoc_exhausted())
    }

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

    fn close_now(&self) {
        self.retired.store(true, Ordering::Release);
        if !self.closed.swap(true, Ordering::AcqRel) {
            if let Some(ref hopper) = self.hopping_guard {
                hopper.mark_closed();
            }
            self.conn.close(CLOSE_ERR_CODE_OK.into(), b"");
            self.endpoint.close(CLOSE_ERR_CODE_OK.into(), b"");
        }
    }
}

impl Drop for PooledSession {
    fn drop(&mut self) {
        self.close_now();
        self.aux_tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .abort_all();
        self.driver_tasks.abort_all();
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
            PlatformNetwork::default(),
            Arc::new(RawCounters::default()),
            None,
            Arc::new(weneed_routing_core::FirstAddress),
            NativeQuicGeneralPlan::default(),
            GeneralQuicLimits::default(),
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
                PlatformNetwork::default(),
                Arc::new(RawCounters::default()),
                None,
                Arc::new(weneed_routing_core::FirstAddress),
                NativeQuicGeneralPlan::default(),
                GeneralQuicLimits::default(),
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

        let reg = crate::live_reload::LiveReloadRegistry::new(
            &weneed_config_adapter::NativeTrustPlan::default(),
        )
        .unwrap();
        let _reg_guard = crate::live_reload::enter_prepare_scope(&reg);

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
            PlatformNetwork::default(),
            Arc::new(RawCounters::default()),
            None,
            Arc::new(weneed_routing_core::FirstAddress),
            NativeQuicGeneralPlan::default(),
            GeneralQuicLimits::default(),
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
    earliest_peer_not_after: Arc<AtomicI64>,
    ntp_clock: Mutex<Option<Arc<NtpClock>>>,
    sessions: AsyncMutex<Vec<Arc<PooledSession>>>,
    stop: CancellationToken,
}

/// Prepared `protocol: "tuic"` outbound dispatcher endpoint.
#[derive(Clone)]
pub struct TuicOutboundEndpoint {
    inner: Arc<EndpointInner>,
}

impl TuicOutboundEndpoint {
    /// Prepares a TUIC client outbound endpoint with default dial options.
    ///
    /// # Errors
    /// Returns [`VlessRawPrepareError`] if TLS or ECH client configuration fails.
    pub fn prepare(
        plan: &NativeTuicOutboundPlan,
        platform: PlatformNetwork,
        counters: Arc<RawCounters>,
        resolution_backend: Option<crate::server_resolution::ServerResolutionBackend>,
        selector: Arc<dyn AddressSelector>,
        general_quic: NativeQuicGeneralPlan,
        quic_limits: GeneralQuicLimits,
    ) -> Result<Self, VlessRawPrepareError> {
        Self::prepare_with_dial(
            plan,
            None,
            platform,
            counters,
            resolution_backend,
            selector,
            general_quic,
            quic_limits,
        )
    }

    /// Prepares a TUIC client outbound endpoint with optional outbound dial options.
    ///
    /// # Errors
    /// Returns [`VlessRawPrepareError`] if TLS or ECH client configuration fails.
    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "public TUIC outbound preparation entry point takes explicit plan, dial, platform, resolver, QUIC, and live mTLS parameters"
    )]
    pub fn prepare_with_dial(
        plan: &NativeTuicOutboundPlan,
        dial_options: Option<&weneed_config_adapter::OutboundDialOptions>,
        platform: PlatformNetwork,
        counters: Arc<RawCounters>,
        resolution_backend: Option<crate::server_resolution::ServerResolutionBackend>,
        selector: Arc<dyn AddressSelector>,
        general_quic: NativeQuicGeneralPlan,
        quic_limits: GeneralQuicLimits,
    ) -> Result<Self, VlessRawPrepareError> {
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

        let registry = crate::live_reload::current_registry();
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
                memory_budget: crate::connection_budget::current_resource_budgets().map_or_else(
                    || QuicMemoryBudget::new(quic_limits.max_memory_bytes),
                    |budgets| Arc::clone(&budgets.quic_memory),
                ),
                quic_limits,
                tls_auth_gen,
                local_resumption,
                client_cert_resolver,
                static_client_cert_not_after,
                earliest_peer_not_after: Arc::new(AtomicI64::new(i64::MAX)),
                ntp_clock: Mutex::new(ntp_clock),
                sessions: AsyncMutex::new(Vec::new()),
                stop: CancellationToken::new(),
            }),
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
        self.inner.stop.cancel();
        let sessions: Vec<Arc<PooledSession>> = {
            let mut guard = self.inner.sessions.lock().await;
            guard.drain(..).collect()
        };
        for session in sessions {
            session.close_now();
            let mut aux = std::mem::take(
                &mut *session
                    .aux_tasks
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            );
            aux.abort_all();
            while aux.join_next().await.is_some() {}
            let drivers = Arc::clone(&session.driver_tasks);
            let _ = tokio::time::timeout(
                Duration::from_millis(100),
                session.endpoint.wait_idle(),
            )
            .await;
            drop(session);
            drivers.drain(Duration::from_secs(1)).await;
        }
    }

    async fn get_or_connect(
        &self,
        for_udp_native_or_quic: bool,
        deadline: Instant,
        cancel: &CancellationToken,
        scope: Option<crate::ResolverScope>,
    ) -> Result<Arc<PooledSession>, VlessRawFailure> {
        let max_open = self.inner.plan.quic().max_open_streams;
        let mut guard = self.inner.sessions.lock().await;
        // Prune dead sessions from pool list.
        guard.retain(|s| !s.closed.load(Ordering::Acquire) && s.conn.close_reason().is_none());

        let now_secs = self.now_unix_secs();
        if max_open == 0 {
            if let Some(existing) = guard
                .iter()
                .find(|s| s.is_usable(for_udp_native_or_quic, now_secs))
            {
                return Ok(Arc::clone(existing));
            }
            // Mark any stale primary connections retired so existing streams drain cleanly.
            for old in guard.iter() {
                old.retired.store(true, Ordering::Release);
            }
        } else if let Some(best) = guard
            .iter()
            .filter(|s| {
                s.is_usable(for_udp_native_or_quic, now_secs)
                    && s.active_ops.load(Ordering::Acquire) < max_open
            })
            .min_by_key(|s| s.active_ops.load(Ordering::Acquire))
        {
            return Ok(Arc::clone(best));
        }

        let session = self.establish_session(deadline, cancel, scope).await?;
        guard.push(Arc::clone(&session));
        Ok(session)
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
    ) -> Result<Arc<PooledSession>, VlessRawFailure> {
        if self.inner.stop.is_cancelled() || cancel.is_cancelled() {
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
        let (mut transport, cost) = build_transport_config(&QuicTransportSpec {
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
            default_send_window: DEFAULT_SEND_WINDOW,
            max_concurrent_bidi_streams: Some(256),
            max_concurrent_uni_streams: Some(256),
            congestion_override: Some(factory),
        });
        let dgram_buf = if self.inner.plan.udp_relay()
            && self.inner.plan.udp_encoding() == TuicUdpEncoding::Native
        {
            DEFAULT_DATAGRAM_BUFFER_BYTES
        } else {
            HEARTBEAT_DATAGRAM_BUFFER_BYTES
        };
        let chrome_parrot = self.inner.plan.tls().fingerprint
            == Some(weneed_config_adapter::BrowserFingerprint::Chrome133);
        if chrome_parrot {
            transport.chrome_parrot(true);
        }
        transport.datagram_receive_buffer_size(Some(dgram_buf));
        transport.datagram_send_buffer_size(dgram_buf);
        let transport = Arc::new(transport);

        let Some(mem_guard) = self.inner.memory_budget.try_reserve(cost) else {
            return Err(failure(Phase::Connect, Kind::Cancelled));
        };

        let ech_attempt = match &self.inner.ech {
            Some(ech) => Some(
                ech.resolve_async(&self.inner.base_tls_config, deadline)
                    .await
                    .map_err(|_| failure(Phase::Connect, Kind::Tls))?,
            ),
            None => None,
        };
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

        let effective_tls = ech_attempt
            .as_ref()
            .map_or_else(|| Arc::clone(&self.inner.base_tls_config), |a| Arc::clone(&a.config));
        let (client_cfg, allow_0rtt) = self.build_quinn_client_cfg(
            &effective_tls,
            Arc::clone(&transport),
            known_expired,
        )?;

        let sock_quic = NativeQuicGeneralPlan {
            gso: self.inner.general_quic.gso && q.gso,
            ecn: self.inner.general_quic.ecn,
        };
        let authority = self.inner.platform.network_authority().clone();

        let seed_target = self.resolve_initial_server(deadline, cancel, scope).await?;
        let seed_remote = seed_target.pool_or_peer_socket_addr();
        let detour_domain = seed_target.detour_domain();
        let initial_remote = match self.inner.plan.hopping() {
            Some(hopping) => sample_hop_destination(seed_remote, hopping).unwrap_or(seed_remote),
            None => seed_remote,
        };
        let (wrapped_sock, initial_lease) = {
            #[cfg(feature = "tun-tcp")]
            if let Some(detour) = self.inner.platform.detour_dialer() {
                if let Some(domain) = &detour_domain {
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
                }
            } else {
                let mut prepared_sock =
                    self.prepare_udp_socket(initial_remote, deadline, cancel, scope)?;
                prepared_sock
                    .emit_initial_udp_noise()
                    .await
                    .map_err(platform_error)?;
                crate::vless_quic::wrap_tuic_udp_socket(prepared_sock, authority.clone(), sock_quic)
                    .map_err(platform_error)?
            }
            #[cfg(not(feature = "tun-tcp"))]
            {
                let mut prepared_sock =
                    self.prepare_udp_socket(initial_remote, deadline, cancel, scope)?;
                prepared_sock
                    .emit_initial_udp_noise()
                    .await
                    .map_err(platform_error)?;
                crate::vless_quic::wrap_tuic_udp_socket(prepared_sock, authority.clone(), sock_quic)
                    .map_err(platform_error)?
            }
        };

        let (endpoint_socket, hopping_guard): (
            Arc<dyn quinn::AsyncUdpSocket>,
            Option<Arc<HoppingUdpSocket>>,
        ) = if let Some(hopping) = self.inner.plan.hopping() {
            let inner_c = Arc::clone(&self.inner);
            let hop_detour_domain = detour_domain.clone();
            let dialer: HopDialFn = Arc::new(move |next_dest| {
                let inner_d = Arc::clone(&inner_c);
                let auth_d = authority.clone();
                let hop_domain = hop_detour_domain.clone();
                Box::pin(async move {
                    let ep = TuicOutboundEndpoint { inner: inner_d };
                    let hop_deadline = Instant::now()
                        + ep.inner
                            .platform
                            .connect_timeout()
                            .unwrap_or(DEFAULT_HANDSHAKE_TIMEOUT);
                    let cancel_token = ep.inner.stop.clone();
                    #[cfg(feature = "tun-tcp")]
                    if let Some(detour) = ep.inner.platform.detour_dialer() {
                        let (wrapped, _hop_lease) = if let Some(domain) = &hop_domain {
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
                        return Ok(wrapped);
                    }
                    let mut prep = ep
                        .prepare_udp_socket(next_dest, hop_deadline, &cancel_token, None)
                        .map_err(|_| io::Error::other("hopping UDP prepare failed"))?;
                    prep.emit_initial_udp_noise()
                        .await
                        .map_err(|_| io::Error::other("hopping UDP noise emit failed"))?;
                    let (wrapped, _hop_lease) =
                        crate::vless_quic::wrap_tuic_udp_socket(prep, auth_d, sock_quic)
                            .map_err(|_| io::Error::other("hopping UDP lease failed"))?;
                    Ok(wrapped)
                })
            });
            let hopper = HoppingUdpSocket::new(
                initial_remote,
                initial_remote,
                wrapped_sock,
                hopping.clone(),
                dialer,
            );
            let sock_dyn: Arc<dyn quinn::AsyncUdpSocket> =
                Arc::clone(&hopper) as Arc<dyn quinn::AsyncUdpSocket>;
            (sock_dyn, Some(hopper))
        } else {
            (wrapped_sock, None)
        };

        let sni = self.select_sni_host(&initial_remote);
        let driver_tasks = TuicQuicRuntime::new();
        let runtime_dyn: Arc<dyn quinn::Runtime> =
            Arc::clone(&driver_tasks) as Arc<dyn quinn::Runtime>;
        let endpoint_config = if chrome_parrot {
            quinn::EndpointConfig::chrome_parrot()
        } else {
            quinn::EndpointConfig::default()
        };
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            endpoint_config,
            None,
            endpoint_socket,
            runtime_dyn,
        )
        .map_err(|e| VlessRawFailure::io(Phase::Connect, &e))?;

        let hs_deadline = self
            .inner
            .plan
            .handshake_timeout_secs()
            .map(Duration::from_secs)
            .or_else(|| self.inner.platform.handshake_timeout())
            .map_or(deadline, |dur| deadline.min(Instant::now() + dur));

        let connect_once = |cfg: quinn::ClientConfig, allow_early: bool| {
            let endpoint_c = endpoint.clone();
            let sni_c = sni.clone();
            let cancel_c = cancel.clone();
            async move {
                let connecting = endpoint_c
                    .connect_with(cfg, initial_remote, &sni_c)
                    .map_err(|_| failure(Phase::Connect, Kind::Tls))?;
                if allow_early {
                    match connecting.into_0rtt() {
                        Ok((conn, zrtt)) => Ok((conn, Some(zrtt))),
                        Err(connecting_1rtt) => {
                            let c = tokio::select! {
                                biased;
                                () = cancel_c.cancelled() => return Err(failure(Phase::Connect, Kind::Cancelled)),
                                res = tokio::time::timeout_at(hs_deadline.into(), connecting_1rtt) => match res {
                                    Ok(Ok(c)) => c,
                                    Ok(Err(_)) => return Err(failure(Phase::Connect, Kind::Tls)),
                                    Err(_) => return Err(failure(Phase::Connect, Kind::Deadline)),
                                },
                            };
                            Ok((c, None))
                        }
                    }
                } else {
                    let c = tokio::select! {
                        biased;
                        () = cancel_c.cancelled() => return Err(failure(Phase::Connect, Kind::Cancelled)),
                        res = tokio::time::timeout_at(hs_deadline.into(), connecting) => match res {
                            Ok(Ok(c)) => c,
                            Ok(Err(_)) => return Err(failure(Phase::Connect, Kind::Tls)),
                            Err(_) => return Err(failure(Phase::Connect, Kind::Deadline)),
                        },
                    };
                    Ok((c, None))
                }
            }
        };

        let (conn, zero_rtt_accepted) = match connect_once(client_cfg, allow_0rtt).await {
            Ok(pair) => {
                if let Some(ref attempt1) = ech_attempt {
                    attempt1.mark_authenticated();
                }
                pair
            }
            Err(err) => {
                if !self.inner.stop.is_cancelled()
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
                        Arc::clone(&transport),
                        known_expired,
                    ) {
                        Ok(pair) => pair,
                        Err(e2) => {
                            attempt2.mark_failed();
                            return Err(e2);
                        }
                    };
                    match connect_once(cfg2, allow_0rtt_2).await {
                        Ok(pair) => {
                            attempt2.mark_authenticated();
                            pair
                        }
                        Err(err2) => {
                            attempt2.mark_failed();
                            return Err(err2);
                        }
                    }
                } else {
                    if let Some(ref attempt1) = ech_attempt {
                        attempt1.mark_failed();
                    }
                    return Err(err);
                }
            }
        };

        let cmd_writer = CommandWriter::new(conn.clone());
        let initial_client_not_after = self.current_client_cert_not_after();
        let cert_not_after = Arc::new(AtomicI64::new(initial_client_not_after.unwrap_or(i64::MAX)));
        let endpoint_not_after = Arc::clone(&self.inner.earliest_peer_not_after);
        let client_resolver = self.inner.client_cert_resolver.clone();
        let static_client_not_after = self.inner.static_client_cert_not_after;
        let uuid = self.inner.plan.uuid();
        let password_bytes = self.inner.plan.password().as_bytes().to_vec();

        let mut aux_tasks = JoinSet::new();

        if let Some(zrtt) = zero_rtt_accepted {
            let cw = cmd_writer.clone();
            let c_conn = conn.clone();
            let c_not_after = Arc::clone(&cert_not_after);
            aux_tasks.spawn(async move {
                let _accepted = zrtt.await;
                let live_client_not_after = resolve_client_cert_not_after(
                    client_resolver.as_deref(),
                    static_client_not_after,
                );
                update_cert_not_after(
                    &c_conn,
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
                initial_client_not_after,
                &cert_not_after,
                &endpoint_not_after,
            );
            let token = derive_ekm_token(&conn, &uuid, &password_bytes)
                .map_err(|_| failure(Phase::Authentication, Kind::Tls))?;
            let frame = encode_authenticate(&uuid, &token);
            cmd_writer.spawn_send(frame.to_vec());
        }

        let defrag = Arc::new(Mutex::new(UdpFragments::default()));
        let udp_sessions: TuicUdpSessionMap = Arc::new(Mutex::new(HashMap::new()));
        let active_ops = Arc::new(AtomicU32::new(0));

        let dg_conn = conn.clone();
        let dg_defrag = Arc::clone(&defrag);
        let dg_map = Arc::clone(&udp_sessions);
        aux_tasks.spawn(async move {
            while let Ok(raw) = dg_conn.read_datagram().await {
                if let Ok(InboundDatagram::Packet(header, payload)) = decode_datagram(&raw) {
                    let assembled = dg_defrag
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .insert(header, payload);
                    if let Some((assoc_id, addr, data)) = assembled
                        && let Some(tx) = dg_map
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .get(&assoc_id)
                            .cloned()
                    {
                        let _ = tx.try_send((addr, data.to_vec()));
                    }
                }
            }
        });

        let uni_conn = conn.clone();
        let uni_defrag = Arc::clone(&defrag);
        let uni_map = Arc::clone(&udp_sessions);
        aux_tasks.spawn(async move {
            let mut uni_subtasks = JoinSet::new();
            while let Ok(mut recv) = uni_conn.accept_uni().await {
                while uni_subtasks.try_join_next().is_some() {}
                let d_ref = Arc::clone(&uni_defrag);
                let m_ref = Arc::clone(&uni_map);
                uni_subtasks.spawn(async move {
                    let mut hdr = [0u8; 2];
                    if tokio::time::timeout(Duration::from_secs(3), recv.read_exact(&mut hdr))
                        .await
                        .is_ok_and(|r| r.is_ok())
                        && hdr == [TUIC_VERSION, CMD_PACKET]
                        && let Ok((pkt_hdr, payload)) = read_packet_uni_after_cmd(&mut recv).await
                    {
                        let assembled = d_ref
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .insert(pkt_hdr, payload);
                        if let Some((assoc_id, addr, data)) = assembled
                            && let Some(tx) = m_ref
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .get(&assoc_id)
                                .cloned()
                        {
                            let _ = tx.try_send((addr, data.to_vec()));
                        }
                    }
                });
            }
        });

        let hb_conn = conn.clone();
        let hb_ops = Arc::clone(&active_ops);
        let hb_secs = self.inner.plan.heartbeat_secs();
        if hb_secs > 0 {
            aux_tasks.spawn(async move {
                let interval_dur = Duration::from_secs(hb_secs);
                let mut ticker = tokio::time::interval(interval_dur);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                ticker.tick().await;
                let _ = CMD_HEARTBEAT;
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

        Ok(Arc::new(PooledSession {
            conn,
            endpoint,
            cmd_writer,
            driver_tasks,
            aux_tasks: Mutex::new(aux_tasks),
            _lease: initial_lease,
            hopping_guard,
            _mem_guard: mem_guard,
            defrag,
            udp_sessions,
            active_ops,
            next_assoc_id: AtomicU32::new(0),
            next_packet_id: AtomicU16::new(1),
            tls_auth_gen: auth_gen_snapshot,
            cert_not_after_unix_secs: cert_not_after,
            retired: AtomicBool::new(false),
            closed: AtomicBool::new(false),
        }))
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
                let allow_v4 = self.inner.ip_strategy
                    != Some(weneed_config_adapter::NativeDnsIpStrategy::Ipv6Only);
                let allow_v6 = self.inner.ip_strategy
                    != Some(weneed_config_adapter::NativeDnsIpStrategy::Ipv4Only);
                let addrs = tokio::net::lookup_host((dom_s, ep.port))
                    .await
                    .map_err(|e| VlessRawFailure::io(Phase::Connect, &e))?;
                let candidates: Box<[SocketAddr]> = addrs
                    .into_iter()
                    .filter(|a| (a.is_ipv4() && allow_v4) || (a.is_ipv6() && allow_v6))
                    .collect();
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
                let retry = self.establish_session(deadline, cancel, scope).await?;
                {
                    let mut guard = self.inner.sessions.lock().await;
                    guard.push(Arc::clone(&retry));
                }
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

            let op_guard = ActiveOpGuard::acquire(&session.active_ops);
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

    /// Opens a TUIC UDP connection targeting `target`.
    ///
    /// # Errors
    /// Returns [`TunUdpError`] if UDP relay is disabled or setting up the association fails.
    pub async fn open_udp(
        &self,
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        scope: Option<crate::ResolverScope>,
    ) -> Result<TunUdpConnection, TunUdpError> {
        self.open_udp_with_mode(target, false, deadline, cancel, scope)
            .await
    }

    /// Opens a TUIC UDP connection with optional multi-target Full-Cone mode.
    ///
    /// # Errors
    /// Returns [`TunUdpError`] if UDP relay is unsupported or opening the TUIC/UoT association fails.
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
    ) -> Result<TunUdpConnection, TunUdpError> {
        if !self.inner.plan.udp_relay() {
            return Err(TunUdpError::Unsupported);
        }
        let mode = self.inner.plan.udp_encoding();
        let target_dest = Destination::new(Network::Udp, target.host().clone(), target.port());
        match mode {
            TuicUdpEncoding::Native | TuicUdpEncoding::Quic => {
                let session = self
                    .get_or_connect(true, deadline, cancel, scope)
                    .await
                    .map_err(|_| TunUdpError::Wire)?;
                let (session, assoc_id) = if let Some(id) = session.alloc_assoc_id() {
                    (session, id)
                } else {
                    session.retired.store(true, Ordering::Release);
                    let fresh = self
                        .establish_session(deadline, cancel, scope)
                        .await
                        .map_err(|_| TunUdpError::Wire)?;
                    {
                        let mut guard = self.inner.sessions.lock().await;
                        guard.push(Arc::clone(&fresh));
                    }
                    let aid = fresh.alloc_assoc_id().ok_or(TunUdpError::Wire)?;
                    (fresh, aid)
                };
                if mode == TuicUdpEncoding::Native && session.conn.max_datagram_size().is_none() {
                    return Err(TunUdpError::Unsupported);
                }
                let (tx, rx) = mpsc::channel(128);
                session
                    .udp_sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(assoc_id, tx);
                let op_guard = ActiveOpGuard::acquire(&session.active_ops);
                let dissociated = Arc::new(AtomicBool::new(false));
                let target_addr =
                    TuicAddress::from_destination(&target_dest).map_err(|_| TunUdpError::Wire)?;
                let _ = &session.defrag;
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
                    .map_err(|_| TunUdpError::Wire)?;
                let (mut send, recv) = session
                    .conn
                    .open_bi()
                    .await
                    .map_err(|_| TunUdpError::Wire)?;
                let use_multi = mode == TuicUdpEncoding::SingUotV1 || allow_multi_target;
                let magic_dom = if mode == TuicUdpEncoding::SingUotV2 {
                    UOT_V2_MAGIC_DOMAIN
                } else {
                    UOT_V1_MAGIC_DOMAIN
                };
                let mut init = encode_connect(&TuicAddress::Domain(magic_dom.to_owned(), 0))
                    .map_err(|_| TunUdpError::Wire)?;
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
                        encode_socks5_addr(&mut init, &dummy).map_err(|_| TunUdpError::Wire)?;
                        encode_addr_parser_dest(&mut fixed_addr, &target_dest)
                            .map_err(|_| TunUdpError::Wire)?;
                    } else {
                        init.push(0x01); // isConnect = 1
                        encode_socks5_addr(&mut init, &target_dest)
                            .map_err(|_| TunUdpError::Wire)?;
                    }
                } else {
                    encode_addr_parser_dest(&mut fixed_addr, &target_dest)
                        .map_err(|_| TunUdpError::Wire)?;
                }
                send.write_all(&init).await.map_err(|_| TunUdpError::Wire)?;
                let op_guard = ActiveOpGuard::acquire(&session.active_ops);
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

#[cfg(feature = "tun-tcp")]
struct TuicUdpReaderAdapter(TuicUdpReader);

#[cfg(feature = "tun-tcp")]
impl crate::udp_hooks::ProtocolUdpReader for TuicUdpReaderAdapter {
    fn recv(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<
        '_,
        Result<Vec<u8>, crate::tun_udp_outbound::TunUdpError>,
    > {
        Box::pin(async move { self.0.recv().await.map_err(Into::into) })
    }
}

#[cfg(feature = "tun-tcp")]
struct TuicUdpWriterAdapter(TuicUdpWriter);

#[cfg(feature = "tun-tcp")]
impl crate::udp_hooks::ProtocolUdpWriter for TuicUdpWriterAdapter {
    fn send<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> crate::native_socks_transport::NativeFuture<
        'a,
        Result<(), crate::tun_udp_outbound::TunUdpError>,
    > {
        Box::pin(async move { self.0.send(payload).await.map_err(Into::into) })
    }
    fn close(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<
        '_,
        Result<(), crate::tun_udp_outbound::TunUdpError>,
    > {
        Box::pin(async move { self.0.close().await.map_err(Into::into) })
    }
    fn finish(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<
        '_,
        Result<(), crate::tun_udp_outbound::TunUdpError>,
    > {
        Box::pin(async move { self.0.close().await.map_err(Into::into) })
    }
}

#[cfg(feature = "tun-tcp")]
struct TuicMultiReaderAdapter(TuicUdpReader);

#[cfg(feature = "tun-tcp")]
impl crate::udp_hooks::ProtocolMultiTargetUdpReader for TuicMultiReaderAdapter {
    fn recv_with_addr(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<
        '_,
        Result<(Destination, Vec<u8>), crate::tun_udp_outbound::TunUdpError>,
    > {
        Box::pin(async move { self.0.recv_with_addr().await.map_err(Into::into) })
    }
}

#[cfg(feature = "tun-tcp")]
struct TuicMultiWriterAdapter(TuicUdpWriter);

#[cfg(feature = "tun-tcp")]
impl crate::udp_hooks::ProtocolMultiTargetUdpWriter for TuicMultiWriterAdapter {
    fn send_to<'a>(
        &'a mut self,
        target: &'a Destination,
        payload: &'a [u8],
    ) -> crate::native_socks_transport::NativeFuture<
        'a,
        Result<(), crate::tun_udp_outbound::TunUdpError>,
    > {
        Box::pin(async move { self.0.send_to(target, payload).await.map_err(Into::into) })
    }
    fn close(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<
        '_,
        Result<(), crate::tun_udp_outbound::TunUdpError>,
    > {
        Box::pin(async move { self.0.close().await.map_err(Into::into) })
    }
}

#[cfg(feature = "tun-tcp")]
struct TuicUdpConnectionAdapter {
    reader: TuicUdpReader,
    writer: TuicUdpWriter,
    allow_multi_target: bool,
}

#[cfg(feature = "tun-tcp")]
impl crate::udp_hooks::ProtocolUdpConnection for TuicUdpConnectionAdapter {
    fn lease(&self) -> Option<crate::PathLease> {
        None
    }
    fn split_boxed(
        self: Box<Self>,
    ) -> (crate::udp_hooks::TunUdpReader, crate::udp_hooks::TunUdpWriter) {
        let conn = *self;
        (
            crate::udp_hooks::TunUdpReader::new(Box::new(TuicUdpReaderAdapter(conn.reader))),
            crate::udp_hooks::TunUdpWriter::new(Box::new(TuicUdpWriterAdapter(conn.writer))),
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

#[cfg(feature = "tun-tcp")]
fn tuic_udp_connection(
    reader: TuicUdpReader,
    writer: TuicUdpWriter,
    allow_multi_target: bool,
) -> crate::tun_udp_outbound::TunUdpConnection {
    crate::tun_udp_outbound::TunUdpConnection::from_boxed(Box::new(TuicUdpConnectionAdapter {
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
    client_not_after: Option<i64>,
    session_not_after: &AtomicI64,
    endpoint_not_after: &AtomicI64,
) {
    let server_min = conn
        .peer_identity()
        .and_then(|any| any.downcast::<Vec<CertificateDer<'static>>>().ok())
        .and_then(|certs| {
            certs
                .iter()
                .filter_map(|der| cert_not_after_unix_secs(der.as_ref()))
                .min()
        });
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
        self.io = writer.facts.snapshot();
        if let Some(at) = self.io.first_payload_write_at {
            self.timings.first_upload_submitted = Some(at.saturating_duration_since(admitted_at));
        }
        self.io.first_payload_write_at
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

#[cfg(feature = "tun-tcp")]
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

#[cfg(feature = "tun-tcp")]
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
            Self::Packet { rx, .. } => rx
                .recv()
                .await
                .map(|(_, data)| data)
                .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof)),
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
            Self::Packet { rx, .. } => loop {
                let Some((addr, data)) = rx.recv().await else {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                };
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

#[cfg(feature = "tun-tcp")]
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

#[cfg(feature = "tun-tcp")]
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

#[cfg(feature = "tun-tcp")]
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
