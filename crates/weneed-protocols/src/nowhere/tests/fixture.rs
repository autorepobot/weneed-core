// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Shared loopback test fixtures for Nowhere (`NW3`) Portal and Vector tests.

use std::fmt::Write as _;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::digest::{SHA256, digest};
use base64ct::{Base64, Encoding as _};
use rcgen::{CertificateParams, KeyPair, date_time_ymd};
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use weneed_config_adapter::{
    CoreConfigPlan, GeneralQuicLimits, NativeQuicGeneralPlan, NowhereCarrier, OutboundProtocolPlan,
    parse_native_config_json,
};
use weneed_platform_net::connection_budget::CoreResourceBudgets;
use weneed_platform_net::ntp_clock::NtpClock;
use weneed_routing_core::{FirstAddress, ResolveError, ResolveQuery, Resolver};

use super::super::{Portal, Vector};
use crate::hooks::{BoxedNativeRead, BoxedNativeWrite};
use crate::inbound::{InboundServices, InboundTable, PreparedInboundSlot};
use crate::native_socks_transport::{
    NativeDispatch, NativeFuture, NativeTcpDispatcher, TcpDispatchRequest,
};
use crate::socks_raw_async_session::RawUploadReady;
use crate::vless_raw_native::{RawEndpointPrepareContext, RawEndpointRuntime};
use crate::vless_raw_state::RawCounters;
use crate::{
    AllowAllSocketPolicy, CoreHostPolicy, LogRuntime, PlatformNetwork, PlatformNetworkCoverage,
    SocksConnectHost, SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
    TcpDispatchError,
};

pub(super) const TEST_SHARED_KEY: &str = "0123456789abcdef0123456789abcdef";
pub(super) const POST_FIN_TRAILER: &[u8] = b"|after-fin";

pub(super) struct GeneratedCert {
    pub cert_pem: String,
    pub key_pem: String,
    pub cert_der: CertificateDer<'static>,
    pub sha256_hex: String,
}

#[derive(Clone, Copy)]
pub(super) struct MorphSpec {
    pub enabled: bool,
    pub grade: &'static str,
    pub cipher: &'static str,
    pub prelude: &'static str,
}

impl MorphSpec {
    pub const OFF: Self = Self {
        enabled: false,
        grade: "core",
        cipher: "aes-128-ctr",
        prelude: "fade",
    };

    pub(super) fn to_server_json(self) -> serde_json::Value {
        if self.enabled {
            serde_json::json!({
                "enabled": true,
                "grade": self.grade,
                "cipher": self.cipher,
            })
        } else {
            serde_json::json!({ "enabled": false })
        }
    }

    pub(super) fn to_client_json(self) -> serde_json::Value {
        if self.enabled {
            serde_json::json!({
                "enabled": true,
                "grade": self.grade,
                "cipher": self.cipher,
                "prelude": self.prelude,
            })
        } else {
            serde_json::json!({ "enabled": false })
        }
    }
}

fn encode_pem_block(label: &str, der: &[u8]) -> String {
    let b64 = Base64::encode_string(der);
    format!("-----BEGIN {label}-----\n{b64}\n-----END {label}-----\n")
}

pub(super) fn generate_test_cert(expired: bool) -> GeneratedCert {
    let kp = KeyPair::generate().expect("generate rcgen keypair");
    let mut params =
        CertificateParams::new(vec!["portal.nowhere.test".to_owned(), "127.0.0.1".to_owned()])
            .expect("rcgen cert params");
    if expired {
        params.not_before = date_time_ymd(2020, 1, 1);
        params.not_after = date_time_ymd(2021, 1, 1);
    }
    let cert = params.self_signed(&kp).expect("self-sign test cert");
    let der_bytes = cert.der().to_vec();
    let key_der = kp.serialize_der();
    let hash = digest(&SHA256, &der_bytes);
    let mut sha256_hex = String::with_capacity(64);
    for byte in hash.as_ref() {
        write!(&mut sha256_hex, "{byte:02x}").expect("format sha256 hex");
    }
    GeneratedCert {
        cert_pem: encode_pem_block("CERTIFICATE", &der_bytes),
        key_pem: encode_pem_block("PRIVATE KEY", &key_der),
        cert_der: CertificateDer::from(der_bytes),
        sha256_hex,
    }
}

pub(super) fn make_session_policy(timeout: Duration) -> SocksSessionPolicy {
    let poll = Duration::from_millis(20);
    let hs = SocksHandshakePolicy::new(timeout, poll).expect("handshake policy");
    SocksSessionPolicy::new(hs, timeout, poll).expect("session policy")
}

pub(super) fn make_host_policy(timeout: Duration) -> CoreHostPolicy {
    let poll = Duration::from_millis(20);
    let lp = SocksListenerPolicy::new(32, 64, poll, timeout, make_session_policy(timeout))
        .expect("listener policy");
    CoreHostPolicy::new(16, lp, poll, poll, timeout).expect("host policy")
}

pub(super) struct LoopbackResolver;

impl Resolver for LoopbackResolver {
    fn lookup(&self, _domain: &weneed_routing_core::DomainName, _query: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
    }
}

/// Echoes `[target_header || uplink_bytes]`, then writes [`POST_FIN_TRAILER`] after
/// observing client upload EOF (`close_notify` / QUIC stream `FIN`) before closing downlink.
pub(super) struct EchoTcpDispatcher;

impl NativeTcpDispatcher for EchoTcpDispatcher {
    type Session = RawUploadReady;

    fn accepts_target(&self, _host: &SocksConnectHost) -> bool {
        true
    }

    fn dispatch_tcp<'a>(
        &'a self,
        request: TcpDispatchRequest<'a>,
    ) -> NativeFuture<'a, Result<NativeDispatch<Self::Session>, TcpDispatchError>> {
        let host_label = match request.pending.host() {
            SocksConnectHost::Ip(ip) => ip.to_string(),
            SocksConnectHost::Domain(bytes) => String::from_utf8_lossy(bytes).into_owned(),
        };
        let header = format!("{host_label}:{}\n", request.pending.port());
        Box::pin(async move {
            let (client_io, mut upstream_io) = tokio::io::duplex(65_536);
            tokio::spawn(async move {
                if upstream_io.write_all(header.as_bytes()).await.is_err() {
                    return;
                }
                if upstream_io.flush().await.is_err() {
                    return;
                }
                let mut buf = [0u8; 8192];
                loop {
                    match upstream_io.read(&mut buf).await {
                        Ok(0) => {
                            if upstream_io.write_all(POST_FIN_TRAILER).await.is_ok() {
                                drop(upstream_io.shutdown().await);
                            }
                            break;
                        }
                        Ok(n) => {
                            if upstream_io.write_all(&buf[..n]).await.is_err()
                                || upstream_io.flush().await.is_err()
                            {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            });
            let (read_half, write_half) = tokio::io::split(client_io);
            let ready = crate::nowhere::stream::ready(
                read_half,
                write_half,
                None,
                NowhereCarrier::Quic,
                (),
            );
            Ok(NativeDispatch::UploadReady(ready))
        })
    }
}

#[cfg(feature = "udp-relay")]
mod udp_echo {
    use std::sync::{Arc, Mutex};

    use tokio::sync::mpsc;
    use weneed_config_adapter::UdpAssociationMode;
    use weneed_reality_server_flight::CancellationToken;
    use weneed_routing_core::Destination;

    use crate::native_socks_transport::NativeFuture;
    use crate::udp_hooks::{
        ProtocolMultiTargetUdpReader, ProtocolMultiTargetUdpWriter, ServerProxyUdpAssociation,
        ServerUdpOutboundKind, ServerUdpRoutePlan, ServerUdpRouteRequest, UdpDestinationOpenRequest,
        UdpDispatchError, UdpDispatcher, UdpOpen, UdpOutboundOpenRequest, UdpRouteBucket,
    };

    pub(in crate::nowhere::tests) struct EchoUdpDispatcher {
        pub(in crate::nowhere::tests) arrived_u32_be: Option<Arc<Mutex<Vec<u32>>>>,
    }

    struct EchoMultiReader(mpsc::Receiver<(Destination, Vec<u8>)>);

    impl ProtocolMultiTargetUdpReader for EchoMultiReader {
        fn recv_with_addr(
            &mut self,
        ) -> NativeFuture<'_, Result<(Destination, Vec<u8>), UdpDispatchError>> {
            Box::pin(async move {
                self.0
                    .recv()
                    .await
                    .ok_or(UdpDispatchError::Io(std::io::ErrorKind::UnexpectedEof))
            })
        }
    }

    struct EchoMultiWriter {
        tx: Option<mpsc::Sender<(Destination, Vec<u8>)>>,
        arrived_u32_be: Option<Arc<Mutex<Vec<u32>>>>,
    }

    impl ProtocolMultiTargetUdpWriter for EchoMultiWriter {
        fn send_to<'a>(
            &'a mut self,
            target: &'a Destination,
            payload: &'a [u8],
        ) -> NativeFuture<'a, Result<(), UdpDispatchError>> {
            if let Some(log) = self.arrived_u32_be.as_ref()
                && payload.len() >= 4
            {
                let seq = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                log.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(seq);
            }
            let item = (target.clone(), payload.to_vec());
            Box::pin(async move {
                let Some(tx) = self.tx.as_ref() else {
                    return Err(UdpDispatchError::Io(std::io::ErrorKind::BrokenPipe));
                };
                tx.send(item)
                    .await
                    .map_err(|_| UdpDispatchError::Io(std::io::ErrorKind::BrokenPipe))
            })
        }

        fn close(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
            self.tx = None;
            Box::pin(async { Ok(()) })
        }
    }

    impl UdpDispatcher for EchoUdpDispatcher {
        fn open_destination<'a>(
            &'a self,
            _req: UdpDestinationOpenRequest<'a>,
            _cancel: &'a CancellationToken,
        ) -> NativeFuture<'a, Result<UdpOpen, UdpDispatchError>> {
            Box::pin(async { Err(UdpDispatchError::Unsupported) })
        }

        fn plan_server_udp_route<'a>(
            &'a self,
            request: ServerUdpRouteRequest,
            _cancel: &'a CancellationToken,
        ) -> NativeFuture<'a, Result<Option<ServerUdpRoutePlan>, UdpDispatchError>> {
            Box::pin(async move {
                Ok(Some(ServerUdpRoutePlan {
                    bucket: UdpRouteBucket {
                        outbound_index: 0,
                        mapping: request.base_mapping,
                        filtering: request.base_filtering,
                    },
                    effective_target: request.logical,
                    outbound_kind: ServerUdpOutboundKind::Proxy {
                        group_cancel: None,
                        supports_multi_target: true,
                        assoc_mode: UdpAssociationMode::Auto,
                    },
                    resolver_scope: request.scope,
                    udp_timeout_secs_override: None,
                    udp_disable_domain_unmapping: false,
                }))
            })
        }

        fn open_server_proxy_udp_association<'a>(
            &'a self,
            _req: UdpOutboundOpenRequest,
            _cancel: &'a CancellationToken,
        ) -> NativeFuture<'a, Result<ServerProxyUdpAssociation, UdpDispatchError>> {
            let log = self.arrived_u32_be.clone();
            Box::pin(async move {
                let (tx, rx) = mpsc::channel(256);
                Ok(ServerProxyUdpAssociation::MultiTarget {
                    reader: Box::new(EchoMultiReader(rx)),
                    writer: Box::new(EchoMultiWriter {
                        tx: Some(tx),
                        arrived_u32_be: log,
                    }),
                    stream: None,
                })
            })
        }
    }
}

#[cfg(all(feature = "quic", feature = "udp-relay"))]
pub(super) fn udp_echo_dispatcher() -> impl crate::udp_hooks::UdpDispatcher {
    udp_echo::EchoUdpDispatcher {
        arrived_u32_be: None,
    }
}

pub(super) fn build_portal_and_services(
    config_json: &serde_json::Value,
    establishment_timeout: Duration,
    clock: &Arc<NtpClock>,
) -> (Arc<Portal>, Arc<InboundServices>, Arc<CoreConfigPlan>) {
    let (portal, services, parsed, _) =
        build_portal_and_services_with_udp_log(config_json, establishment_timeout, clock, false);
    (portal, services, parsed)
}

pub(super) type UdpSeqLog = Arc<std::sync::Mutex<Vec<u32>>>;
pub(super) type BuiltPortalFixture = (
    Arc<Portal>,
    Arc<InboundServices>,
    Arc<CoreConfigPlan>,
    Option<UdpSeqLog>,
);

pub(super) fn build_portal_and_services_with_udp_log(
    config_json: &serde_json::Value,
    establishment_timeout: Duration,
    clock: &Arc<NtpClock>,
    record_udp_u32_be: bool,
) -> BuiltPortalFixture {
    let parsed = Arc::new(
        parse_native_config_json(&config_json.to_string()).expect("parse Nowhere test config"),
    );
    let handler = &parsed.inbounds()[0];
    let portal = Arc::new(
        Portal::prepare(
            handler,
            make_host_policy(establishment_timeout),
            NativeQuicGeneralPlan::default(),
            GeneralQuicLimits::default(),
            clock,
        )
        .expect("prepare Portal"),
    );
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    let budgets = CoreResourceBudgets::from_limits(parsed.limits());
    let table = InboundTable::prepare(
        Arc::clone(&parsed),
        vec![PreparedInboundSlot::Nowhere(Arc::clone(&portal))],
        Vec::new(),
        &budgets,
    )
    .expect("prepare InboundTable");
    let udp_log = record_udp_u32_be.then(|| Arc::new(std::sync::Mutex::new(Vec::new())));
    #[cfg(not(feature = "udp-relay"))]
    let _ = &udp_log;
    let services = Arc::new(InboundServices {
        table,
        platform,
        resolution_backend: crate::server_resolution::ServerResolutionBackend::legacy(Arc::new(
            LoopbackResolver,
        )),
        selector: Arc::new(FirstAddress),
        log_runtime: LogRuntime::new_prepared(parsed.log()),
        portal_registry: Arc::default(),
        nowhere_egress_registry: Arc::default(),
        #[cfg(feature = "udp-relay")]
        udp_dispatcher: Some(Arc::new(udp_echo::EchoUdpDispatcher {
            arrived_u32_be: udp_log.clone(),
        })),
        tcp_dispatcher: Arc::new(EchoTcpDispatcher),
        registry: Arc::new(crate::vless_raw_state::RawRegistry::default()),
        io_counters: Arc::new(RawCounters::default()),
        stats: Arc::new(crate::stats_hooks::NoopStatsSink),
        outbound_tags: Arc::from(vec![Box::from("nw-out")]),
        establishment_timeout,
        max_streams_per_connection: 128,
        xudp_global: Arc::new(crate::hooks::NoopXudpMigrationTable),
        resource_budgets: budgets,
    });
    (portal, services, parsed, udp_log)
}

pub(super) fn prepare_vector_from_plan(
    parsed: &CoreConfigPlan,
    clock: Option<&Arc<NtpClock>>,
) -> (Vector, Arc<RawCounters>) {
    let outbound = &parsed.outbounds()[0];
    let OutboundProtocolPlan::Nowhere(plan) = outbound.protocol() else {
        panic!("expected Nowhere outbound plan");
    };
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    let counters = Arc::new(RawCounters::default());
    let mut ctx = RawEndpointPrepareContext::standalone(platform, Arc::clone(&counters));
    ctx.runtime = clock.map(RawEndpointRuntime::new);
    let vector = Vector::prepare(outbound, plan, ctx).expect("prepare Vector");
    (vector, counters)
}

pub(super) fn split_external_ready(ready: RawUploadReady) -> (BoxedNativeRead, BoxedNativeWrite) {
    match ready {
        RawUploadReady::External(ext) => ext.into_split_boxed(),
        _ => panic!("expected External RawUploadReady from Nowhere Vector"),
    }
}

pub(super) async fn write_all_boxed(writer: &mut BoxedNativeWrite, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        let n = writer.0.write_boxed(data).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "zero-byte boxed write"));
        }
        data = &data[n..];
    }
    Ok(())
}

pub(super) async fn read_exact_boxed(reader: &mut BoxedNativeRead, mut buf: &mut [u8]) -> io::Result<()> {
    while !buf.is_empty() {
        let n = reader.0.read_boxed(buf).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "early EOF on boxed read"));
        }
        buf = &mut buf[n..];
    }
    Ok(())
}

pub(super) async fn read_to_end_boxed(reader: &mut BoxedNativeRead) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = reader.0.read_boxed(&mut chunk).await?;
        if n == 0 {
            return Ok(out);
        }
        out.extend_from_slice(&chunk[..n]);
    }
}
