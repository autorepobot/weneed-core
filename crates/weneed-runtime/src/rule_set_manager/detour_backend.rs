// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
#[cfg(feature = "experimental-vless-raw-async")]
use std::time::Instant;

use weneed_config_adapter::NativeRuleRuntimePlan;
#[cfg(all(feature = "experimental-vless-raw-async", not(feature = "tun-tcp")))]
use weneed_config_adapter::{AddressPlan, OutboundProtocolPlan};
#[cfg(feature = "experimental-vless-raw-async")]
use weneed_reality_server_flight::CancellationToken;
#[cfg(feature = "experimental-vless-raw-async")]
use weneed_routing_core::{Destination, Host, Network};

use crate::PlatformNetwork;
use crate::config_driven_dns::ConfiguredDnsResolver;
use crate::rule_set_fetcher::PreparedDetour;

use super::{RuleSetEventSink, TunExcludeDnsMonitor};

/// Side-effect-free preparation state held inside `PreparedCorePlan` and `PreparedTunCore`.
/// Performs zero disk or network I/O until `RuleSetManager::start` runs.
pub(crate) struct PreparedRuleSets {
    pub(super) runtime: NativeRuleRuntimePlan,
    pub(super) detours: HashMap<usize, Arc<PreparedDetour>>,
    pub(super) group_registry_slot: Arc<OnceLock<Arc<crate::OutboundGroupRegistry>>>,
    pub(super) platform: PlatformNetwork,
    pub(super) dns_slot: Option<Arc<OnceLock<ConfiguredDnsResolver>>>,
    pub(super) live_reload: Option<Arc<crate::live_reload::LiveReloadRegistry>>,
    pub(super) event_sink: Option<Arc<dyn RuleSetEventSink>>,
    pub(super) tun_dns_monitor: TunExcludeDnsMonitor,
}

#[cfg(all(feature = "experimental-vless-raw-async", not(feature = "tun-tcp")))]
pub(super) fn raw_physical_target(
    outbound: &weneed_config_adapter::OutboundHandlerPlan,
) -> Option<(&AddressPlan, u16, Option<weneed_routing_core::DnsResolverId>)> {
    match outbound.protocol() {
        OutboundProtocolPlan::Vless(vless) => {
            Some((vless.address(), vless.port(), vless.physical_resolver()))
        }
        OutboundProtocolPlan::Trojan(trojan) => trojan.native().and_then(|native| {
            native
                .tcp_endpoint()
                .map(|(addr, port)| (addr, port, native.physical_resolver()))
        }),
        OutboundProtocolPlan::Vmess(vmess) => vmess
            .native()
            .filter(|native| !native.is_unix())
            .map(|native| (native.address(), native.port(), native.physical_resolver())),
        OutboundProtocolPlan::Shadowsocks(ss) => ss
            .tcp_endpoint()
            .map(|(addr, port)| (addr, port, ss.physical_resolver())),
        _ => None,
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
pub(super) struct RuleSetDetourBackend {
    pub(super) outer_hub: Option<Arc<crate::dial_detour::DetourHub>>,
    pub(super) prepared: std::sync::Mutex<HashMap<usize, PreparedDetour>>,
    pub(super) dns_slot: Option<Arc<OnceLock<ConfiguredDnsResolver>>>,
    pub(super) shutdown: CancellationToken,
}

#[cfg(feature = "experimental-vless-raw-async")]
impl Drop for RuleSetDetourBackend {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
struct DirectDetourConnect {
    platform: PlatformNetwork,
    sources: weneed_config_adapter::DirectDialSources,
    send_through: Option<std::net::IpAddr>,
    egress_filter: Option<Arc<weneed_routing_core::EgressFilter>>,
}

#[cfg(feature = "experimental-vless-raw-async")]
struct VlessDetourConnect {
    endpoint: Arc<crate::raw_native::RawNativeEndpoint>,
    counters: Arc<crate::vless_raw_state::RawCounters>,
    startup_ws_target: Option<crate::rule_set_fetcher::StartupWsTarget>,
    owners: Arc<crate::rule_set_fetcher::DetourTransportOwners>,
}

#[cfg(feature = "experimental-vless-raw-async")]
impl RuleSetDetourBackend {
    pub(super) fn new(
        outer_hub: Option<Arc<crate::dial_detour::DetourHub>>,
        dns_slot: Option<Arc<OnceLock<ConfiguredDnsResolver>>>,
    ) -> Self {
        Self {
            outer_hub,
            prepared: std::sync::Mutex::new(HashMap::new()),
            dns_slot,
            shutdown: CancellationToken::new(),
        }
    }

    pub(super) fn insert_prepared(&self, idx: usize, detour: PreparedDetour) {
        self.prepared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(idx, detour);
    }

    pub(super) fn get_prepared(&self, idx: usize) -> Option<PreparedDetour> {
        self.prepared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&idx)
            .cloned()
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
pub(super) async fn bind_loopback_pair()
-> Result<(tokio::net::TcpStream, tokio::net::TcpStream), crate::PlatformNetworkError> {
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .map_err(|e| crate::PlatformNetworkError::Bind {
            kind: e.kind().into(),
        })?;
    let local_addr = listener.local_addr().map_err(|e| crate::PlatformNetworkError::Bind {
        kind: e.kind().into(),
    })?;
    let accept_fut = async {
        loop {
            let (stream, peer_addr) = listener.accept().await?;
            if peer_addr.ip().is_loopback() {
                return Ok::<tokio::net::TcpStream, std::io::Error>(stream);
            }
        }
    };
    let (accept_res, connect_res) =
        tokio::join!(accept_fut, tokio::net::TcpStream::connect(local_addr));
    let server_stream = accept_res.map_err(|e| crate::PlatformNetworkError::Connect {
        kind: e.kind().into(),
    })?;
    let client_stream = connect_res.map_err(|e| crate::PlatformNetworkError::Connect {
        kind: e.kind().into(),
    })?;
    let _ = client_stream.set_nodelay(true);
    let _ = server_stream.set_nodelay(true);
    Ok((server_stream, client_stream))
}

#[cfg(feature = "experimental-vless-raw-async")]
impl RuleSetDetourBackend {
    fn resolve_detour_entry(
        &self,
        outbound_index: usize,
        dest: &Destination,
    ) -> Result<PreparedDetour, crate::PlatformNetworkError> {
        use crate::platform_network::{PlatformIoErrorKind, PlatformNetworkError};

        let Some(entry) = self.get_prepared(outbound_index) else {
            return Err(PlatformNetworkError::Connect {
                kind: PlatformIoErrorKind::ConnectionRefused,
            });
        };
        match entry {
            PreparedDetour::Group {
                registry,
                fallback,
                group_index,
                leaves,
                ..
            } => {
                let reg = registry.get().map_or(fallback.as_ref(), Arc::as_ref);
                let (leaf_idx, _) = reg
                    .resolve_outbound(
                        group_index,
                        dest,
                        &weneed_routing_core::IngressContext::default(),
                    )
                    .map_err(|_| PlatformNetworkError::Connect {
                        kind: PlatformIoErrorKind::ConnectionRefused,
                    })?;
                leaves.get(&leaf_idx).cloned().ok_or(PlatformNetworkError::Connect {
                    kind: PlatformIoErrorKind::ConnectionRefused,
                })
            }
            PreparedDetour::StaticGroup {
                member_indices,
                fallback_index,
                leaves,
                ..
            } => crate::rule_set_fetcher::pick_static_group_leaf(
                &member_indices,
                fallback_index,
                &leaves,
            )
            .ok_or(PlatformNetworkError::Connect {
                kind: PlatformIoErrorKind::ConnectionRefused,
            }),
            other => Ok(other),
        }
    }

    async fn connect_direct_detour(
        &self,
        direct: DirectDetourConnect,
        target: std::net::SocketAddr,
        deadline: Instant,
        cancel: CancellationToken,
    ) -> Result<tokio::net::TcpStream, crate::PlatformNetworkError> {
        use crate::platform_network::{
            PlatformNetworkError, PlatformNetworkPurpose, PlatformPolicyError,
        };

        if let Some(filter) = direct.egress_filter
            && !filter.allows(Network::Tcp, target)
        {
            return Err(PlatformNetworkError::PolicyDenied {
                reason: PlatformPolicyError::Denied,
            });
        }
        let permit = direct.platform.reserve_outbound_socket()?;
        let bind = direct.sources.for_address(target.ip()).or(direct.send_through);
        let check = || {
            if cancel.is_cancelled() {
                Err(PlatformNetworkError::Cancelled)
            } else if Instant::now() >= deadline {
                Err(PlatformNetworkError::DeadlineExceeded)
            } else {
                Ok(())
            }
        };
        let (mut remote_stream, lease) = direct
            .platform
            .connect_tcp_tokio_event_with_lease_scoped(
                PlatformNetworkPurpose::FreedomTcp,
                target,
                bind,
                deadline,
                check,
                cancel.cancelled(),
                None,
            )
            .await?;
        let (mut server_stream, client_stream) = bind_loopback_pair().await?;
        let relay_cancel = self.shutdown.clone();
        tokio::spawn(async move {
            let _hold_lease = lease;
            let _hold_permit = permit;
            tokio::select! {
                biased;
                () = relay_cancel.cancelled() => {}
                () = cancel.cancelled() => {}
                _ = tokio::io::copy_bidirectional(&mut server_stream, &mut remote_stream) => {}
            }
        });
        Ok(client_stream)
    }

    async fn connect_vless_detour(
        &self,
        vless: VlessDetourConnect,
        dest: &Destination,
        deadline: Instant,
        cancel: CancellationToken,
    ) -> Result<tokio::net::TcpStream, crate::PlatformNetworkError> {
        use crate::native_socks_transport::NativeFrontendReport as _;
        use crate::outbound_mux_pool::NullMuxObserver;
        use crate::platform_network::{PlatformIoErrorKind, PlatformNetworkError};
        use crate::socks_handshake::SocksReplyVersion;
        use crate::socks_raw_async_session::AsyncRawSocksSessionReport;

        let dns = self.dns_slot.as_ref().and_then(|s| s.get());
        crate::rule_set_fetcher::ensure_startup_ws_resolved(
            vless.startup_ws_target.as_ref(),
            None,
            dns,
            deadline,
            &cancel,
        )
        .await
        .map_err(|_| PlatformNetworkError::Connect {
            kind: PlatformIoErrorKind::HostUnreachable,
        })?;
        let ready = crate::rule_set_fetcher::open_detour_upload_ready(
            vless.endpoint.as_ref(),
            &vless.counters,
            dest,
            deadline,
            &cancel,
        )
        .await
        .map_err(|cause| match cause {
            crate::rule_set_fetcher::DialFailureCause::Platform(err) => err,
            crate::rule_set_fetcher::DialFailureCause::Outbound(failure) => match failure.kind {
                crate::vless_raw_state::VlessRawFailureKind::Platform(err) => err,
                crate::vless_raw_state::VlessRawFailureKind::Cancelled => {
                    PlatformNetworkError::Cancelled
                }
                crate::vless_raw_state::VlessRawFailureKind::Deadline => {
                    PlatformNetworkError::DeadlineExceeded
                }
                crate::vless_raw_state::VlessRawFailureKind::Io(kind) => {
                    PlatformNetworkError::Connect { kind: kind.into() }
                }
                _ => PlatformNetworkError::Connect {
                    kind: PlatformIoErrorKind::ConnectionRefused,
                },
            },
            crate::rule_set_fetcher::DialFailureCause::Message(_) => {
                PlatformNetworkError::Connect {
                    kind: PlatformIoErrorKind::ConnectionRefused,
                }
            }
        })?;
        let (server_stream, client_stream) = bind_loopback_pair().await?;
        let local_addr = server_stream
            .local_addr()
            .unwrap_or_else(|_| std::net::SocketAddr::from(([127, 0, 0, 1], 0)));
        let relay_cancel = self.shutdown.clone();
        let owners = vless.owners;
        tokio::spawn(async move {
            let _keep_owners = owners;
            let task_cancel = CancellationToken::new();
            let (mut rd, mut wr) = tokio::io::split(server_stream);
            let mut report = AsyncRawSocksSessionReport::new_report();
            let observer = NullMuxObserver;
            let serve = ready.serve_ready_split_io(
                &mut rd,
                &mut wr,
                local_addr,
                Vec::new(),
                SocksReplyVersion::V5,
                true,
                deadline,
                Instant::now(),
                &task_cancel,
                &observer,
                &mut report,
            );
            tokio::pin!(serve);
            let interrupted = tokio::select! {
                biased;
                _ = &mut serve => false,
                () = relay_cancel.cancelled() => true,
                () = cancel.cancelled() => true,
            };
            if interrupted {
                task_cancel.cancel();
                let _ = serve.await;
            }
        });
        Ok(client_stream)
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
impl crate::dial_detour::DetourBackend for RuleSetDetourBackend {
    fn connect_tcp<'a>(
        &'a self,
        outbound_index: usize,
        target: std::net::SocketAddr,
        deadline: Instant,
        cancel: CancellationToken,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<tokio::net::TcpStream, crate::PlatformNetworkError>,
                > + Send
                + 'a,
        >,
    > {
        use crate::platform_network::{PlatformIoErrorKind, PlatformNetworkError};

        Box::pin(async move {
            if let Some(outer) = self.outer_hub.as_ref().and_then(|h| h.upgrade()) {
                return outer
                    .connect_tcp(outbound_index, target, deadline, cancel)
                    .await;
            }
            let canonical_ip = target.ip().to_canonical();
            let dest = Destination::new(Network::Tcp, Host::Ip(canonical_ip), target.port());
            let entry = self.resolve_detour_entry(outbound_index, &dest)?;
            match entry {
                PreparedDetour::Direct {
                    platform,
                    sources,
                    send_through,
                    egress_filter,
                    ..
                } => {
                    self.connect_direct_detour(
                        DirectDetourConnect {
                            platform: *platform,
                            sources,
                            send_through,
                            egress_filter,
                        },
                        target,
                        deadline,
                        cancel,
                    )
                    .await
                }
                PreparedDetour::Vless {
                    endpoint,
                    counters,
                    startup_ws_target,
                    _owners: owners,
                    ..
                } => {
                    self.connect_vless_detour(
                        VlessDetourConnect {
                            endpoint,
                            counters,
                            startup_ws_target,
                            owners,
                        },
                        &dest,
                        deadline,
                        cancel,
                    )
                    .await
                }
                PreparedDetour::Group { .. } | PreparedDetour::StaticGroup { .. } => {
                    Err(PlatformNetworkError::Connect {
                        kind: PlatformIoErrorKind::ConnectionRefused,
                    })
                }
            }
        })
    }

    fn connect_tcp_destination_locked<'a>(
        &'a self,
        outbound_index: usize,
        target: Destination,
        deadline: Instant,
        cancel: CancellationToken,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<(tokio::net::TcpStream, usize), crate::PlatformNetworkError>,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            if let Some(outer) = self.outer_hub.as_ref().and_then(|h| h.upgrade()) {
                return outer
                    .connect_tcp_destination_locked(outbound_index, target, deadline, cancel)
                    .await;
            }
            let Host::Ip(ip) = target.host() else {
                return Err(crate::PlatformNetworkError::Connect {
                    kind: crate::platform_network::PlatformIoErrorKind::Other,
                });
            };
            let stream = self
                .connect_tcp(
                    outbound_index,
                    std::net::SocketAddr::new(*ip, target.port()),
                    deadline,
                    cancel,
                )
                .await?;
            Ok((stream, outbound_index))
        })
    }

    #[cfg(feature = "tun-tcp")]
    fn open_udp<'a>(
        &'a self,
        outbound_index: usize,
        target: Destination,
        deadline: Instant,
        cancel: CancellationToken,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<crate::tun_udp_outbound::TunUdpOpen, crate::PlatformNetworkError>,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            if let Some(outer) = self.outer_hub.as_ref().and_then(|h| h.upgrade()) {
                return outer
                    .open_udp(outbound_index, target, deadline, cancel)
                    .await;
            }
            Err(crate::PlatformNetworkError::Connect {
                kind: crate::platform_network::PlatformIoErrorKind::Other,
            })
        })
    }
}
