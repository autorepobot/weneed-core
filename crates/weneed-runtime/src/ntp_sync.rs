// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use tokio::net::UdpSocket;
#[cfg(feature = "udp-relay")]
use weneed_config_adapter::outbound_supports_udp;
use weneed_config_adapter::{
    CoreConfigPlan, DirectDialSources, NativeLogLevel, NativeNtpPlan, OutboundProtocolPlan,
    SendThroughAddressPlan,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{DnsResolverId, DomainName, Host, IngressContext, Network, ResolveQuery, Resolver};

use crate::LogRuntime;
#[cfg(feature = "udp-relay")]
use crate::dial_detour::PlatformNetworkDetourExt as _;
use crate::outbound_group::OutboundGroupRegistry;
use crate::{PlatformNetwork, PlatformNetworkPurpose};

pub use weneed_platform_net::ntp_clock::{
    NTP_UNIX_OFFSET_SECS, NtpClock, NtpSnapshot, system_now_unix_ms,
};

const NTP_PACKET_BYTES: usize = 48;
const INITIAL_WAIT_CAP: Duration = Duration::from_millis(250);

pub use weneed_tls_certs::NtpTimeProvider;
pub use weneed_stream_transport::hooks::NtpRealityTimeSource;

/// Build an `SNTPv4` client request packet (`LI=0, VN=4, Mode=3`) with a 64-bit random transmit cookie.
#[must_use]
pub fn build_sntp_request() -> ([u8; NTP_PACKET_BYTES], [u8; 8]) {
    let mut pkt = [0u8; NTP_PACKET_BYTES];
    pkt[0] = 0x23;
    let mut cookie = [0u8; 8];
    if SystemRandom::new().fill(&mut cookie).is_err() {
        cookie = system_now_unix_ms().to_be_bytes();
    }
    pkt[40..48].copy_from_slice(&cookie);
    (pkt, cookie)
}

/// Parse and verify a 48-byte `SNTPv4` response, returning `(offset_ms, rtt_ms)`.
///
/// # Errors
/// Returns a static diagnostic message if the packet is truncated, reports an unsynchronized
/// leap alarm, uses an unsupported version/mode/stratum, fails the originate cookie check, or
/// carries a zero transmit timestamp.
pub fn parse_sntp_reply(
    pkt: &[u8],
    expected_originate: &[u8; 8],
    t1_ms: i64,
    t4_ms: i64,
) -> Result<(i64, u64), &'static str> {
    let Some(&[header, stratum, ..]) = pkt.first_chunk::<NTP_PACKET_BYTES>() else {
        return Err("truncated NTP reply");
    };
    let li = header >> 6;
    let vn = (header >> 3) & 0x07;
    let mode = header & 0x07;
    if li == 3 {
        return Err("NTP server reports unsynchronized alarm state");
    }
    if !matches!(vn, 3 | 4) {
        return Err("unsupported NTP version");
    }
    if !matches!(mode, 4 | 5) {
        return Err("unexpected NTP mode");
    }
    if stratum == 0 {
        return Err("NTP Kiss-o'-Death or unspecified stratum (0)");
    }
    if stratum > 15 {
        return Err("invalid NTP stratum (> 15)");
    }
    let Some(originate) = pkt.get(24..32) else {
        return Err("truncated NTP reply");
    };
    if originate != expected_originate {
        return Err("NTP originate timestamp mismatch");
    }
    let Some(t2_bytes) = pkt.get(32..40).and_then(<[u8]>::first_chunk::<8>) else {
        return Err("truncated NTP reply");
    };
    let Some(t3_bytes) = pkt.get(40..48).and_then(<[u8]>::first_chunk::<8>) else {
        return Err("truncated NTP reply");
    };
    if *t3_bytes == [0u8; 8] {
        return Err("zero NTP transmit timestamp");
    }
    let t2_ms = ntp_timestamp_to_unix_ms(*t2_bytes, t1_ms);
    let t3_ms = ntp_timestamp_to_unix_ms(*t3_bytes, t4_ms);
    let offset = (t2_ms - i128::from(t1_ms)).midpoint(t3_ms - i128::from(t4_ms));
    let offset_ms = i64::try_from(offset).unwrap_or(if offset < 0 { i64::MIN } else { i64::MAX });
    let rtt_ms = u64::try_from((t4_ms - t1_ms).max(0)).unwrap_or(0);
    Ok((offset_ms, rtt_ms))
}

/// Lower bound for RFC 5905 NTP era unfolding (`2026-01-01T00:00:00Z`), so a
/// device booting with a reset 1970 RTC still unfolds Era 1 timestamps past
/// 2036 and 2038 through 2094 instead of wrapping back to 1901.
const NTP_ERA_REFERENCE_FLOOR_MS: i64 = 1_767_225_600_000;

fn ntp_timestamp_to_unix_ms(
    [b0, b1, b2, b3, b4, b5, b6, b7]: [u8; 8],
    reference_ms: i64,
) -> i128 {
    const ERA_MS: i128 = (1_i128 << 32) * 1000;
    let secs = u32::from_be_bytes([b0, b1, b2, b3]);
    let frac = u32::from_be_bytes([b4, b5, b6, b7]);
    let unix_secs = i128::from(secs) - i128::from(NTP_UNIX_OFFSET_SECS);
    let base_ms = unix_secs * 1000 + ((i128::from(frac) * 1000) >> 32);
    // Unfold the NTP era nearest to the clamped reference time (RFC 5905).
    let anchor_ms = reference_ms.max(NTP_ERA_REFERENCE_FLOOR_MS);
    let era = (i128::from(anchor_ms) - base_ms + ERA_MS / 2).div_euclid(ERA_MS);
    base_ms + era * ERA_MS
}

#[derive(Clone)]
struct NtpDirectTarget {
    platform: PlatformNetwork,
    source: Option<IpAddr>,
    dial_sources: DirectDialSources,
    domain_resolver: Option<DnsResolverId>,
    egress_filter: Option<Arc<weneed_routing_core::EgressFilter>>,
}

#[derive(Clone)]
enum NtpDetourLeaf {
    Direct(Box<NtpDirectTarget>),
    #[cfg(feature = "udp-relay")]
    Proxy { outbound_index: usize },
    Unsupported,
}

/// Prepared SNTP sync state until [`NtpSyncManager::start`] spawns the worker.
pub(crate) struct PreparedNtpSync {
    pub(crate) plan: NativeNtpPlan,
    pub(crate) clock: Arc<NtpClock>,
    pub(crate) groups: Option<Arc<OutboundGroupRegistry>>,
    leaves: Box<[NtpDetourLeaf]>,
    platform: PlatformNetwork,
    fallback_resolver: Option<Arc<dyn Resolver + Send + Sync>>,
    dns_slot: Option<Arc<OnceLock<crate::ConfiguredDnsResolver>>>,
    log_runtime: Option<Arc<LogRuntime>>,
    #[cfg(test)]
    os_clock_writer: Option<Arc<dyn Fn(i64) -> io::Result<()> + Send + Sync>>,
    #[cfg(test)]
    host_now_ms_fn: Option<Arc<dyn Fn() -> i64 + Send + Sync>>,
}

impl PreparedNtpSync {
    pub(crate) fn from_config(
        config: &CoreConfigPlan,
        clock: Arc<NtpClock>,
        groups: Option<Arc<OutboundGroupRegistry>>,
        platform: &PlatformNetwork,
        fallback_resolver: Option<Arc<dyn Resolver + Send + Sync>>,
        dns_slot: Option<Arc<OnceLock<crate::ConfiguredDnsResolver>>>,
    ) -> Option<Self> {
        clock.set_enabled(config.ntp().enabled);
        if !config.ntp().enabled {
            return None;
        }
        let escape_platform = crate::outbound_group::build_internal_escape_platform(config, platform);
        let leaves = config
            .outbounds()
            .iter()
            .enumerate()
            .map(|(idx, outbound)| {
                if let OutboundProtocolPlan::Freedom(plan) = outbound.protocol() {
                    let source = outbound.send_through().and_then(|st| match st.address() {
                        SendThroughAddressPlan::Ip(ip) => Some(*ip),
                        _ => None,
                    });
                    let leaf_platform = crate::outbound_group::build_escape_platform(
                        config,
                        platform,
                        Some(outbound.dial_options()),
                    )
                    .unwrap_or_else(|_| escape_platform.clone());
                    NtpDetourLeaf::Direct(Box::new(NtpDirectTarget {
                        platform: leaf_platform,
                        source,
                        dial_sources: plan.dial_sources(),
                        domain_resolver: plan.domain_resolver(),
                        egress_filter: outbound.egress_filter().cloned(),
                    }))
                } else {
                    #[cfg(feature = "udp-relay")]
                    if outbound_supports_udp(idx, config.outbounds()) {
                        return NtpDetourLeaf::Proxy {
                            outbound_index: idx,
                        };
                    }
                    let _ = idx;
                    NtpDetourLeaf::Unsupported
                }
            })
            .collect();
        Some(Self {
            plan: config.ntp().clone(),
            clock,
            groups,
            leaves,
            platform: escape_platform,
            fallback_resolver,
            dns_slot,
            log_runtime: None,
            #[cfg(test)]
            os_clock_writer: None,
            #[cfg(test)]
            host_now_ms_fn: None,
        })
    }

    pub(crate) fn with_clock_and_groups(
        mut self,
        clock: Arc<NtpClock>,
        groups: Option<Arc<OutboundGroupRegistry>>,
    ) -> Self {
        clock.set_enabled(self.plan.enabled);
        self.clock = clock;
        if groups.is_some() {
            self.groups = groups;
        }
        self
    }

    pub(crate) fn with_log_runtime(mut self, log_runtime: Option<Arc<LogRuntime>>) -> Self {
        self.log_runtime = log_runtime;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_test_clock_hooks(
        mut self,
        os_clock_writer: Arc<dyn Fn(i64) -> io::Result<()> + Send + Sync>,
        host_now_ms_fn: Arc<dyn Fn() -> i64 + Send + Sync>,
    ) -> Self {
        self.os_clock_writer = Some(os_clock_writer);
        self.host_now_ms_fn = Some(host_now_ms_fn);
        self
    }

    #[cfg_attr(
        not(test),
        allow(
            clippy::unused_self,
            reason = "self supplies deterministic clock hook overrides under cfg(test)"
        )
    )]
    fn host_now_unix_ms(&self) -> i64 {
        #[cfg(test)]
        if let Some(f) = &self.host_now_ms_fn {
            return f();
        }
        system_now_unix_ms()
    }

    #[cfg_attr(
        not(test),
        allow(
            clippy::unused_self,
            reason = "self supplies mock OS clock writer hooks under cfg(test)"
        )
    )]
    fn write_os_clock_ms(&self, unix_ms: i64) -> io::Result<()> {
        #[cfg(test)]
        if let Some(writer) = &self.os_clock_writer {
            return writer(unix_ms);
        }
        weneed_network_source::set_system_clock_unix_ms(unix_ms)
    }
}

/// Owns background `SNTPv4` synchronization thread lifecycle for one Core instance.
pub(crate) struct NtpSyncManager {
    stop: CancellationToken,
    join: Option<JoinHandle<()>>,
}

impl NtpSyncManager {
    pub(crate) fn start(
        prepared: PreparedNtpSync,
        parent_cancel: CancellationToken,
    ) -> io::Result<Self> {
        let stop = CancellationToken::new();
        let worker_stop = stop.clone();
        let initial_wait = INITIAL_WAIT_CAP.min(Duration::from_secs(prepared.plan.timeout_secs.max(1)));
        let (first_tx, first_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<(), io::Error>>(1);
        let join = thread::Builder::new()
            .name("weneed-ntp".to_owned())
            .spawn(move || {
                let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                    .enable_io()
                    .enable_time()
                    .build()
                else {
                    let _ = ready_tx.send(Err(io::Error::other("NTP tokio runtime init failed")));
                    return;
                };
                let _ = ready_tx.send(Ok(()));
                runtime.block_on(run_ntp_loop(
                    prepared,
                    worker_stop,
                    parent_cancel,
                    Some(first_tx),
                ));
            })
            .map_err(io::Error::other)?;
        match ready_rx.recv() {
            Ok(Ok(())) => {
                // Fail-open bounded wait so reachable loopback/LAN SNTP syncs before listeners bind.
                let _ = first_rx.recv_timeout(initial_wait);
                Ok(Self {
                    stop,
                    join: Some(join),
                })
            }
            Ok(Err(err)) => {
                let _ = join.join();
                Err(err)
            }
            Err(_) => {
                let _ = join.join();
                Err(io::Error::other("NTP worker terminated before ready"))
            }
        }
    }

    pub(crate) fn cancel(&self) {
        self.stop.cancel();
    }

    pub(crate) fn finish(mut self) -> thread::Result<()> {
        self.join()
    }

    fn join(&mut self) -> thread::Result<()> {
        self.cancel();
        self.join.take().map_or(Ok(()), JoinHandle::join)
    }
}

impl Drop for NtpSyncManager {
    fn drop(&mut self) {
        if self.join().is_err() {
            eprintln!("NTP worker panicked during rollback");
        }
    }
}

async fn run_ntp_loop(
    prepared: PreparedNtpSync,
    stop: CancellationToken,
    parent_cancel: CancellationToken,
    mut first_signal: Option<std::sync::mpsc::SyncSender<()>>,
) {
    let interval = Duration::from_secs(prepared.plan.interval_secs.max(60));
    loop {
        if stop.is_cancelled() || parent_cancel.is_cancelled() {
            return;
        }
        let combined = CancellationToken::new();
        let res = tokio::select! {
            biased;
            () = stop.cancelled() => { combined.cancel(); break; }
            () = parent_cancel.cancelled() => { combined.cancel(); break; }
            r = sync_once(&prepared, &combined) => r,
        };
        match res {
            Ok((offset_ms, rtt_ms)) => {
                let applied_offset_ms = if prepared.plan.write_to_system {
                    let host_now_ms = prepared.host_now_unix_ms();
                    let desired_unix_ms = host_now_ms.saturating_add(offset_ms);
                    match prepared.write_os_clock_ms(desired_unix_ms) {
                        Ok(()) => {
                            let post_write_host_ms = prepared.host_now_unix_ms();
                            desired_unix_ms.saturating_sub(post_write_host_ms)
                        }
                        Err(err) => {
                            if let Some(log) = &prepared.log_runtime {
                                log.emit_runtime(
                                    NativeLogLevel::Warn,
                                    "ntp",
                                    &format!(
                                        "writeToSystem failed ({err}); maintaining in-process offset only"
                                    ),
                                );
                            }
                            offset_ms
                        }
                    }
                } else {
                    offset_ms
                };
                prepared
                    .clock
                    .apply_sample(applied_offset_ms, prepared.host_now_unix_ms(), rtt_ms);
            }
            Err(err) => {
                prepared.clock.record_failure();
                if let Some(log) = &prepared.log_runtime {
                    log.emit_runtime(
                        NativeLogLevel::Warn,
                        "ntp",
                        &format!(
                            "SNTPv4 sync with {}:{} failed ({err}); retaining prior clock offset",
                            prepared.plan.server, prepared.plan.port
                        ),
                    );
                }
            }
        }
        if let Some(tx) = first_signal.take() {
            let _ = tx.send(());
        }
        tokio::select! {
            biased;
            () = stop.cancelled() => return,
            () = parent_cancel.cancelled() => return,
            () = tokio::time::sleep(interval) => {}
        }
    }
}

enum ResolvedDetourTarget {
    Direct(Box<NtpDirectTarget>),
    #[cfg(feature = "udp-relay")]
    Proxy { outbound_index: usize },
}

fn resolve_detour_target(prepared: &PreparedNtpSync) -> io::Result<ResolvedDetourTarget> {
    let Some(detour_idx) = prepared.plan.detour_index else {
        return Ok(ResolvedDetourTarget::Direct(Box::new(NtpDirectTarget {
            platform: prepared.platform.clone(),
            source: None,
            dial_sources: DirectDialSources::default(),
            domain_resolver: prepared.plan.domain_resolver,
            egress_filter: None,
        })));
    };
    let leaf_idx = if let Some(groups) = &prepared.groups {
        let host = match prepared.plan.server.parse::<IpAddr>() {
            Ok(ip) => Host::Ip(ip.to_canonical()),
            Err(_) => Host::Domain(
                DomainName::from_hostname(prepared.plan.server.as_ref())
                    .map_err(io::Error::other)?,
            ),
        };
        let dest = weneed_routing_core::Destination::new(Network::Udp, host, prepared.plan.port);
        let (resolved, _) = groups
            .resolve_outbound(detour_idx, &dest, &IngressContext::default())
            .map_err(|_| io::Error::other("NTP detour outbound group resolution failed"))?;
        resolved
    } else {
        detour_idx
    };
    match prepared.leaves.get(leaf_idx) {
        Some(NtpDetourLeaf::Direct(direct)) => {
            Ok(ResolvedDetourTarget::Direct(Box::new(NtpDirectTarget {
                platform: direct.platform.clone(),
                source: direct.source,
                dial_sources: direct.dial_sources,
                domain_resolver: prepared.plan.domain_resolver.or(direct.domain_resolver),
                egress_filter: direct.egress_filter.clone(),
            })))
        }
        #[cfg(feature = "udp-relay")]
        Some(NtpDetourLeaf::Proxy { outbound_index }) => Ok(ResolvedDetourTarget::Proxy {
            outbound_index: *outbound_index,
        }),
        _ => Err(io::Error::other(
            "NTP proxy UDP detour outbound does not support UDP relay",
        )),
    }
}

async fn sync_once_direct(
    prepared: &PreparedNtpSync,
    direct: &NtpDirectTarget,
    deadline: Instant,
    cancel: &CancellationToken,
) -> io::Result<(i64, u64)> {
    let mut addrs = resolve_ntp_addrs(
        prepared,
        prepared.plan.server.as_ref(),
        prepared.plan.port,
        direct.domain_resolver,
        deadline,
        cancel,
    )
    .await?;
    if let Some(filter) = direct.egress_filter.as_ref() {
        addrs.retain(|remote| filter.allows(Network::Udp, *remote));
        if addrs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "NTP target blocked by direct egress filter",
            ));
        }
    }

    let mut last_err = io::Error::other("no NTP addresses resolved");
    for remote in addrs {
        if Instant::now() >= deadline || cancel.is_cancelled() {
            break;
        }
        match exchange_sntp_udp(
            prepared,
            &direct.platform,
            remote,
            direct.source,
            direct.dial_sources,
            deadline,
            cancel,
        )
        .await
        {
            Ok(sample) => return Ok(sample),
            Err(err) => last_err = err,
        }
    }
    Err(last_err)
}

async fn sync_once(
    prepared: &PreparedNtpSync,
    cancel: &CancellationToken,
) -> io::Result<(i64, u64)> {
    let timeout = Duration::from_secs(prepared.plan.timeout_secs.max(1));
    let deadline = Instant::now() + timeout;

    match resolve_detour_target(prepared)? {
        ResolvedDetourTarget::Direct(direct) => {
            sync_once_direct(prepared, &direct, deadline, cancel).await
        }
        #[cfg(feature = "udp-relay")]
        ResolvedDetourTarget::Proxy { outbound_index } => {
            let dialer = prepared
                .platform
                .clone()
                .with_detour_index(Some(outbound_index))
                .detour_dialer()
                .ok_or_else(|| io::Error::other("NTP proxy detour missing DetourHub"))?;
            if let Some(resolver_id) = prepared.plan.domain_resolver {
                let addrs = resolve_ntp_addrs(
                    prepared,
                    prepared.plan.server.as_ref(),
                    prepared.plan.port,
                    Some(resolver_id),
                    deadline,
                    cancel,
                )
                .await?;
                let mut last_err = io::Error::other("no NTP addresses resolved");
                for remote in addrs {
                    if Instant::now() >= deadline || cancel.is_cancelled() {
                        break;
                    }
                    let dest = weneed_routing_core::Destination::new(
                        Network::Udp,
                        Host::Ip(remote.ip().to_canonical()),
                        remote.port(),
                    );
                    match exchange_sntp_detour_udp(prepared, &dialer, dest, deadline, cancel).await
                    {
                        Ok(sample) => return Ok(sample),
                        Err(err) => last_err = err,
                    }
                }
                Err(last_err)
            } else {
                // Skip local DNS when detour is set and domainResolver is omitted.
                let host = match prepared.plan.server.parse::<IpAddr>() {
                    Ok(ip) => Host::Ip(ip.to_canonical()),
                    Err(_) => Host::Domain(
                        DomainName::from_hostname(prepared.plan.server.as_ref())
                            .map_err(io::Error::other)?,
                    ),
                };
                let dest = weneed_routing_core::Destination::new(
                    Network::Udp,
                    host,
                    prepared.plan.port,
                );
                exchange_sntp_detour_udp(prepared, &dialer, dest, deadline, cancel).await
            }
        }
    }
}

#[cfg(feature = "udp-relay")]
async fn exchange_sntp_detour_udp(
    prepared: &PreparedNtpSync,
    dialer: &crate::dial_detour::DetourDialer,
    dest: weneed_routing_core::Destination,
    deadline: Instant,
    cancel: &CancellationToken,
) -> io::Result<(i64, u64)> {
    let open = dialer
        .open_udp(dest, deadline, cancel.clone())
        .await
        .map_err(|err| io::Error::other(format!("NTP proxy UDP detour failed: {err:?}")))?;
    let Some(conn) = open.connection else {
        return Err(io::Error::other(
            "NTP proxy UDP detour outbound returned no UDP session",
        ));
    };
    let _permit = open.stream;
    let (req, cookie) = build_sntp_request();
    let t1_ms = prepared.host_now_unix_ms();
    let (reply, elapsed) = detour_datagram(conn.split(), &req, deadline.into(), cancel).await?;
    let t4_ms = t1_ms.saturating_add(i64::try_from(elapsed.as_millis()).unwrap_or(0));
    parse_sntp_reply(&reply, &cookie, t1_ms, t4_ms).map_err(io::Error::other)
}

#[cfg(feature = "udp-relay")]
async fn detour_datagram(
    (mut reader, mut writer): (weneed_protocols::udp_hooks::UdpReader, weneed_protocols::udp_hooks::UdpWriter),
    request: &[u8],
    deadline: tokio::time::Instant,
    cancel: &CancellationToken,
) -> io::Result<(Vec<u8>, Duration)> {
    // A cancelled or failed transfer owns no more sends. A successful
    // exchange must finish its carrier within the original SNTP deadline.
    let exchange = async {
        let started = tokio::time::Instant::now();
        writer.send(request).await
            .map_err(|error| io::Error::other(format!("NTP detour send failed: {error:?}")))?;
        let reply = reader.recv().await
            .map_err(|error| io::Error::other(format!("NTP detour recv failed: {error:?}")))?;
        let elapsed = started.elapsed();
        drop(reader);
        writer.finish_association().await.map_err(|error| {
            io::Error::other(format!("NTP detour association end failed: {error:?}"))
        })?;
        Ok((reply, elapsed))
    };
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(io::ErrorKind::Interrupted.into()),
        () = tokio::time::sleep_until(deadline) => {
            Err(io::Error::new(io::ErrorKind::TimedOut, "NTP detour deadline exceeded"))
        }
        result = exchange => result,
    }
}

#[cfg(all(test, feature = "udp-relay"))]
#[path = "unit_tests/ntp_datagram_retirement.rs"]
mod datagram_retirement;

async fn exchange_sntp_udp(
    prepared: &PreparedNtpSync,
    dial_platform: &PlatformNetwork,
    remote: SocketAddr,
    source: Option<IpAddr>,
    dial_sources: DirectDialSources,
    deadline: Instant,
    cancel: &CancellationToken,
) -> io::Result<(i64, u64)> {
    dial_platform
        .check_tun_self_loop(remote.ip())
        .map_err(|err| io::Error::other(format!("NTP blocked on TUN self-loop: {err:?}")))?;
    let bind_ip = source
        .filter(|ip| ip.is_ipv4() == remote.is_ipv4())
        .or_else(|| dial_sources.for_address(remote.ip()))
        .unwrap_or_else(|| {
            if remote.is_ipv4() {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            } else {
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            }
        });
    let bind_addr = SocketAddr::new(bind_ip, 0);
    let std_sock = dial_platform
        .create_bound_udp(PlatformNetworkPurpose::FreedomUdp, bind_addr, deadline, cancel)
        .map_err(|err| io::Error::other(format!("NTP UDP bind failed: {err:?}")))?;
    std_sock.set_nonblocking(true)?;
    let sock = UdpSocket::from_std(std_sock)?;

    let (req, cookie) = build_sntp_request();
    let t1_ms = prepared.host_now_unix_ms();
    let started = Instant::now();
    tokio::select! {
        biased;
        () = cancel.cancelled() => return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled")),
        () = tokio::time::sleep_until(deadline.into()) => return Err(io::Error::new(io::ErrorKind::TimedOut, "NTP request timed out")),
        res = sock.send_to(&req, remote) => { res?; }
    }
    let mut reply = [0u8; NTP_PACKET_BYTES];
    let n = tokio::select! {
        biased;
        () = cancel.cancelled() => return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled")),
        () = tokio::time::sleep_until(deadline.into()) => return Err(io::Error::new(io::ErrorKind::TimedOut, "NTP reply timed out")),
        res = sock.recv(&mut reply) => res?,
    };
    let t4_ms = t1_ms.saturating_add(i64::try_from(started.elapsed().as_millis()).unwrap_or(0));
    parse_sntp_reply(reply.get(..n).unwrap_or(&reply), &cookie, t1_ms, t4_ms)
        .map_err(io::Error::other)
}

async fn resolve_ntp_addrs(
    prepared: &PreparedNtpSync,
    host: &str,
    port: u16,
    domain_resolver: Option<DnsResolverId>,
    deadline: Instant,
    cancel: &CancellationToken,
) -> io::Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip.to_canonical(), port)]);
    }
    let dom = DomainName::from_hostname(host).map_err(io::Error::other)?;
    if let Some(slot) = &prepared.dns_slot
        && let Some(dns) = slot.get().cloned()
    {
        let dom_c = dom.clone();
        let cancel_c = cancel.clone();
        let res = tokio::task::spawn_blocking(move || {
            dns.lookup_bootstrap(&dom_c, ResolveQuery::BOTH, domain_resolver, deadline, &cancel_c)
        })
        .await
        .map_err(io::Error::other)?;
        if let Ok(ips) = res
            && !ips.is_empty()
        {
            return Ok(ips
                .into_iter()
                .map(|ip| SocketAddr::new(ip.to_canonical(), port))
                .collect());
        }
    }
    if let Some(resolver) = &prepared.fallback_resolver {
        let r = Arc::clone(resolver);
        let dom_c = dom.clone();
        if let Ok(Ok(ips)) = tokio::task::spawn_blocking(move || match domain_resolver {
            Some(id) => r.lookup_named(id, &dom_c, ResolveQuery::BOTH),
            None => r.lookup(&dom_c, ResolveQuery::BOTH),
        })
        .await
            && !ips.is_empty()
        {
            return Ok(ips
                .into_iter()
                .map(|ip| SocketAddr::new(ip.to_canonical(), port))
                .collect());
        }
    }
    let lookup_host = format!("{host}:{port}");
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host(lookup_host).await?.collect();
    if addrs.is_empty() {
        Err(io::Error::other("NTP hostname resolved to no addresses"))
    } else {
        Ok(addrs)
    }
}

#[cfg(test)]
#[path = "unit_tests/inline/ntp_sync_tests.rs"]
mod tests;
