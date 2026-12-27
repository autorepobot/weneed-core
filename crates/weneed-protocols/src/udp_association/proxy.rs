// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use weneed_config_adapter::{NativeTunUdpNatPolicy, UdpAssociationMode};
use crate::udp_hooks::{
    UdpConnection, UdpDispatcher, UdpDispatchError, UdpFullConePacket,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, Host, Network};

use super::{AdaptiveDirectTable, DirectFullConeWriterState, MAX_FRAME, RuntimeFullConeWriter};
use crate::udp_hooks::submission::{Completion, Submission};
use crate::TcpDispatchError;

#[cfg(test)]
mod tests;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum ProxyAssocKey {
    /// EIM shared multi-target association (`auto` all targets, or `perDomain` pure-IP targets).
    Shared,
    /// ADM shared association per canonical IP (`auto` / `perDomain` pure-IP targets).
    PerIp(IpAddr),
    /// ADM shared association per normalized domain (`auto` domain targets).
    PerDomainHost(Box<str>),
    /// `perDomain` isolated association per `(normalized_domain, port, is_v6)` so at most 1 domain
    /// exists on each remote proxy UDP association.
    PerDomainPort {
        domain: Box<str>,
        port: u16,
        is_v6: bool,
    },
    /// Strictly per-target remote association (`APDM`, `perTarget`, or single-target-only protocols).
    PerTarget(SocketAddr),
}

pub struct ProxyAssocDatagram {
    virtual_dst: SocketAddr,
    dest: Destination,
    payload: Submission,
}

#[derive(Default)]
struct ProxyMultiTargetTable {
    domain_reverse: HashMap<(String, u16), SocketAddr>,
    domain_ips: HashMap<String, IpAddr>,
    port_domains: HashMap<u16, HashMap<String, SocketAddr>>,
    ip_reverse: HashMap<SocketAddr, SocketAddr>,
    sent_ips: HashSet<IpAddr>,
    sent_any: bool,
}

impl ProxyMultiTargetTable {
    fn record_outbound(&mut self, virtual_dst: SocketAddr, dest: &Destination) {
        self.sent_any = true;
        match dest.host() {
            Host::Domain(domain) => {
                let lower = domain.as_str().to_ascii_lowercase();
                self.domain_reverse
                    .insert((lower.clone(), dest.port()), virtual_dst);
                self.domain_ips
                    .insert(lower.clone(), virtual_dst.ip().to_canonical());
                self.port_domains
                    .entry(dest.port())
                    .or_default()
                    .insert(lower, virtual_dst);
            }
            Host::Ip(ip) => {
                let ep = SocketAddr::new(ip.to_canonical(), dest.port());
                self.ip_reverse.insert(ep, virtual_dst);
                self.sent_ips.insert(ep.ip());
            }
        }
    }

    fn resolve_reply(
        &self,
        reply_dest: &Destination,
        filtering: NativeTunUdpNatPolicy,
        domain_only_assoc: bool,
    ) -> Option<SocketAddr> {
        match reply_dest.host() {
            Host::Domain(domain) => {
                let lower = domain.as_str().to_ascii_lowercase();
                if let Some(&vdst) = self.domain_reverse.get(&(lower.clone(), reply_dest.port())) {
                    return Some(vdst);
                }
                if filtering != NativeTunUdpNatPolicy::AddressAndPortDependent
                    && let Some(&vip) = self.domain_ips.get(&lower)
                {
                    return Some(SocketAddr::new(vip, reply_dest.port()));
                }
                None
            }
            Host::Ip(ip) => {
                let ep = SocketAddr::new(ip.to_canonical(), reply_dest.port());
                // 1. Exact literal IP:port target match.
                if let Some(&vdst) = self.ip_reverse.get(&ep) {
                    return Some(vdst);
                }
                // 2. Zero-DNS legacy `Domain -> IP` reply auto-restore when uniquely 1 active
                //    domain is bound on this port for this remote association.
                if let Some(domains) = self.port_domains.get(&ep.port()) {
                    if domains.len() == 1 {
                        return domains.values().next().copied();
                    }
                    // Ambiguous multi-domain legacy IP reply; never guess across domains.
                    return None;
                }
                if domain_only_assoc {
                    return None;
                }
                // 3. Unmapped literal IP reply filtering (`EIF` / `ADF` / `APDF`).
                match filtering {
                    NativeTunUdpNatPolicy::EndpointIndependent if self.sent_any => Some(ep),
                    NativeTunUdpNatPolicy::AddressDependent
                        if self.sent_ips.contains(&ep.ip()) =>
                    {
                        Some(ep)
                    }
                    _ => None,
                }
            }
        }
    }
}

fn select_proxy_assoc_key(
    supports_multi_target: bool,
    mapping: NativeTunUdpNatPolicy,
    assoc_mode: UdpAssociationMode,
    dest: &Destination,
    virtual_dst: SocketAddr,
) -> ProxyAssocKey {
    if !supports_multi_target
        || mapping == NativeTunUdpNatPolicy::AddressAndPortDependent
        || assoc_mode == UdpAssociationMode::PerTarget
    {
        return ProxyAssocKey::PerTarget(virtual_dst);
    }
    match (assoc_mode, mapping, dest.host()) {
        (UdpAssociationMode::PerDomain, _, Host::Domain(domain)) => ProxyAssocKey::PerDomainPort {
            domain: domain.as_str().to_ascii_lowercase().into_boxed_str(),
            port: dest.port(),
            is_v6: virtual_dst.is_ipv6(),
        },
        (_, NativeTunUdpNatPolicy::EndpointIndependent, _) => ProxyAssocKey::Shared,
        (_, NativeTunUdpNatPolicy::AddressDependent, Host::Ip(ip)) => {
            ProxyAssocKey::PerIp(ip.to_canonical())
        }
        (_, NativeTunUdpNatPolicy::AddressDependent, Host::Domain(domain)) => {
            ProxyAssocKey::PerDomainHost(domain.as_str().to_ascii_lowercase().into_boxed_str())
        }
        (_, NativeTunUdpNatPolicy::AddressAndPortDependent, _) => {
            ProxyAssocKey::PerTarget(virtual_dst)
        }
    }
}

pub struct ProxyFullConeWriterState {
    pub dispatcher: Arc<dyn UdpDispatcher>,
    pub outbound_index: usize,
    pub assoc_mode: UdpAssociationMode,
    pub effective_mapping: NativeTunUdpNatPolicy,
    pub effective_filtering: NativeTunUdpNatPolicy,
    pub supports_multi_target: bool,
    pub dns: Option<weneed_dns::tun_dns::TunDns>,
    pub fallback_fake_ip: Option<Arc<weneed_dns::config_driven_dns::fake_ip::FakeIpRegistry>>,
    pub source: Option<SocketAddr>,
    pub scope: Option<crate::ResolverScope>,
    pub disable_domain_unmapping: bool,
    pub next_gen: u64,
    pub assoc_txs: HashMap<ProxyAssocKey, (u64, tokio::sync::mpsc::Sender<ProxyAssocDatagram>)>,
    pub reply_tx: tokio::sync::mpsc::Sender<UdpFullConePacket>,
    pub tasks: tokio::task::JoinSet<(ProxyAssocKey, u64)>,
    pub cancel: CancellationToken,
}

pub(super) fn full_cone_allows_source_adaptive(
    filtering: NativeTunUdpNatPolicy,
    table: &Mutex<AdaptiveDirectTable>,
    socket_id: u64,
    src: SocketAddr,
) -> bool {
    let guard = table
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match filtering {
        NativeTunUdpNatPolicy::EndpointIndependent => !guard.allowed.is_empty(),
        NativeTunUdpNatPolicy::AddressDependent => guard
            .allowed
            .iter()
            .any(|(_, d)| d.ip().to_canonical() == src.ip()),
        NativeTunUdpNatPolicy::AddressAndPortDependent => {
            guard.allowed.contains(&(socket_id, src))
        }
    }
}

impl RuntimeFullConeWriter {
    #[must_use]
    pub fn direct_writer_handle(&self) -> Option<Arc<DirectFullConeWriterState>> {
        match self {
            Self::Direct(st) => Some(Arc::clone(st)),
            _ => None,
        }
    }

    /// Sends a UDP datagram to `dst` through the configured direct, single-target, or proxy writer.
    ///
    /// # Errors
    ///
    /// Returns [`UdpDispatchError`] if `payload` exceeds `MAX_FRAME`, `dst` is rejected, or writing fails.
    pub async fn send_to(
        &mut self,
        payload: &[u8],
        dst: SocketAddr,
    ) -> Result<(), UdpDispatchError> {
        if payload.len() > MAX_FRAME {
            return Err(UdpDispatchError::Wire);
        }
        let dst = SocketAddr::new(dst.ip().to_canonical(), dst.port());
        match self {
            Self::Blackhole => Ok(()),
            Self::Single { target, writer } => {
                if dst != *target {
                    return Err(UdpDispatchError::Unsupported);
                }
                writer.send(payload).await
            }
            Self::Direct(st) => st.send_to(payload, dst).await,
            Self::Proxy(st) => send_proxy_datagram(st, payload, dst).await,
        }
    }

    /// Closes the full-cone writer and aborts any background association tasks.
    ///
    /// # Errors
    ///
    /// Returns [`UdpDispatchError`] if closing the underlying single-target or direct writer fails.
    pub async fn close(&mut self) -> Result<(), UdpDispatchError> {
        match self {
            Self::Blackhole => Ok(()),
            Self::Single { writer, .. } => writer.close().await,
            Self::Direct(st) => st.close().await,
            Self::Proxy(st) => {
                st.assoc_txs.clear();
                st.cancel.cancel();
                st.tasks.abort_all();
                while st.tasks.join_next().await.is_some() {}
                Ok(())
            }
        }
    }
}

fn resolve_proxy_destination(
    st: &ProxyFullConeWriterState,
    virtual_dst: SocketAddr,
) -> Result<(Destination, Option<crate::ResolverScope>), UdpDispatchError> {
    let client_ip = st
        .source
        .map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |s| s.ip().to_canonical());
    if let Some(dns) = st.dns.as_ref() {
        if dns.contains_fake_ip(virtual_dst.ip()) {
            let Some(identity) = dns.identity(client_ip, virtual_dst.ip()) else {
                return Err(UdpDispatchError::Dispatch(TcpDispatchError::RouteRejected));
            };
            return Ok((
                Destination::new(
                    Network::Udp,
                    Host::Domain(identity.domain),
                    virtual_dst.port(),
                ),
                Some(identity.scope),
            ));
        }
        if !st.disable_domain_unmapping
            && let Some(identity) = dns.identity(client_ip, virtual_dst.ip())
        {
            return Ok((
                Destination::new(
                    Network::Udp,
                    Host::Domain(identity.domain),
                    virtual_dst.port(),
                ),
                Some(identity.scope),
            ));
        }
        return Ok((
            Destination::new(
                Network::Udp,
                Host::Ip(virtual_dst.ip()),
                virtual_dst.port(),
            ),
            st.scope,
        ));
    }
    if let Some(fake_reg) = st.fallback_fake_ip.as_ref()
        && fake_reg.contains_fake_ip(virtual_dst.ip())
    {
        return match fake_reg.lookup_ip(virtual_dst.ip(), Instant::now()) {
            weneed_dns::config_driven_dns::fake_ip::FakeIpReverseLookup::Mapped(domain) => Ok((
                Destination::new(Network::Udp, Host::Domain(domain), virtual_dst.port()),
                st.scope,
            )),
            weneed_dns::config_driven_dns::fake_ip::FakeIpReverseLookup::UnmappedInFakeRange
            | weneed_dns::config_driven_dns::fake_ip::FakeIpReverseLookup::NotFakeIp => {
                Err(UdpDispatchError::Dispatch(TcpDispatchError::RouteRejected))
            }
        };
    }
    Ok((
        Destination::new(
            Network::Udp,
            Host::Ip(virtual_dst.ip()),
            virtual_dst.port(),
        ),
        st.scope,
    ))
}

async fn send_proxy_datagram(
    st: &mut ProxyFullConeWriterState,
    payload: &[u8],
    virtual_dst: SocketAddr,
) -> Result<(), UdpDispatchError> {
    while let Some(res) = st.tasks.try_join_next() {
        if let Ok((done_key, done_gen)) = res
            && st
                .assoc_txs
                .get(&done_key)
                .is_some_and(|(generation, _)| *generation == done_gen)
        {
            st.assoc_txs.remove(&done_key);
        }
    }
    let (target_dest, target_scope) = resolve_proxy_destination(st, virtual_dst)?;
    let assoc_key = select_proxy_assoc_key(
        st.supports_multi_target,
        st.effective_mapping,
        st.assoc_mode,
        &target_dest,
        virtual_dst,
    );
    if st.cancel.is_cancelled() {
        return Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled));
    }
    let (payload, receipt) = Completion::Written.prepare(payload.to_vec());
    let mut packet = ProxyAssocDatagram { virtual_dst, dest: target_dest, payload };
    if let Some((_, tx)) = st.assoc_txs.get(&assoc_key) {
        let result = tokio::select! {
            biased;
            () = st.cancel.cancelled() => return Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled)),
            result = tx.send(packet) => result,
        };
        match result {
            Ok(()) => return receipt.wait(&st.cancel).await,
            Err(error) => {
                // Only a rejected queue handoff returns ownership of the packet.
                packet = error.0;
                st.assoc_txs.remove(&assoc_key);
            }
        }
    }
    spawn_proxy_assoc_task(st, assoc_key, packet, target_scope);
    receipt.wait(&st.cancel).await
}

type Requests = tokio::sync::mpsc::Receiver<ProxyAssocDatagram>;
type Replies = tokio::sync::mpsc::Sender<UdpFullConePacket>;

async fn deliver(
    cancel: &CancellationToken,
    replies: &Replies,
    packet: UdpFullConePacket,
) -> bool {
    tokio::select! {
        biased;
        () = cancel.cancelled() => false,
        result = replies.send(packet) => result.is_ok(),
    }
}

async fn write_packet(
    cancel: &CancellationToken,
    packet: &Submission,
    send: impl Future<Output = Result<(), UdpDispatchError>>,
) -> Result<bool, UdpDispatchError> {
    if packet.abandoned() {
        return Ok(false);
    }
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled)),
        result = send => result.map(|()| true),
    }
}

fn complete(packet: Submission, result: Result<bool, UdpDispatchError>) -> bool {
    let keep_alive = result.is_ok() || result.as_ref().is_err_and(UdpDispatchError::is_packet_rejection);
    packet.complete(&result.map(|_| ()));
    keep_alive
}

async fn run_single_target_proxy_assoc(
    conn: UdpConnection,
    first: ProxyAssocDatagram,
    mut requests: Requests,
    replies: Replies,
    cancel: CancellationToken,
) {
    let (mut reader, mut writer) = conn.split();
    let source = first.virtual_dst;
    let mut sent = false;
    let mut pending = Some(first);
    loop {
        if let Some(packet) = pending.take() {
            if packet.virtual_dst != source {
                packet.payload.complete(&Err(UdpDispatchError::Dispatch(TcpDispatchError::InvalidDestination)));
                continue;
            }
            let result = write_packet(&cancel, &packet.payload, writer.send(&packet.payload.bytes)).await;
            sent |= matches!(result, Ok(true));
            if !complete(packet.payload, result) {
                break;
            }
        }
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            next = requests.recv() => match next {
                Some(packet) => pending = Some(packet),
                None => break,
            },
            result = reader.recv(), if sent => {
                let Ok(payload) = result else { break };
                if !deliver(&cancel, &replies, UdpFullConePacket { source, payload }).await {
                    break;
                }
            }
        }
    }
    // Release every unattempted request before a potentially slow close.
    drop(requests);
    writer.retire(&cancel).await;
}

struct MultiSession {
    first: ProxyAssocDatagram,
    requests: Requests,
    replies: Replies,
    cancel: CancellationToken,
    filtering: NativeTunUdpNatPolicy,
    domain_only: bool,
}

impl MultiSession {
    async fn run(self, pair: crate::udp_hooks::MultiTargetUdpPair) {
        let (mut reader, mut writer) = pair;
        let Self { first, mut requests, replies, cancel, filtering, domain_only } = self;
        let mut table = ProxyMultiTargetTable::default();
        let mut pending = Some(first);
        loop {
            if let Some(packet) = pending.take() {
                let send = writer.send_to(&packet.dest, &packet.payload.bytes);
                let result = write_packet(&cancel, &packet.payload, send).await;
                if matches!(result, Ok(true)) {
                    table.record_outbound(packet.virtual_dst, &packet.dest);
                }
                if !complete(packet.payload, result) {
                    break;
                }
            }
            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                next = requests.recv() => match next {
                    Some(packet) => pending = Some(packet),
                    None => break,
                },
                result = reader.recv_with_addr(), if table.sent_any => {
                    let Ok((reply, payload)) = result else { break };
                    if let Some(source) = table.resolve_reply(&reply, filtering, domain_only)
                        && !deliver(&cancel, &replies, UdpFullConePacket { source, payload }).await
                    {
                        break;
                    }
                }
            }
        }
        drop(requests);
        crate::udp_hooks::retire_in_background(&cancel, writer.close()).await;
    }
}

fn spawn_proxy_assoc_task(
    st: &mut ProxyFullConeWriterState,
    assoc_key: ProxyAssocKey,
    first: ProxyAssocDatagram,
    dest_scope: Option<crate::ResolverScope>,
) {
    let task_gen = st.next_gen.wrapping_add(1);
    st.next_gen = task_gen;
    let (tx, requests) = tokio::sync::mpsc::channel(64);
    st.assoc_txs.insert(assoc_key.clone(), (task_gen, tx));
    let dispatcher = Arc::clone(&st.dispatcher);
    let outbound_index = st.outbound_index;
    let filtering = st.effective_filtering;
    let source = st.source;
    let replies = st.reply_tx.clone();
    let cancel = st.cancel.clone();
    let allow_multi_target = !matches!(assoc_key, ProxyAssocKey::PerTarget(_));
    let domain_only = matches!(assoc_key, ProxyAssocKey::PerDomainPort { .. });
    st.tasks.spawn(async move {
        let deadline = Instant::now() + Duration::from_secs(10);
        let request = crate::udp_hooks::UdpOutboundOpenRequest {
            outbound_index,
            logical: first.dest.clone(),
            allow_multi_target,
            deadline,
            scope: dest_scope,
            source,
        };
        let opened = tokio::select! {
            biased;
            () = cancel.cancelled() => return (assoc_key, task_gen),
            () = tokio::time::sleep_until(deadline.into()) => Err(UdpDispatchError::Dispatch(TcpDispatchError::DeadlineExceeded)),
            result = dispatcher.open_outbound_index(request, &cancel) => result,
        };
        let open = match opened {
            Ok(open) => open,
            Err(error) => {
                first.payload.complete(&Err(error));
                return (assoc_key, task_gen);
            }
        };
        let Some(conn) = open.connection else {
            first.payload.complete(&Err(UdpDispatchError::Dispatch(TcpDispatchError::RouteRejected)));
            return (assoc_key, task_gen);
        };
        let _stream_permit = open.stream;
        let single = if allow_multi_target {
            match conn.try_into_multi_target() {
                Ok(pair) => {
                    MultiSession { first, requests, replies, cancel, filtering, domain_only }.run(pair).await;
                    return (assoc_key, task_gen);
                }
                Err(conn) => conn,
            }
        } else {
            conn
        };
        run_single_target_proxy_assoc(single, first, requests, replies, cancel).await;
        (assoc_key, task_gen)
    });
}
