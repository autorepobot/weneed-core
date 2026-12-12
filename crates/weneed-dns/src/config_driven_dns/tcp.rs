// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::SystemRandom;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;
use weneed_reality_server_flight::CancellationToken;

use super::{
    DnsQuery, DnsTcpTransportStream, EndpointQueryIo, LookupFailure, MAX_DNS_MESSAGE_BYTES,
    ParsedDnsResponse, cancel_or_timeout, connect_dns_tcp_with_network_selection, loop_guard,
    map_platform_failure, parse_dns_response_details_bounded, saturating_increment,
    with_dns_path_admission,
};
use crate::tls_stream::DnsTlsStream as RustlsAsyncStream;
use crate::{PlatformNetwork, PlatformNetworkPurpose};

const MAX_IDLE_CONNECTIONS_PER_RESOLVER: usize = 2;

pub(super) struct Connection {
    stream: Stream,
    local_tcp_addr: Option<SocketAddr>,
    lease: Option<crate::PathLease>,
    socket: Option<crate::connection_budget::ConnectionPermit>,
    trusted_peer_authenticated: bool,
    tls_guard: Option<crate::raw_tls_config::ClientTlsSessionGuard>,
}

enum Stream {
    Plain(DnsTcpTransportStream),
    Tls(Box<RustlsAsyncStream<rustls::ClientConnection, DnsTcpTransportStream>>),
}

#[derive(Clone)]
pub(super) struct Tls {
    config: Arc<rustls::ClientConfig>,
    meta: crate::raw_tls_config::ClientTlsSessionTemplate,
    name: ServerName<'static>,
    require_tls13: bool,
    padding: bool,
    authenticated: bool,
    identity: [u8; 32],
    ech: Option<crate::ech_client::PreparedClientEch>,
}

impl Tls {
    pub(super) fn prepare(
        plan: &weneed_config_adapter::RawTlsClientPlan,
        padding: bool,
    ) -> Result<Self, crate::RawTlsConfigError> {
        let (prepared, identity) = crate::raw_tls_config::prepared_dns_client_meta(plan)?;
        let meta = prepared.session_template();
        let config = prepared.config;
        let name = crate::client_tls_verifier::effective_client_server_name(plan, None)?;
        let ech = crate::ech_client::PreparedClientEch::prepare_raw(plan, None, false, false)?;
        Ok(Self {
            config,
            meta,
            name,
            require_tls13: plan.options().versions == weneed_config_adapter::TlsVersions::Tls13,
            padding,
            authenticated: !plan.insecure(),
            identity,
            ech,
        })
    }

    pub(super) const fn identity(&self) -> [u8; 32] {
        self.identity
    }
}

impl Connection {
    pub(super) async fn connect(
        platform: &PlatformNetwork,
        endpoint: SocketAddr,
        deadline: Instant,
        network_cancellation: &CancellationToken,
        cancellation: watch::Receiver<bool>,
        scope: Option<crate::ResolverScope>,
    ) -> Result<Self, LookupFailure> {
        Self::connect_with_bind(
            platform,
            endpoint,
            None,
            deadline,
            network_cancellation,
            cancellation,
            scope,
        )
        .await
    }

    pub(super) async fn connect_with_bind(
        platform: &PlatformNetwork,
        endpoint: SocketAddr,
        bind_ip: Option<IpAddr>,
        deadline: Instant,
        network_cancellation: &CancellationToken,
        cancellation: watch::Receiver<bool>,
        scope: Option<crate::ResolverScope>,
    ) -> Result<Self, LookupFailure> {
        let (stream, socket, lease) = connect_dns_tcp_with_network_selection(
            platform,
            PlatformNetworkPurpose::DnsTcp,
            super::DnsTcpConnectArgs {
                endpoint,
                bind_ip,
                deadline,
                network_cancellation,
                cancellation,
                scope,
            },
        )
        .await
        .map_err(map_platform_failure)?;
        let local_tcp_addr = stream
            .local_addr()
            .ok()
            .map(super::loop_guard::canonicalize_socket_addr);
        Ok(Self {
            stream: Stream::Plain(DnsTcpTransportStream::Tcp(stream)),
            local_tcp_addr,
            lease,
            socket,
            trusted_peer_authenticated: false,
            tls_guard: None,
        })
    }

    pub(super) async fn connect_for_io(
        endpoint: SocketAddr,
        io: &EndpointQueryIo<'_>,
        scope: crate::ResolverScope,
    ) -> Result<(Self, u64), LookupFailure> {
        if let Some(extra) = io.extra {
            if let Some(unix_path) = extra.unix_path.as_deref() {
                if let Some(ingress) = extra.local_ingress.as_ref()
                    && ingress.screen_unix_upstream(unix_path) == loop_guard::EscapeProof::ProvenLocal
                {
                    return Err(LookupFailure::SelfLoop);
                }
                #[cfg(unix)]
                {
                    let connect_deadline =
                        super::effective_connect_deadline(io.deadline, io.platform);
                    let mut cancellation = io.cancellation.clone();
                    let stream = cancel_or_timeout(
                        tokio::net::UnixStream::connect(unix_path),
                        connect_deadline,
                        &mut cancellation,
                    )
                    .await?
                    .map_err(|_| LookupFailure::Network)?;
                    let (unix_gen, trusted_peer_authenticated) = if let Some((uid, gid, digest)) = extra.trusted_peer {
                        let ingress = extra.local_ingress.as_ref().ok_or(LookupFailure::RemoteBlocked)?;
                        let peer_gen = ingress
                            .verify_unix_trusted_peer(unix_path, &stream, uid, gid, digest)
                            .map_err(|_| LookupFailure::RemoteBlocked)?;
                        (peer_gen, true)
                    } else {
                        let peer_gen = extra
                            .local_ingress
                            .as_ref()
                            .map_or(0, |r| r.unix_peer_generation(unix_path));
                        (peer_gen, false)
                    };
                    return Ok((
                        Self {
                            stream: Stream::Plain(DnsTcpTransportStream::Unix(stream)),
                            local_tcp_addr: None,
                            lease: None,
                            socket: None,
                            trusted_peer_authenticated,
                            tls_guard: None,
                        },
                        unix_gen,
                    ));
                }
                #[cfg(not(unix))]
                {
                    let _ = unix_path;
                    return Err(LookupFailure::Network);
                }
            }
            if let (Some((host, port)), Some(detour)) =
                (extra.detour_domain.as_ref(), extra.detour_client.as_ref())
            {
                let detour_epoch = detour.selection_epoch();
                let connect_deadline = super::effective_connect_deadline(io.deadline, io.platform);
                let connected = detour.dial_host_tcp(
                    host,
                    *port,
                    io.platform,
                    connect_deadline,
                    io.network_cancellation,
                )
                .await
                .map_err(|_| LookupFailure::Network)?;
                return Ok((
                    Self {
                        stream: Stream::Plain(DnsTcpTransportStream::Detour(connected)),
                        local_tcp_addr: None,
                        lease: None,
                        socket: None,
                        trusted_peer_authenticated: false,
                        tls_guard: None,
                    },
                    detour_epoch,
                ));
            }
        }
        let bind_ip = io
            .extra
            .and_then(|e| e.bind_sources.for_address(endpoint.ip()));
        let conn = Self::connect_with_bind(
            io.platform,
            endpoint,
            bind_ip,
            io.deadline,
            io.network_cancellation,
            io.cancellation.clone(),
            Some(scope),
        )
        .await?;
        Ok((conn, 0))
    }

    pub(super) async fn authenticate(
        self,
        config: &Arc<rustls::ClientConfig>,
        tls: &Tls,
        io: &EndpointQueryIo<'_>,
        scope: crate::ResolverScope,
    ) -> Result<Self, LookupFailure> {
        let Stream::Plain(stream) = self.stream else {
            return Err(LookupFailure::Network);
        };
        let local_tcp_addr = self.local_tcp_addr;
        let state = rustls::ClientConnection::new(Arc::clone(config), tls.name.clone())
            .map_err(|_| LookupFailure::Network)?;
        let mut stream = RustlsAsyncStream::new(stream, state).with_client_config_ktls(config);
        let mut cancellation = io.cancellation.clone();
        let handshake = async {
            cancel_or_timeout(
                stream.complete_client_handshake(),
                io.deadline,
                &mut cancellation,
            )
            .await?
            .map_err(|_| LookupFailure::Network)
        };
        tokio::select! {
            biased;
            () = path_cancelled(self.lease.as_ref()) => return Err(LookupFailure::NetworkScope),
            result = with_dns_path_admission(io.platform, self.lease.as_ref(), Some(scope), handshake) => result?,
        }
        if stream.negotiated_alpn().is_some_and(|alpn| alpn != b"dot")
            || (tls.require_tls13
                && stream.negotiated_protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3))
        {
            return Err(LookupFailure::Network);
        }
        let tls_guard = Some(tls.meta.capture(stream.peer_certificates()));
        Ok(Self {
            stream: Stream::Tls(Box::new(stream)),
            local_tcp_addr,
            lease: self.lease,
            socket: self.socket,
            trusted_peer_authenticated: tls.authenticated,
            tls_guard,
        })
    }

    pub(super) async fn exchange(
        &mut self,
        query: &DnsQuery,
        deadline: Instant,
        cancellation: watch::Receiver<bool>,
        platform: &PlatformNetwork,
        scope: Option<crate::ResolverScope>,
    ) -> Result<ParsedDnsResponse, LookupFailure> {
        let query_io = async {
            match &mut self.stream {
                Stream::Plain(stream) => {
                    exchange_frame(stream, query, deadline, cancellation).await
                }
                Stream::Tls(stream) => {
                    exchange_frame(stream.as_mut(), query, deadline, cancellation).await
                }
            }
        };
        let mut out = tokio::select! {
            biased;
            () = path_cancelled(self.lease.as_ref()) => Err(LookupFailure::NetworkScope),
            result = with_dns_path_admission(platform, self.lease.as_ref(), scope, query_io) => {
                if result.is_ok() && self.lease.as_ref().is_some_and(crate::PathLease::is_cancelled) {
                    Err(LookupFailure::NetworkScope)
                } else {
                    result
                }
            }
        };
        if self.trusted_peer_authenticated
            && let Ok(parsed) = out.as_mut()
            && let Some(records) = parsed.records.as_mut()
        {
            records.authenticated_by_transport();
        }
        out
    }

    #[cfg(all(test, windows))]
    pub(super) fn used_tfo_syn_data(&self) -> bool {
        match &self.stream {
            Stream::Plain(stream) => stream.used_tfo_syn_data(),
            Stream::Tls(stream) => stream.inner_ref().used_tfo_syn_data(),
        }
    }

    fn quiet(&self) -> bool {
        // A healthy idle connection has no unsolicited data or end-of-stream,
        // and its TLS authentication generation / certificate chain must remain valid.
        self.lease
            .as_ref()
            .is_none_or(|lease| !lease.is_cancelled())
            && !self
                .tls_guard
                .as_ref()
                .is_some_and(crate::raw_tls_config::ClientTlsSessionGuard::is_stale)
            && match &self.stream {
                Stream::Plain(DnsTcpTransportStream::Tcp(stream)) => stream
                    .connected_tcp_stream()
                    .is_some_and(|tcp| {
                        tcp.try_read(&mut [0])
                            .is_err_and(|error| error.kind() == io::ErrorKind::WouldBlock)
                    }),
                #[cfg(unix)]
                Stream::Plain(DnsTcpTransportStream::Unix(stream)) => stream
                    .try_read(&mut [0])
                    .is_err_and(|error| error.kind() == io::ErrorKind::WouldBlock),
                Stream::Plain(DnsTcpTransportStream::Detour(_)) => true,
                // Reading raw bytes would consume TLS post-handshake messages.
                // The next exchange detects an encrypted EOF and reconnects.
                Stream::Tls(_) => true,
            }
    }
}

async fn exchange_frame<I: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut I,
    query: &DnsQuery,
    deadline: Instant,
    mut cancellation: watch::Receiver<bool>,
) -> Result<ParsedDnsResponse, LookupFailure> {
    let io = async {
        let query_length = u16::try_from(query.bytes.len())
            .map_err(|_| LookupFailure::MalformedResponse)?
            .to_be_bytes();
        let mut frame = Vec::with_capacity(2 + query.bytes.len());
        frame.extend_from_slice(&query_length);
        frame.extend_from_slice(&query.bytes);
        stream
            .write_all(&frame)
            .await
            .map_err(|_| LookupFailure::Network)?;
        stream.flush().await.map_err(|_| LookupFailure::Network)?;
        let mut length = [0_u8; 2];
        stream
            .read_exact(&mut length)
            .await
            .map_err(|_| LookupFailure::Network)?;
        let length = usize::from(u16::from_be_bytes(length));
        if !(12..=MAX_DNS_MESSAGE_BYTES).contains(&length) {
            return Err(LookupFailure::MalformedResponse);
        }
        let mut response = vec![0_u8; length];
        stream
            .read_exact(&mut response)
            .await
            .map_err(|_| LookupFailure::Network)?;
        parse_dns_response_details_bounded(&response, query, MAX_DNS_MESSAGE_BYTES)
    };
    cancel_or_timeout(io, deadline, &mut cancellation).await?
}

async fn path_cancelled(lease: Option<&crate::PathLease>) {
    if let Some(lease) = lease {
        lease.cancelled().await;
    } else {
        std::future::pending::<()>().await;
    }
}

async fn exchange_with_loop_guard(
    connection: &mut Connection,
    query: &DnsQuery,
    endpoint: SocketAddr,
    scope: crate::ResolverScope,
    io: &EndpointQueryIo<'_>,
) -> Result<ParsedDnsResponse, LookupFailure> {
    let in_flight = connection.local_tcp_addr.and_then(|laddr| {
        io.extra.and_then(|e| e.local_ingress.as_ref()).map(|reg| {
            if let Some((tag, scope_gen)) =
                io.extra.and_then(|e| e.dynamic_quarantine.as_ref())
            {
                reg.register_in_flight_for_dynamic(
                    query.domain.as_str(),
                    false,
                    laddr,
                    endpoint,
                    tag,
                    *scope_gen,
                )
            } else {
                reg.register_in_flight(query.domain.as_str(), false, laddr, endpoint)
            }
        })
    });
    let result = connection
        .exchange(
            query,
            io.deadline,
            io.cancellation.clone(),
            io.platform,
            Some(scope),
        )
        .await;
    let loop_detected = in_flight
        .as_ref()
        .is_some_and(super::loop_guard::InFlightFourTupleGuard::was_loop_detected);
    drop(in_flight);
    if loop_detected {
        return Err(LookupFailure::SelfLoop);
    }
    result
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct PoolKey {
    endpoint: SocketAddr,
    scope: crate::ResolverScope,
    unix_gen: u64,
}

struct IdleConnection {
    key: PoolKey,
    index: u64,
    expires: Instant,
    connection: Connection,
    _timer: IdleTimer,
}

struct IdleTimer(tokio::task::AbortHandle);

impl Drop for IdleTimer {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Default)]
struct IdleConnections {
    slots: VecDeque<IdleConnection>,
    next_index: u64,
}

/// A native resolver's TCP and optional TLS connection owner. A reusable
/// socket is returned only after a complete, validated response frame.
pub(super) struct Client {
    idle_timeout: Option<Duration>,
    tls: Option<Tls>,
    random: Arc<SystemRandom>,
    idle: Mutex<IdleConnections>,
}

impl Client {
    pub(super) fn uses_authenticated_tls(&self) -> bool {
        self.tls.as_ref().is_some_and(|tls| tls.authenticated)
    }

    pub(super) fn new(
        idle_timeout: Option<Duration>,
        tls: Option<Tls>,
        random: Arc<SystemRandom>,
    ) -> Self {
        Self {
            idle_timeout,
            tls,
            random,
            idle: Mutex::default(),
        }
    }

    pub(super) async fn query(
        self: &Arc<Self>,
        query: &DnsQuery,
        endpoint: SocketAddr,
        io: &EndpointQueryIo<'_>,
    ) -> Result<ParsedDnsResponse, LookupFailure> {
        let padded = self
            .tls
            .as_ref()
            .filter(|tls| tls.padding)
            .map(|_| query.with_padding());
        let query = padded.as_ref().unwrap_or(query);
        let scope = io
            .resolver_scope
            .unwrap_or_else(|| io.platform.network_authority().resolver_scope());
        let key = self.resolve_pool_key(endpoint, scope, io)?;
        let mut retried = None;
        if let Some(mut connection) = self.take(key) {
            let result =
                exchange_with_loop_guard(&mut connection, query, endpoint, scope, io).await;
            match result {
                Err(LookupFailure::Network) => retried = Some(query.with_fresh_id(&self.random)?),
                result => return self.finish(key, connection, result),
            }
        }

        let (mut connection, actual_gen) = self.connect_and_authenticate(endpoint, scope, io).await?;
        let final_key = PoolKey {
            endpoint,
            scope,
            unix_gen: actual_gen,
        };
        let active_query = retried.as_ref().unwrap_or(query);
        let result =
            exchange_with_loop_guard(&mut connection, active_query, endpoint, scope, io).await;
        self.finish(final_key, connection, result)
    }

    fn resolve_pool_key(
        &self,
        endpoint: SocketAddr,
        scope: crate::ResolverScope,
        io: &EndpointQueryIo<'_>,
    ) -> Result<PoolKey, LookupFailure> {
        let mut unix_gen = 0_u64;
        if let Some(extra) = io.extra
            && let Some(unix_path) = extra.unix_path.as_deref()
            && let Some(ingress) = extra.local_ingress.as_ref()
        {
            if ingress.screen_unix_upstream(unix_path) == loop_guard::EscapeProof::ProvenLocal {
                return Err(LookupFailure::SelfLoop);
            }
            if let Some((uid, gid, _digest)) = extra.trusted_peer {
                if let Ok(peer_gen) = ingress.recheck_unix_trusted_peer(unix_path, uid, gid) {
                    unix_gen = peer_gen;
                } else {
                    let new_gen = ingress.unix_peer_generation(unix_path);
                    let mut idle = self
                        .idle
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    idle.slots.retain(|slot| slot.key.unix_gen == new_gen);
                    unix_gen = new_gen.saturating_add(1);
                }
            } else {
                unix_gen = ingress.unix_peer_generation(unix_path);
            }
        } else if let Some(detour) = io.extra.and_then(|e| e.detour_client.as_ref()) {
            let epoch = detour.selection_epoch();
            if epoch != 0 {
                let mut idle = self
                    .idle
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                idle.slots
                    .retain(|slot| slot.key.endpoint != endpoint || slot.key.unix_gen == epoch);
                unix_gen = epoch;
            }
        }
        Ok(PoolKey {
            endpoint,
            scope,
            unix_gen,
        })
    }

    async fn connect_and_authenticate(
        &self,
        endpoint: SocketAddr,
        scope: crate::ResolverScope,
        io: &EndpointQueryIo<'_>,
    ) -> Result<(Connection, u64), LookupFailure> {
        let dial_tcp = || async {
            let (conn, unix_gen) = Connection::connect_for_io(endpoint, io, scope).await?;
            saturating_increment(&io.counters.configured_tcp_connects);
            Ok::<_, LookupFailure>((conn, unix_gen))
        };
        let Some(tls) = &self.tls else {
            return dial_tcp().await;
        };
        let Some(ech) = &tls.ech else {
            let (conn, unix_gen) = dial_tcp().await?;
            return Ok((conn.authenticate(&tls.config, tls, io, scope).await?, unix_gen));
        };
        let attempt1 = ech
            .resolve_async(&tls.config, io.deadline)
            .await
            .map_err(|_| LookupFailure::Network)?;
        let (conn1, unix_gen) = dial_tcp().await?;
        match conn1.authenticate(&attempt1.config, tls, io, scope).await {
            Ok(conn) => {
                attempt1.mark_authenticated();
                Ok((conn, unix_gen))
            }
            Err(first_err) => {
                if !*io.cancellation.borrow()
                    && Instant::now() < io.deadline
                    && let Some(retry_bytes) = attempt1.take_retry_configs()
                    && let Ok(attempt2) = ech.build_retry_attempt(&tls.config, &retry_bytes, io.deadline)
                {
                    let (conn2, unix_gen2) = dial_tcp().await?;
                    let authed = conn2.authenticate(&attempt2.config, tls, io, scope).await?;
                    attempt2.mark_authenticated();
                    Ok((authed, unix_gen2))
                } else {
                    Err(first_err)
                }
            }
        }
    }

    fn take(&self, key: PoolKey) -> Option<Connection> {
        self.idle_timeout?;
        let now = Instant::now();
        let mut idle = self
            .idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        idle.slots
            .retain(|slot| slot.expires > now && slot.connection.quiet());
        let index = idle.slots.iter().rposition(|slot| slot.key == key)?;
        idle.slots.remove(index).map(|slot| slot.connection)
    }

    fn finish(
        self: &Arc<Self>,
        key: PoolKey,
        connection: Connection,
        result: Result<ParsedDnsResponse, LookupFailure>,
    ) -> Result<ParsedDnsResponse, LookupFailure> {
        if let Some(idle_timeout) = self.idle_timeout
            && result.as_ref().is_ok_and(|answer| !answer.truncated)
            && connection.quiet()
            && let Some(expires) = Instant::now().checked_add(idle_timeout)
        {
            let mut idle = self
                .idle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let index = idle.next_index;
            idle.next_index = idle.next_index.wrapping_add(1);
            if idle.slots.len() == MAX_IDLE_CONNECTIONS_PER_RESOLVER {
                drop(idle.slots.pop_front());
            }
            let owner = Arc::downgrade(self);
            let lease = connection.lease.clone();
            let timer = tokio::spawn(async move {
                tokio::select! {
                    () = tokio::time::sleep_until(expires.into()) => {},
                    () = path_cancelled(lease.as_ref()) => {},
                }
                if let Some(owner) = owner.upgrade() {
                    owner
                        .idle
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .slots
                        .retain(|slot| slot.index != index);
                }
            });
            idle.slots.push_back(IdleConnection {
                key,
                index,
                expires,
                connection,
                _timer: IdleTimer(timer.abort_handle()),
            });
        }
        result
    }
}
