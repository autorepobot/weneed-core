// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! TUN client Adaptive Full-Cone UDP engine (Direct EIM/ADM/APDM adaptive socket pool +
//! Proxy multi-target/per-domain/per-target association manager + `FakeIP` reverse restoration).

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use weneed_config_adapter::{InboundAccessControl, NativeTunUdpNatPolicy};
use weneed_platform_net::connection_budget::ConnectionPermit;
use weneed_platform_net::tun_subnets::ActiveTunSubnets;
use weneed_protocols::native_socks_transport::NativeFuture;
use weneed_protocols::udp_hooks::{
    ProtocolFullConeReader, ProtocolFullConeWriter, TunUdpError, TunUdpFullConePacket,
    TunUdpFullConeWriter, TunUdpReader, TunUdpWriter,
};
#[cfg(any(test, feature = "test-support"))]
use weneed_protocols::udp_hooks::{ProtocolUdpReader, ProtocolUdpWriter, TunUdpConnection};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{EgressDecision, EgressFilter};

#[cfg(any(test, feature = "test-support"))]
use crate::platform_network::LeasedUdpSocket;
use crate::{NetworkAuthority, PathLease};

pub const MAX_FRAME: usize = 65_535;

pub const MAX_ISOLATION_SOCKETS_PER_FAMILY: usize = 32;
pub const DIRECT_RECV_CHANNEL_CAPACITY: usize = 256;

pub struct DirectIncomingDatagram {
    socket_id: u64,
    source: SocketAddr,
    payload: Vec<u8>,
}

#[derive(Default)]
pub struct AdaptiveDirectTable {
    /// Active Flow bindings: `virtual_dst -> (socket_id, locked_real_remote_addr)`.
    pub flows: HashMap<SocketAddr, (u64, SocketAddr)>,
    /// Reverse restoration table: `(socket_id, real_remote_addr) -> virtual_dst`.
    /// Atomically reserved before any packet is emitted.
    pub reverse: HashMap<(u64, SocketAddr), SocketAddr>,
    /// Contacted real remote endpoints per socket for EIF/ADF/APDF filtering.
    pub allowed: HashSet<(u64, SocketAddr)>,
}

#[allow(
    clippy::pub_underscore_fields,
    reason = "RAII ConnectionPermit field held for BoundDirectSocket lifetime and constructed by weneed-runtime"
)]
pub struct BoundDirectSocket {
    pub id: u64,
    pub socket: Arc<tokio::net::UdpSocket>,
    pub lease: Option<PathLease>,
    pub _permit: Option<ConnectionPermit>,
    pub reader_task: tokio::task::JoinHandle<()>,
}

impl Drop for BoundDirectSocket {
    fn drop(&mut self) {
        self.reader_task.abort();
    }
}

pub struct AdaptiveSocketPool {
    pub next_id: u64,
    pub v4_primary: Option<BoundDirectSocket>,
    pub v6_primary: Option<BoundDirectSocket>,
    pub v4_isolated: Vec<BoundDirectSocket>,
    pub v6_isolated: Vec<BoundDirectSocket>,
}

pub fn spawn_direct_reader_pump(
    socket_id: u64,
    socket: Arc<tokio::net::UdpSocket>,
    lease: Option<PathLease>,
    authority: NetworkAuthority,
    recv_tx: tokio::sync::mpsc::Sender<Result<DirectIncomingDatagram, io::ErrorKind>>,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_FRAME + 1];
        loop {
            let recv_res = tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                res = socket.recv_from(&mut buf) => res,
            };
            match recv_res {
                Ok((n, raw_src)) => {
                    if let Some(ref lease) = lease
                        && authority.with_path_lease_admission(lease, || ()).is_err()
                    {
                        break;
                    }
                    let canonical_src =
                        SocketAddr::new(raw_src.ip().to_canonical(), raw_src.port());
                    let dgram = DirectIncomingDatagram {
                        socket_id,
                        source: canonical_src,
                        payload: buf.get(..n).unwrap_or_default().to_vec(),
                    };
                    tokio::select! {
                        biased;
                        () = cancel.cancelled() => break,
                        send_res = recv_tx.send(Ok(dgram)) => {
                            if send_res.is_err() {
                                break;
                            }
                        }
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::Interrupted
                            | io::ErrorKind::ConnectionReset
                    ) => {}
                Err(e) => {
                    let _ = recv_tx.try_send(Err(e.kind()));
                    break;
                }
            }
        }
    })
}

pub enum RuntimeFullConeReader {
    Blackhole,
    Single {
        target: SocketAddr,
        reader: Box<TunUdpReader>,
    },
    Direct {
        rx: tokio::sync::mpsc::Receiver<Result<DirectIncomingDatagram, io::ErrorKind>>,
        filtering: NativeTunUdpNatPolicy,
        table: Arc<Mutex<AdaptiveDirectTable>>,
        egress_filter: Option<Arc<EgressFilter>>,
        active_tun_subnets: ActiveTunSubnets,
        netns: Option<Box<str>>,
        cancel: CancellationToken,
    },
    Proxy {
        rx: tokio::sync::mpsc::Receiver<TunUdpFullConePacket>,
    },
}

impl RuntimeFullConeReader {
    /// Receives the next inbound UDP datagram from the active full-cone reader.
    ///
    /// # Errors
    ///
    /// Returns [`TunUdpError`] if the underlying reader closes, is cancelled, or reports an I/O error.
    pub async fn recv_from(&mut self) -> Result<TunUdpFullConePacket, TunUdpError> {
        match self {
            Self::Blackhole => std::future::pending().await,
            Self::Single { target, reader } => {
                let payload = reader.recv().await?;
                Ok(TunUdpFullConePacket {
                    source: *target,
                    payload,
                })
            }
            Self::Direct {
                rx,
                filtering,
                table,
                egress_filter,
                active_tun_subnets,
                netns,
                cancel,
            } => loop {
                let msg = tokio::select! {
                    biased;
                    () = cancel.cancelled() => {
                        return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
                    }
                    msg = rx.recv() => match msg {
                        Some(item) => item,
                        None => return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
                    },
                };
                let DirectIncomingDatagram {
                    socket_id,
                    source: src,
                    payload: buf,
                } = msg.map_err(TunUdpError::Io)?;
                if !full_cone_allows_source_adaptive(*filtering, table, socket_id, src) {
                    continue;
                }
                if active_tun_subnets.is_self_loop(netns.as_deref(), src.ip()) {
                    continue;
                }
                if let Some(filter) = egress_filter.as_ref()
                    && InboundAccessControl::evaluate_egress_udp(filter, src.ip(), src.port()).0
                        != EgressDecision::Allow
                {
                    continue;
                }
                // Reverse restoration:
                // - Mapped `(socket_id, real_remote)` -> restore exact virtual (FakeIP or real) dst.
                // - Unmapped (`DATA_UNMAPPED` under EIF/ADF) -> preserve true peer address, never guess.
                let restored_source = table
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .reverse
                    .get(&(socket_id, src))
                    .copied()
                    .unwrap_or(src);
                return Ok(TunUdpFullConePacket {
                    source: restored_source,
                    payload: buf,
                });
            },
            Self::Proxy { rx } => rx
                .recv()
                .await
                .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof).into()),
        }
    }
}

impl ProtocolFullConeReader for RuntimeFullConeReader {
    fn is_blackhole(&self) -> bool {
        matches!(self, Self::Blackhole)
    }

    fn recv_from(&mut self) -> NativeFuture<'_, Result<TunUdpFullConePacket, TunUdpError>> {
        Box::pin(Self::recv_from(self))
    }
}

pub enum RuntimeFullConeWriter {
    Blackhole,
    Single {
        target: SocketAddr,
        writer: Box<TunUdpWriter>,
    },
    Direct(Arc<DirectFullConeWriterState>),
    Proxy(Box<ProxyFullConeWriterState>),
}

mod direct;
mod proxy;
pub use direct::DirectFullConeWriterState;
pub use proxy::{ProxyAssocDatagram, ProxyAssocKey, ProxyFullConeWriterState};
use proxy::full_cone_allows_source_adaptive;

#[must_use]
pub fn link_child_cancellation(parent: &CancellationToken) -> CancellationToken {
    let child = CancellationToken::new();
    let parent_rx = parent.clone();
    let child_tx = child.clone();
    tokio::spawn(async move {
        tokio::select! {
            () = parent_rx.cancelled() => child_tx.cancel(),
            () = child_tx.cancelled() => {}
        }
    });
    child
}

pub async fn sleep_bounded_delay(delay: Duration, deadline: Option<Instant>, cancel: &CancellationToken) {
    if delay.is_zero() {
        return;
    }
    let target = Instant::now() + delay;
    let until = deadline.map_or(target, |d| d.min(target));
    tokio::select! {
        biased;
        () = cancel.cancelled() => {}
        () = tokio::time::sleep_until(until.into()) => {}
    }
}

impl ProtocolFullConeWriter for RuntimeFullConeWriter {
    fn send_to<'a>(
        &'a mut self,
        payload: &'a [u8],
        dst: SocketAddr,
    ) -> NativeFuture<'a, Result<(), TunUdpError>> {
        Box::pin(Self::send_to(self, payload, dst))
    }

    fn close(&mut self) -> NativeFuture<'_, Result<(), TunUdpError>> {
        Box::pin(Self::close(self))
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

pub trait TunUdpFullConeWriterRuntimeExt {
    fn direct_writer_handle(&self) -> Option<Arc<DirectFullConeWriterState>>;
}

impl TunUdpFullConeWriterRuntimeExt for TunUdpFullConeWriter {
    fn direct_writer_handle(&self) -> Option<Arc<DirectFullConeWriterState>> {
        self.as_any()
            .downcast_ref::<RuntimeFullConeWriter>()
            .and_then(RuntimeFullConeWriter::direct_writer_handle)
    }
}


#[cfg(any(test, feature = "test-support"))]
struct DirectLeasedUdpReader(Arc<LeasedUdpSocket>);

#[cfg(any(test, feature = "test-support"))]
impl ProtocolUdpReader for DirectLeasedUdpReader {
    fn recv(&mut self) -> NativeFuture<'_, Result<Vec<u8>, TunUdpError>> {
        Box::pin(async move {
            let mut buf = vec![0u8; MAX_FRAME + 1];
            let count = self.0.recv(&mut buf).await?;
            if count > MAX_FRAME {
                return Err(TunUdpError::Wire);
            }
            buf.truncate(count);
            Ok(buf)
        })
    }
}

#[cfg(any(test, feature = "test-support"))]
struct DirectLeasedUdpWriter(Arc<LeasedUdpSocket>);

#[cfg(any(test, feature = "test-support"))]
impl ProtocolUdpWriter for DirectLeasedUdpWriter {
    fn send<'a>(&'a mut self, payload: &'a [u8]) -> NativeFuture<'a, Result<(), TunUdpError>> {
        Box::pin(async move {
            let sent = self.0.send(payload).await?;
            if sent != payload.len() {
                return Err(TunUdpError::Io(io::ErrorKind::WriteZero));
            }
            Ok(())
        })
    }

    fn close(&mut self) -> NativeFuture<'_, Result<(), TunUdpError>> {
        Box::pin(async { Ok(()) })
    }

    fn finish(&mut self) -> NativeFuture<'_, Result<(), TunUdpError>> {
        Box::pin(async { Ok(()) })
    }
}

#[cfg(any(test, feature = "test-support"))]
#[must_use]
pub fn direct_leased_udp_connection(socket: Arc<LeasedUdpSocket>) -> TunUdpConnection {
    let lease = socket.lease().clone();
    TunUdpConnection::from_parts(
        Box::new(DirectLeasedUdpReader(Arc::clone(&socket))),
        Box::new(DirectLeasedUdpWriter(socket)),
        Some(lease),
        #[cfg(feature = "transport-mkcp")]
        None,
    )
}
