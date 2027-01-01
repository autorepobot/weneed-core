// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! UDP associations for direct sockets and multiplexed proxy endpoints.
//! Apply endpoint mapping, filtering and reverse `FakeIP` translation before delivery.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use weneed_config_adapter::InboundAccessControl;
use weneed_platform_net::tun_subnets::ActiveTunSubnets;
use crate::native_socks_transport::NativeFuture;
use crate::udp_hooks::{
    FullConeDelivery, FullConeReplyPath,
    ProtocolFullConeReader, ProtocolFullConeWriter, UdpDispatchError, UdpFullConePacket,
    UdpFullConeWriter, UdpReader, UdpWriter,
};
#[cfg(any(test, feature = "test-support"))]
use crate::udp_hooks::{ProtocolUdpReader, ProtocolUdpWriter, UdpConnection};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{EgressDecision, EgressFilter};

#[cfg(any(test, feature = "test-support"))]
use weneed_platform_net::platform_network::LeasedUdpSocket;

pub const MAX_FRAME: usize = 65_535;

pub const MAX_ISOLATION_SOCKETS_PER_FAMILY: usize = 32;
pub const DIRECT_RECV_CHANNEL_CAPACITY: usize = 256;

pub struct DirectIncomingDatagram {
    restored_source: SocketAddr,
    source: SocketAddr,
    payload: Vec<u8>,
    // Queued replies retain their identity without owning a permit or lease.
    path: Option<std::sync::Weak<DirectSocket>>,
}

pub struct AdaptiveSocketPool {
    pub next_id: u64,
    pub v4_primary: Option<BoundDirectSocket>,
    pub v6_primary: Option<BoundDirectSocket>,
    pub v4_isolated: Vec<BoundDirectSocket>,
    pub v6_isolated: Vec<BoundDirectSocket>,
}

pub enum RuntimeFullConeReader {
    Blackhole,
    Single {
        target: SocketAddr,
        reader: Box<UdpReader>,
    },
    Direct {
        rx: tokio::sync::mpsc::Receiver<Result<DirectIncomingDatagram, io::ErrorKind>>,
        egress_filter: Option<Arc<EgressFilter>>,
        active_tun_subnets: ActiveTunSubnets,
        netns: Option<Box<str>>,
        cancel: CancellationToken,
    },
    Proxy {
        rx: tokio::sync::mpsc::Receiver<UdpFullConePacket>,
    },
}

impl RuntimeFullConeReader {
    /// Receives the next inbound UDP datagram from the active full-cone reader.
    ///
    /// # Errors
    ///
    /// Returns [`UdpDispatchError`] if the underlying reader closes, is cancelled, or reports an I/O error.
    pub async fn recv_from(&mut self) -> Result<UdpFullConePacket, UdpDispatchError> {
        self.receive().await.map(|(packet, _)| packet)
    }

    async fn receive(&mut self) -> Result<FullConeDelivery, UdpDispatchError> {
        match self {
            Self::Blackhole => std::future::pending().await,
            Self::Single { target, reader } => {
                let payload = reader.recv().await?;
                Ok((UdpFullConePacket {
                    source: *target,
                    payload,
                }, FullConeReplyPath::Association))
            }
            Self::Direct {
                rx,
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
                    restored_source,
                    source: src,
                    payload: buf,
                    path,
                } = msg.map_err(UdpDispatchError::Io)?;
                if active_tun_subnets.is_self_loop(netns.as_deref(), src.ip()) {
                    continue;
                }
                if let Some(filter) = egress_filter.as_ref()
                    && InboundAccessControl::evaluate_egress_udp(filter, src.ip(), src.port()).0
                        != EgressDecision::Allow
                {
                    continue;
                }
                let admission = path.map_or(FullConeReplyPath::Association, |socket| {
                    socket.upgrade().and_then(|owner| owner.lease.clone())
                        .map_or(FullConeReplyPath::Withdrawn, FullConeReplyPath::Bound)
                });
                return Ok((UdpFullConePacket {
                    source: restored_source,
                    payload: buf,
                }, admission));
            },
            Self::Proxy { rx } => rx
                .recv()
                .await
                .map(|packet| (packet, FullConeReplyPath::Association))
                .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof).into()),
        }
    }
}

impl ProtocolFullConeReader for RuntimeFullConeReader {
    fn is_blackhole(&self) -> bool {
        matches!(self, Self::Blackhole)
    }

    fn per_socket_delivery(&self) -> bool {
        matches!(self, Self::Direct { .. })
    }

    fn recv_from(&mut self) -> NativeFuture<'_, Result<UdpFullConePacket, UdpDispatchError>> {
        Box::pin(Self::recv_from(self))
    }

    fn recv_for_delivery(&mut self) -> NativeFuture<'_, Result<FullConeDelivery, UdpDispatchError>> {
        Box::pin(self.receive())
    }
}

pub enum RuntimeFullConeWriter {
    Blackhole,
    Single {
        target: SocketAddr,
        writer: Box<UdpWriter>,
    },
    Direct(Arc<DirectFullConeWriterState>),
    Proxy(Box<ProxyFullConeWriterState>),
}

mod direct;
mod physical;
mod proxy;
pub use direct::DirectFullConeWriterState;
pub use proxy::{ProxyAssocDatagram, ProxyAssocKey, ProxyFullConeWriterState};
pub use physical::{AdaptiveDirectTable, BoundDirectSocket, DirectSocket};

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
    ) -> NativeFuture<'a, Result<(), UdpDispatchError>> {
        Box::pin(Self::send_to(self, payload, dst))
    }

    fn send_routed<'a>(
        &'a mut self,
        payload: &'a [u8],
        dst: SocketAddr,
        route: &'a crate::udp_hooks::UdpIngressRoute,
    ) -> NativeFuture<'a, Result<(), UdpDispatchError>> {
        Box::pin(self.send_selected(payload, dst, route))
    }

    fn close(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        Box::pin(Self::close(self))
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

pub trait UdpFullConeWriterRuntimeExt {
    fn direct_writer_handle(&self) -> Option<Arc<DirectFullConeWriterState>>;
}

impl UdpFullConeWriterRuntimeExt for UdpFullConeWriter {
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
    fn recv(&mut self) -> NativeFuture<'_, Result<Vec<u8>, UdpDispatchError>> {
        Box::pin(async move {
            let mut buf = vec![0u8; MAX_FRAME + 1];
            let count = self.0.recv(&mut buf).await?;
            if count > MAX_FRAME {
                return Err(UdpDispatchError::Wire);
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
    fn send<'a>(&'a mut self, payload: &'a [u8]) -> NativeFuture<'a, Result<(), UdpDispatchError>> {
        Box::pin(async move {
            let sent = self.0.send(payload).await?;
            if sent != payload.len() {
                return Err(UdpDispatchError::Io(io::ErrorKind::WriteZero));
            }
            Ok(())
        })
    }

    fn close(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        Box::pin(async { Ok(()) })
    }

    fn finish(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        Box::pin(async { Ok(()) })
    }
}

#[cfg(any(test, feature = "test-support"))]
#[must_use]
pub fn direct_leased_udp_connection(socket: Arc<LeasedUdpSocket>) -> UdpConnection {
    let lease = socket.lease().clone();
    UdpConnection::from_parts(
        Box::new(DirectLeasedUdpReader(Arc::clone(&socket))),
        Box::new(DirectLeasedUdpWriter(socket)),
        Some(lease),
        #[cfg(feature = "transport-mkcp")]
        None,
    )
}
