// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! UDP drivers belong to the pool, even if their external socket owners leave.

use super::super::datagram::{Datagram, WriteFailure};
use super::{
    CancellationToken, CarrierBackend, Instant, Kind, MUX_CHANNEL_CAP, MuxPoolState, MuxUdpReader,
    MuxUdpWriter, OutboundMuxPool, ResolverScope, RouteDest, STREAM_FLAG_ADDR, STREAM_FLAG_UDP,
    SingMuxUdpStream, StreamRequest, TcpDispatchError, UdpConnection, UdpDispatchError,
    VlessRawFailure, route_dest_to_vless,
};
use crate::sing_mux::{SingMuxClientStream, TrackedMuxStream};
use crate::udp_outbound::RuntimeUdpConnection;
use std::io;
use tokio::sync::{mpsc, oneshot};
use weneed_vless_wire::Destination;

type Packet = (Destination, Vec<u8>);
type LogicalStream = SingMuxUdpStream<SingMuxClientStream<TrackedMuxStream>>;

// Once the logical writer has started a frame, losing its owner must also
// fence the physical carrier. An idle or successfully drained stream drops
// the guard disarmed, so healthy siblings keep their connection.
struct ActiveWrite<'a>(Option<&'a CancellationToken>);

impl Drop for ActiveWrite<'_> {
    fn drop(&mut self) {
        if let Some(carrier) = self.0 {
            carrier.cancel();
        }
    }
}

async fn forward(
    mut stream: LogicalStream,
    mut outgoing: mpsc::Receiver<Datagram>,
    incoming: mpsc::Sender<io::Result<Packet>>,
    close: &CancellationToken,
    carrier: &CancellationToken,
) -> Result<(), io::ErrorKind> {
    loop {
        tokio::select! {
            biased;
            () = close.cancelled() => return Ok(()),
            () = carrier.cancelled() => return Ok(()),
            packet = outgoing.recv() => {
                let Some(packet) = packet else { return Ok(()) };
                let mut active=ActiveWrite(Some(carrier));
                let write = stream.send_packet(&packet.target, &packet.payload);
                // Caller cancellation withdraws the receipt. Keep polling
                // this same write until it settles or its drain limit expires.
                match packet.completion.deliver(write).await {
                    Ok(()) => active.0=None,
                    Err(WriteFailure::Transport(error)) => {
                        active.0=None;
                        if let Ok(slot) = incoming.try_reserve() {
                            slot.send(Err(error));
                        }
                        return Ok(());
                    }
                    Err(WriteFailure::Abandoned(kind)) => {
                        return Err(kind);
                    }
                }
            }
            // A downstream consumer can be waiting for this very send to
            // commit. Obtain delivery space before reading another packet,
            // and race that wait with outbound work.
            packet = async {
                let slot = incoming.reserve().await.ok()?;
                Some((slot,stream.recv_packet().await))
            }, if !incoming.is_closed() => {
                let Some((slot,result)) = packet else { continue };
                match result {
                    Ok(None) => return Ok(()),
                    Ok(Some(value)) => slot.send(Ok(value)),
                    Err(error) => {
                        slot.send(Err(error));
                        return Ok(());
                    }
                }
            }
        }
    }
}

impl MuxPoolState {
    pub(super) fn start_udp(
        &mut self,
        stream: LogicalStream,
        target: Destination,
        multi_target: bool,
        pool: CancellationToken,
        carrier: CancellationToken,
    ) -> (MuxUdpReader, MuxUdpWriter) {
        let (incoming, rx) = mpsc::channel(MUX_CHANNEL_CAP);
        let (tx, outgoing) = mpsc::channel(MUX_CHANNEL_CAP);
        let (done, receipt) = oneshot::channel();
        let cancel = CancellationToken::new();
        let close = cancel.clone();
        let physical = carrier.clone();
        self.udp_drivers.spawn(async move {
            // Only pool shutdown may force an in-flight write to stop. The
            // carrier is already fenced when that happens.
            let result = tokio::select! {
                biased;
                () = pool.cancelled() => Ok(()),
                outcome = forward(stream, outgoing, incoming, &close, &physical) => outcome,
            };
            if done.send(result).is_err() {
                // Dropping the writer does not remove its task from the pool.
            }
            result.map_err(io::Error::from)
        });
        (
            MuxUdpReader::SingMux {
                rx,
                multi_target,
                cancel: cancel.clone(),
            },
            MuxUdpWriter::SingMux {
                tx,
                target,
                multi_target,
                cancel,
                carrier,
                done: Some(receipt),
            },
        )
    }

    pub(super) async fn join_udp(&mut self, deadline: Instant) -> bool {
        self.udp_drivers.join(deadline).await
    }
}

impl OutboundMuxPool {
    fn udp_failure(&self, error: VlessRawFailure) -> UdpDispatchError {
        match error.kind {
            Kind::Cancelled => UdpDispatchError::Dispatch(TcpDispatchError::Cancelled),
            Kind::Deadline => UdpDispatchError::Dispatch(TcpDispatchError::DeadlineExceeded),
            Kind::Platform(p) => UdpDispatchError::Platform(p),
            _ => UdpDispatchError::Dispatch(TcpDispatchError::EndpointEstablishment {
                protocol: self.carrier_endpoint.protocol_label(),
            }),
        }
    }

    pub(crate) async fn open_udp_with_mode(
        &self,
        target: &RouteDest,
        allow_multi_target: bool,
        deadline: Instant,
        cancel: &CancellationToken,
        expected_scope: Option<ResolverScope>,
    ) -> Result<UdpConnection, UdpDispatchError> {
        if self.plan.only_tcp {
            return Err(UdpDispatchError::Unsupported);
        }
        let carrier = Box::pin(self.acquire_carrier(deadline, cancel, expected_scope))
            .await
            .map_err(|error| self.udp_failure(error))?;
        let open = async {
            match &carrier.entry.backend {
                CarrierBackend::SingMux(session) => {
                    let flags = if allow_multi_target {
                        STREAM_FLAG_UDP | STREAM_FLAG_ADDR
                    } else {
                        STREAM_FLAG_UDP
                    };
                    let dest = route_dest_to_vless(target);
                    let req = StreamRequest {
                        flags,
                        destination: dest.clone(),
                    };
                    let stream = session
                        .open_stream(&req)
                        .await
                        .map_err(|_| UdpDispatchError::Wire)?;
                    let mut state = self
                        .lock_for_admission(deadline, cancel)
                        .await
                        .map_err(|error| self.udp_failure(error))?;
                    Ok::<_, UdpDispatchError>(state.start_udp(
                        SingMuxUdpStream::new(stream, allow_multi_target, dest.clone()),
                        dest,
                        allow_multi_target,
                        self.pool_cancel.clone(),
                        carrier.entry.cancel.clone(),
                    ))
                }
                CarrierBackend::MuxCool(session) => {
                    let pair = session
                        .open_udp_with_mode(target, allow_multi_target)
                        .await
                        .map_err(|_| UdpDispatchError::Wire)?;
                    carrier.committed_mux_cool();
                    Ok(pair)
                }
            }
        };
        let (reader, writer) = tokio::select! {
            biased;
            () = self.pool_cancel.cancelled() => return Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled)),
            () = cancel.cancelled() => return Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled)),
            () = tokio::time::sleep_until(deadline.into()) => return Err(UdpDispatchError::Dispatch(TcpDispatchError::DeadlineExceeded)),
            result = Box::pin(open) => result?,
        };
        Ok(RuntimeUdpConnection::Mux { reader, writer }.into())
    }
}
