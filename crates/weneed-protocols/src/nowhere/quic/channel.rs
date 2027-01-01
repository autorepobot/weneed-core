// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Responder-side QUIC UDP control stream binding one [`FlowId`] route to an [`Outlet`].

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use weneed_nowhere_wire::quic_frames::FlowId;
use weneed_nowhere_wire::wire::SetupResult;
use weneed_routing_core::Destination;

use super::super::flow::{Flow, FlowResult, setup_io_failure};
use super::super::outlet::{Outlet, PacketRead, PacketWrite};
use super::routes::{Read, Table, Write};
use crate::connection_policy::AdmittedPolicySession;
use crate::socks_raw_async_session::{
    AsyncRawSocksSessionReport as Report, AsyncRawSocksSessionTermination as End,
};
use crate::socks_session::{
    SocksRelayDirection as Direction, SocksRelayOperation as Operation, SocksSessionError,
};

impl PacketRead for Read {
    async fn recv(&mut self) -> io::Result<Option<(Destination, Vec<u8>)>> {
        self.recv().await
    }
}

impl PacketWrite for Write {
    async fn send(&mut self, source: &Destination, payload: &[u8]) -> io::Result<()> {
        self.send(source, payload).await
    }
}

pub(in crate::nowhere) struct Channel {
    conn: quinn::Connection,
    table: Arc<Table>,
    id: FlowId,
    stopped: Pin<Box<dyn Future<Output = End> + Send>>,
}

impl Channel {
    pub(in crate::nowhere) fn new(
        conn: &quinn::Connection,
        table: &Arc<Table>,
        id: FlowId,
        send: &quinn::SendStream,
    ) -> Self {
        let status = send.stopped();
        Self {
            conn: conn.clone(),
            table: Arc::clone(table),
            id,
            stopped: Box::pin(async move {
                match status.await {
                    Ok(None) => End::DirectionsClosed,
                    Ok(Some(_)) | Err(_) => End::Cancelled,
                }
            }),
        }
    }

    pub(in crate::nowhere) async fn serve(
        self,
        flow: &Flow<'_>,
        mut read: impl AsyncRead + Unpin + Send,
        mut write: impl AsyncWrite + Unpin + Send,
        policy: Option<&AdmittedPolicySession>,
        report: &mut Report,
    ) -> FlowResult {
        if self.conn.max_datagram_size().is_none() {
            return flow.reject(&mut write, SetupResult::InternalError).await;
        }
        let Some(reservation) = self.table.reserve(self.id) else {
            return flow.reject(&mut write, SetupResult::FlowLimit).await;
        };
        let mut outlet = match Outlet::prepare(flow, policy).await {
            Ok(outlet) => outlet,
            Err(failure) => return failure.finish(flow, &mut write).await,
        };
        // Activate the flow's datagram route BEFORE flushing `SetupResult::Ready` so the
        // client's first immediately sent UDP datagram is queued rather than dropped as inactive.
        let Ok((incoming, mut outgoing, control)) = reservation.activate(&self.conn) else {
            outlet.close().await;
            return Ok(End::Cancelled);
        };
        if let Err(error) = flow.ready(&mut write).await {
            drop((incoming, outgoing, control));
            outlet.close().await;
            return setup_io_failure(&error);
        }
        let mut byte = [0u8; 1];
        let result = tokio::select! {
            biased;
            () = flow.cancel.cancelled() => Ok(End::Cancelled),
            end = self.stopped => Ok(end),
            () = async {
                match policy {
                    Some(p) => p.wait_cancelled_or_expired().await,
                    None => std::future::pending::<()>().await,
                }
            } => Ok(End::Cancelled),
            () = control.ended() => Ok(End::DirectionsClosed),
            data = read.read(&mut byte) => match data {
                Ok(0) => Ok(End::DirectionsClosed),
                Ok(_) => Err(SocksSessionError::RelayIo {
                    direction: Direction::Uplink,
                    operation: Operation::Read,
                    kind: io::ErrorKind::InvalidData,
                }.into()),
                Err(err) => Err(SocksSessionError::RelayIo {
                    direction: Direction::Uplink,
                    operation: Operation::Read,
                    kind: err.kind(),
                }.into()),
            },
            outcome = outlet.transfer(flow, incoming, &mut outgoing, report) => outcome,
        };
        drop(control);
        outlet.close().await;
        let end = result?;
        if end == End::DirectionsClosed {
            write
                .shutdown()
                .await
                .map_err(|error| SocksSessionError::RelayIo {
                    direction: Direction::Downlink,
                    operation: Operation::HalfClose,
                    kind: error.kind(),
                })?;
        }
        Ok(end)
    }
}
