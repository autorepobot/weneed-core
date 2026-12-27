// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The writer owns DNS admission. An internal queue cannot confirm a
//! request that will be dropped later for lack of a query slot.

use super::{CancellationToken, ChannelUdpReader, NativeFuture, ProtocolUdpWriter, TcpDispatchError, UdpConnection, UdpDispatchError};
use std::io;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use weneed_dns::tun_dns::{DnsHijackContext, TunDns};

pub(crate) fn has_room(tasks: &mut JoinSet<()>, limit: usize) -> Result<bool, UdpDispatchError> {
    while let Some(result) = tasks.try_join_next() {
        result.map_err(|_| UdpDispatchError::Dispatch(TcpDispatchError::Internal))?;
    }
    Ok(tasks.len() < limit)
}

struct DnsWriter {
    dns: TunDns,
    context: DnsHijackContext,
    output: Option<mpsc::Sender<Vec<u8>>>,
    requests: JoinSet<()>,
    cancel: CancellationToken,
}

pub(super) fn open(dns: TunDns, context: DnsHijackContext, cancel: CancellationToken) -> UdpConnection {
    let (output, input) = mpsc::channel(32);
    let writer = DnsWriter {
        dns, context, output: Some(output), requests: JoinSet::new(), cancel,
    };
    UdpConnection::from_parts(
        Box::new(ChannelUdpReader(input)), Box::new(writer), None,
        #[cfg(feature = "transport-mkcp")]
        None,
    )
}

impl ProtocolUdpWriter for DnsWriter {
    fn send<'a>(&'a mut self, payload: &'a [u8]) -> NativeFuture<'a, Result<(), UdpDispatchError>> {
        Box::pin(async move {
            if self.cancel.is_cancelled() {
                return Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled));
            }
            let output = self.output.as_ref().ok_or(UdpDispatchError::Io(io::ErrorKind::BrokenPipe))?;
            if output.is_closed() {
                return Err(UdpDispatchError::Io(io::ErrorKind::BrokenPipe));
            }
            if !has_room(&mut self.requests, self.dns.max_requests())? {
                self.dns.capacity_drop();
                return Err(UdpDispatchError::DnsCapacity);
            }
            let mut context = self.context.clone();
            context.sniff_protocol = weneed_routing_core::sniff_udp_datagram(
                payload, weneed_routing_core::SniffProtocolMask::ALL,
            ).filter(|item| item.protocol == weneed_routing_core::SniffProtocol::Dns)
                .map(|item| item.protocol);
            let packet = payload.to_vec();
            let output = output.clone();
            let dns = self.dns.clone();
            let cancel = self.cancel.clone();
            self.requests.spawn(async move {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => {}
                    () = output.closed() => {}
                    () = async {
                        if let Some(reply) = dns.query_datagram_with_context(context, &packet, &cancel).await {
                            // The owner can close its read side independently.
                            drop(output.send(reply).await);
                        }
                    } => {}
                }
            });
            Ok(())
        })
    }

    fn finish(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        self.output = None;
        Box::pin(std::future::ready(Ok(())))
    }

    fn close(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        self.output = None;
        Box::pin(async move {
            self.requests.shutdown().await;
            Ok(())
        })
    }

    fn finish_association(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        self.close()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn no_receipt_is_issued_until_a_query_slot_is_free() {
        let mut tasks = JoinSet::new();
        let (tx, rx) = tokio::sync::oneshot::channel();
        assert!(has_room(&mut tasks, 1).expect("available"));
        tasks.spawn(async { rx.await.expect("release") });
        assert!(!has_room(&mut tasks, 1).expect("full"));
        tx.send(()).expect("query waiting");
        tasks.join_next().await.expect("one query").expect("completed");
        assert!(has_room(&mut tasks, 1).expect("available again"));
    }
}
