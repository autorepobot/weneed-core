// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A route change revokes the writer, including a pending graceful finish.
//! Dropping a partially written datagram cannot be followed by a new frame.

use weneed_protocols::udp_hooks::{
    ProtocolMultiTargetUdpWriter, ProtocolUdpWriter, UdpDispatchError, UdpWriter,
};
use weneed_routing_core::Destination;

use crate::TcpDispatchError;
use crate::native_socks_transport::NativeFuture;
use crate::outbound_group::GroupCancellation;

#[cfg(test)]
#[path = "../unit_tests/udp_selected_writer.rs"]
mod tests;

pub(super) struct SelectedWriter<W> {
    writer: Option<W>,
    membership: GroupCancellation,
}

impl<W> SelectedWriter<W> {
    pub(super) fn new(writer: W, membership: GroupCancellation) -> Self {
        Self { writer: Some(writer), membership }
    }

    async fn while_selected(
        &mut self,
        operation: impl AsyncFnOnce(&mut W) -> Result<(), UdpDispatchError>,
    ) -> Result<(), UdpDispatchError> {
        if let Some(writer) = &mut self.writer {
            tokio::select! {
                biased;
                () = self.membership.cancelled() => {}
                result = operation(writer) => return result,
            }
            self.writer = None;
        }
        Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled))
    }
}

impl ProtocolUdpWriter for SelectedWriter<UdpWriter> {
    fn send<'a>(&'a mut self, payload: &'a [u8]) -> NativeFuture<'a, Result<(), UdpDispatchError>> {
        Box::pin(self.while_selected(async move |writer| writer.send(payload).await))
    }

    fn close(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        Box::pin(self.while_selected(UdpWriter::close))
    }

    fn finish(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        Box::pin(self.while_selected(UdpWriter::finish))
    }

    fn finish_association(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        Box::pin(self.while_selected(UdpWriter::finish_association))
    }
}

impl ProtocolMultiTargetUdpWriter for SelectedWriter<Box<dyn ProtocolMultiTargetUdpWriter>> {
    fn send_to<'a>(
        &'a mut self,
        target: &'a Destination,
        payload: &'a [u8],
    ) -> NativeFuture<'a, Result<(), UdpDispatchError>> {
        Box::pin(self.while_selected(async move |writer| writer.send_to(target, payload).await))
    }

    fn close(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        Box::pin(self.while_selected(async |writer| writer.close().await))
    }
}
