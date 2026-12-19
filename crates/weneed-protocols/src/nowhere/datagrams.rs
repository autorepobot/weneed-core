// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Multi-target and fixed-target `UdpConnection` wrappers for Nowhere (`NW3`) Vector UDP flows.

use std::any::Any;

use weneed_routing_core::Destination;

use crate::PathLease;
use crate::native_socks_transport::NativeFuture;
use crate::udp_hooks::{
    MultiTargetUdpPair, ProtocolMultiTargetUdpReader, ProtocolMultiTargetUdpWriter,
    ProtocolUdpConnection, ProtocolUdpReader, ProtocolUdpWriter, UdpConnection, UdpDispatchError,
    UdpReader, UdpWriter,
};

struct NowhereUdpAssociation {
    pair: MultiTargetUdpPair,
    target: Destination,
    lease: Option<PathLease>,
    multi: bool,
}

struct FixedTargetReader(Box<dyn ProtocolMultiTargetUdpReader>, Destination);

struct FixedTargetWriter(Box<dyn ProtocolMultiTargetUdpWriter>, Destination);

pub(super) fn association(
    pair: MultiTargetUdpPair,
    target: &Destination,
    lease: Option<PathLease>,
    multi: bool,
) -> UdpConnection {
    UdpConnection::from_boxed(Box::new(NowhereUdpAssociation {
        pair,
        target: target.clone(),
        lease,
        multi,
    }))
}

impl ProtocolUdpReader for FixedTargetReader {
    fn recv(&mut self) -> NativeFuture<'_, Result<Vec<u8>, UdpDispatchError>> {
        Box::pin(async move {
            loop {
                let (source, payload) = self.0.recv_with_addr().await?;
                if source == self.1 {
                    return Ok(payload);
                }
            }
        })
    }
}

impl ProtocolUdpWriter for FixedTargetWriter {
    fn send<'a>(&'a mut self, payload: &'a [u8]) -> NativeFuture<'a, Result<(), UdpDispatchError>> {
        Box::pin(async move { self.0.send_to(&self.1, payload).await })
    }

    fn close(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        self.0.close()
    }

    fn finish(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        self.0.close()
    }
}

impl ProtocolUdpConnection for NowhereUdpAssociation {
    fn lease(&self) -> Option<PathLease> {
        self.lease.clone()
    }

    fn split_boxed(self: Box<Self>) -> (UdpReader, UdpWriter) {
        (
            UdpReader::new(Box::new(FixedTargetReader(
                self.pair.0,
                self.target.clone(),
            ))),
            UdpWriter::new(Box::new(FixedTargetWriter(self.pair.1, self.target))),
        )
    }

    fn try_into_multi_target(
        self: Box<Self>,
    ) -> Result<MultiTargetUdpPair, Box<dyn ProtocolUdpConnection>> {
        if self.multi { Ok(self.pair) } else { Err(self) }
    }

    fn as_any(&self) -> &(dyn Any + Send) {
        self
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any + Send> {
        self
    }
}
