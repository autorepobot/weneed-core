// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Establish a protocol session on an admitted carrier. This owns the setup
//! deadline and the accounting for every path that submits a request header.

use std::future::Future;
use std::sync::Arc;
use std::time::Instant;

use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::Destination;
use weneed_vless_wire::Destination as WireDestination;

use super::helpers::send_header;
use super::types::RawEndpoint;
use crate::vless_raw_body::{BodyFacadeRead, BodyFacadeWrite, RawBodyKind};
use crate::vless_raw_io::{OwnedRawIo, RawReader, RawWriter};
use crate::vless_raw_state::{
    LiveGuard, RawSessionFacts, VlessRawBodyMode, VlessRawFailure, VlessRawFailureKind as Kind,
    VlessRawPhase as Phase,
};

pub(super) type Halves = (RawReader, RawWriter);

pub(super) enum StreamRequest<'a> {
    Forward(&'a Destination),
    Multiplex(Option<WireDestination>),
    Reverse,
}

pub(super) enum HeaderSink<'a> {
    /// The carrier may embed initial bytes in a transport handshake.
    Transport(&'a mut OwnedRawIo),
    /// The handshake is complete. Write through the installed wrapper.
    Wrapped(&'a mut OwnedRawIo),
    /// Encryption was negotiated inside the carrier.
    Body(&'a mut RawWriter),
}

pub(super) struct Exchange<'a> {
    pub(super) endpoint: &'a RawEndpoint,
    pub(super) deadline: Instant,
    pub(super) cancel: &'a CancellationToken,
    pub(super) facts: Arc<RawSessionFacts>,
    _attempt: LiveGuard,
}

impl<'a> Exchange<'a> {
    pub(super) fn new(
        endpoint: &'a RawEndpoint,
        deadline: Instant,
        cancel: &'a CancellationToken,
        facts: Arc<RawSessionFacts>,
        body: RawBodyKind,
    ) -> Self {
        let attempt = LiveGuard::new(&endpoint.dial.counters.attempts);
        facts.update(|state| {
            state.security = Some(endpoint.dial.security.kind());
            state.body_mode = Some(match body {
                RawBodyKind::Plain => VlessRawBodyMode::Plain,
                RawBodyKind::Vision => VlessRawBodyMode::Vision,
                RawBodyKind::Encrypted => VlessRawBodyMode::Encrypted,
                RawBodyKind::VisionEncrypted => VlessRawBodyMode::VisionEncrypted,
            });
        });
        Self {
            endpoint,
            deadline,
            cancel,
            facts,
            _attempt: attempt,
        }
    }

    pub(super) fn failed(&self, kind: Kind) -> VlessRawFailure {
        self.facts
            .fail(VlessRawFailure::new(Phase::RequestHeader, kind))
    }

    async fn guard<T>(
        &self,
        operation: impl Future<Output = Result<T, VlessRawFailure>>,
    ) -> Result<T, VlessRawFailure> {
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => Err(self.failed(Kind::Cancelled)),
            () = tokio::time::sleep_until(self.deadline.into()) => Err(self.failed(Kind::Deadline)),
            result = operation => result.map_err(|failure| self.facts.fail(failure)),
        }
    }

    #[cfg(feature = "transport-httpupgrade")]
    pub(super) async fn upgrade(&self, io: &mut OwnedRawIo) -> Result<(), VlessRawFailure> {
        if self.endpoint.http_upgrade_client().is_some() {
            self.guard(self.endpoint.upgrade_http(io, &[], &self.facts))
                .await?;
        }
        Ok(())
    }

    pub(super) async fn submit(
        &self,
        header: Vec<u8>,
        sink: HeaderSink<'_>,
    ) -> Result<(), VlessRawFailure> {
        let allocation = LiveGuard::with_amount(
            &self.endpoint.dial.counters.request_buffers,
            header.capacity(),
        );
        match sink {
            HeaderSink::Transport(io) => {
                self.guard(self.endpoint.send_plain_request(io, &header, &self.facts))
                    .await?;
            }
            HeaderSink::Wrapped(io) => {
                self.guard(send_header(
                    io,
                    &header,
                    &self.facts,
                    &self.endpoint.dial.counters,
                ))
                .await?;
            }
            HeaderSink::Body(writer) => {
                self.guard(writer.send_body_header(&header)).await?;
            }
        }
        drop(header);
        drop(allocation);
        self.facts
            .update(|s| s.request_submitted_at = Some(Instant::now()));
        Ok(())
    }
}

/// Only a dedicated application stream can hand off its physical socket to Vision.
pub(super) fn vision_facades(
    io: &mut OwnedRawIo,
    dedicated: bool,
) -> (BodyFacadeRead, BodyFacadeWrite) {
    if !dedicated {
        io.clear_direct_control();
    }
    if io.has_direct_control() {
        (BodyFacadeRead::new(), BodyFacadeWrite::new())
    } else {
        (
            BodyFacadeRead::new_no_direct(),
            BodyFacadeWrite::new_no_direct(),
        )
    }
}
