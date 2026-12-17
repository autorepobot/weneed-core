// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! `VMess` uses the same authentication and clock for all three command kinds.

use std::sync::Arc;

use weneed_vmess_wire::{BodyEncoder, ClientResponse, Command, Destination};

use super::exchange::{Exchange, Halves, HeaderSink, StreamRequest};
use super::helpers::{vmess_wire_destination, vmess_wire_destination_from_vless};
use super::types::NativeVmessCarrier;
use crate::vless_raw_io::{self, OwnedRawIo};
use crate::vless_raw_state::{VlessRawFailure, VlessRawFailureKind as Kind};

impl Exchange<'_> {
    pub(super) async fn vmess_header(
        &self,
        io: &mut OwnedRawIo,
        plan: &NativeVmessCarrier,
        command: Command,
        target: Option<&Destination>,
    ) -> Result<(BodyEncoder, ClientResponse), VlessRawFailure> {
        let session = plan
            .session(command, target, self.endpoint.now_unix_secs())
            .map_err(|_| self.failed(Kind::MalformedVmess))?;
        let (header, encoder, response) = session.into_parts();
        self.submit(header, HeaderSink::Transport(io)).await?;
        Ok((encoder, response))
    }

    pub(super) async fn negotiate_vmess(
        &self,
        mut io: OwnedRawIo,
        plan: &NativeVmessCarrier,
        request: StreamRequest<'_>,
    ) -> Result<Halves, VlessRawFailure> {
        let (command, target) = match request {
            StreamRequest::Forward(target) => (Command::Tcp, Some(vmess_wire_destination(target))),
            StreamRequest::Multiplex(Some(wire)) => {
                (Command::Tcp, Some(vmess_wire_destination_from_vless(&wire)))
            }
            StreamRequest::Multiplex(None) => (Command::Mux, None),
            StreamRequest::Reverse => return Err(self.failed(Kind::Internal)),
        };
        let (encoder, response) = self
            .vmess_header(&mut io, plan, command, target.as_ref())
            .await?;
        Ok(vless_raw_io::split_vmess_with_security(
            io,
            encoder,
            response,
            Arc::clone(&self.facts),
            Arc::clone(&self.endpoint.dial.counters),
            self.endpoint.dial.security.kind(),
        ))
    }
}
