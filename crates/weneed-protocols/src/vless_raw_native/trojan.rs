// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Trojan first-write timing is a protocol decision. A dedicated stream can
//! coalesce its header with the first payload, while a mux must open eagerly.

use std::sync::Arc;
use weneed_config_adapter::VlessFlow;
use weneed_vless_wire::{Address, Destination};

use super::exchange::{Exchange, Halves, HeaderSink, StreamRequest, vision_facades};
use super::types::NativeTrojanOutboundState;
use crate::trojan_protocol::{self, FirstWrite, PasswordHash};
use weneed_stream_transport::vision_stream::vision_client_halves_with_options;
use crate::vless_raw_io::{self, OwnedRawIo};
use crate::vless_raw_state::{
    VlessRawFailure, VlessRawFailureKind as Kind, VlessRawPhase as Phase,
};

fn mux_destination(dest: Option<Destination>) -> trojan_protocol::Destination {
    let Destination { address, port } = dest.unwrap_or_else(|| Destination {
        address: Address::Domain("v1.mux.cool".to_owned()),
        port: 9527,
    });
    let address = match address {
        Address::Ipv4(ip) => trojan_protocol::Address::Ipv4(ip),
        Address::Ipv6(ip) => trojan_protocol::Address::Ipv6(ip),
        Address::Domain(domain) => trojan_protocol::Address::Domain(domain.into_bytes().into()),
    };
    trojan_protocol::Destination { address, port }
}

impl Exchange<'_> {
    fn trojan_header(
        &self,
        plan: &NativeTrojanOutboundState,
        request: StreamRequest<'_>,
    ) -> Result<Vec<u8>, VlessRawFailure> {
        let invalid = || self.failed(Kind::MalformedTrojan);
        let hash =
            PasswordHash::from_wire_bytes_ref(&plan.password_sha224_hex).map_err(|_| invalid())?;
        let vision = plan.flow == VlessFlow::Vision;
        let first = match request {
            StreamRequest::Forward(target) => {
                let destination =
                    crate::trojan_udp::wire_destination(target).map_err(|_| invalid())?;
                if vision {
                    FirstWrite::vision_tcp_header_with_hash(&hash, &destination)
                } else {
                    FirstWrite::tcp_header_with_hash(&hash, &destination)
                }
            }
            StreamRequest::Multiplex(None) if vision => {
                FirstWrite::vision_xudp_header_with_hash(&hash)
            }
            StreamRequest::Multiplex(dest) if !vision => {
                FirstWrite::tcp_header_with_hash(&hash, &mux_destination(dest))
            }
            StreamRequest::Multiplex(_) | StreamRequest::Reverse => {
                return Err(self.failed(Kind::Internal));
            }
        };
        first.map(FirstWrite::into_bytes).map_err(|_| invalid())
    }

    pub(super) fn wrap_trojan(
        &self,
        io: &mut OwnedRawIo,
        plan: &NativeTrojanOutboundState,
    ) -> Result<(), VlessRawFailure> {
        if let Some(ss) = &plan.shadowsocks {
            io.wrap_shadowsocks(ss).map_err(|error| {
                self.facts
                    .fail(VlessRawFailure::io(Phase::RequestHeader, &error))
            })?;
        }
        Ok(())
    }

    pub(super) async fn negotiate_trojan(
        &self,
        mut io: OwnedRawIo,
        plan: &NativeTrojanOutboundState,
        request: StreamRequest<'_>,
    ) -> Result<Halves, VlessRawFailure> {
        let vision = plan.flow == VlessFlow::Vision;
        let dedicated = matches!(request, StreamRequest::Forward(_));
        let header = self.trojan_header(plan, request)?;
        let wrapped = !vision && plan.shadowsocks.is_some();
        if wrapped {
            #[cfg(feature = "transport-httpupgrade")]
            self.upgrade(&mut io).await?;
            self.wrap_trojan(&mut io, plan)?;
        }
        #[cfg(feature = "transport-httpupgrade")]
        let can_defer = wrapped || self.endpoint.http_upgrade_client().is_none();
        #[cfg(not(feature = "transport-httpupgrade"))]
        let can_defer = true;
        let pending = if (dedicated || vision) && can_defer {
            header
        } else {
            let path = if wrapped {
                HeaderSink::Wrapped(&mut io)
            } else {
                HeaderSink::Transport(&mut io)
            };
            self.submit(header, path).await?;
            Vec::new()
        };
        let facts = Arc::clone(&self.facts);
        let counters = Arc::clone(&self.endpoint.dial.counters);
        if !vision {
            return Ok(vless_raw_io::split_trojan(io, pending, facts, counters));
        }
        let (input, output) = vision_facades(&mut io, dedicated);
        let (reader, writer, classification) = vision_client_halves_with_options(
            input,
            output,
            plan.vision_sync_marker,
            plan.vision_padding,
            true,
        );
        #[cfg(feature = "experimental-vision-observation")]
        let reader = reader.with_observation(facts.vision_observation.clone());
        Ok(vless_raw_io::split_trojan_vision(
            io,
            pending,
            reader,
            writer,
            classification,
            facts,
            counters,
            self.endpoint.dial.security.kind(),
        ))
    }
}
