// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! VLESS commands share response validation and encryption. Direct handoff
//! is available only for an application stream, never inside a shared tunnel.

use std::sync::Arc;

use weneed_vision_core::TlsClassification;
use weneed_vless_wire::Destination;

use super::exchange::{Exchange, Halves, HeaderSink, StreamRequest, vision_facades};
use super::helpers::wire_destination;
use crate::EncryptedVlessStream;
use weneed_stream_transport::vision_stream::vision_client_halves_with_options;
use weneed_stream_transport::vless::{VlessBodyMode, VlessOutboundRuntime, VlessRuntimeError};
use crate::vless_raw_body::{BodyFacadeDuplex, RawBodyKind, encryption_client_handshake};
use crate::vless_raw_codec as codec;
use crate::vless_raw_io::{self, OwnedRawIo, RawBodyReader, RawBodyWriter, RawResponseOwner};
use crate::vless_raw_state::{
    VlessRawFailure, VlessRawFailureKind as Kind, VlessRawPhase as Phase,
};

pub(super) enum Command {
    Stream(Destination),
    MuxStream(Destination),
    Mux,
    Reverse,
    #[cfg(feature = "udp-relay")]
    Datagram(Destination),
}

impl From<StreamRequest<'_>> for Command {
    fn from(request: StreamRequest<'_>) -> Self {
        match request {
            StreamRequest::Forward(target) => Self::Stream(wire_destination(target)),
            StreamRequest::Multiplex(Some(address)) => Self::MuxStream(address),
            StreamRequest::Multiplex(None) => Self::Mux,
            StreamRequest::Reverse => Self::Reverse,
        }
    }
}

impl Command {
    fn header(
        self,
        runtime: &VlessOutboundRuntime,
        plain: bool,
    ) -> Result<(Vec<u8>, RawResponseOwner), VlessRuntimeError> {
        let prepared = |(header, reply)| (header, RawResponseOwner::Prepared(reply));
        let ordinary = |(header, reply)| (header, RawResponseOwner::Plain(reply));
        match self {
            Self::Stream(dst) | Self::MuxStream(dst) if plain => {
                codec::request(runtime, dst).map(ordinary)
            }
            Self::Stream(dst) | Self::MuxStream(dst) => {
                codec::request_prepared(runtime, dst).map(prepared)
            }
            Self::Mux if plain => codec::request_mux(runtime).map(ordinary),
            Self::Mux => codec::request_mux_prepared(runtime).map(prepared),
            Self::Reverse if plain => codec::request_reverse(runtime).map(ordinary),
            Self::Reverse => codec::request_reverse_prepared(runtime).map(prepared),
            #[cfg(feature = "udp-relay")]
            Self::Datagram(dst) => codec::request_udp_prepared(runtime, dst).map(prepared),
        }
    }
}

struct Body {
    read: RawBodyReader,
    write: RawBodyWriter,
    classification: Option<TlsClassification>,
}

impl Exchange<'_> {
    fn marker(&self, runtime: &VlessOutboundRuntime) -> Result<[u8; 16], VlessRawFailure> {
        match runtime.raw_body_mode() {
            VlessBodyMode::Vision { user_id } => Ok(user_id),
            VlessBodyMode::Plain => Err(self.failed(Kind::Internal)),
        }
    }

    pub(super) async fn negotiate_vless(
        &self,
        mut io: OwnedRawIo,
        runtime: &VlessOutboundRuntime,
        command: Command,
        body: RawBodyKind,
    ) -> Result<Halves, VlessRawFailure> {
        let dedicated = matches!(command, Command::Stream(_));
        let shared = matches!(
            command,
            Command::MuxStream(_) | Command::Mux | Command::Reverse
        );
        if matches!(command, Command::MuxStream(_))
            && matches!(body, RawBodyKind::Vision | RawBodyKind::VisionEncrypted)
        {
            return Err(self.failed(Kind::Internal));
        }
        #[cfg(feature = "transport-httpupgrade")]
        if body != RawBodyKind::Plain {
            self.upgrade(&mut io).await?;
        }
        let (header, response) = command
            .header(runtime, body == RawBodyKind::Plain)
            .map_err(|_| self.failed(Kind::MalformedVless))?;
        let (layers, encrypted_header) = match body {
            RawBodyKind::Plain => {
                self.submit(header, HeaderSink::Transport(&mut io)).await?;
                (
                    Body {
                        read: RawBodyReader::Plain,
                        write: RawBodyWriter::Plain,
                        classification: None,
                    },
                    None,
                )
            }
            RawBodyKind::Vision => {
                let marker = self.marker(runtime)?;
                self.submit(header, HeaderSink::Wrapped(&mut io)).await?;
                let (read, write) = vision_facades(&mut io, dedicated);
                let (reader, writer, classification) = vision_client_halves_with_options(
                    read,
                    write,
                    marker,
                    runtime.vision_padding_params(),
                    false,
                );
                #[cfg(feature = "experimental-vision-observation")]
                let reader = reader.with_observation(self.facts.vision_observation.clone());
                (
                    Body {
                        read: RawBodyReader::Vision(Box::new(reader)),
                        write: RawBodyWriter::Vision(Box::new(writer)),
                        classification: Some(classification),
                    },
                    None,
                )
            }
            RawBodyKind::Encrypted | RawBodyKind::VisionEncrypted => {
                let layers = self
                    .encrypted_body(
                        &mut io,
                        runtime,
                        shared,
                        body == RawBodyKind::VisionEncrypted,
                    )
                    .await?;
                (layers, Some(header))
            }
        };
        let (reader, mut writer) = vless_raw_io::split_body(
            io,
            response,
            layers.read,
            layers.write,
            layers.classification,
            Arc::clone(&self.facts),
            Arc::clone(&self.endpoint.dial.counters),
            self.endpoint.dial.security.kind(),
        );
        if let Some(header) = encrypted_header {
            self.submit(header, HeaderSink::Body(&mut writer)).await?;
        }
        Ok((reader, writer))
    }

    async fn encrypted_body(
        &self,
        io: &mut OwnedRawIo,
        runtime: &VlessOutboundRuntime,
        shared: bool,
        vision: bool,
    ) -> Result<Body, VlessRawFailure> {
        io.clear_direct_control();
        let failure = |kind| {
            self.facts
                .fail(VlessRawFailure::new(Phase::EncryptionHandshake, kind))
        };
        let encryption = runtime
            .encryption()
            .ok_or_else(|| failure(Kind::Internal))?;
        let outcome = encryption_client_handshake(
            io,
            encryption,
            self.deadline,
            self.cancel,
            &self.facts,
            &self.endpoint.dial.counters,
        )
        .await?;
        let stream = if shared {
            EncryptedVlessStream::new_no_direct(
                BodyFacadeDuplex::new_no_direct(),
                outcome.established,
            )
        } else {
            EncryptedVlessStream::new(BodyFacadeDuplex::new(), outcome.established)
        }
        .map_err(|_| failure(Kind::EncryptionHandshake))?;
        let Ok((reader, writer, ())) = stream.try_split_with(|duplex| {
            Ok::<_, std::convert::Infallible>((duplex.read, duplex.write, ()))
        });
        if !vision {
            return Ok(Body {
                read: RawBodyReader::Encrypted(Box::new(reader)),
                write: RawBodyWriter::Encrypted(Box::new(writer)),
                classification: None,
            });
        }
        let (reader, writer, classification) = vision_client_halves_with_options(
            reader,
            writer,
            self.marker(runtime)?,
            runtime.vision_padding_params(),
            false,
        );
        #[cfg(feature = "experimental-vision-observation")]
        let reader = reader.with_observation(self.facts.vision_observation.clone());
        Ok(Body {
            read: RawBodyReader::VisionEncrypted(Box::new(reader)),
            write: RawBodyWriter::VisionEncrypted(Box::new(writer)),
            classification: Some(classification),
        })
    }
}
