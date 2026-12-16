// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::Arc;
use std::time::Instant;

use weneed_reality_server_flight::CancellationToken;
#[cfg(feature = "tun-tcp")]
use weneed_routing_core::Destination;

use crate::EncryptedVlessStream;
use crate::PlatformNetworkError;
use crate::socks_raw_async_session::VlessRawUploadReady;
use crate::vision_stream::vision_client_halves_with_options;
use crate::vless::VlessBodyMode;
use crate::vless_raw_body::{
    BodyFacadeDuplex, BodyFacadeRead, BodyFacadeWrite, RawBodyKind, encryption_client_handshake,
};
use crate::vless_raw_codec;
#[cfg(any(feature = "transport-ws", feature = "transport-grpc"))]
use crate::vless_raw_io::RawIo;
use crate::vless_raw_io::{self, OwnedRawIo, RawBodyReader, RawBodyWriter, RawResponseOwner};
use crate::vless_raw_state::{
    LiveGuard, RawSessionFacts, VlessRawFailure, VlessRawFailureKind as Kind,
    VlessRawPhase as Phase,
};

#[cfg(feature = "tun-tcp")]
use super::helpers::VlessUdpIoReady;
use super::helpers::{VmessUdpIoReady, send_header};
use super::tls_client::enforce_unencrypted_vision_tls13;
#[cfg(feature = "tun-tcp")]
use super::types::NativeShadowsocksUdpReady;
use super::types::{RawEndpoint, RawProtocolRuntime};

impl RawEndpoint {
    /// Opens a native `VMess` UDP carrier session over the configured transport.
    ///
    /// # Errors
    /// Returns a [`VlessRawFailure`] if the endpoint is not UDP-capable `VMess` or if carrier establishment or request submission fails.
    pub async fn open_vmess_udp_io(
        &self,
        target: &weneed_vmess_wire::Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<VmessUdpIoReady, VlessRawFailure> {
        let target = target.clone();
        let err_facts = Arc::new(RawSessionFacts::new());
        let facts = Arc::clone(&err_facts);
        Box::pin(async move {
            let RawProtocolRuntime::Vmess(carrier) = &self.protocol else {
                return Err(VlessRawFailure::new(Phase::RequestHeader, Kind::Internal));
            };
            if !carrier.udp_relay {
                return Err(VlessRawFailure::new(Phase::Connect, Kind::RelayDisabled));
            }
            let _attempt = LiveGuard::new(&self.counters.attempts);
            facts.update(|s| {
                s.security = Some(self.security);
                s.body_mode = Some(crate::vless_raw_state::VlessRawBodyMode::Plain);
            });
            #[cfg(feature = "transport-ws")]
            let (mut io, admission, maintenance) = self
                .establish_raw_carrier(deadline, cancel, &facts, expected_scope)
                .await?;
            #[cfg(not(feature = "transport-ws"))]
            let (mut io, admission) = self
                .establish_raw_carrier(deadline, cancel, &facts, expected_scope)
                .await?;
            #[cfg(feature = "transport-ws")]
            let establishment_maintenance = maintenance.clone();
            let outer_facts = Arc::clone(&facts);
            let establish = async move {
                let session = carrier
                    .session(
                        weneed_vmess_wire::Command::Udp,
                        Some(&target),
                        self.now_unix_secs(),
                    )
                    .map_err(|_| {
                        facts.fail(VlessRawFailure::new(
                            Phase::RequestHeader,
                            Kind::MalformedVmess,
                        ))
                    })?;
                let (header, encoder, response) = session.into_parts();
                self.transmit_plain_header(&mut io, header, deadline, cancel, &facts)
                    .await?;
                Ok(VmessUdpIoReady {
                    io,
                    encoder,
                    response,
                    #[cfg(feature = "transport-ws")]
                    maintenance,
                })
            };
            #[cfg(feature = "transport-ws")]
            let ready = if let Some(maintenance) = establishment_maintenance {
                tokio::pin!(establish, maintenance);
                tokio::select! {
                    biased;
                    result = &mut establish => result,
                    () = &mut maintenance => Err(VlessRawFailure::new(Phase::RequestHeader, Kind::Internal)),
                }
            } else {
                establish.await
            }?;
            #[cfg(not(feature = "transport-ws"))]
            let ready = establish.await?;
            admission.commit().map_err(|error| {
                outer_facts.fail(VlessRawFailure::new(
                    Phase::RequestHeader,
                    Kind::Platform(PlatformNetworkError::NetworkAdmission(error)),
                ))
            })?;
            Ok(ready)
        })
        .await
        .map_err(|failure| self.record_failure(&err_facts, failure))
    }

    /// Opens a VLESS `Command::Udp` session across the unified raw transport stack.
    ///
    /// # Errors
    /// Returns a [`VlessRawFailure`] if dialing, encryption handshake, or request header submission fails.
    #[cfg(feature = "tun-tcp")]
    #[allow(
        clippy::too_many_lines,
        reason = "Opens one VLESS Command::Udp session across all unified transports and optional encryption"
    )]
    pub async fn open_vless_udp_io(
        &self,
        target: &weneed_vless_wire::Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<VlessUdpIoReady, VlessRawFailure> {
        let wire = target.clone();
        let err_facts = Arc::new(RawSessionFacts::new());
        let facts = Arc::clone(&err_facts);
        Box::pin(async move {
        let _attempt = LiveGuard::new(&self.counters.attempts);
        facts.update(|s| {
            s.security = Some(self.security);
            s.body_mode = Some(match self.body {
                RawBodyKind::Plain | RawBodyKind::Vision => crate::vless_raw_state::VlessRawBodyMode::Plain,
                RawBodyKind::Encrypted | RawBodyKind::VisionEncrypted => {
                    crate::vless_raw_state::VlessRawBodyMode::Encrypted
                }
            });
        });
        #[cfg(feature = "transport-grpc")]
        let io = if let Some(pool) = &self.grpc {
            let deadlines = crate::GrpcDeadlineHandle::default();
            let published = facts.grpc_deadlines.set(deadlines.clone());
            debug_assert!(published.is_ok(), "one gRPC owner per raw session");
            let stream = crate::grpc_client::GrpcClientIo::new_scoped(
                pool.clone(),
                deadline,
                cancel.clone(),
                Arc::clone(&facts),
                deadlines,
                expected_scope,
            );
            RawIo::Grpc(Box::new(stream))
        } else {
            self.connect_transport(deadline, cancel, &facts, expected_scope)
                .await
                .map_err(|e| facts.fail(e))?
        };
        #[cfg(not(feature = "transport-grpc"))]
        let io = self
            .connect_transport(deadline, cancel, &facts, expected_scope)
            .await
            .map_err(|e| facts.fail(e))?;
        enforce_unencrypted_vision_tls13(self.security, self.body, &facts)?;
        #[cfg(feature = "transport-grpc")]
        let serialize_io = !matches!(&io, RawIo::Grpc(_));
        #[cfg(not(feature = "transport-grpc"))]
        let serialize_io = true;
        #[cfg(feature = "transport-quic")]
        let serialize_io = serialize_io && self.quic.is_none();
        #[cfg(feature = "transport-xhttp-h3")]
        let serialize_io = serialize_io && self.xhttp_h3.is_none();
        #[cfg(feature = "transport-xhttp")]
        let serialize_io = serialize_io
            && self.xhttp_h2_upload.is_none()
            && self.xhttp_h1_packet.is_none()
            && self
                .xhttp_download
                .as_ref()
                .is_none_or(|download| download.managed.is_none());
        let admission = vless_raw_io::EstablishmentAdmission::new(
            self.platform.network_authority().clone(),
            expected_scope,
            io.network_lease().cloned(),
            serialize_io,
        );
        let io_admission = admission.clone();
        let outer_facts = Arc::clone(&facts);
        #[cfg(feature = "transport-ws")]
        let (io, maintenance) = if let Some(options) = &self.ws {
            let ordinary_wss = io.wss_tls_capable();
            let mut lazy =
                crate::ws_transport::WsClientIo::new(io, options.clone(), deadline, cancel.clone())
                    .with_carrier_observer(RawIo::tls_closure_snapshot);
            if ordinary_wss {
                lazy = lazy.with_wss_protocol_close(RawIo::poll_wss_close_notify);
            }
            let (shared, maintenance) = crate::ws_transport::shared_with_maintenance(lazy);
            (RawIo::Ws(Box::new(shared)), Some(maintenance))
        } else {
            (io, None)
        };
        #[cfg(feature = "transport-ws")]
        let establishment_maintenance = maintenance.clone();
        let establish = async move {
            let mut io = OwnedRawIo::new(io, Arc::clone(&facts), &self.counters)
                .map_err(|error| facts.fail(VlessRawFailure::io(Phase::Connect, &error)))?
                .with_establishment_admission(io_admission);
            let lease = io.network_lease().cloned();
            #[cfg(feature = "transport-mkcp")]
            let mkcp_peer_close = io.mkcp_peer_close();
            let vless = self.vless_runtime(&facts)?;
            let (header, response) =
                vless_raw_codec::request_udp_prepared(vless, wire).map_err(|_| {
                    facts.fail(VlessRawFailure::new(
                        Phase::RequestHeader,
                        Kind::MalformedVless,
                    ))
                })?;
            match self.body {
                RawBodyKind::Plain | RawBodyKind::Vision => {
                    self.transmit_plain_header(&mut io, header, deadline, cancel, &facts)
                        .await?;
                    let (reader, writer) = vless_raw_io::split_body(
                        io,
                        RawResponseOwner::Prepared(response),
                        RawBodyReader::Plain,
                        RawBodyWriter::Plain,
                        None,
                        facts,
                        Arc::clone(&self.counters),
                        self.security,
                    );
                    Ok(VlessUdpIoReady {
                        ready: VlessRawUploadReady {
                            reader,
                            writer,
                            #[cfg(feature = "transport-ws")]
                            maintenance,
                        },
                        lease,
                        #[cfg(feature = "transport-mkcp")]
                        mkcp_peer_close,
                    })
                }
                RawBodyKind::Encrypted | RawBodyKind::VisionEncrypted => {
                    #[cfg(feature = "transport-httpupgrade")]
                    if self.http_upgrade.is_some() {
                        let upgrade = self.upgrade_http(&mut io, &[], &facts);
                        tokio::select! {
                            biased;
                            () = cancel.cancelled() => return Err(facts.fail(VlessRawFailure::new(Phase::RequestHeader, Kind::Cancelled))),
                            () = tokio::time::sleep_until(deadline.into()) => return Err(facts.fail(VlessRawFailure::new(Phase::RequestHeader, Kind::Deadline))),
                            result = upgrade => { result.map_err(|e| facts.fail(e))?; }
                        }
                    }
                    let encryption = vless.encryption().ok_or_else(|| {
                        facts.fail(VlessRawFailure::new(
                            Phase::EncryptionHandshake,
                            Kind::Internal,
                        ))
                    })?;
                    let outcome = encryption_client_handshake(
                        &mut io,
                        encryption,
                        deadline,
                        cancel,
                        &facts,
                        &self.counters,
                    )
                    .await?;
                    let stream =
                        EncryptedVlessStream::new(BodyFacadeDuplex::new(), outcome.established)
                            .map_err(|_| {
                                facts.fail(VlessRawFailure::new(
                                    Phase::EncryptionHandshake,
                                    Kind::EncryptionHandshake,
                                ))
                            })?;
                    let (enc_read, enc_write, ()) = stream
                        .try_split_with(|d| {
                            Ok::<_, std::convert::Infallible>((d.read, d.write, ()))
                        })
                        .map_err(|e| match e {})?;
                    let request_buffer =
                        LiveGuard::with_amount(&self.counters.request_buffers, header.capacity());
                    let (reader, mut writer) = vless_raw_io::split_body(
                        io,
                        RawResponseOwner::Prepared(response),
                        RawBodyReader::Encrypted(Box::new(enc_read)),
                        RawBodyWriter::Encrypted(Box::new(enc_write)),
                        None,
                        Arc::clone(&facts),
                        Arc::clone(&self.counters),
                        self.security,
                    );
                    let result = {
                        let send = writer.send_body_header(&header);
                        tokio::pin!(send);
                        tokio::select! {
                            biased;
                            () = cancel.cancelled() => Err(VlessRawFailure::new(Phase::RequestHeader, Kind::Cancelled)),
                            () = tokio::time::sleep_until(deadline.into()) => Err(VlessRawFailure::new(Phase::RequestHeader, Kind::Deadline)),
                            result = &mut send => result,
                        }
                    };
                    drop(header);
                    drop(request_buffer);
                    result.map_err(|e| facts.fail(e))?;
                    facts.update(|s| s.request_submitted_at = Some(Instant::now()));
                    Ok(VlessUdpIoReady {
                        ready: VlessRawUploadReady {
                            reader,
                            writer,
                            #[cfg(feature = "transport-ws")]
                            maintenance,
                        },
                        lease,
                        #[cfg(feature = "transport-mkcp")]
                        mkcp_peer_close,
                    })
                }
            }
        };
        #[cfg(feature = "transport-ws")]
        let out = if let Some(maintenance) = establishment_maintenance {
            tokio::pin!(establish, maintenance);
            tokio::select! {
                biased;
                result = &mut establish => result,
                () = &mut maintenance => Err(VlessRawFailure::new(Phase::RequestHeader, Kind::Internal)),
            }
        } else {
            establish.await
        }?;
        #[cfg(not(feature = "transport-ws"))]
        let out = establish.await?;
        admission.commit().map_err(|error| {
            outer_facts.fail(VlessRawFailure::new(
                Phase::RequestHeader,
                Kind::Platform(PlatformNetworkError::NetworkAdmission(error)),
            ))
        })?;
        Ok(out)
        })
        .await
        .map_err(|failure| self.record_failure(&err_facts, failure))
    }

    /// Opens a VLESS `Command::Reverse` bridge carrier stream.
    ///
    /// # Errors
    /// Returns a [`VlessRawFailure`] if dialing, security or encryption handshakes, or reverse request submission fails.
    #[allow(
        clippy::too_many_lines,
        reason = "Reuses the exact physical, TLS/Reality/WS/gRPC/QUIC and BodyFacade owners for Command::Reverse"
    )]
    pub async fn begin_reverse(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: Arc<RawSessionFacts>,
    ) -> Result<VlessRawUploadReady, VlessRawFailure> {
        let protocol = self.protocol_label();
        let err_facts = Arc::clone(&facts);
        async move {
        let _attempt = LiveGuard::new(&self.counters.attempts);
        facts.update(|s| {
            s.security = Some(self.security);
            s.body_mode = Some(match self.body {
                RawBodyKind::Plain => crate::vless_raw_state::VlessRawBodyMode::Plain,
                RawBodyKind::Vision => crate::vless_raw_state::VlessRawBodyMode::Vision,
                RawBodyKind::Encrypted => crate::vless_raw_state::VlessRawBodyMode::Encrypted,
                RawBodyKind::VisionEncrypted => {
                    crate::vless_raw_state::VlessRawBodyMode::VisionEncrypted
                }
            });
        });
        #[cfg(feature = "transport-grpc")]
        let io = if let Some(pool) = &self.grpc {
            let deadlines = crate::GrpcDeadlineHandle::default();
            let published = facts.grpc_deadlines.set(deadlines.clone());
            debug_assert!(published.is_ok(), "one gRPC owner per raw session");
            let stream = crate::grpc_client::GrpcClientIo::new_scoped(
                pool.clone(),
                deadline,
                cancel.clone(),
                Arc::clone(&facts),
                deadlines,
                None,
            );
            RawIo::Grpc(Box::new(stream))
        } else {
            self.connect_transport(deadline, cancel, &facts, None)
                .await
                .map_err(|e| facts.fail(e))?
        };
        #[cfg(not(feature = "transport-grpc"))]
        let io = self
            .connect_transport(deadline, cancel, &facts, None)
            .await
            .map_err(|e| facts.fail(e))?;
        enforce_unencrypted_vision_tls13(self.security, self.body, &facts)?;
        #[cfg(feature = "transport-grpc")]
        let serialize_io = !matches!(&io, RawIo::Grpc(_));
        #[cfg(not(feature = "transport-grpc"))]
        let serialize_io = true;
        #[cfg(feature = "transport-quic")]
        let serialize_io = serialize_io && self.quic.is_none();
        #[cfg(feature = "transport-xhttp-h3")]
        let serialize_io = serialize_io && self.xhttp_h3.is_none();
        #[cfg(feature = "transport-xhttp")]
        let serialize_io = serialize_io
            && self.xhttp_h2_upload.is_none()
            && self.xhttp_h1_packet.is_none()
            && self
                .xhttp_download
                .as_ref()
                .is_none_or(|download| download.managed.is_none());
        let admission = vless_raw_io::EstablishmentAdmission::new(
            self.platform.network_authority().clone(),
            None,
            io.network_lease().cloned(),
            serialize_io,
        );
        let io_admission = admission.clone();
        let outer_facts = Arc::clone(&facts);
        #[cfg(feature = "transport-ws")]
        let (io, maintenance) = if let Some(options) = &self.ws {
            let ordinary_wss = io.wss_tls_capable();
            let mut lazy =
                crate::ws_transport::WsClientIo::new(io, options.clone(), deadline, cancel.clone())
                    .with_carrier_observer(RawIo::tls_closure_snapshot);
            if ordinary_wss {
                lazy = lazy.with_wss_protocol_close(RawIo::poll_wss_close_notify);
            }
            let (shared, maintenance) = crate::ws_transport::shared_with_maintenance(lazy);
            (RawIo::Ws(Box::new(shared)), Some(maintenance))
        } else {
            (io, None)
        };
        #[cfg(feature = "transport-ws")]
        let establishment_maintenance = maintenance.clone();
        let establish = async move {
            let mut io = OwnedRawIo::new(io, Arc::clone(&facts), &self.counters)
                .map_err(|error| facts.fail(VlessRawFailure::io(Phase::Connect, &error)))?
                .with_establishment_admission(io_admission);
            #[cfg(feature = "transport-httpupgrade")]
            if self.body != RawBodyKind::Plain && self.http_upgrade.is_some() {
                let upgrade = self.upgrade_http(&mut io, &[], &facts);
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => return Err(facts.fail(VlessRawFailure::new(Phase::RequestHeader, Kind::Cancelled))),
                    () = tokio::time::sleep_until(deadline.into()) => return Err(facts.fail(VlessRawFailure::new(Phase::RequestHeader, Kind::Deadline))),
                    result = upgrade => { result.map_err(|e| facts.fail(e))?; }
                }
            }
            match self.body {
                RawBodyKind::Plain => {
                    let vless = self.vless_runtime(&facts)?;
                    let (header, response) =
                        vless_raw_codec::request_reverse(vless).map_err(|_| {
                            facts.fail(VlessRawFailure::new(
                                Phase::RequestHeader,
                                Kind::MalformedVless,
                            ))
                        })?;
                    let request_buffer =
                        LiveGuard::with_amount(&self.counters.request_buffers, header.capacity());
                    let result = {
                        let send = self.send_plain_request(&mut io, &header, &facts);
                        tokio::pin!(send);
                        tokio::select! {
                            biased;
                            ()=cancel.cancelled()=>Err(VlessRawFailure::new(Phase::RequestHeader,Kind::Cancelled)),
                            ()=tokio::time::sleep_until(deadline.into())=>Err(VlessRawFailure::new(Phase::RequestHeader,Kind::Deadline)),
                            result=&mut send=>result,
                        }
                    };
                    drop(header);
                    drop(request_buffer);
                    result.map_err(|e| facts.fail(e))?;
                    facts.update(|s| s.request_submitted_at = Some(Instant::now()));
                    let (reader, writer) = vless_raw_io::split(
                        io,
                        response,
                        facts,
                        Arc::clone(&self.counters),
                        self.security,
                    );
                    Ok(VlessRawUploadReady {
                        reader,
                        writer,
                        #[cfg(feature = "transport-ws")]
                        maintenance,
                    })
                }
                RawBodyKind::Vision => {
                    let vless = self.vless_runtime(&facts)?;
                    let user_id = match vless.raw_body_mode() {
                        VlessBodyMode::Vision { user_id } => user_id,
                        VlessBodyMode::Plain => {
                            return Err(facts
                                .fail(VlessRawFailure::new(Phase::RequestHeader, Kind::Internal)));
                        }
                    };
                    let (header, response) =
                        vless_raw_codec::request_reverse_prepared(vless).map_err(|_| {
                            facts.fail(VlessRawFailure::new(
                                Phase::RequestHeader,
                                Kind::MalformedVless,
                            ))
                        })?;
                    let request_buffer =
                        LiveGuard::with_amount(&self.counters.request_buffers, header.capacity());
                    let result = {
                        let send = send_header(&mut io, &header, &facts, &self.counters);
                        tokio::pin!(send);
                        tokio::select! {
                            biased;
                            ()=cancel.cancelled()=>Err(VlessRawFailure::new(Phase::RequestHeader,Kind::Cancelled)),
                            ()=tokio::time::sleep_until(deadline.into())=>Err(VlessRawFailure::new(Phase::RequestHeader,Kind::Deadline)),
                            result=&mut send=>result,
                        }
                    };
                    drop(header);
                    drop(request_buffer);
                    result.map_err(|e| facts.fail(e))?;
                    facts.update(|s| s.request_submitted_at = Some(Instant::now()));
                    io.clear_direct_control();
                    let (read_half, write_half, classification) = vision_client_halves_with_options(
                        BodyFacadeRead::new_no_direct(),
                        BodyFacadeWrite::new_no_direct(),
                        user_id,
                        vless.vision_padding_params(),
                        false,
                    );
                    #[cfg(feature = "experimental-vision-observation")]
                    let read_half = read_half.with_observation(facts.vision_observation.clone());
                    let (reader, writer) = vless_raw_io::split_body(
                        io,
                        RawResponseOwner::Prepared(response),
                        RawBodyReader::Vision(Box::new(read_half)),
                        RawBodyWriter::Vision(Box::new(write_half)),
                        Some(classification),
                        facts,
                        Arc::clone(&self.counters),
                        self.security,
                    );
                    Ok(VlessRawUploadReady {
                        reader,
                        writer,
                        #[cfg(feature = "transport-ws")]
                        maintenance,
                    })
                }
                RawBodyKind::Encrypted | RawBodyKind::VisionEncrypted => {
                    io.clear_direct_control();
                    let vless = self.vless_runtime(&facts)?;
                    let encryption = vless.encryption().ok_or_else(|| {
                        facts.fail(VlessRawFailure::new(
                            Phase::EncryptionHandshake,
                            Kind::Internal,
                        ))
                    })?;
                    let outcome = encryption_client_handshake(
                        &mut io,
                        encryption,
                        deadline,
                        cancel,
                        &facts,
                        &self.counters,
                    )
                    .await?;
                    let (header, response) =
                        vless_raw_codec::request_reverse_prepared(vless).map_err(|_| {
                            facts.fail(VlessRawFailure::new(
                                Phase::RequestHeader,
                                Kind::MalformedVless,
                            ))
                        })?;
                    let stream = EncryptedVlessStream::new_no_direct(
                        BodyFacadeDuplex::new_no_direct(),
                        outcome.established,
                    )
                    .map_err(|_| {
                        facts.fail(VlessRawFailure::new(
                            Phase::EncryptionHandshake,
                            Kind::EncryptionHandshake,
                        ))
                    })?;
                    let (enc_read, enc_write, ()) = stream
                        .try_split_with(|d| {
                            Ok::<_, std::convert::Infallible>((d.read, d.write, ()))
                        })
                        .map_err(|e| match e {})?;
                    let (body_read, body_write, classification) = match self.body {
                        RawBodyKind::VisionEncrypted => {
                            let user_id = match vless.raw_body_mode() {
                                VlessBodyMode::Vision { user_id } => user_id,
                                VlessBodyMode::Plain => {
                                    return Err(facts.fail(VlessRawFailure::new(
                                        Phase::RequestHeader,
                                        Kind::Internal,
                                    )));
                                }
                            };
                            let (read_half, write_half, classification) =
                                vision_client_halves_with_options(
                                    enc_read,
                                    enc_write,
                                    user_id,
                                    vless.vision_padding_params(),
                                    false,
                                );
                            #[cfg(feature = "experimental-vision-observation")]
                            let read_half =
                                read_half.with_observation(facts.vision_observation.clone());
                            (
                                RawBodyReader::VisionEncrypted(Box::new(read_half)),
                                RawBodyWriter::VisionEncrypted(Box::new(write_half)),
                                Some(classification),
                            )
                        }
                        RawBodyKind::Encrypted => (
                            RawBodyReader::Encrypted(Box::new(enc_read)),
                            RawBodyWriter::Encrypted(Box::new(enc_write)),
                            None,
                        ),
                        RawBodyKind::Plain | RawBodyKind::Vision => {
                            return Err(facts.fail(VlessRawFailure::new(
                                Phase::RequestHeader,
                                Kind::Internal,
                            )));
                        }
                    };
                    let request_buffer =
                        LiveGuard::with_amount(&self.counters.request_buffers, header.capacity());
                    let (reader, mut writer) = vless_raw_io::split_body(
                        io,
                        RawResponseOwner::Prepared(response),
                        body_read,
                        body_write,
                        classification,
                        Arc::clone(&facts),
                        Arc::clone(&self.counters),
                        self.security,
                    );
                    let result = {
                        let send = writer.send_body_header(&header);
                        tokio::pin!(send);
                        tokio::select! {
                            biased;
                            ()=cancel.cancelled()=>Err(VlessRawFailure::new(Phase::RequestHeader,Kind::Cancelled)),
                            ()=tokio::time::sleep_until(deadline.into())=>Err(VlessRawFailure::new(Phase::RequestHeader,Kind::Deadline)),
                            result=&mut send=>result,
                        }
                    };
                    drop(header);
                    drop(request_buffer);
                    result.map_err(|e| facts.fail(e))?;
                    facts.update(|s| s.request_submitted_at = Some(Instant::now()));
                    Ok(VlessRawUploadReady {
                        reader,
                        writer,
                        #[cfg(feature = "transport-ws")]
                        maintenance,
                    })
                }
            }
        };
        #[cfg(feature = "transport-ws")]
        let ready = if let Some(maintenance) = establishment_maintenance {
            tokio::pin!(establish, maintenance);
            tokio::select! {
                biased;
                result = &mut establish => result,
                () = &mut maintenance => Err(VlessRawFailure::new(Phase::RequestHeader, Kind::Internal)),
            }
        } else {
            establish.await
        }?;
        #[cfg(not(feature = "transport-ws"))]
        let ready = establish.await?;
        admission.commit().map_err(|error| {
            outer_facts.fail(VlessRawFailure::new(
                Phase::RequestHeader,
                Kind::Platform(PlatformNetworkError::NetworkAdmission(error)),
            ))
        })?;
        Ok(ready)
        }
        .await
        .map_err(|failure| {
            crate::vless_raw_state::record_protocol_failure(&err_facts, failure, protocol)
        })
    }

    /// Opens a Shadowsocks UDP session with optional multi-target Full-Cone `sing-UoTv2`
    /// (`isConnect = 0`) support.
    ///
    /// # Errors
    /// Returns a [`crate::tun_udp_outbound::TunUdpError`] if Shadowsocks UDP relay is disabled or carrier setup fails.
    #[cfg(feature = "tun-tcp")]
    pub async fn open_shadowsocks_udp_session_with_mode(
        &self,
        target: &Destination,
        allow_multi_target: bool,
        deadline: Instant,
        cancel: &CancellationToken,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<NativeShadowsocksUdpReady, crate::tun_udp_outbound::TunUdpError> {
        use crate::tun_udp_outbound::TunUdpError;
        let Some(ss) = self.shadowsocks_native() else {
            return Err(TunUdpError::Unsupported);
        };
        if !ss.plan.udp_relay() {
            return Err(TunUdpError::Unsupported);
        }
        if !allow_multi_target
            || ss.plan.udp_encoding() != weneed_config_adapter::ShadowsocksUdpEncoding::SingUotV2
        {
            return self
                .open_shadowsocks_udp_session(target, deadline, cancel, expected_scope)
                .await;
        }
        let facts = Arc::new(RawSessionFacts::new());
        let _attempt = LiveGuard::new(&self.counters.attempts);
        facts.update(|s| {
            s.security = Some(self.security);
            s.body_mode = Some(crate::vless_raw_state::VlessRawBodyMode::Plain);
        });
        let map_fail = |error: VlessRawFailure| match error.kind {
            Kind::Cancelled => TunUdpError::Dispatch(crate::TcpDispatchError::Cancelled),
            Kind::Deadline => TunUdpError::Dispatch(crate::TcpDispatchError::DeadlineExceeded),
            Kind::Platform(err) => TunUdpError::Platform(err),
            _ => TunUdpError::Wire,
        };
        #[cfg(feature = "transport-ws")]
        let (io, admission, maintenance) = self
            .establish_raw_carrier(deadline, cancel, &facts, expected_scope)
            .await
            .map_err(map_fail)?;
        #[cfg(not(feature = "transport-ws"))]
        let (io, admission) = self
            .establish_raw_carrier(deadline, cancel, &facts, expected_scope)
            .await
            .map_err(map_fail)?;
        #[cfg(feature = "transport-httpupgrade")]
        let mut io = io;
        let lease = io.network_lease().cloned();
        #[cfg(feature = "transport-mkcp")]
        let mkcp_peer_close = io.mkcp_peer_close();
        #[cfg(feature = "transport-httpupgrade")]
        if self.http_upgrade.is_some() {
            let upgrade = self.upgrade_http(&mut io, &[], &facts);
            tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    return Err(TunUdpError::Dispatch(crate::TcpDispatchError::Cancelled));
                }
                () = tokio::time::sleep_until(deadline.into()) => {
                    return Err(TunUdpError::Dispatch(crate::TcpDispatchError::DeadlineExceeded));
                }
                result = upgrade => {
                    result.map_err(map_fail)?;
                }
            }
        }
        let (reader, writer) = crate::shadowsocks_outbound::open_uot_udp_pair_with_mode(
            io,
            admission,
            &ss.plan,
            target,
            true,
            Arc::clone(&ss.response_bloom),
            self.ntp_clock.clone(),
            deadline,
            cancel,
            #[cfg(feature = "transport-ws")]
            maintenance,
        )
        .await?;
        Ok(NativeShadowsocksUdpReady {
            reader,
            writer,
            lease,
            #[cfg(feature = "transport-mkcp")]
            mkcp_peer_close,
        })
    }

}
