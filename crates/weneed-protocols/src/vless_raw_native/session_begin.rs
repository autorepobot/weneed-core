// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::Arc;
use std::time::Instant;

use weneed_config_adapter::VlessFlow;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::Destination;
use weneed_vless_wire::{Address, Destination as WireDestination};

use crate::EncryptedVlessStream;
use crate::PlatformNetworkError;
use crate::socks_raw_async_session::{RawUploadReady, VlessRawUploadReady};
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
    VlessRawPhase as Phase, record_protocol_failure,
};

use super::helpers::{
    send_header, vmess_wire_destination, vmess_wire_destination_from_vless, wire_destination,
};
use super::tls_client::enforce_unencrypted_vision_tls13;
use super::types::{RawEndpoint, RawProtocolRuntime};

impl RawEndpoint {
    /// Returns the wire protocol label owned by this endpoint (`"vless"`, `"trojan"`,
    /// `"vmess"`, or `"shadowsocks"`).
    #[must_use]
    pub const fn protocol_label(&self) -> &'static str {
        match &self.protocol {
            RawProtocolRuntime::Vless(_) => "vless",
            RawProtocolRuntime::Trojan(_) => "trojan",
            RawProtocolRuntime::Vmess(_) => "vmess",
            RawProtocolRuntime::Shadowsocks(_) => "shadowsocks",
        }
    }

    /// Opens an outbound TCP stream session using the default resolver scope.
    ///
    /// # Errors
    /// Returns a [`VlessRawFailure`] if dialing, security authentication, or request header submission fails.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn begin(
        &self,
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: Arc<RawSessionFacts>,
    ) -> Result<RawUploadReady, VlessRawFailure> {
        self.begin_scoped(target, deadline, cancel, facts, None)
            .await
    }

    /// Opens an outbound TCP stream session using an optional resolver scope.
    ///
    /// # Errors
    /// Returns a [`VlessRawFailure`] if TCP relay is disabled, dialing fails, security authentication fails, or request header submission fails.
    #[allow(
        clippy::too_many_lines,
        reason = "Three body arms share one establish/supervision discipline"
    )]
    pub async fn begin_scoped(
        &self,
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<RawUploadReady, VlessRawFailure> {
        let protocol = self.protocol_label();
        let err_facts = Arc::clone(&facts);
        let ready = Box::pin(async move {
        if !self.allows_tcp_relay() {
            if self.is_trojan() || self.is_shadowsocks() {
                return Err(facts.fail(VlessRawFailure::new(Phase::Connect, Kind::Internal)));
            }
            return Err(facts.fail(VlessRawFailure::new(
                Phase::RequestHeader,
                Kind::MalformedVmess,
            )));
        }
        if let Some(pool) = &self.mux_pool {
            return Box::pin(pool.open_tcp(target, deadline, cancel, expected_scope)).await;
        }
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
        if let Some(trojan) = self.trojan_native() {
            #[cfg(feature = "transport-ws")]
            let (mut io, admission, maintenance) = self
                .establish_raw_carrier(deadline, cancel, &facts, expected_scope)
                .await?;
            #[cfg(not(feature = "transport-ws"))]
            let (mut io, admission) = self
                .establish_raw_carrier(deadline, cancel, &facts, expected_scope)
                .await?;
            enforce_unencrypted_vision_tls13(self.security, self.body, &facts)?;
            #[cfg(feature = "transport-ws")]
            let establishment_maintenance = maintenance.clone();
            let outer_facts = Arc::clone(&facts);
            let wire_target = crate::trojan_udp::wire_destination(target).map_err(|_| {
                facts.fail(VlessRawFailure::new(
                    Phase::RequestHeader,
                    Kind::MalformedTrojan,
                ))
            })?;
            let auth = crate::trojan_protocol::PasswordHash::from_wire_bytes_ref(
                &trojan.password_sha224_hex,
            )
            .map_err(|_| {
                facts.fail(VlessRawFailure::new(
                    Phase::RequestHeader,
                    Kind::MalformedTrojan,
                ))
            })?;
            let is_vision = trojan.flow == VlessFlow::Vision;
            let header = if is_vision {
                crate::trojan_protocol::FirstWrite::vision_tcp_header_with_hash(&auth, &wire_target)
            } else {
                crate::trojan_protocol::FirstWrite::tcp_header_with_hash(&auth, &wire_target)
            }
            .map_err(|_| {
                facts.fail(VlessRawFailure::new(
                    Phase::RequestHeader,
                    Kind::MalformedTrojan,
                ))
            })?
            .into_bytes();
            let establish = async move {
                let pending = self
                    .prepare_trojan_io_and_header(
                        &mut io,
                        if is_vision {
                            None
                        } else {
                            trojan.shadowsocks.as_ref()
                        },
                        &header,
                        true,
                        &facts,
                        (deadline, cancel),
                    )
                    .await?;
                let (reader, writer) = if is_vision {
                    let (facade_read, facade_write) = if io.has_direct_control() {
                        (BodyFacadeRead::new(), BodyFacadeWrite::new())
                    } else {
                        (BodyFacadeRead::new_no_direct(), BodyFacadeWrite::new_no_direct())
                    };
                    let (read_half, write_half, classification) = vision_client_halves_with_options(
                        facade_read,
                        facade_write,
                        trojan.vision_sync_marker,
                        trojan.vision_padding,
                        true,
                    );
                    #[cfg(feature = "experimental-vision-observation")]
                    let read_half = read_half.with_observation(facts.vision_observation.clone());
                    vless_raw_io::split_trojan_vision(
                        io,
                        pending,
                        read_half,
                        write_half,
                        classification,
                        facts,
                        Arc::clone(&self.counters),
                        self.security,
                    )
                } else {
                    vless_raw_io::split_trojan(io, pending, facts, Arc::clone(&self.counters))
                };
                Ok(RawUploadReady::Vless(VlessRawUploadReady {
                    reader,
                    writer,
                    #[cfg(feature = "transport-ws")]
                    maintenance,
                }))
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
            return Ok(ready);
        }
        if let Some(ss) = self.shadowsocks_native() {
            #[cfg(feature = "transport-ws")]
            let (mut io, admission, maintenance) = self
                .establish_raw_carrier(deadline, cancel, &facts, expected_scope)
                .await?;
            #[cfg(all(not(feature = "transport-ws"), feature = "transport-httpupgrade"))]
            let (mut io, admission) = self
                .establish_raw_carrier(deadline, cancel, &facts, expected_scope)
                .await?;
            #[cfg(all(not(feature = "transport-ws"), not(feature = "transport-httpupgrade")))]
            let (io, admission) = self
                .establish_raw_carrier(deadline, cancel, &facts, expected_scope)
                .await?;
            #[cfg(feature = "transport-ws")]
            let establishment_maintenance = maintenance.clone();
            let establish = async move {
                #[cfg(feature = "transport-httpupgrade")]
                if self.http_upgrade.is_some() {
                    let upgrade = self.upgrade_http(&mut io, &[], &facts);
                    tokio::select! {
                        biased;
                        () = cancel.cancelled() => {
                            return Err(facts.fail(VlessRawFailure::new(Phase::RequestHeader, Kind::Cancelled)));
                        }
                        () = tokio::time::sleep_until(deadline.into()) => {
                            return Err(facts.fail(VlessRawFailure::new(Phase::RequestHeader, Kind::Deadline)));
                        }
                        result = upgrade => {
                            result.map_err(|e| facts.fail(e))?;
                        }
                    }
                }
                Ok(RawUploadReady::Shadowsocks(
                    crate::shadowsocks_outbound::ShadowsocksUploadReady::new(
                        io,
                        admission,
                        &ss.plan,
                        target.clone(),
                        Arc::clone(&ss.response_bloom),
                        self.ntp_clock.clone(),
                        #[cfg(feature = "transport-ws")]
                        maintenance,
                    ),
                ))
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
            return Ok(ready);
        }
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
        let serialize_io = serialize_io && self.xhttp_h2_upload.is_none()
            && self.xhttp_h1_packet.is_none()
            && self.xhttp_download.as_ref().is_none_or(|download| download.managed.is_none());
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
            let wire = wire_destination(target);
            match self.body {
                RawBodyKind::Plain => match &self.protocol {
                    RawProtocolRuntime::Vless(vless) => {
                        let (header, response) =
                            vless_raw_codec::request(vless, wire).map_err(|_| {
                                facts.fail(VlessRawFailure::new(
                                    Phase::RequestHeader,
                                    Kind::MalformedVless,
                                ))
                            })?;
                        self.transmit_plain_header(&mut io, header, deadline, cancel, &facts)
                            .await?;
                        let (reader, writer) = vless_raw_io::split(
                            io,
                            response,
                            facts,
                            Arc::clone(&self.counters),
                            self.security,
                        );
                        Ok(RawUploadReady::Vless(VlessRawUploadReady {
                            reader,
                            writer,
                            #[cfg(feature = "transport-ws")]
                            maintenance,
                        }))
                    }
                    RawProtocolRuntime::Vmess(carrier) => {
                        let vmess_dest = vmess_wire_destination(target);
                        let session = carrier
                            .session(
                                weneed_vmess_wire::Command::Tcp,
                                Some(&vmess_dest),
                                self.now_unix_secs(),
                            )
                            .map_err(|_| {
                                facts.fail(VlessRawFailure::new(
                                    Phase::RequestHeader,
                                    Kind::MalformedVmess,
                                ))
                            })?;
                        let (header, upload, response) = session.into_parts();
                        self.transmit_plain_header(&mut io, header, deadline, cancel, &facts)
                            .await?;
                        let (reader, writer) = vless_raw_io::split_vmess_with_security(
                            io,
                            upload,
                            response,
                            facts,
                            Arc::clone(&self.counters),
                            self.security,
                        );
                        Ok(RawUploadReady::Vless(VlessRawUploadReady {
                            reader,
                            writer,
                            #[cfg(feature = "transport-ws")]
                            maintenance,
                        }))
                    }
                    RawProtocolRuntime::Trojan(_) | RawProtocolRuntime::Shadowsocks(_) => {
                        Err(facts.fail(VlessRawFailure::new(
                            Phase::RequestHeader,
                            Kind::Internal,
                        )))
                    }
                },
                RawBodyKind::Vision => {
                    // Plaintext request header with the vision flow addon on the
                    // socket; Vision framing starts only after response validation.
                    let vless = self.vless_runtime(&facts)?;
                    let user_id = match vless.raw_body_mode() {
                        VlessBodyMode::Vision { user_id } => user_id,
                        VlessBodyMode::Plain => {
                            return Err(facts
                                .fail(VlessRawFailure::new(Phase::RequestHeader, Kind::Internal)));
                        }
                    };
                    let (header, response) = vless_raw_codec::request_prepared(vless, wire)
                        .map_err(|_| {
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
                    let (facade_read, facade_write) = if io.has_direct_control() {
                        (BodyFacadeRead::new(), BodyFacadeWrite::new())
                    } else {
                        (BodyFacadeRead::new_no_direct(), BodyFacadeWrite::new_no_direct())
                    };
                    let (read_half, write_half, classification) = vision_client_halves_with_options(
                        facade_read,
                        facade_write,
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
                    Ok(RawUploadReady::Vless(VlessRawUploadReady {
                        reader,
                        writer,
                        #[cfg(feature = "transport-ws")]
                        maintenance,
                    }))
                }
                RawBodyKind::Encrypted | RawBodyKind::VisionEncrypted => {
                    // VLESS Encryption retires its own inner AEAD layer while keeping
                    // outer TLS/REALITY active; never retain an outer direct handle.
                    io.clear_direct_control();
                    // Resumable encryption handshake on the connected transport,
                    // then the request header inside encrypted records.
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
                    let (header, response) = vless_raw_codec::request_prepared(vless, wire)
                        .map_err(|_| {
                        facts.fail(VlessRawFailure::new(
                            Phase::RequestHeader,
                            Kind::MalformedVless,
                        ))
                    })?;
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
                    Ok(RawUploadReady::Vless(VlessRawUploadReady {
                        reader,
                        writer,
                        #[cfg(feature = "transport-ws")]
                        maintenance,
                    }))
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
        })
        .await
        .map_err(|failure| record_protocol_failure(&err_facts, failure, protocol))?;
        #[cfg(feature = "transport-xhttp")]
        let ready = self.bind_xhttp_response_deadline(ready, deadline);
        Ok(ready)
    }

    #[cfg(feature = "transport-xhttp")]
    #[must_use]
    pub fn uses_xhttp(&self) -> bool {
        #[cfg(feature = "transport-xhttp-h3")]
        if self.xhttp_h3.is_some() {
            return true;
        }
        self.xhttp_h1.is_some() || self.xhttp_h1_packet.is_some() || self.xhttp_h2_upload.is_some()
    }

    #[cfg(feature = "transport-xhttp")]
    fn bind_xhttp_response_deadline(&self, mut session: RawUploadReady, deadline: Instant) -> RawUploadReady {
        if self.uses_xhttp() && let RawUploadReady::Vless(ready) = &mut session {
            ready.reader.set_response_deadline(deadline);
        }
        session
    }

    /// Opens a pooled carrier stream for outbound `sing-mux` or `Mux.Cool` multiplexing.
    ///
    /// # Errors
    /// Returns a [`VlessRawFailure`] if establishing the carrier, negotiating encryption, or sending the mux header fails.
    #[allow(
        clippy::too_many_lines,
        reason = "Opens a physical/transport VLESS carrier stream for outbound sing-mux or Mux.Cool pooling"
    )]
    pub async fn open_mux_carrier(
        &self,
        mux_tcp_dest: Option<weneed_vless_wire::Destination>,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<(VlessRawUploadReady, Option<crate::sing_mux::BrutalTcpHandle>), VlessRawFailure> {
        let protocol = self.protocol_label();
        let err_facts = Arc::clone(&facts);
        Box::pin(async move {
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
        if let Some(trojan) = self.trojan_native() {
            #[cfg(feature = "transport-ws")]
            let (mut io, admission, maintenance) = self
                .establish_mux_raw_carrier(deadline, cancel, &facts, expected_scope)
                .await?;
            #[cfg(not(feature = "transport-ws"))]
            let (mut io, admission) = self
                .establish_mux_raw_carrier(deadline, cancel, &facts, expected_scope)
                .await?;
            enforce_unencrypted_vision_tls13(self.security, self.body, &facts)?;
            #[cfg(feature = "transport-ws")]
            let establishment_maintenance = maintenance.clone();
            let outer_facts = Arc::clone(&facts);
            let is_vision = trojan.flow == VlessFlow::Vision;
            if is_vision && mux_tcp_dest.is_some() {
                return Err(outer_facts.fail(VlessRawFailure::new(
                    Phase::RequestHeader,
                    Kind::Internal,
                )));
            }
            let auth = crate::trojan_protocol::PasswordHash::from_wire_bytes_ref(
                &trojan.password_sha224_hex,
            )
            .map_err(|_| {
                outer_facts.fail(VlessRawFailure::new(
                    Phase::RequestHeader,
                    Kind::MalformedTrojan,
                ))
            })?;
            let header = if is_vision {
                crate::trojan_protocol::FirstWrite::vision_xudp_header_with_hash(&auth)
                    .map_err(|_| {
                        outer_facts.fail(VlessRawFailure::new(
                            Phase::RequestHeader,
                            Kind::MalformedTrojan,
                        ))
                    })?
                    .into_bytes()
            } else {
                let vless_dest = mux_tcp_dest.unwrap_or_else(|| WireDestination {
                    address: Address::Domain("v1.mux.cool".to_owned()),
                    port: 9527,
                });
                let wire_target = crate::trojan_protocol::Destination {
                    address: match vless_dest.address {
                        Address::Ipv4(ip) => crate::trojan_protocol::Address::Ipv4(ip),
                        Address::Ipv6(ip) => crate::trojan_protocol::Address::Ipv6(ip),
                        Address::Domain(domain) => {
                            crate::trojan_protocol::Address::Domain(domain.into_bytes().into())
                        }
                    },
                    port: vless_dest.port,
                };
                crate::trojan_protocol::FirstWrite::tcp_header_with_hash(&auth, &wire_target)
                    .map_err(|_| {
                        outer_facts.fail(VlessRawFailure::new(
                            Phase::RequestHeader,
                            Kind::MalformedTrojan,
                        ))
                    })?
                    .into_bytes()
            };
            let establish = async move {
                let brutal_tcp = io.take_brutal_tcp();
                let pending = self
                    .prepare_trojan_io_and_header(
                        &mut io,
                        if is_vision {
                            None
                        } else {
                            trojan.shadowsocks.as_ref()
                        },
                        &header,
                        is_vision,
                        &facts,
                        (deadline, cancel),
                    )
                    .await?;
                let (reader, writer) = if is_vision {
                    io.clear_direct_control();
                    let (read_half, write_half, classification) = vision_client_halves_with_options(
                        BodyFacadeRead::new_no_direct(),
                        BodyFacadeWrite::new_no_direct(),
                        trojan.vision_sync_marker,
                        trojan.vision_padding,
                        true,
                    );
                    #[cfg(feature = "experimental-vision-observation")]
                    let read_half = read_half.with_observation(facts.vision_observation.clone());
                    vless_raw_io::split_trojan_vision(
                        io,
                        pending,
                        read_half,
                        write_half,
                        classification,
                        facts,
                        Arc::clone(&self.counters),
                        self.security,
                    )
                } else {
                    vless_raw_io::split_trojan(io, pending, facts, Arc::clone(&self.counters))
                };
                Ok((
                    VlessRawUploadReady {
                        reader,
                        writer,
                        #[cfg(feature = "transport-ws")]
                        maintenance,
                    },
                    brutal_tcp,
                ))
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
            return Ok(ready);
        }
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
        let brutal_tcp = io.brutal_tcp_handle();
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
                RawBodyKind::Plain => match &self.protocol {
                    RawProtocolRuntime::Vless(vless) => {
                        let (header, response) = if let Some(dest) = mux_tcp_dest {
                            vless_raw_codec::request(vless, dest)
                        } else {
                            vless_raw_codec::request_mux(vless)
                        }
                        .map_err(|_| {
                            facts.fail(VlessRawFailure::new(
                                Phase::RequestHeader,
                                Kind::MalformedVless,
                            ))
                        })?;
                        self.transmit_plain_header(&mut io, header, deadline, cancel, &facts)
                            .await?;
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
                    RawProtocolRuntime::Vmess(carrier) => {
                        let (command, vmess_dest) = match mux_tcp_dest {
                            Some(dest) => (
                                weneed_vmess_wire::Command::Tcp,
                                Some(vmess_wire_destination_from_vless(&dest)),
                            ),
                            None => (weneed_vmess_wire::Command::Mux, None),
                        };
                        let session = carrier
                            .session(command, vmess_dest.as_ref(), self.now_unix_secs())
                            .map_err(|_| {
                                facts.fail(VlessRawFailure::new(
                                    Phase::RequestHeader,
                                    Kind::MalformedVmess,
                                ))
                            })?;
                        let (header, upload, response) = session.into_parts();
                        self.transmit_plain_header(&mut io, header, deadline, cancel, &facts)
                            .await?;
                        let (reader, writer) = vless_raw_io::split_vmess_with_security(
                            io,
                            upload,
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
                    RawProtocolRuntime::Trojan(_) | RawProtocolRuntime::Shadowsocks(_) => {
                        Err(facts.fail(VlessRawFailure::new(
                            Phase::RequestHeader,
                            Kind::Internal,
                        )))
                    }
                },
                RawBodyKind::Vision => {
                    if mux_tcp_dest.is_some() {
                        return Err(facts.fail(VlessRawFailure::new(
                            Phase::RequestHeader,
                            Kind::Internal,
                        )));
                    }
                    let vless = self.vless_runtime(&facts)?;
                    let user_id = match vless.raw_body_mode() {
                        VlessBodyMode::Vision { user_id } => user_id,
                        VlessBodyMode::Plain => {
                            return Err(facts.fail(VlessRawFailure::new(
                                Phase::RequestHeader,
                                Kind::Internal,
                            )));
                        }
                    };
                    let (header, response) =
                        vless_raw_codec::request_mux_prepared(vless).map_err(|_| {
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
                    let is_vision = matches!(self.body, RawBodyKind::VisionEncrypted);
                    if is_vision && mux_tcp_dest.is_some() {
                        return Err(facts.fail(VlessRawFailure::new(
                            Phase::RequestHeader,
                            Kind::Internal,
                        )));
                    }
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
                    let (header, response) = if let Some(dest) = mux_tcp_dest {
                        vless_raw_codec::request_prepared(vless, dest)
                    } else {
                        vless_raw_codec::request_mux_prepared(vless)
                    }
                    .map_err(|_| {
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
                    let (body_read, body_write, classification) = if is_vision {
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
                    } else {
                        (
                            RawBodyReader::Encrypted(Box::new(enc_read)),
                            RawBodyWriter::Encrypted(Box::new(enc_write)),
                            None,
                        )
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
        Ok((ready, brutal_tcp))
        })
        .await
        .map_err(|failure| record_protocol_failure(&err_facts, failure, protocol))
    }

}
