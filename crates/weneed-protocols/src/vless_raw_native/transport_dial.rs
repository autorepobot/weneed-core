// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Establish exactly one prepared transport and preserve protocol attribution.

#[cfg(feature = "transport-legacy-http")]
use std::io;
use std::sync::Arc;
use std::time::Instant;

use weneed_reality_server_flight::CancellationToken;

#[cfg(feature = "transport-httpupgrade")]
use super::helpers::request_io_failure;
use super::helpers::send_header_from;
#[cfg(feature = "transport-mkcp")]
use super::mkcp_path::{MkcpDialSources, MkcpPath};
use super::transport::Transport;
use super::types::RawEndpoint;
use crate::vless_raw_io::{OwnedRawIo, RawIo};
use crate::vless_raw_state::{
    RawSessionFacts, VlessRawFailure, VlessRawFailureKind as Kind, VlessRawPhase as Phase,
    VlessRawSecurity,
};

// Erase the alternative pools at the existing heap boundary. This keeps
// forwarding futures independent of recursive QUIC/detour type expansion.
#[cfg(feature = "transport-xhttp")]
type XhttpConnect<'a> = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<RawIo, VlessRawFailure>> + Send + 'a>,
>;

impl RawEndpoint {
    /// Connects the configured transport layer (XHTTP, TCP/TLS/REALITY, QUIC, mKCP, legacy HTTP).
    ///
    /// # Errors
    /// Returns a [`VlessRawFailure`] if resolution, dialing, security authentication, or transport framing setup fails.
    pub async fn connect_transport(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<RawIo, VlessRawFailure> {
        let io = self
            .connect(deadline, cancel, facts, expected_scope)
            .await?;
        Box::pin(self.frame_transport(io, deadline, cancel))
            .await
            .map_err(|failure| self.record_failure(facts, failure))
    }

    async fn frame_transport(
        &self,
        mut io: RawIo,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<RawIo, VlessRawFailure> {
        if let Transport::Tcp(Some(plan)) = &self.transport {
            let fut = weneed_stream_transport::tcp_http_header::client_exchange(&mut io, plan);
            let prefix = tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    return Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled));
                }
                () = tokio::time::sleep_until(deadline.into()) => {
                    return Err(VlessRawFailure::new(Phase::Connect, Kind::Deadline));
                }
                result = fut => result.map_err(|error| VlessRawFailure::io(Phase::Connect, &error))?,
            };
            io = RawIo::Prefixed(Box::new(weneed_platform_net::prefixed_io::PrefixedIo { io, prefix }));
        }
        if matches!(self.dial.security.kind(), VlessRawSecurity::Tls)
            && self.transport.requires_http1()
            && io
                .negotiated_alpn()
                .is_some_and(|alpn| !alpn.is_empty() && alpn != b"http/1.1")
        {
            return Err(VlessRawFailure::new(
                Phase::Authentication,
                Kind::ProtocolVersion,
            ));
        }
        #[cfg(feature = "transport-legacy-http")]
        if let Transport::LegacyHttp(plan) = &self.transport {
            return Box::pin(crate::legacy_http::connect(
                io,
                matches!(self.dial.security.kind(), VlessRawSecurity::Tls),
                !matches!(self.dial.security.kind(), VlessRawSecurity::Plain),
                plan,
                deadline,
                cancel,
            ))
            .await
            .map_err(|error| {
                if crate::raw_server_async_session::is_raw_async_cancellation(&error) {
                    VlessRawFailure::new(Phase::Connect, Kind::Cancelled)
                } else if error.kind() == io::ErrorKind::TimedOut {
                    VlessRawFailure::new(Phase::Connect, Kind::Deadline)
                } else {
                    VlessRawFailure::io(Phase::Connect, &error)
                }
            });
        }
        Ok(io)
    }

    /// Resolves and connects the selected transport before application framing.
    ///
    /// # Errors
    /// Returns a [`VlessRawFailure`] if resolution, dialing, or security authentication fails.
    pub async fn connect(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Result<RawIo, VlessRawFailure> {
        Box::pin(async move {
            #[cfg(feature = "transport-xhttp")]
            if let Transport::Xhttp(plan) = &self.transport {
                let dial = super::xhttp_dial::XhttpDial {
                    dial: &self.dial,
                    plan,
                };
                let work: XhttpConnect<'_> =
                    Box::pin(dial.connect(deadline, cancel, facts, expected_scope));
                return work.await;
            }
            let target = self.dial.resolve(deadline, cancel, expected_scope).await?;
            self.connect_resolved(target, deadline, cancel, facts).await
        })
        .await
        .map_err(|failure| self.record_failure(facts, failure))
    }

    async fn connect_resolved(
        &self,
        target: crate::server_resolution::ResolvedServerTarget,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
    ) -> Result<RawIo, VlessRawFailure> {
        Box::pin(async move {
            #[cfg(feature = "transport-quic")]
            if let Transport::Quic { client, registry } = &self.transport {
                let registry = registry
                    .as_ref()
                    .ok_or_else(|| VlessRawFailure::new(Phase::Connect, Kind::Internal))?;
                let (dial, candidates) = self.dial.quic_attempt(&target, deadline, cancel);
                let established =
                    Box::pin(client.dial_candidates(registry, &dial, &candidates)).await?;
                if let Some(guard) = established.tls_guard {
                    facts.set_tls_session_guard(guard);
                }
                facts.update(|state| {
                    state.authenticated_at = Some(Instant::now());
                    state.tcp_or_tls_ready_at = state.authenticated_at;
                    state.negotiated_alpn_escaped = established.alpn;
                    state.negotiated_tls_version =
                        Some(u16::from(rustls::ProtocolVersion::TLSv1_3));
                });
                return Ok(RawIo::with_network_lease(
                    RawIo::Quic(established.stream),
                    established.lease,
                ));
            }
            #[cfg(feature = "transport-mkcp")]
            if let Transport::Mkcp { options, driver } = &self.transport {
                let sources = MkcpDialSources::new(self.dial.legacy_source, self.dial.sources);
                let owner = driver
                    .as_ref()
                    .ok_or_else(|| VlessRawFailure::new(Phase::Connect, Kind::Internal))?;
                if let Some(tls) = self.dial.security.stream_tls()? {
                    return tls
                        .authenticate_mkcp_with_sources(
                            &self.dial.platform,
                            &target,
                            sources,
                            options,
                            owner,
                            super::tls_client::TlsHandshakeContext {
                                deadline,
                                cancel,
                                facts,
                                counters: &self.dial.counters,
                            },
                        )
                        .await;
                }
                return MkcpPath {
                    platform: &self.dial.platform,
                    options,
                    owner,
                    sources,
                }
                .plain(&target, deadline, cancel)
                .await;
            }
            self.dial
                .connect_resolved(&target, deadline, cancel, facts)
                .await
        })
        .await
    }

    pub(super) async fn send_plain_request(
        &self,
        io: &mut OwnedRawIo,
        header: &[u8],
        facts: &RawSessionFacts,
    ) -> Result<(), VlessRawFailure> {
        #[cfg(feature = "transport-httpupgrade")]
        let offset = self.upgrade_http(io, header, facts).await?;
        #[cfg(not(feature = "transport-httpupgrade"))]
        let offset = 0;
        send_header_from(io, header, offset, facts, &self.dial.counters).await
    }

    #[cfg(feature = "transport-httpupgrade")]
    #[must_use]
    pub fn http_upgrade_client(&self) -> Option<&weneed_stream_transport::http_upgrade::Client> {
        if let Transport::HttpUpgrade(client) = &self.transport {
            Some(client)
        } else {
            None
        }
    }

    /// Executes the `HTTPUpgrade` client exchange if configured on this endpoint.
    ///
    /// # Errors
    /// Returns a [`VlessRawFailure`] if the upgrade handshake IO fails.
    #[cfg(feature = "transport-httpupgrade")]
    pub async fn upgrade_http(
        &self,
        io: &mut OwnedRawIo,
        header: &[u8],
        facts: &RawSessionFacts,
    ) -> Result<usize, VlessRawFailure> {
        let Some(client) = self.http_upgrade_client() else {
            return Ok(0);
        };
        // HTTPUpgrade is not a pure-TCP Vision bypass carrier; revoke any
        // outer TLS/REALITY direct handle extracted before the upgrade.
        io.clear_direct_control();
        if !header.is_empty() && (client.plan.fast_open() || client.plan.early_data().is_some()) {
            facts.update(|s| {
                s.carrier_write_observed = true;
                s.request_header_uncertain_bytes = Some(header.len());
            });
        }
        let (sent, prefix) = client
            .exchange(io, header)
            .await
            .map_err(|error| self.record_failure(facts, request_io_failure(facts, &error)))?;
        io.http_upgrade_prefix = prefix;
        facts.update(|s| {
            s.request_header_accepted_bytes = sent;
            s.request_header_uncertain_bytes = None;
        });
        Ok(sent)
    }
}
