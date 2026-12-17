// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! mKCP candidate ordering, transport preparation and driver publication.
//! An unverified driver belongs only to its attempt. Only the accepted
//! stream publishes that driver to the owning generation.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;
use weneed_reality_server_flight::CancellationToken;
#[cfg(feature = "udp-relay")]
use weneed_routing_core::{Destination, Host, Network};

use super::tls_client::{PreparedTlsClient, TlsHandshakeContext};
#[cfg(feature = "udp-relay")]
use crate::dial_detour_hooks::{DetourDialer, PlatformNetworkDetourExt as _};
use crate::mkcp::client::ClientDriverHandle;
use crate::server_resolution::ResolvedServerTarget;
use crate::vless_raw_io::RawIo;
use crate::vless_raw_state::{
    VlessRawFailure, VlessRawFailureKind as Kind, VlessRawPhase as Phase,
};
use crate::{PlatformNetwork, PlatformNetworkError, PlatformNetworkPurpose};

#[derive(Clone, Copy, Debug, Default)]
pub struct MkcpDialSources {
    pub legacy: Option<IpAddr>,
    pub native: weneed_config_adapter::DirectDialSources,
}

impl MkcpDialSources {
    #[must_use]
    pub const fn new(
        legacy: Option<IpAddr>,
        native: weneed_config_adapter::DirectDialSources,
    ) -> Self {
        Self { legacy, native }
    }

    #[must_use]
    pub const fn from_single(source: Option<IpAddr>) -> Self {
        Self {
            legacy: source,
            native: weneed_config_adapter::DirectDialSources {
                ipv4: None,
                ipv6: None,
            },
        }
    }

    #[must_use]
    pub fn for_addr(self, server: SocketAddr) -> Option<IpAddr> {
        self.legacy.or_else(|| self.native.for_address(server.ip()))
    }
}

#[derive(Clone, Copy)]
struct MkcpDialParams<'a> {
    platform: &'a PlatformNetwork,
    options: &'a crate::mkcp::Options,
    deadline: Instant,
    cancel: &'a CancellationToken,
}

type PreparedMkcpAttempt = (
    crate::mkcp::Stream,
    crate::mkcp::BoxedDriver,
    crate::PathLease,
);

enum Candidate {
    Direct(SocketAddr),
    #[cfg(feature = "udp-relay")]
    Detour(DetourDialer, Destination),
}

fn candidates(
    platform: &PlatformNetwork,
    target: &ResolvedServerTarget,
    #[cfg(feature = "udp-relay")] detour: Option<&DetourDialer>,
) -> Result<Vec<Candidate>, VlessRawFailure> {
    let servers = match target {
        ResolvedServerTarget::Socket { candidates, .. } => candidates,
        #[cfg(feature = "udp-relay")]
        ResolvedServerTarget::DetourDomain { domain, port, .. } => {
            let route =
                detour.ok_or_else(|| VlessRawFailure::new(Phase::Connect, Kind::Internal))?;
            let destination = Destination::new(Network::Udp, Host::Domain(domain.clone()), *port);
            return Ok(vec![Candidate::Detour(route.clone(), destination)]);
        }
        #[cfg(not(feature = "udp-relay"))]
        ResolvedServerTarget::DetourDomain { .. } => {
            return Err(VlessRawFailure::new(Phase::Connect, Kind::Internal));
        }
    };
    let strategy = platform.outbound_dial().and_then(|dial| dial.ip_strategy);
    let selected =
        crate::dial_failover::select_failover_socket_addrs_with_strategy(servers, strategy);
    Ok(selected
        .into_iter()
        .map(|server| {
            #[cfg(feature = "udp-relay")]
            if let Some(route) = detour {
                let destination = Destination::new(
                    Network::Udp,
                    Host::Ip(server.ip().to_canonical()),
                    server.port(),
                );
                return Candidate::Detour(route.clone(), destination);
            }
            Candidate::Direct(server)
        })
        .collect())
}

#[cfg(feature = "udp-relay")]
async fn prepare_detour(
    params: &MkcpDialParams<'_>,
    detour: &crate::dial_detour_hooks::DetourDialer,
    dest: Destination,
    scope: Option<crate::ResolverScope>,
) -> Result<PreparedMkcpAttempt, VlessRawFailure> {
    if params.cancel.is_cancelled() {
        return Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled));
    }
    if Instant::now() >= params.deadline {
        return Err(VlessRawFailure::new(Phase::Connect, Kind::Deadline));
    }
    let authority = params.platform.network_authority();
    let candidate = authority.begin_candidate_scoped(scope).map_err(|error| {
        VlessRawFailure::new(
            Phase::Connect,
            Kind::Platform(PlatformNetworkError::NetworkAdmission(error)),
        )
    })?;
    let lease = authority.commit_candidate(candidate).map_err(|error| {
        VlessRawFailure::new(
            Phase::Connect,
            Kind::Platform(PlatformNetworkError::NetworkAdmission(error)),
        )
    })?;
    let open = detour
        .open_udp(dest, params.deadline, params.cancel.clone())
        .await
        .map_err(|error| VlessRawFailure::new(Phase::Connect, Kind::Platform(error)))?;
    let Some(conn) = open.connection else {
        return Err(VlessRawFailure::io(
            Phase::Connect,
            &io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "detour outbound blackholed mKCP UDP",
            ),
        ));
    };
    authority.publish_candidate(&lease).map_err(|error| {
        VlessRawFailure::new(
            Phase::Connect,
            Kind::Platform(PlatformNetworkError::NetworkAdmission(error)),
        )
    })?;
    let (reader, writer) = conn.split();
    let (io, driver) = crate::mkcp::prepare_dial_detour(
        reader,
        writer,
        authority.clone(),
        lease.clone(),
        open.stream,
        params.options.clone(),
        params.cancel.clone(),
    )
    .map_err(|error| VlessRawFailure::io(Phase::Connect, &error))?;
    Ok((io, driver, lease))
}

fn prepare_direct(
    params: &MkcpDialParams<'_>,
    server: SocketAddr,
    source: Option<IpAddr>,
    scope: Option<crate::ResolverScope>,
) -> Result<PreparedMkcpAttempt, VlessRawFailure> {
    if params.cancel.is_cancelled() {
        return Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled));
    }
    if Instant::now() >= params.deadline {
        return Err(VlessRawFailure::new(Phase::Connect, Kind::Deadline));
    }
    let (socket, lease, udp_noise, peer_ip) = params
        .platform
        .connect_udp_with_lease(
            PlatformNetworkPurpose::VlessMkcpUdp,
            server,
            source,
            params.deadline,
            params.cancel,
            scope,
        )
        .map_err(|error| VlessRawFailure::new(Phase::Connect, Kind::Platform(error)))?
        .into_parts_with_udp_noise();
    params.options.apply_udp_socket_buffers(&*socket);
    let udp = crate::mkcp::LeasedUdp {
        socket,
        authority: params.platform.network_authority().clone(),
        lease: lease.clone(),
        udp_noise,
        peer_ip,
    };
    let (io, driver) =
        crate::mkcp::prepare_dial(udp, params.options.clone(), params.cancel.clone())
            .map_err(|error| VlessRawFailure::io(Phase::Connect, &error))?;
    Ok((io, driver, lease))
}

#[derive(Clone, Copy)]
pub(super) struct MkcpPath<'a> {
    pub(super) platform: &'a PlatformNetwork,
    pub(super) options: &'a crate::mkcp::Options,
    pub(super) owner: &'a ClientDriverHandle,
    pub(super) sources: MkcpDialSources,
}

#[derive(Clone, Copy)]
struct TlsAttempt<'a> {
    client: &'a PreparedTlsClient,
    config: &'a Arc<rustls::ClientConfig>,
    ctx: TlsHandshakeContext<'a>,
}

impl MkcpPath<'_> {
    pub(super) async fn plain(
        &self,
        target: &ResolvedServerTarget,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<RawIo, VlessRawFailure> {
        self.connect(target, deadline, cancel, None).await
    }

    pub(super) async fn tls(
        &self,
        target: &ResolvedServerTarget,
        client: &PreparedTlsClient,
        config: &Arc<rustls::ClientConfig>,
        ctx: TlsHandshakeContext<'_>,
    ) -> Result<RawIo, VlessRawFailure> {
        self.connect(
            target,
            ctx.deadline,
            ctx.cancel,
            Some(TlsAttempt {
                client,
                config,
                ctx,
            }),
        )
        .await
    }

    async fn connect(
        &self,
        target: &ResolvedServerTarget,
        deadline: Instant,
        cancel: &CancellationToken,
        tls: Option<TlsAttempt<'_>>,
    ) -> Result<RawIo, VlessRawFailure> {
        let owner_stop = self
            .owner
            .check_admissible()
            .map_err(|error| VlessRawFailure::io(Phase::Connect, &error))?;
        #[cfg(feature = "udp-relay")]
        let detour = self.platform.detour_dialer();
        let choices = candidates(
            self.platform,
            target,
            #[cfg(feature = "udp-relay")]
            detour.as_ref(),
        )?;
        let count = choices.len();
        let mut previous = None;
        for (index, candidate) in choices.into_iter().enumerate() {
            if cancel.is_cancelled() || owner_stop.is_cancelled() {
                return Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled));
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(previous
                    .unwrap_or_else(|| VlessRawFailure::new(Phase::Connect, Kind::Deadline)));
            }
            let limit = if let Some(handshake) = tls {
                if index > 0 {
                    handshake
                        .ctx
                        .facts
                        .update(|s| s.transport_dropped_at = None);
                }
                slice_mkcp_attempt_deadline(now, deadline, count - index)
            } else {
                deadline
            };
            let params = MkcpDialParams {
                platform: self.platform,
                options: self.options,
                deadline: limit,
                cancel,
            };
            let prepared = match candidate {
                Candidate::Direct(server) => prepare_direct(
                    &params,
                    server,
                    self.sources.for_addr(server),
                    target.scope(),
                ),
                #[cfg(feature = "udp-relay")]
                Candidate::Detour(route, dest) => tokio::select! {
                    biased;
                    ()=owner_stop.cancelled()=>return Err(VlessRawFailure::new(Phase::Connect,Kind::Cancelled)),
                    ()=cancel.cancelled()=>return Err(VlessRawFailure::new(Phase::Connect,Kind::Cancelled)),
                    result=prepare_detour(&params,&route,dest,target.scope())=>result,
                },
            };
            let error = match (prepared, tls) {
                (Ok((io, driver, lease)), None) => {
                    self.owner
                        .spawn(driver)
                        .map_err(|error| VlessRawFailure::io(Phase::Connect, &error))?;
                    return Ok(RawIo::with_network_lease(RawIo::Mkcp(io), lease));
                }
                (Ok(ready), Some(handshake)) => {
                    let handshake_deadline = mkcp_tls_handshake_deadline(self.platform, now, limit);
                    match handshake
                        .finish(ready, self.owner, &owner_stop, handshake_deadline)
                        .await
                    {
                        Ok(io) => return Ok(io),
                        Err(error) => error,
                    }
                }
                (Err(error), _) => error,
            };
            let retry = if tls.is_some() {
                !is_terminal_mkcp_tls_failure(&error)
            } else {
                crate::dial_failover::is_local_unreachable_vless_failure(&error)
            };
            if !retry {
                return Err(error);
            }
            previous = Some(error);
        }
        Err(previous.unwrap_or_else(|| {
            VlessRawFailure::new(Phase::Connect, Kind::Io(io::ErrorKind::HostUnreachable))
        }))
    }
}

impl TlsAttempt<'_> {
    async fn finish(
        self,
        prepared: PreparedMkcpAttempt,
        owner: &ClientDriverHandle,
        owner_stop: &CancellationToken,
        deadline: Instant,
    ) -> Result<RawIo, VlessRawFailure> {
        let hs_ctx = TlsHandshakeContext {
            deadline,
            ..self.ctx
        };
        let (io, mut driver, lease) = prepared;
        let peer_close = io.peer_close();
        let mut driver_done = false;
        let hs_result = {
            let handshake = self
                .client
                .handshake_tls_io(self.config, io, hs_ctx, Some(&lease));
            tokio::pin!(handshake);
            loop {
                tokio::select! {
                    biased;
                    () = owner_stop.cancelled() => {
                        break Err(VlessRawFailure::new(Phase::Authentication, Kind::Cancelled));
                    }
                    res = &mut handshake => break res,
                    _end = &mut driver, if !driver_done => {
                        driver_done = true;
                    }
                }
            }
        };
        let stream = hs_result?;
        if !driver_done {
            owner
                .spawn(driver)
                .map_err(|error| VlessRawFailure::io(Phase::Authentication, &error))?;
        }
        Ok(RawIo::with_network_lease(
            RawIo::MkcpTls {
                stream: Box::new(stream),
                peer_close,
            },
            lease,
        ))
    }
}

fn slice_mkcp_attempt_deadline(
    now: Instant,
    overall_deadline: Instant,
    remaining_attempts: usize,
) -> Instant {
    if remaining_attempts <= 1 {
        return overall_deadline;
    }
    let rem = overall_deadline.saturating_duration_since(now);
    let divisor = u32::try_from(remaining_attempts).unwrap_or(u32::MAX).max(1);
    let slice = (rem / divisor).max(std::time::Duration::from_millis(1));
    now.checked_add(slice)
        .map_or(overall_deadline, |t| t.min(overall_deadline))
}

fn mkcp_tls_handshake_deadline(
    platform: &PlatformNetwork,
    now: Instant,
    attempt_deadline: Instant,
) -> Instant {
    platform
        .handshake_timeout()
        .and_then(|t| now.checked_add(t))
        .map_or(attempt_deadline, |capped| attempt_deadline.min(capped))
}

const fn is_terminal_mkcp_tls_failure(err: &VlessRawFailure) -> bool {
    use crate::PlatformPolicyError;
    matches!(
        err.kind,
        Kind::Cancelled
            | Kind::Platform(
                PlatformNetworkError::Cancelled
                    | PlatformNetworkError::NetworkAdmission(_)
                    | PlatformNetworkError::OutboundSocketLimit
                    | PlatformNetworkError::UnsupportedPurpose { .. }
                    | PlatformNetworkError::PurposeKindMismatch
                    | PlatformNetworkError::PolicyPanicked
                    | PlatformNetworkError::PolicyDenied {
                        reason: PlatformPolicyError::Denied
                            | PlatformPolicyError::Unavailable
                            | PlatformPolicyError::InterfaceUnavailable,
                    }
            )
    )
}
