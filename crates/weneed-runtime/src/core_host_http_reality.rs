// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Shared startup transaction for HTTP/2 listeners using REALITY security.

use std::net::{IpAddr, SocketAddr, TcpListener};
use std::sync::Arc;

use weneed_config_adapter::{RealityServerPlan, RealityTargetPlan};
use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server_runtime::{RealityServerAlpnProfile, RealityServerRuntime};
use weneed_routing_core::{DomainName, ResolveError, ResolveQuery, Resolver};

use super::{CoreVlessServerPrepareError, CoreVlessServerStartError};
use crate::reality_server::PreparedRealityServerInputs;
use crate::reality_server_async_handshake::RealityAsyncTargetEndpoint;
use crate::server_network::{ServerNetwork, ServerOperationContext};
use crate::{RealityServer, RealityServerBuildError, RealityVlessServerBuildError};

pub(super) struct PreparedHttpReality {
    inputs: PreparedRealityServerInputs,
    target: Target,
    target_endpoint: RealityAsyncTargetEndpoint,
}

enum Target {
    Literal(SocketAddr),
    Domain { name: DomainName, port: u16 },
    Placeholder,
}

impl PreparedHttpReality {
    pub(super) fn new(
        plan: &RealityServerPlan,
        network: &Arc<ServerNetwork>,
    ) -> Result<Self, CoreVlessServerPrepareError> {
        Self::new_with_alpn(plan, network, RealityServerAlpnProfile::None)
    }

    pub(super) fn new_with_alpn(
        plan: &RealityServerPlan,
        network: &Arc<ServerNetwork>,
        alpn: RealityServerAlpnProfile,
    ) -> Result<Self, CoreVlessServerPrepareError> {
        let target = match plan.target() {
            RealityTargetPlan::Unix { .. } => {
                #[cfg(not(unix))]
                {
                    return Err(CoreVlessServerPrepareError::Reality(
                        "Unix REALITY target is unsupported on this platform",
                    ));
                }
                #[cfg(unix)]
                {
                    Target::Placeholder
                }
            }
            RealityTargetPlan::Tcp { .. }
                if plan.detour_index().is_some() || plan.domain_resolver().is_some() =>
            {
                Target::Placeholder
            }
            RealityTargetPlan::Tcp { host, port } => {
                if let Ok(ip) = host.parse::<IpAddr>() {
                    Target::Literal(SocketAddr::new(ip, *port))
                } else {
                    let name = DomainName::new(host).map_err(|_| {
                        CoreVlessServerPrepareError::Reality(
                            "REALITY fallback target domain is invalid",
                        )
                    })?;
                    Target::Domain { name, port: *port }
                }
            }
        };
        let target_endpoint = RealityAsyncTargetEndpoint::from_plan(plan).unwrap_or_default();
        let inputs = RealityServer::prepare_inputs(plan, alpn)
            .map_err(|_| CoreVlessServerPrepareError::Reality("REALITY security preparation failed"))?
            .with_target_connector(network.reality_connector());
        Ok(Self {
            inputs,
            target,
            target_endpoint,
        })
    }

    pub(super) fn bind(
        self,
        address: SocketAddr,
        network: &ServerNetwork,
        parent: &CancellationToken,
    ) -> Result<
        (
            TcpListener,
            Arc<RealityServerRuntime>,
            RealityAsyncTargetEndpoint,
        ),
        CoreVlessServerStartError,
    > {
        let context = network.begin(parent).map_err(|error| {
            if error.is_cancelled() {
                CoreVlessServerStartError::Cancelled
            } else {
                CoreVlessServerStartError::RealityTargetResolution(
                    error.to_string().into_boxed_str(),
                )
            }
        })?;
        check_context(&context)?;
        let Self {
            inputs,
            target,
            target_endpoint,
        } = self;
        let target = match target {
            Target::Placeholder => {
                check_context(&context)?;
                let listener = TcpListener::bind(address).map_err(|source| {
                    bind_error(RealityServerBuildError::from(
                        crate::RealityListenerError::Io {
                            operation: "binding async Reality listener",
                            source,
                        },
                    ))
                })?;
                check_context(&context)?;
                let runtime = inputs.into_async_runtime_with_placeholder();
                return Ok((listener, runtime, target_endpoint));
            }
            Target::Literal(address) => address,
            Target::Domain { name, port } => {
                let answers = network
                    .scoped_resolver(&context)
                    .lookup(&name, ResolveQuery::BOTH)
                    .map_err(|error| match error {
                        ResolveError::Cancelled => CoreVlessServerStartError::Cancelled,
                        error => CoreVlessServerStartError::RealityTargetResolution(
                            error.to_string().into_boxed_str(),
                        ),
                    })?;
                let ip = answers.first().ok_or_else(|| {
                    CoreVlessServerStartError::RealityTargetResolution("empty DNS answer".into())
                })?;
                SocketAddr::new(*ip, port)
            }
        };
        check_context(&context)?;
        let prepared = inputs.with_resolved_target(target).map_err(bind_error)?;
        check_context(&context)?;
        let (listener, runtime) = prepared.bind_async(address).map_err(bind_error)?;
        check_context(&context)?;
        Ok((listener, runtime, target_endpoint))
    }
}

fn check_context(context: &ServerOperationContext) -> Result<(), CoreVlessServerStartError> {
    context.check().map_err(|error| {
        if error.is_cancelled() {
            CoreVlessServerStartError::Cancelled
        } else {
            CoreVlessServerStartError::RealityTargetResolution(error.to_string().into_boxed_str())
        }
    })
}

fn bind_error(error: RealityServerBuildError) -> CoreVlessServerStartError {
    CoreVlessServerStartError::RealityBind(RealityVlessServerBuildError::Server(error))
}
