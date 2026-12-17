// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::fmt;
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use weneed_config_adapter::RealityTargetPlan;
use weneed_routing_core::{AddressSelector, Dialer, FirstAddress, Resolver};

use weneed_dns::config_driven_dns::{
    ConfiguredDnsResolver, ConfiguredNetworkOwner, ConfiguredNetworkSpawnError,
    ConfiguredRealityTargetError, ConfiguredTcpDialer, PreparedDnsPlan,
    configured_network_cancellation_bound, spawn_configured_network,
};

use super::finish_configured_owner;

impl ConfigDrivenResolver for ConfiguredDnsResolver {
    fn cancellation_bound(&self) -> Duration {
        configured_network_cancellation_bound()
    }

    fn cancel(&self) {
        self.cancel_owner();
    }
}

impl ConfigDrivenTcpDialer for ConfiguredTcpDialer {
    fn cancellation_bound(&self) -> Duration {
        configured_network_cancellation_bound()
    }

    fn cancel(&self) {
        self.cancel_owner();
    }
}

/// Resolver admitted at the configuration-driven process boundary.
///
/// Every lookup must have a finite deadline, observe cancellation, perform no
/// hidden retry, and return a non-secret diagnostic. `cancel` must be
/// a prompt, non-blocking, concurrent-idempotent sticky signal: it must wake
/// active lookups within the published bound and make every later lookup fail
/// without starting new work.
pub trait ConfigDrivenResolver: Resolver + Send + Sync + 'static {
    /// Maximum elapsed time from [`Self::cancel`] until every in-flight lookup
    /// has returned. This is validated against the owner shutdown budget.
    fn cancellation_bound(&self) -> Duration;

    fn cancel(&self);
}

/// TCP dialer admitted at the configuration-driven process boundary.
///
/// Every dial must be one finite, cancellation-aware attempt. A domain passed
/// under `AsIs` may only be handled by an implementation that owns explicit
/// bounded DNS; calling an unbounded system-name dial is a contract violation.
/// `cancel` has the same prompt, non-blocking, concurrent-idempotent sticky
/// contract and must make every later dial fail without starting new work.
pub trait ConfigDrivenTcpDialer: Dialer<Connection = TcpStream> + Send + Sync + 'static {
    /// Maximum elapsed time from [`Self::cancel`] until every in-flight dial
    /// has returned. Established target sockets are owned by their sessions
    /// and are not closed by dependency cancellation.
    fn cancellation_bound(&self) -> Duration;

    fn cancel(&self);
}

/// Fully constructed network dependencies and the one selected Reality target.
///
/// A factory resolving a domain Reality target must do so with its own finite
/// deadline and rollback partial resources before returning an error.
pub struct ConfigDrivenNetworkDependencies<R, D, S> {
    pub(super) resolved_reality_target: SocketAddr,
    pub(super) resolver: R,
    pub(super) dialer: D,
    pub(super) selector: S,
    pub(super) configured_owner: Option<ConfiguredNetworkOwner>,
}

/// Non-sensitive reason a dependency factory could not construct the REALITY H2
/// network boundary. Implementations must keep target and credential details
/// in their private diagnostics rather than embedding them in this value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfigDrivenNetworkBuildFailure {
    Cancelled,
    DeadlineExceeded,
    ResolverInitialization,
    DialerInitialization,
    UnsupportedRealityTarget,
    ConfiguredDnsUnsupported,
    ConfiguredDnsInitialization,
    ConfiguredDnsTargetResolution {
        primary: ConfigDrivenTargetResolutionFailure,
        network_owner_rollback_failed: bool,
    },
    Unavailable,
}

/// Primary category for built-in configured-DNS Reality-target resolution.
///
/// Owner rollback status is carried separately by
/// [`ConfigDrivenNetworkBuildFailure::ConfiguredDnsTargetResolution`] so a
/// cleanup failure cannot replace this primary cause.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfigDrivenTargetResolutionFailure {
    UnsupportedRealityTarget,
    Cancelled,
    DeadlineExceeded,
    Unavailable,
}

impl fmt::Display for ConfigDrivenTargetResolutionFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::UnsupportedRealityTarget => "the configured Reality target is unsupported",
            Self::Cancelled => "configured Reality target resolution was cancelled",
            Self::DeadlineExceeded => "configured Reality target resolution exceeded its deadline",
            Self::Unavailable => "configured Reality target resolution is unavailable",
        })
    }
}

impl Error for ConfigDrivenTargetResolutionFailure {}

impl ConfigDrivenNetworkBuildFailure {
    #[must_use]
    pub const fn network_owner_rollback_failed(&self) -> bool {
        match self {
            Self::ConfiguredDnsTargetResolution {
                network_owner_rollback_failed,
                ..
            } => *network_owner_rollback_failed,
            _ => false,
        }
    }
}

impl fmt::Display for ConfigDrivenNetworkBuildFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => formatter.write_str("network dependency construction was cancelled"),
            Self::DeadlineExceeded => {
                formatter.write_str("network dependency construction exceeded its deadline")
            }
            Self::ResolverInitialization => formatter.write_str("resolver initialization failed"),
            Self::DialerInitialization => formatter.write_str("TCP dialer initialization failed"),
            Self::UnsupportedRealityTarget => {
                formatter.write_str("the configured Reality target is unsupported")
            }
            Self::ConfiguredDnsUnsupported => {
                formatter.write_str("the selected network factory does not execute configured DNS")
            }
            Self::ConfiguredDnsInitialization => {
                formatter.write_str("the configured network owner could not be initialized")
            }
            Self::ConfiguredDnsTargetResolution { primary, .. } => {
                fmt::Display::fmt(primary, formatter)
            }
            Self::Unavailable => formatter.write_str("network dependencies are unavailable"),
        }
    }
}

impl Error for ConfigDrivenNetworkBuildFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ConfiguredDnsTargetResolution { primary, .. } => Some(primary),
            _ => None,
        }
    }
}

/// Result returned by a fallible REALITY H2 network-dependency factory.
pub type ConfigDrivenNetworkBuildResult<R, D, S> =
    Result<ConfigDrivenNetworkDependencies<R, D, S>, ConfigDrivenNetworkBuildFailure>;

impl<R, D, S> ConfigDrivenNetworkDependencies<R, D, S> {
    #[must_use]
    pub const fn new(
        resolved_reality_target: SocketAddr,
        resolver: R,
        dialer: D,
        selector: S,
    ) -> Self {
        Self {
            resolved_reality_target,
            resolver,
            dialer,
            selector,
            configured_owner: None,
        }
    }

    pub(crate) const fn with_configured_owner(
        resolved_reality_target: SocketAddr,
        resolver: R,
        dialer: D,
        selector: S,
        configured_owner: ConfiguredNetworkOwner,
    ) -> Self {
        Self {
            resolved_reality_target,
            resolver,
            dialer,
            selector,
            configured_owner: Some(configured_owner),
        }
    }
}

/// Exact, already-compiled inputs supplied to a network dependency factory.
///
/// The prepared DNS value is owned by the validated executable plan. A factory
/// therefore cannot accidentally compile a different top-level DNS plan than
/// the one which enabled route-time and Freedom resolution.
#[derive(Clone, Copy)]
pub struct ConfigDrivenNetworkBuildContext<'a> {
    target: &'a RealityTargetPlan,
    prepared_dns: &'a PreparedDnsPlan,
}

impl<'a> ConfigDrivenNetworkBuildContext<'a> {
    pub(super) const fn new(
        target: &'a RealityTargetPlan,
        prepared_dns: &'a PreparedDnsPlan,
    ) -> Self {
        Self {
            target,
            prepared_dns,
        }
    }

    #[must_use]
    pub const fn reality_target(self) -> &'a RealityTargetPlan {
        self.target
    }

    #[must_use]
    pub const fn prepared_dns(self) -> &'a PreparedDnsPlan {
        self.prepared_dns
    }

    #[must_use]
    pub fn has_effective_dns(self) -> bool {
        self.prepared_dns.is_effective()
    }
}

impl fmt::Debug for ConfigDrivenNetworkBuildContext<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ConfigDrivenNetworkBuildContext")
            .field("reality_target", &"[configured]")
            .field("prepared_dns", &"[prepared]")
            .field("effective_dns", &self.prepared_dns.is_effective())
            .finish()
    }
}

/// Fallible constructor for process-owned resolver and dialer dependencies.
pub trait ConfigDrivenNetworkFactory: Sized {
    type Resolver: ConfigDrivenResolver;
    type Dialer: ConfigDrivenTcpDialer;
    type Selector: AddressSelector + Send + Sync + 'static;

    /// Constructs all dependencies before any endpoint thread or listener bind.
    ///
    /// # Errors
    ///
    /// Returns a non-sensitive typed category after the factory has
    /// synchronously rolled back every partially constructed resource.
    fn build(
        self,
        target: &RealityTargetPlan,
    ) -> ConfigDrivenNetworkBuildResult<Self::Resolver, Self::Dialer, Self::Selector>;

    /// Constructs dependencies from the exact DNS plan compiled by preflight.
    ///
    /// Existing REALITY H2 factories remain source compatible. They are invoked only
    /// for absent or fully-default DNS; effective DNS fails closed before the
    /// legacy factory can cause a side effect.
    ///
    /// # Errors
    ///
    /// Returns a typed, non-sensitive failure after synchronously rolling back
    /// every dependency that was already constructed.
    fn build_configured(
        self,
        context: ConfigDrivenNetworkBuildContext<'_>,
    ) -> ConfigDrivenNetworkBuildResult<Self::Resolver, Self::Dialer, Self::Selector> {
        if context.prepared_dns().is_explicit_effective() {
            Err(ConfigDrivenNetworkBuildFailure::ConfiguredDnsUnsupported)
        } else {
            self.build(context.reality_target())
        }
    }
}

impl<F, R, D, S> ConfigDrivenNetworkFactory for F
where
    F: FnOnce(&RealityTargetPlan) -> ConfigDrivenNetworkBuildResult<R, D, S>,
    R: ConfigDrivenResolver,
    D: ConfigDrivenTcpDialer,
    S: AddressSelector + Send + Sync + 'static,
{
    type Resolver = R;
    type Dialer = D;
    type Selector = S;

    fn build(self, target: &RealityTargetPlan) -> ConfigDrivenNetworkBuildResult<R, D, S> {
        self(target)
    }
}

/// Built-in factory for the bounded, configuration-driven DNS/network owner.
#[derive(Clone, Copy, Debug, Default)]
pub struct ConfigDrivenDnsNetworkFactory;

impl ConfigDrivenNetworkFactory for ConfigDrivenDnsNetworkFactory {
    type Resolver = ConfiguredDnsResolver;
    type Dialer = ConfiguredTcpDialer;
    type Selector = FirstAddress;

    fn build(
        self,
        _target: &RealityTargetPlan,
    ) -> ConfigDrivenNetworkBuildResult<Self::Resolver, Self::Dialer, Self::Selector> {
        Err(ConfigDrivenNetworkBuildFailure::ConfiguredDnsUnsupported)
    }

    fn build_configured(
        self,
        context: ConfigDrivenNetworkBuildContext<'_>,
    ) -> ConfigDrivenNetworkBuildResult<Self::Resolver, Self::Dialer, Self::Selector> {
        if !context.has_effective_dns() {
            return Err(ConfigDrivenNetworkBuildFailure::ConfiguredDnsUnsupported);
        }
        let parts =
            spawn_configured_network(context.prepared_dns()).map_err(|error| match error {
                ConfiguredNetworkSpawnError::InactivePlan => {
                    ConfigDrivenNetworkBuildFailure::ConfiguredDnsUnsupported
                }
                ConfiguredNetworkSpawnError::StartupTimedOut => {
                    ConfigDrivenNetworkBuildFailure::DeadlineExceeded
                }
                ConfiguredNetworkSpawnError::OwnerThread
                | ConfiguredNetworkSpawnError::StartupChannelClosed
                | ConfiguredNetworkSpawnError::DohTlsProfile
                | ConfiguredNetworkSpawnError::RemoteDispatcherUnavailable
                | ConfiguredNetworkSpawnError::DetourUnavailable
                | ConfiguredNetworkSpawnError::StateDirectory
                | ConfiguredNetworkSpawnError::StateLock
                | ConfiguredNetworkSpawnError::StateBusy
                | ConfiguredNetworkSpawnError::StateCache
                | ConfiguredNetworkSpawnError::PlatformCoverage(_)
                | ConfiguredNetworkSpawnError::ResolvedDbus
                | ConfiguredNetworkSpawnError::Runtime => {
                    ConfigDrivenNetworkBuildFailure::ConfiguredDnsInitialization
                }
            })?;
        let resolved_reality_target = match parts.resolve_reality_target(context.reality_target()) {
            Ok(target) => target,
            Err(error) => {
                parts.owner.cancel();
                let network_owner_rollback_failed = finish_configured_owner(&parts.owner).is_err();
                return Err(configured_target_resolution_failure(
                    error,
                    network_owner_rollback_failed,
                ));
            }
        };
        Ok(ConfigDrivenNetworkDependencies::with_configured_owner(
            resolved_reality_target,
            parts.resolver,
            parts.dialer,
            FirstAddress,
            parts.owner,
        ))
    }
}

pub(super) fn configured_target_resolution_failure(
    error: ConfiguredRealityTargetError,
    network_owner_rollback_failed: bool,
) -> ConfigDrivenNetworkBuildFailure {
    let primary = match error {
        ConfiguredRealityTargetError::InvalidTarget => {
            ConfigDrivenTargetResolutionFailure::UnsupportedRealityTarget
        }
        ConfiguredRealityTargetError::Cancelled => ConfigDrivenTargetResolutionFailure::Cancelled,
        ConfiguredRealityTargetError::DeadlineExceeded => {
            ConfigDrivenTargetResolutionFailure::DeadlineExceeded
        }
        ConfiguredRealityTargetError::NoUpstream
        | ConfiguredRealityTargetError::Resolution
        | ConfiguredRealityTargetError::EmptyResponse => {
            ConfigDrivenTargetResolutionFailure::Unavailable
        }
    };
    ConfigDrivenNetworkBuildFailure::ConfiguredDnsTargetResolution {
        primary,
        network_owner_rollback_failed,
    }
}
