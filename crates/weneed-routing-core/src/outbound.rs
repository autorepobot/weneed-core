// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::net::IpAddr;

use crate::dns::normalize_answers;
use crate::{Destination, Host, ResolveError, ResolveQuery, Resolver};

/// Freedom DNS behavior corresponding to the supported strategy surface.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum FreedomStrategy {
    /// Pass a domain unchanged to the dialer.
    #[default]
    AsIs,
    /// Resolve both families; fall back to the domain on failure.
    UseIp,
    /// Resolve IPv4; fall back to the domain on failure.
    UseIpv4,
    /// Resolve IPv6; fall back to the domain on failure.
    UseIpv6,
    /// Prefer IPv4 and query IPv6 only if needed.
    UseIpv4ThenIpv6,
    /// Prefer IPv6 and query IPv4 only if needed.
    UseIpv6ThenIpv4,
    /// Resolve both families and fail closed.
    ForceIp,
    /// Resolve IPv4 and fail closed.
    ForceIpv4,
    /// Resolve IPv6 and fail closed.
    ForceIpv6,
    /// Prefer IPv4, fall back to IPv6, then fail closed.
    ForceIpv4ThenIpv6,
    /// Prefer IPv6, fall back to IPv4, then fail closed.
    ForceIpv6ThenIpv4,
}

impl FreedomStrategy {
    const fn force(self) -> bool {
        matches!(
            self,
            Self::ForceIp
                | Self::ForceIpv4
                | Self::ForceIpv6
                | Self::ForceIpv4ThenIpv6
                | Self::ForceIpv6ThenIpv4
        )
    }

    const fn queries(self) -> &'static [ResolveQuery] {
        match self {
            Self::AsIs => &[],
            Self::UseIp | Self::ForceIp => &[ResolveQuery::BOTH],
            Self::UseIpv4 | Self::ForceIpv4 => &[ResolveQuery::IPV4],
            Self::UseIpv6 | Self::ForceIpv6 => &[ResolveQuery::IPV6],
            Self::UseIpv4ThenIpv6 | Self::ForceIpv4ThenIpv6 => {
                &[ResolveQuery::IPV4, ResolveQuery::IPV6]
            }
            Self::UseIpv6ThenIpv4 | Self::ForceIpv6ThenIpv4 => {
                &[ResolveQuery::IPV6, ResolveQuery::IPV4]
            }
        }
    }
}

/// Chooses one address from a resolver's ordered result.
pub trait AddressSelector: Send + Sync {
    /// Returns an index into a non-empty candidate slice.
    fn select(&self, candidates: &[IpAddr]) -> usize;
}

/// Deterministic first-answer policy.
#[derive(Clone, Copy, Debug, Default)]
pub struct FirstAddress;

impl AddressSelector for FirstAddress {
    fn select(&self, _candidates: &[IpAddr]) -> usize {
        0
    }
}

/// Injected one-attempt dial operation.
pub trait Dialer: Send + Sync {
    /// Connection returned by the platform adapter.
    type Connection;

    /// Dials one already selected target exactly once.
    ///
    /// # Errors
    ///
    /// Returns the adapter's typed diagnostic.
    fn dial(&self, target: &Destination) -> Result<Self::Connection, DialError>;
}

/// Configured outbound behavior for route dispatch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutboundHandler {
    /// Connect to the target, optionally resolving its domain.
    Freedom(FreedomStrategy),
    /// Reject without DNS or dialing.
    Blackhole,
}

/// DNS work performed before a Freedom dial.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ResolutionReport {
    /// Target was already an IP or the strategy was `AsIs`.
    NotUsed,
    /// Resolver answers and selected address.
    Resolved {
        /// Ordered, deduplicated answers.
        addresses: Vec<IpAddr>,
        /// Address selected for the one dial attempt.
        selected: IpAddr,
    },
    /// A non-forcing strategy retained the domain after all queries failed.
    DomainFallback {
        /// Failures in query order.
        errors: Vec<ResolveError>,
    },
}

/// Successful Freedom dispatch details.
#[derive(Debug)]
pub struct FreedomConnection<C> {
    /// Adapter-owned connection.
    pub connection: C,
    /// Original route target.
    pub requested: Destination,
    /// Exact target passed to the dialer.
    pub dialed: Destination,
    /// Resolution decision.
    pub resolution: ResolutionReport,
}

/// Outbound dispatch outcome.
#[derive(Debug)]
pub enum OutboundOutcome<C> {
    /// Freedom connected once.
    Connected(FreedomConnection<C>),
    /// Blackhole rejected the target without side effects.
    Blocked { target: Destination },
}

/// Side-effect-free result of applying one outbound policy.
///
/// Runtime owners that already own an asynchronous socket loop can prepare
/// the exact dial target here, then perform the connect without re-entering a
/// synchronous dial adapter.  This keeps route/outbound policy shared with
/// [`dispatch`] while leaving resource ownership with the caller.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OutboundPreparation {
    /// Freedom selected one exact target for a single connect attempt.
    Dial {
        /// Original route target.
        requested: Destination,
        /// Exact target that the runtime owner must dial once.
        dialed: Destination,
        /// DNS work, if any, performed by Freedom policy.
        resolution: ResolutionReport,
    },
    /// Blackhole rejected the target without DNS or dialing.
    Blocked { target: Destination },
}

/// Applies one outbound contract without performing the final dial.
///
/// Blackhole is structurally prevented from touching DNS. Freedom resolves at
/// most according to its configured strategy and returns one owned target.
///
/// # Errors
///
/// Returns DNS or address-selection failure without changing outbound policy.
pub fn prepare_outbound<R, S>(
    handler: OutboundHandler,
    target: &Destination,
    resolver: &R,
    selector: &S,
) -> Result<OutboundPreparation, OutboundError>
where
    R: Resolver,
    S: AddressSelector,
{
    match handler {
        OutboundHandler::Blackhole => Ok(OutboundPreparation::Blocked {
            target: target.clone(),
        }),
        OutboundHandler::Freedom(strategy) => {
            let (dialed, resolution) = prepare_freedom(target, strategy, resolver, selector)?;
            Ok(OutboundPreparation::Dial {
                requested: target.clone(),
                dialed,
                resolution,
            })
        }
    }
}

/// Executes one outbound contract.
///
/// Blackhole is structurally prevented from touching DNS or the dialer. A
/// Freedom dial is attempted at most once; retries belong to a later owner
/// that can reason about payload ambiguity.
///
/// # Errors
///
/// Returns DNS, selection, or dial failure without changing outbound policy.
pub fn dispatch<R, D, S>(
    handler: OutboundHandler,
    target: &Destination,
    resolver: &R,
    dialer: &D,
    selector: &S,
) -> Result<OutboundOutcome<D::Connection>, OutboundError>
where
    R: Resolver,
    D: Dialer,
    S: AddressSelector,
{
    match prepare_outbound(handler, target, resolver, selector)? {
        OutboundPreparation::Blocked { target } => Ok(OutboundOutcome::Blocked { target }),
        OutboundPreparation::Dial {
            requested,
            dialed,
            resolution,
        } => {
            let connection = dialer.dial(&dialed).map_err(OutboundError::Dial)?;
            Ok(OutboundOutcome::Connected(FreedomConnection {
                connection,
                requested,
                dialed,
                resolution,
            }))
        }
    }
}

fn prepare_freedom<R: Resolver, S: AddressSelector>(
    target: &Destination,
    strategy: FreedomStrategy,
    resolver: &R,
    selector: &S,
) -> Result<(Destination, ResolutionReport), OutboundError> {
    let Host::Domain(domain) = target.host() else {
        return Ok((target.clone(), ResolutionReport::NotUsed));
    };
    if strategy == FreedomStrategy::AsIs {
        return Ok((target.clone(), ResolutionReport::NotUsed));
    }

    let mut errors = Vec::new();
    for &query in strategy.queries() {
        match resolver
            .lookup(domain, query)
            .and_then(|answers| normalize_answers(answers, query))
        {
            Ok(addresses) => {
                let index = selector.select(&addresses);
                let Some(&selected) = addresses.get(index) else {
                    return Err(OutboundError::InvalidSelection {
                        index,
                        candidates: addresses.len(),
                    });
                };
                return Ok((
                    target.with_ip(selected),
                    ResolutionReport::Resolved {
                        addresses,
                        selected,
                    },
                ));
            }
            Err(ResolveError::Cancelled) => {
                errors.push(ResolveError::Cancelled);
                return Err(OutboundError::ResolutionExhausted(errors));
            }
            Err(error) => errors.push(error),
        }
    }

    if strategy.force() {
        return Err(OutboundError::ResolutionExhausted(errors));
    }
    Ok((target.clone(), ResolutionReport::DomainFallback { errors }))
}

/// Platform dial failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DialError(Box<str>, bool);

impl DialError {
    /// Creates a dial error without retaining a destination automatically.
    #[must_use]
    pub fn new(message: impl Into<Box<str>>) -> Self {
        Self(message.into(), false)
    }

    /// Records cancellation explicitly observed by the owning dial operation.
    #[must_use]
    pub fn cancelled() -> Self {
        Self("outbound dial was cancelled".into(), true)
    }

    /// Distinguishes an owner-observed cancellation from diagnostic text.
    #[must_use]
    pub const fn is_cancelled(&self) -> bool {
        self.1
    }
}

impl fmt::Display for DialError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for DialError {}

/// Outbound preparation or execution failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OutboundError {
    /// A forcing strategy exhausted every query.
    ResolutionExhausted(Vec<ResolveError>),
    /// Selector violated the candidate-slice contract.
    InvalidSelection { index: usize, candidates: usize },
    /// The one dial attempt failed.
    Dial(DialError),
}

impl fmt::Display for OutboundError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ResolutionExhausted(errors) => {
                write!(
                    formatter,
                    "Freedom DNS exhausted {} query attempts",
                    errors.len()
                )
            }
            Self::InvalidSelection { index, candidates } => {
                write!(
                    formatter,
                    "selector returned {index} for {candidates} candidates"
                )
            }
            Self::Dial(error) => write!(formatter, "dial failed: {error}"),
        }
    }
}

impl std::error::Error for OutboundError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Dial(error) => Some(error),
            Self::ResolutionExhausted(errors) => {
                errors.last().map(|error| error as &dyn std::error::Error)
            }
            Self::InvalidSelection { .. } => None,
        }
    }
}

#[cfg(test)]
mod cancellation_tests {
    use super::*;
    use std::error::Error;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct FailingResolver {
        error: ResolveError,
        calls: AtomicUsize,
    }

    impl Resolver for FailingResolver {
        fn lookup(
            &self,
            _: &crate::DomainName,
            _: ResolveQuery,
        ) -> Result<Vec<IpAddr>, ResolveError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Err(self.error.clone())
        }
    }

    struct CountingDialer(AtomicUsize);

    impl Dialer for CountingDialer {
        type Connection = ();

        fn dial(&self, _: &Destination) -> Result<(), DialError> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    fn domain_target() -> Destination {
        Destination::new(
            crate::Network::Tcp,
            Host::Domain(crate::DomainName::new("cancel.invalid").unwrap()),
            443,
        )
    }

    #[test]
    fn scoped_cancel_marker_is_not_inferred_from_message_text() {
        let cancelled = DialError::cancelled();
        let same_text = DialError::new(cancelled.to_string());
        assert!(cancelled.is_cancelled());
        assert!(!same_text.is_cancelled());
        let wrapped = OutboundError::Dial(cancelled);
        assert!(
            wrapped
                .source()
                .unwrap()
                .downcast_ref::<DialError>()
                .unwrap()
                .is_cancelled()
        );
        let dns = OutboundError::ResolutionExhausted(vec![ResolveError::Cancelled]);
        assert_eq!(
            dns.source().unwrap().downcast_ref::<ResolveError>(),
            Some(&ResolveError::Cancelled)
        );
    }

    #[test]
    fn scoped_dns_cancellation_is_terminal_before_retry_or_domain_fallback() {
        for strategy in [
            FreedomStrategy::UseIp,
            FreedomStrategy::ForceIp,
            FreedomStrategy::UseIpv4ThenIpv6,
            FreedomStrategy::ForceIpv4ThenIpv6,
        ] {
            let resolver = FailingResolver {
                error: ResolveError::Cancelled,
                calls: AtomicUsize::new(0),
            };
            let dialer = CountingDialer(AtomicUsize::new(0));
            let error = dispatch(
                OutboundHandler::Freedom(strategy),
                &domain_target(),
                &resolver,
                &dialer,
                &FirstAddress,
            )
            .unwrap_err();
            assert!(
                matches!(error, OutboundError::ResolutionExhausted(errors) if errors == vec![ResolveError::Cancelled])
            );
            assert_eq!(resolver.calls.load(Ordering::Relaxed), 1);
            assert_eq!(dialer.0.load(Ordering::Relaxed), 0);
        }
    }

    #[test]
    fn ordinary_dns_failure_keeps_the_existing_nonforce_domain_fallback() {
        let resolver = FailingResolver {
            error: ResolveError::failed("ordinary failure"),
            calls: AtomicUsize::new(0),
        };
        let dialer = CountingDialer(AtomicUsize::new(0));
        let target = domain_target();
        let result = dispatch(
            OutboundHandler::Freedom(FreedomStrategy::UseIpv4ThenIpv6),
            &target,
            &resolver,
            &dialer,
            &FirstAddress,
        )
        .unwrap();
        let OutboundOutcome::Connected(connection) = result else {
            panic!("ordinary DNS failure unexpectedly blocked fallback");
        };
        assert_eq!(connection.dialed, target);
        assert!(
            matches!(connection.resolution, ResolutionReport::DomainFallback { errors } if errors.len() == 2)
        );
        assert_eq!(resolver.calls.load(Ordering::Relaxed), 2);
        assert_eq!(dialer.0.load(Ordering::Relaxed), 1);
    }
}
