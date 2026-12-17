// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Inbound TCP listener admission & session-budget wrapper shared by protocol servers.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use tokio::net::TcpStream;
use weneed_config_adapter::InboundAccessControl;

use weneed_platform_net::connection_budget::{ConnectionBudget, CoreResourceBudgets, InboundSessionPermit};

/// Reason an inbound peer connection was rejected before protocol handoff.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerAdmissionDenied {
    AccessControl,
    BudgetExhausted,
}

impl std::fmt::Display for PeerAdmissionDenied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AccessControl => f.write_str("peer denied by inbound access control"),
            Self::BudgetExhausted => f.write_str("inbound connection budget exhausted"),
        }
    }
}

impl std::error::Error for PeerAdmissionDenied {}

#[cfg(feature = "experimental-vless-raw-async")]
pub struct TcpInboundListener<L = std::net::TcpListener> {
    pub socket: L,
    pub access_control: Option<Arc<InboundAccessControl>>,
    pub resource_budgets: Option<Arc<CoreResourceBudgets>>,
    pub inbound_budget: Option<Arc<ConnectionBudget>>,
}

#[cfg(feature = "experimental-vless-raw-async")]
impl<L> TcpInboundListener<L> {
    #[must_use]
    pub const fn new(socket: L, access_control: Option<Arc<InboundAccessControl>>) -> Self {
        Self {
            socket,
            access_control,
            resource_budgets: None,
            inbound_budget: None,
        }
    }

    #[must_use]
    pub fn with_budgets(
        mut self,
        resource_budgets: Option<Arc<CoreResourceBudgets>>,
        inbound_budget: Option<Arc<ConnectionBudget>>,
    ) -> Self {
        self.resource_budgets = resource_budgets;
        self.inbound_budget = inbound_budget;
        self
    }

    /// Checks listener `accessControl` and `general.limits` outer connection budgets.
    /// Returns [`Err(PeerAdmissionDenied)`] when denied (caller must drop socket immediately).
    ///
    /// # Errors
    ///
    /// Returns [`PeerAdmissionDenied`] when the peer IP is denied by access control or exceeds outer connection budgets.
    pub fn admit_peer(
        &self,
        peer_ip: IpAddr,
    ) -> Result<Option<InboundSessionPermit>, PeerAdmissionDenied> {
        admit_peer_parts(
            self.access_control.as_deref(),
            self.resource_budgets.as_deref(),
            self.inbound_budget.as_ref(),
            peer_ip,
        )
    }

    #[must_use]
    pub fn has_admission_filter(&self) -> bool {
        self.access_control.is_some()
            || (self.resource_budgets.is_some() && self.inbound_budget.is_some())
    }

    pub fn admit_accepted(&self, socket: TcpStream, peer: SocketAddr) -> Option<AcceptedTcp> {
        let outer_permit = self.admit_peer(peer.ip()).ok()?;
        Some(AcceptedTcp {
            socket,
            peer,
            accepted_at: Instant::now(),
            outer_permit,
        })
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
impl TcpInboundListener {
    /// Converts the underlying blocking [`std::net::TcpListener`] into a [`tokio::net::TcpListener`].
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if registering the listener with the Tokio reactor fails.
    pub fn into_async(self) -> io::Result<TcpInboundListener<tokio::net::TcpListener>> {
        Ok(TcpInboundListener {
            socket: tokio::net::TcpListener::from_std(self.socket)?,
            access_control: self.access_control,
            resource_budgets: self.resource_budgets,
            inbound_budget: self.inbound_budget,
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub const fn unfiltered(socket: std::net::TcpListener) -> Self {
        Self::new(socket, None)
    }
}

fn admit_peer_parts(
    control: Option<&InboundAccessControl>,
    resource_budgets: Option<&CoreResourceBudgets>,
    inbound_budget: Option<&Arc<ConnectionBudget>>,
    peer_ip: IpAddr,
) -> Result<Option<InboundSessionPermit>, PeerAdmissionDenied> {
    if control.is_some_and(|control| !control.allows(peer_ip)) {
        return Err(PeerAdmissionDenied::AccessControl);
    }
    if let (Some(budgets), Some(per_inbound)) = (resource_budgets, inbound_budget) {
        let Some(permit) = budgets.admit_outer_inbound(per_inbound, Some(peer_ip)) else {
            return Err(PeerAdmissionDenied::BudgetExhausted);
        };
        return Ok(Some(permit));
    }
    Ok(None)
}

pub struct AcceptedTcp {
    pub socket: TcpStream,
    pub peer: SocketAddr,
    pub accepted_at: Instant,
    pub outer_permit: Option<InboundSessionPermit>,
}

/// Keeps a permitted socket across cancellation of a select branch that is
/// waiting for capacity. A rejected socket never reserves a session permit.
pub struct TcpAdmission<'a> {
    control: Option<&'a InboundAccessControl>,
    resource_budgets: Option<&'a CoreResourceBudgets>,
    inbound_budget: Option<&'a Arc<ConnectionBudget>>,
    vetted: Option<AcceptedTcp>,
}

impl<'a> TcpAdmission<'a> {
    #[must_use]
    pub const fn new(control: Option<&'a InboundAccessControl>) -> Self {
        Self {
            control,
            resource_budgets: None,
            inbound_budget: None,
            vetted: None,
        }
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    #[must_use]
    pub fn for_listener<L>(listener: &'a TcpInboundListener<L>) -> Self {
        Self {
            control: listener.access_control.as_deref(),
            resource_budgets: listener.resource_budgets.as_deref(),
            inbound_budget: listener.inbound_budget.as_ref(),
            vetted: None,
        }
    }

    /// Accepts and vets one incoming TCP connection alongside a capacity reservation future.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if either `accept` or `reserve` fails.
    pub async fn next<P>(
        &mut self,
        accept: impl Future<Output = io::Result<(TcpStream, SocketAddr)>>,
        reserve: impl Future<Output = io::Result<P>>,
    ) -> io::Result<Option<(AcceptedTcp, P)>> {
        let control = self.control;
        let resource_budgets = self.resource_budgets;
        let inbound_budget = self.inbound_budget;
        let vet_before_reserving =
            control.is_some() || (resource_budgets.is_some() && inbound_budget.is_some());
        let vetted = async {
            let (socket, peer) = accept.await?;
            let Ok(outer_permit) =
                admit_peer_parts(control, resource_budgets, inbound_budget, peer.ip())
            else {
                return Ok(None);
            };
            Ok(Some(AcceptedTcp {
                socket,
                peer,
                accepted_at: Instant::now(),
                outer_permit,
            }))
        };
        self.next_vetted(vetted, reserve, vet_before_reserving).await
    }

    /// Drives an already-vetted accept future alongside a capacity reservation future.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if either `accept` or `reserve` fails.
    pub async fn next_vetted<P>(
        &mut self,
        accept: impl Future<Output = io::Result<Option<AcceptedTcp>>>,
        reserve: impl Future<Output = io::Result<P>>,
        vet_before_reserving: bool,
    ) -> io::Result<Option<(AcceptedTcp, P)>> {
        reserve_and_accept(&mut self.vetted, accept, reserve, vet_before_reserving).await
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    pub(crate) const fn has_pending(&self) -> bool {
        self.vetted.is_some()
    }

    /// Release a prechecked connection before acknowledging a listener stop.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub(crate) fn discard_pending(&mut self) {
        self.vetted = None;
    }
}

/// Keep at most one vetted peer in the caller across cancellation of a select
/// branch. Unfiltered listeners leave peers in the kernel backlog until both
/// permits are ready. Never await again after taking a peer from its owner.
pub(crate) async fn reserve_and_accept<T, P>(
    pending: &mut Option<T>,
    accept: impl Future<Output = io::Result<Option<T>>>,
    reserve: impl Future<Output = io::Result<P>>,
    vet_first: bool,
) -> io::Result<Option<(T, P)>> {
    if pending.is_none() && !vet_first {
        let permits = reserve.await?;
        return Ok(accept.await?.map(|peer| (peer, permits)));
    }
    if pending.is_none() {
        let Some(peer) = accept.await? else {
            return Ok(None);
        };
        *pending = Some(peer);
    }
    let permits = reserve.await?;
    Ok(pending.take().map(|peer| (peer, permits)))
}
