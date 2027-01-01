// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Drive a mode change in the poll returning a plan, without a timing window.
use super::*;
use crate::native_socks_transport::NativeFuture;
use crate::udp_hooks::{UdpDestinationOpenRequest, UdpOpen};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use weneed_routing_core::{Host, InboundPrincipal, Network, RouteModeState};

struct Planner {
    mode: RouteModeState,
    selection: AtomicU64,
    switch: AtomicBool,
}

impl UdpDispatcher for Planner {
    fn group_selection_epoch(&self) -> u64 {
        self.selection.load(Ordering::Acquire)
    }

    fn udp_policy_revision(&self) -> u64 {
        self.mode.revision()
    }

    fn prepare_udp_route<'a>(
        &'a self,
        req: &'a UdpFullConeOpenRequest<'a>,
        _: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<Option<UdpIngressRoute>, UdpDispatchError>> {
        Box::pin(async move {
            let port = if self.mode.active_index() == 0 {
                7200
            } else {
                7201
            };
            if self.switch.swap(false, Ordering::AcqRel) {
                assert_eq!(self.mode.select_by_name("other"), Some((1, true)));
            }
            Ok(Some(UdpIngressRoute {
                bucket: UdpRouteBucket {
                    outbound_index: 0,
                    mapping: req.mapping,
                    filtering: req.filtering,
                },
                target: Destination::new(Network::Udp, req.logical.host().clone(), port),
                path: UdpIngressPath::Proxy {
                    mode: UdpAssociationMode::Auto,
                    multiple: true,
                },
                options: RouteOptions::default(),
                scope: None,
                group: None,
                alias: None,
            }))
        })
    }

    fn open_destination<'a>(
        &'a self,
        _: UdpDestinationOpenRequest<'a>,
        _: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<UdpOpen, UdpDispatchError>> {
        Box::pin(std::future::ready(Err(UdpDispatchError::Unsupported)))
    }
}

#[tokio::test]
async fn a_route_changing_during_planning_cannot_publish_the_old_target() {
    let planner = Planner {
        mode: RouteModeState::new(vec!["first".into(), "other".into()].into_boxed_slice(), 0),
        selection: AtomicU64::new(0),
        switch: AtomicBool::new(true),
    };
    let remote = SocketAddr::from(([192, 0, 2, 3], 9000));
    let request = UdpFullConeOpenRequest {
        logical: Destination::new(Network::Udp, Host::Ip(remote.ip()), remote.port()),
        raw_target: Some(remote),
        mapping: NativeTunUdpNatPolicy::EndpointIndependent,
        filtering: NativeTunUdpNatPolicy::EndpointIndependent,
        deadline: Instant::now()
            .checked_add(Duration::from_secs(30))
            .expect("fixture deadline"),
        scope: None,
        source: Some(SocketAddr::from(([127, 0, 0, 1], 40911))),
        inbound: None,
        principal: InboundPrincipal::default(),
        dns: None,
        initial_payload: None,
        dscp: None,
    };
    let mut routes = UdpIngressTable::default();
    let stop = CancellationToken::new();
    assert!(matches!(
        routes.select(&planner, &request, &stop).await,
        Err(UdpDispatchError::Dispatch(
            crate::TcpDispatchError::Cancelled
        ))
    ));
    assert!(routes.owners.is_empty() && routes.requests.is_empty());
    let current = routes
        .select(&planner, &request, &stop)
        .await
        .expect("current");
    assert_eq!(
        current.route.as_ref().expect("native plan").target.port(),
        7201
    );
    routes.accepted(current, 1);
    planner.selection.fetch_add(1, Ordering::Release);
    let same = routes
        .select(&planner, &request, &stop)
        .await
        .expect("unchanged route");
    assert_eq!(same.owner, Some(1));
    routes.accepted(same, 1);
    planner.mode.reset_to_default();
    let replacement = routes
        .select(&planner, &request, &stop)
        .await
        .expect("default");
    assert_eq!(replacement.owner, None);
    assert_eq!(
        replacement.route.as_ref().expect("new plan").target.port(),
        7200
    );
    routes.accepted(replacement, 2);
    routes.retire(1);
    assert_eq!(
        routes
            .select(&planner, &request, &stop)
            .await
            .expect("survivor")
            .owner,
        Some(2)
    );
    routes.retire(2);
    assert!(routes.owners.is_empty() && routes.requests.is_empty() && routes.groups.is_empty());
}
