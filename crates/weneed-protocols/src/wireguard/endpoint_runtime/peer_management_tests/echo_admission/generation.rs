// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Hold old work across admission in a replacement endpoint.
use super::super::FlowKind;
use super::capacity;
use super::{
    Arc, BOUND, CancellationToken, EchoService, NativeTunStack, limits, release_all, wait_active,
};
use std::task::{Context, Waker};
use std::time::Duration;
use tokio::time::timeout;

#[tokio::test]
async fn a_peer_cap_is_optional_and_shares_no_transport_slots() {
    timeout(BOUND, async {
        let plan = capacity::configured(None, None, 1);
        let budgets = capacity::shared(&plan);
        let mut service = capacity::attach(NativeTunStack::Weneed, &plan, 0, &budgets).await;
        let endpoint = Arc::clone(&service.fixture.endpoint);
        let budget = endpoint.echo_budget();
        let old = service.offer(0).await.expect("unlimited peer");
        let request = weneed_config_adapter::parse_api_user_patch_request(br#"{"policy":"small"}"#)
            .expect("select a bounded account profile");
        let edit = service
            .fixture
            .manager
            .prepare_endpoint_patch(
                capacity::TAGS[0],
                &service.fixture.peer.account_id,
                &request,
            )
            .expect("prepare policy update");
        let mut operation = Box::pin(edit.execute(|| Some(|| (2, true))));
        assert!(
            operation
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        let pending = service.offer(1).await.expect("not confirmed yet");
        service.fixture.device.execute().await;
        assert_eq!(
            operation.await.expect("policy changed").2.kicked_sessions,
            0
        );
        assert!(!old.cancel.is_cancelled() && !pending.cancel.is_cancelled());
        assert!(service.offer(2).await.is_none());
        assert_eq!(budget.occupancy().peer_denied, 1);
        release_all(vec![pending]).await;
        wait_active(budget, 1).await;
        assert!(service.offer(3).await.is_none());
        assert_eq!(budget.occupancy().peer_denied, 2);
        assert_eq!(budget.occupancy().active, 1);
        let tcp = service
            .fixture
            .admit_kind(CancellationToken::new(), FlowKind::Tcp)
            .expect("TCP still admitted");
        assert_eq!(endpoint.streams.occupied(), 1);
        #[cfg(feature = "udp-relay")]
        {
            let udp = service
                .fixture
                .admit_kind(CancellationToken::new(), FlowKind::Udp)
                .expect("UDP still admitted");
            assert_eq!(
                endpoint
                    .udp_sessions
                    .as_ref()
                    .expect("UDP slots")
                    .occupied(),
                1
            );
            assert_eq!(budget.occupancy().active, 1);
            drop(udp);
        }
        drop(tcp);
        release_all(vec![old]).await;
        wait_active(budget, 0).await;
        let next = service.offer(4).await.expect("peer slot reused");
        release_all(vec![next]).await;
        service.shutdown().await;
        assert_eq!(budget.occupancy().active, 0);
    })
    .await
    .expect("bounded account admission");
}

#[tokio::test]
async fn receiver_depth_is_independent_of_simultaneous_worker_capacity() {
    timeout(Duration::from_secs(120), async {
        let mut service = EchoService::new(NativeTunStack::Smoltcp, 0).await;
        let budget = Arc::clone(service.fixture.endpoint.echo_budget());
        let active = service.queue + 7;
        let endpoint = u32::try_from(active).expect("test capacity");
        budget.replace_limits(limits(endpoint + 2, endpoint, 1));
        let mut held = Vec::new();
        for n in 0..active {
            held.push(
                service
                    .offer(n)
                    .await
                    .expect("accepted beyond the receive queue"),
            );
        }
        assert!(service.offer(active).await.is_none());
        assert_eq!(budget.occupancy().active, endpoint);
        assert_eq!(budget.occupancy().endpoint_denied, 1);
        assert_eq!(service.fixture.registrations(), active);
        let mut shutdown = Box::pin(service.shutdown());
        tokio::select! {
            () = &mut shutdown => panic!("stopped with pending work"),
            () = held[0].cancel.cancelled() => {}
        }
        assert_eq!(budget.occupancy().active, endpoint);
        let release = release_all(held);
        tokio::join!(release, shutdown);
        assert_eq!(budget.occupancy().active, 0);
    })
    .await
    .expect("capacity and shutdown");
}

#[cfg(feature = "udp-relay")]
mod reload {
    use super::super::super::{AdmissionFailure, AdmittedPeer, WireguardEndpointRuntime};
    use super::*;
    use std::net::IpAddr;
    use weneed_platform_net::connection_budget::icmp::Exhausted;

    fn replacement(service: &EchoService, tag: &str) -> WireguardEndpointRuntime {
        let old = &service.fixture.endpoint;
        let mut plan = (*old.plan).clone();
        plan.tag = tag.into();
        let runtime = WireguardEndpointRuntime::new(
            Arc::new(plan),
            old.platform.clone(),
            #[cfg(target_os = "linux")]
            None,
            old.resolution_backend.clone(),
            Arc::new(crate::PolicyEnforcer::new(
                old.policy_enforcer.plan().clone(),
                Arc::clone(&old.ntp_clock),
            )),
            Arc::clone(&old.stats),
            Arc::clone(&old.ntp_clock),
            old.streams.clone(),
            Arc::new(crate::vless_raw_state::RawCounters::default()),
        )
        .with_resource_budgets(old.resource_budgets.clone());
        let account = &service.fixture.peer.account_id;
        let mut peers = runtime.peers.lock().expect("replacement peers");
        let entry = peers.by_account.get_mut(account).expect("stable account");
        entry.plan.control.policy = Some("small".into());
        entry.attach(Some(9001));
        peers.by_peer_id.insert(9001, account.clone());
        drop(peers);
        runtime
    }

    fn admit(runtime: &WireguardEndpointRuntime) -> Result<AdmittedPeer, AdmissionFailure> {
        runtime.admit_inbound_peer(
            9001,
            IpAddr::from([10, 99, 0, 2]),
            CancellationToken::new(),
            FlowKind::Icmp,
        )
    }

    #[tokio::test]
    async fn lower_limits_apply_to_retiring_and_new_generations_as_one_instance() {
        timeout(BOUND, async {
            let mut old = EchoService::new(NativeTunStack::Weneed, 0).await;
            let budget = Arc::clone(old.fixture.endpoint.echo_budget());
            let work = old.offer(0).await.expect("old route");
            let second = old.offer(1).await.expect("second route");
            let next = replacement(&old, &old.fixture.endpoint.plan.tag);
            let other = replacement(&old, "wg-other");
            assert!(Arc::ptr_eq(&budget, next.echo_budget()));
            assert!(Arc::ptr_eq(&budget, other.echo_budget()));
            assert_eq!(budget.occupancy().active, 2);
            budget.replace_limits(limits(1, 1, 1));
            assert!(!work.cancel.is_cancelled());
            assert!(!second.cancel.is_cancelled());
            assert_eq!(
                admit(&other).err(),
                Some(AdmissionFailure::Echo(Exhausted::Instance))
            );
            assert_eq!(old.kick().await, 2);
            assert!(work.cancel.is_cancelled() && second.cancel.is_cancelled());
            assert_eq!(old.fixture.registrations(), 0);
            assert_eq!(
                admit(&next).err(),
                Some(AdmissionFailure::Echo(Exhausted::Instance))
            );
            budget.replace_limits(limits(4, 2, 1));
            assert_eq!(
                admit(&next).err(),
                Some(AdmissionFailure::Echo(Exhausted::Endpoint))
            );
            let unrelated = admit(&other).expect("separate endpoint");
            release_all(vec![second]).await;
            wait_active(&budget, 2).await;
            assert_eq!(
                admit(&next).err(),
                Some(AdmissionFailure::Echo(Exhausted::Peer))
            );
            release_all(vec![work]).await;
            wait_active(&budget, 1).await;
            let fresh = admit(&next).expect("same identity can re-enter after exit");
            old.shutdown().await;
            assert_eq!(budget.occupancy().active, 2);
            drop((fresh, unrelated));
            assert_eq!(budget.occupancy().active, 0);
        })
        .await
        .expect("overlapping endpoint generations");
    }
}
