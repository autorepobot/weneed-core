// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Verify device confirmation and session lifetime with no host interface changes.
use std::net::{IpAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use base64ct::{Base64, Encoding};
use weneed_config_adapter::{WireguardPeerPlan, parse_native_config_json};
use weneed_platform_net::{connection_budget::StreamBudget, ntp_clock::NtpClock};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{DomainName, ResolveError, ResolveQuery, Resolver};

use super::WireguardEndpointRuntime;
use super::admission::{AdmissionFailure, AdmittedPeer, FlowKind};
use super::management::{PeerCommandError, PeerReceipt, PreparedPeerEdit};
use super::peers_helpers::peer_plan_to_spec;
use crate::inbound_accounts::{
    InboundAccountManager, InboundAccountRuntimes, InboundAccountServices,
};
use crate::server_resolution::ServerResolutionBackend;
use crate::stats_hooks::NoopStatsSink;
use crate::vless_raw_state::RawCounters;
use crate::wireguard::{WgSecretKey, device::peer_fixture::PeerDevice};
use crate::{PlatformNetwork, PolicyEnforcer};
use weneed_platform_net::event_bus::EventBus;

struct NoDns;

impl Resolver for NoDns {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        Err(ResolveError::EmptyResponse)
    }
}

struct Fixture {
    endpoint: Arc<WireguardEndpointRuntime>,
    device: PeerDevice,
    peer: WireguardPeerPlan,
    manager: Arc<InboundAccountManager>,
    events: Arc<EventBus>,
}

impl Fixture {
    fn new(installed: bool, budget: u32) -> Self {
        Self::with_limits(installed, budget, 0)
    }

    fn with_limits(installed: bool, budget: u32, user_limit: usize) -> Self {
        Self::with_resolver(installed, budget, user_limit, Arc::new(NoDns))
    }

    fn with_resolver(
        installed: bool,
        budget: u32,
        user_limit: usize,
        resolver: Arc<dyn Resolver>,
    ) -> Self {
        Self::with_policy(
            installed,
            budget,
            &serde_json::json!({"maxUserConnections": user_limit}),
            resolver,
        )
    }

    fn with_policy(
        installed: bool,
        budget: u32,
        policy: &serde_json::Value,
        resolver: Arc<dyn Resolver>,
    ) -> Self {
        let key = WgSecretKey::generate().expect("test endpoint");
        let remote = WgSecretKey::generate()
            .expect("test peer")
            .public_key()
            .expect("public peer");
        let reservation = UdpSocket::bind("127.0.0.1:0").expect("reserve fixture port");
        let port = reservation.local_addr().expect("fixture address").port();
        let config = serde_json::json!({
            "general": {
                "schema": { "major": 1, "minor": 0 },
                "connectionPolicy": policy
            },
            "outbound": [{ "tag": "d", "protocol": "direct" }],
            "endpoints": [{
                "tag": "wg-local",
                "type": "wireguard",
                "settings": {
                    "privateKey": Base64::encode_string(key.as_bytes()),
                    "address": ["10.99.0.1/24"],
                    "listen": {"address": "127.0.0.1", "port": port},
                    "acceptInbound": true,
                    "peers": [{
                        "publicKey": Base64::encode_string(&remote),
                        "name": "original",
                        "allowedIps": ["10.99.0.2/32"]
                    }]
                }
            }],
            "route": {"final": "d"}
        });
        let plan = parse_native_config_json(&config.to_string()).expect("fixture plan");
        let budgets = weneed_platform_net::connection_budget::CoreResourceBudgets::from_limits(
            weneed_config_adapter::GeneralLimits {
                max_udp_sessions: 2,
                ..plan.limits()
            },
        );
        Self::from_config(&plan, "wg-local", installed, budget, resolver, budgets)
    }

    fn from_config(
        plan: &weneed_config_adapter::CoreConfigPlan,
        tag: &str,
        installed: bool,
        budget: u32,
        resolver: Arc<dyn Resolver>,
        budgets: Arc<weneed_platform_net::connection_budget::CoreResourceBudgets>,
    ) -> Self {
        let wg = plan
            .wireguard_endpoints()
            .find(|endpoint| endpoint.tag.as_ref() == tag)
            .expect("configured endpoint")
            .clone();
        let peer = wg.settings.peers[0].clone();
        let clock = Arc::new(NtpClock::new(false));
        let runtime = WireguardEndpointRuntime::new(
            wg,
            PlatformNetwork::default(),
            #[cfg(target_os = "linux")]
            None,
            ServerResolutionBackend::legacy(resolver),
            Arc::new(PolicyEnforcer::new(
                plan.connection_policy().clone(),
                Arc::clone(&clock),
            )),
            Arc::new(NoopStatsSink),
            clock,
            StreamBudget::bounded(budget),
            Arc::new(RawCounters::default()),
        )
        .with_resource_budgets(Some(budgets));
        #[cfg(feature = "udp-relay")]
        let runtime = {
            use weneed_platform_net::connection_budget::ConnectionBudget;
            let mut runtime = runtime;
            runtime.udp_sessions = ConnectionBudget::bounded(1);
            runtime
        };
        let endpoint = Arc::new(runtime);
        let device =
            PeerDevice::new(installed.then(|| peer_plan_to_spec(&peer).expect("valid peer")));
        *endpoint.device_handle.lock().expect("device slot") = Some(device.handle.clone());
        {
            let mut live = endpoint.peers.lock().expect("live peers");
            live.by_account
                .get_mut(&peer.account_id)
                .expect("initial peer")
                .peer_id = Some(device.peer_id);
            live.by_peer_id
                .insert(device.peer_id, peer.account_id.clone());
        }
        let mut runtimes = InboundAccountRuntimes::default();
        runtimes
            .wireguard_endpoints
            .insert(tag.into(), Arc::clone(&endpoint));
        let events = Arc::new(EventBus::new());
        let manager = InboundAccountManager::from_config(
            plan,
            InboundAccountServices {
                policy_enforcer: Some(Arc::clone(&endpoint.policy_enforcer)),
                stats: Arc::clone(&endpoint.stats),
                event_bus: Arc::clone(&events),
                ntp_clock: Some(Arc::clone(&endpoint.ntp_clock)),
                log_runtime: None,
            },
            &runtimes,
        );
        Self {
            endpoint,
            device,
            peer,
            manager,
            events,
        }
    }

    fn current_name(&self) -> Box<str> {
        self.endpoint
            .find_peer_by_account_id(&self.peer.account_id)
            .expect("current peer")
            .name
    }

    fn admit(&self, cancel: CancellationToken) -> Result<AdmittedPeer, AdmissionFailure> {
        self.admit_kind(cancel, FlowKind::Tcp)
    }

    fn admit_kind(
        &self,
        cancel: CancellationToken,
        kind: FlowKind,
    ) -> Result<AdmittedPeer, AdmissionFailure> {
        self.endpoint.admit_inbound_peer(
            self.device.peer_id,
            IpAddr::from([10, 99, 0, 2]),
            cancel,
            kind,
        )
    }

    fn registrations(&self) -> usize {
        self.endpoint
            .policy_enforcer
            .peer_registrations(&self.endpoint.plan.tag, &self.peer.account_id)
    }

    fn patch(&self, revoke: bool) -> PreparedPeerEdit {
        let mut changed = self.peer.clone();
        changed.name = "replacement".into();
        self.endpoint
            .reserve_edit()
            .expect("edit available")
            .patch(&self.peer.account_id, changed, revoke)
            .expect("valid update")
    }

    fn submit(edit: PreparedPeerEdit) -> PeerReceipt<usize> {
        edit.submit(|| Ok(()), |(), count| count)
            .expect("device accepted request")
    }

    async fn shutdown(self) {
        drop(self.manager);
        drop(self.endpoint);
        self.device.shutdown().await;
    }
}

const BOUND: Duration = Duration::from_secs(20);

mod admission;
mod cancellation;
mod delivery;
mod echo_admission;
mod eviction;
mod execution_order;
mod publication;
mod rejected_routes;

#[tokio::test]
async fn rejected_device_patch_preserves_the_published_peer_and_live_flow() {
    let mut fixture = Fixture::new(false, 4);
    let cancel = CancellationToken::new();
    let session = fixture.admit(cancel.clone()).expect("admitted");
    let receipt = Fixture::submit(fixture.patch(true));
    assert_eq!(fixture.device.queued(), 1);
    assert_eq!(fixture.current_name().as_ref(), "original");
    assert!(!cancel.is_cancelled());
    fixture.device.execute().await;
    assert!(fixture.device.installed().await.is_empty());
    assert_eq!(
        receipt.wait(BOUND).await,
        Err(PeerCommandError::Rejected(
            "WireGuard peer is not installed".into()
        ))
    );
    assert_eq!(fixture.current_name().as_ref(), "original");
    assert!(!cancel.is_cancelled());
    drop(session);
    fixture.shutdown().await;
}

#[tokio::test]
async fn full_queue_does_not_remove_the_peer_or_defer_the_request() {
    let mut fixture = Fixture::new(true, 4);
    fixture.device.fill();
    let result = fixture
        .endpoint
        .remove_live_peer(&fixture.peer.account_id)
        .await;
    assert_eq!(result, Err(PeerCommandError::Busy));
    assert_eq!(fixture.endpoint.total_peer_count(), 1);
    for _ in 0..4 {
        fixture.device.execute().await;
    }
    assert_eq!(fixture.device.queued(), 0);
    assert_eq!(fixture.device.installed().await.len(), 1);
    fixture.shutdown().await;
}

#[tokio::test]
async fn closed_device_rejects_a_peer_update_without_changing_the_runtime() {
    let mut fixture = Fixture::new(true, 4);
    fixture.device.close();
    let result = fixture.patch(false).submit(|| Ok(()), |(), count| count);
    assert!(matches!(result, Err(PeerCommandError::Unavailable)));
    assert_eq!(fixture.current_name().as_ref(), "original");
    fixture.shutdown().await;
}

#[tokio::test]
async fn timeout_leaves_execution_owned_by_the_device() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let mut fixture = Fixture::new(true, 4);
    let generation = Arc::new(AtomicUsize::new(1));
    let publisher = Arc::clone(&generation);
    let receipt = fixture
        .patch(false)
        .submit(
            || Ok(()),
            move |(), _| publisher.fetch_add(1, Ordering::AcqRel),
        )
        .expect("command admitted");
    assert_eq!(
        receipt.wait(Duration::ZERO).await,
        Err(PeerCommandError::TimedOut)
    );
    assert_eq!(generation.load(Ordering::Acquire), 1);
    assert_eq!(fixture.current_name().as_ref(), "original");
    assert!(matches!(
        fixture.endpoint.reserve_edit(),
        Err(PeerCommandError::Busy)
    ));
    fixture.device.execute().await;
    assert_eq!(generation.load(Ordering::Acquire), 2);
    assert_eq!(fixture.current_name().as_ref(), "replacement");
    assert_eq!(
        fixture.device.installed().await[0].name.as_ref(),
        "replacement"
    );
    assert!(fixture.endpoint.reserve_edit().is_ok());
    fixture.shutdown().await;
}

#[tokio::test]
async fn lost_receipt_is_unknown_and_a_closed_owner_cannot_publish() {
    let mut fixture = Fixture::new(true, 4);
    let first = Fixture::submit(fixture.patch(false));
    fixture.device.abandon_command();
    assert_eq!(first.wait(BOUND).await, Err(PeerCommandError::ReceiptLost));
    let second = Fixture::submit(fixture.patch(false));
    fixture
        .endpoint
        .device_handle
        .lock()
        .expect("device")
        .take();
    fixture.device.execute().await;
    assert_eq!(second.wait(BOUND).await, Err(PeerCommandError::Unavailable));
    assert_eq!(fixture.current_name().as_ref(), "original");
    assert_eq!(
        fixture.device.installed().await[0].name.as_ref(),
        "original"
    );
    fixture.shutdown().await;
}

#[tokio::test]
async fn stale_authority_is_checked_at_execution_even_after_caller_timeout() {
    let mut fixture = Fixture::new(true, 4);
    let cancel = CancellationToken::new();
    let authority = cancel.clone();
    let receipt = fixture
        .patch(true)
        .submit(
            move || {
                if authority.is_cancelled() {
                    Err(PeerCommandError::Superseded)
                } else {
                    Ok(())
                }
            },
            |(), count| count,
        )
        .expect("queued");
    assert_eq!(
        receipt.wait(Duration::ZERO).await,
        Err(PeerCommandError::TimedOut)
    );
    cancel.cancel();
    fixture.device.execute().await;
    assert_eq!(fixture.current_name().as_ref(), "original");
    assert_eq!(
        fixture.device.installed().await[0].name.as_ref(),
        "original"
    );
    fixture.shutdown().await;
}

#[tokio::test]
async fn remove_and_add_publish_the_real_device_identity_only_after_execution() {
    let mut fixture = Fixture::new(true, 4);
    let cancel = CancellationToken::new();
    let flow = fixture.admit(cancel.clone()).expect("first flow");
    let remove = Fixture::submit(
        fixture
            .endpoint
            .reserve_edit()
            .expect("remove slot")
            .remove(&fixture.peer.account_id),
    );
    assert_eq!(fixture.endpoint.total_peer_count(), 1);
    assert!(!cancel.is_cancelled());
    fixture.device.execute().await;
    assert_eq!(remove.wait(BOUND).await, Ok(1));
    assert!(cancel.is_cancelled());
    assert!(fixture.device.installed().await.is_empty());
    assert_eq!(fixture.endpoint.total_peer_count(), 0);
    drop(flow);
    let add = Fixture::submit(
        fixture
            .endpoint
            .reserve_edit()
            .expect("add slot")
            .add(fixture.peer.clone())
            .expect("valid replacement"),
    );
    assert_eq!(fixture.endpoint.total_peer_count(), 0);
    fixture.device.execute().await;
    assert_eq!(add.wait(BOUND).await, Ok(0));
    let peer_id = fixture.device.installed().await[0].peer_id;
    assert_ne!(fixture.device.peer_id, peer_id);
    assert!(matches!(
        fixture.admit(CancellationToken::new()),
        Err(AdmissionFailure::UnknownPeer)
    ));
    assert_eq!(
        fixture.registrations(),
        0,
        "an old device ID cannot reattach"
    );
    {
        let table = fixture.endpoint.peers.lock().expect("peer IDs");
        assert_eq!(table.by_peer_id.len(), 1);
        assert_eq!(
            table.by_peer_id.get(&peer_id),
            Some(&fixture.peer.account_id)
        );
        assert_eq!(
            table.by_account[&fixture.peer.account_id].peer_id,
            Some(peer_id)
        );
    }
    fixture.shutdown().await;
}
