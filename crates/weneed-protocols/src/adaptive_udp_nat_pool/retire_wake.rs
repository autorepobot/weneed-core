// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Observe the table from a real budget wakeup without blocking the wake path.
use super::*;
use crate::adaptive_udp_nat_pool::{capacity::MappingCapacity, reserve_inbound_udp_nat_session};
use crate::udp_hooks::LogicalHostKey;
use std::sync::atomic::AtomicBool as Flag;
use std::task::{Context, Wake, Waker};
use weneed_config_adapter::{GeneralLimits, NativeTunUdpNatPlan};
use weneed_platform_net::connection_budget::CoreResourceBudgets;

struct Observer {
    table: Arc<Mutex<DirectFlowTable>>,
    woke: Flag,
    unlocked: Flag,
}

impl Wake for Observer {
    fn wake(self: Arc<Self>) {
        self.unlocked
            .store(self.table.try_lock().is_ok(), Ordering::Release);
        self.woke.store(true, Ordering::Release);
    }
}

fn target(port: u16) -> LogicalDestKey {
    LogicalDestKey {
        host: LogicalHostKey::Ip([127, 0, 0, 1].into()),
        port,
    }
}

async fn observe(hold_until_unlock: bool) {
    let budgets = CoreResourceBudgets::from_limits(GeneralLimits {
        max_udp_sessions: 2,
        ..Default::default()
    });
    let permit = Arc::new(
        reserve_inbound_udp_nat_session(
            Some(&budgets),
            "observer",
            NativeTunUdpNatPlan {
                max_sessions: Some(2),
                ..Default::default()
            },
        )
        .expect("first session")
        .expect("charged"),
    );
    let capacity = MappingCapacity::new(Some(&permit), Some(2));
    let mut groups = HashMap::new();
    let admitted = capacity
        .admit(groups.entry(()), std::convert::identity)
        .expect("initial");
    let bucket = Arc::clone(&admitted.bucket);
    let owners = Arc::new(mappings::Mappings::default());
    let first = owners
        .claim(&bucket, SlotGroupKey::Eim, &target(11), target(10))
        .expect("first");
    drop(admitted);
    let second = owners
        .claim(&bucket, SlotGroupKey::Eim, &target(12), target(10))
        .expect("second");
    let deferred = hold_until_unlock.then(|| Arc::clone(&second));
    let registry_claim = Arc::downgrade(&second);
    assert_eq!(budgets.udp_sessions.occupied(), 2);
    let mut initial = DirectFlowTable::default();
    let handle = DirectSendHandle {
        id: 2,
        published: AtomicBool::new(true),
        ready: Arc::default(),
        lifetime: SocketLifetime(CancellationToken::new()),
        owner: SocketOwner {
            mapping: second.owner(),
            group_cancel: None,
        },
        socket: Arc::new(
            tokio::net::UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("isolated socket"),
        ),
        lease: None,
        authority: None,
        udp_noise: None,
        _permit: None,
        _count_guard: SocketCountGuard::new(Arc::new(PoolCounters::default())),
    };
    initial.sockets_by_id.insert(2, Arc::new(handle));
    let binding = (2, SocketAddr::from(([127, 0, 0, 1], 10)));
    initial.active_sockets.insert(2);
    initial.allowed_endpoints.insert(binding);
    initial.allowed_ips.insert((2, binding.1.ip()));
    initial.reverse.insert(
        binding,
        (
            target(12),
            Destination::new(Network::Udp, Host::Ip(binding.1.ip()), 12),
            false,
        ),
    );
    initial.flows.insert(
        target(12),
        Flow {
            binding,
            claim: second,
        },
    );
    let table = Arc::new(Mutex::new(initial));
    let observer = Arc::new(Observer {
        table: Arc::clone(&table),
        woke: Flag::new(false),
        unlocked: Flag::new(false),
    });
    let waker = Waker::from(Arc::clone(&observer));
    let mut waiting = Box::pin(budgets.udp_sessions.wait_reserve());
    assert!(
        waiting
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    // Same lock and retirement ordering as the physical reader.
    let retired = {
        let mut locked = table.lock().expect("live table");
        let retired = locked.detach_socket(2);
        assert!(locked.flows.is_empty() && locked.sockets_by_id.is_empty());
        assert!(locked.allowed_endpoints.is_empty() && locked.allowed_ips.is_empty());
        assert!(locked.reverse.is_empty() && locked.active_sockets.is_empty());
        assert!(
            registry_claim.upgrade().is_some(),
            "registration dropped under the flow lock"
        );
        assert!(!observer.woke.load(Ordering::Acquire));
        retired
    };
    drop(retired);
    drop(deferred);
    assert!(registry_claim.upgrade().is_none());
    let notified = observer.woke.load(Ordering::Acquire);
    let unlocked = observer.unlocked.load(Ordering::Acquire);
    drop(waiting);
    assert_eq!(budgets.udp_sessions.occupied(), 1);
    assert!(table.lock().expect("unlocked").flows.is_empty());
    drop(first);
    drop(permit);
    assert_eq!(budgets.udp_sessions.occupied(), 0);
    println!(
        "OBS retire_wake deferred={hold_until_unlock} notified={notified} unlocked={unlocked} final=0"
    );
    assert!(notified);
    assert!(
        unlocked,
        "last claim woke a budget waiter while holding the direct flow table"
    );
}

#[tokio::test]
async fn releasing_the_last_claim_outside_the_table_is_a_positive_control() {
    observe(true).await;
}

#[tokio::test]
async fn normal_retirement_should_wake_only_after_unlocking() {
    observe(false).await;
}
