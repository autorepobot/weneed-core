// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Drive the join-before-admission order on the current-thread executor.

use super::admission::ListenerAdmission;
use super::{BoundRawInbound, PreparedRawInbound};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, oneshot};
use tokio::task::JoinSet;

async fn listeners(allow: Option<&str>) -> (ListenerAdmission, Vec<SocketAddr>) {
    let mut config = serde_json::json!({
        "inbound": [
            {"tag":"first", "listen":{"address":"127.0.0.1","port":5001}, "protocol":"socks","settings":{}},
            {"tag":"second", "listen":{"address":"127.0.0.1","port":5002}, "protocol":"socks","settings":{}}
        ],
        "outbound":[{"tag":"direct","protocol":"direct"}],
        "route":{"final":"direct"}
    });
    if let Some(allow) = allow {
        config["inbound"][1]["listen"]["accessControl"] = serde_json::json!({"allowIps":[allow]});
    }
    let config = weneed_config_adapter::parse_native_config_json(&config.to_string()).unwrap();
    assert_eq!(
        config.inbounds()[1].access_control().is_some(),
        allow.is_some()
    );
    let mut listeners = Vec::new();
    let mut addresses = Vec::new();
    for index in 0..2 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        addresses.push(listener.local_addr().unwrap());
        listeners.push(BoundRawInbound {
            listener,
            accepted_driver: None,
            spec: PreparedRawInbound {
                index,
                access_control: None,
                socket_options: weneed_config_adapter::InboundSocketOptions::default(),
            },
            #[cfg(target_os = "linux")]
            netns: None,
        });
    }
    (ListenerAdmission::new(listeners, &config), addresses)
}

async fn finish_prior_owner(set: &mut ListenerAdmission) {
    let capacity = Arc::new(Semaphore::new(1));
    let prior = Arc::clone(&capacity).acquire_owned().await.unwrap();
    let (waiting, blocked) = oneshot::channel();
    let mut owners = JoinSet::new();
    owners.spawn(async move {
        blocked.await.unwrap();
        drop(prior);
    });
    tokio::select! {
        biased;
        joined = owners.join_next() => joined.unwrap().unwrap(),
        _ = set.next(async {
            waiting.send(()).unwrap();
            Ok(Arc::clone(&capacity).acquire_owned().await.unwrap())
        }) => panic!("admission overtook the completed owner"),
    }
    assert_eq!(capacity.available_permits(), 1);
}

async fn verify_join_race(filtered: bool) {
    let (mut set, addresses) = listeners(filtered.then_some("127.0.0.1")).await;
    let mut client = TcpStream::connect(addresses[1]).await.unwrap();
    client.write_all(b"kept").await.unwrap();
    finish_prior_owner(&mut set).await;
    set.stop_inbound(0);
    let (mut incoming, ()) = set.next(async { Ok(()) }).await.unwrap().unwrap();
    assert_eq!(incoming.inbound_index, 1);
    assert_eq!(incoming.peer_addr, client.local_addr().unwrap());
    let mut bytes = [0; 4];
    incoming.socket.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"kept");
}

#[tokio::test]
async fn completed_owner_preserves_unfiltered_peer_waiting_for_capacity() {
    tokio::time::timeout(Duration::from_secs(3), verify_join_race(false))
        .await
        .expect("waiting unfiltered peer was lost after join");
}

#[tokio::test]
async fn completed_owner_preserves_vetted_peer_when_another_slot_stops() {
    tokio::time::timeout(Duration::from_secs(3), verify_join_race(true))
        .await
        .expect("waiting vetted peer was lost after join");
}

#[tokio::test]
async fn stopping_a_listener_releases_its_vetted_peer_without_a_permit() {
    tokio::time::timeout(Duration::from_secs(3), async {
        for global in [false, true] {
            let (mut set, addresses) = listeners(Some("127.0.0.1")).await;
            let mut client = TcpStream::connect(addresses[1]).await.unwrap();
            finish_prior_owner(&mut set).await;
            if global {
                set.stop();
            } else {
                set.stop_inbound(1);
            }
            assert_eq!(set.is_empty(), global);
            let result = client.read(&mut [0]).await;
            assert!(
                matches!(result, Ok(0)) || matches!(&result, Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset),
                "stopped listener retained a pending socket: {result:?}"
            );
            drop(TcpListener::bind(addresses[1]).await.unwrap());
            if !global {
                let remaining = TcpStream::connect(addresses[0]).await.unwrap();
                let (peer, ()) = set.next(async { Ok(()) }).await.unwrap().unwrap();
                assert_eq!(peer.inbound_index, 0);
                assert_eq!(peer.peer_addr, remaining.local_addr().unwrap());
            }
        }
    }).await.expect("vetted peer outlived listener stop");
}

#[tokio::test]
async fn denied_peer_never_reserves_capacity_or_starves_another_listener() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let (mut set, addresses) = listeners(Some("192.0.2.1")).await;
        let _denied = TcpStream::connect(addresses[1]).await.unwrap();
        let rejected = set
            .next::<()>(async { panic!("denied peer requested a permit") })
            .await
            .unwrap();
        assert!(rejected.is_none());
        let allowed = TcpStream::connect(addresses[0]).await.unwrap();
        let (accepted, ()) = set.next(async { Ok(()) }).await.unwrap().unwrap();
        assert_eq!(accepted.peer_addr, allowed.local_addr().unwrap());
    })
    .await
    .expect("ACL filtering blocked another listener");
}

#[tokio::test]
async fn removing_the_last_filter_preserves_an_unrelated_accepted_peer() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let (mut set, addresses) = listeners(Some("127.0.0.1")).await;
        let client = TcpStream::connect(addresses[0]).await.unwrap();
        finish_prior_owner(&mut set).await;
        set.stop_inbound(1);
        let (peer, ()) = set.next(async { Ok(()) }).await.unwrap().unwrap();
        assert_eq!(peer.peer_addr, client.local_addr().unwrap());
        assert_eq!(peer.inbound_index, 0);
    })
    .await
    .expect("an unrelated slot stop lost a pending peer");
}

#[tokio::test]
async fn single_listener_stop_discards_the_vetted_socket() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (socket, peer) = listener.accept().await.unwrap();
        let accepted = super::AcceptedTcp {
            socket,
            peer,
            accepted_at: std::time::Instant::now(),
            outer_permit: None,
        };
        let mut admission = super::TcpAdmission::new(None);
        let (reserved, parked) = oneshot::channel();
        tokio::select! {
            biased;
            _ = admission.next_vetted(async { Ok(Some(accepted)) }, async {
                reserved.send(()).unwrap();
                std::future::pending::<std::io::Result<()>>().await
            }, true) => panic!("a blocked reservation must not succeed"),
            result = parked => result.unwrap(),
        }
        admission.discard_pending();
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
    })
    .await
    .expect("an unadmitted socket survived the listener stop");
}
