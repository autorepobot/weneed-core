// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Explicit, bounded cross-protocol batch. Limits are supplied by the isolated build.
use super::{Client, KICK, Message, Service, get_http, request, target};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

#[test]
#[ignore = "explicit capacity comparison with serialized measurement admission"]
fn full_compact_tier_protects_replays_and_refuses_new_registration() {
    let service = Service::start();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("driver");
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_mins(8), compare(&service))
            .await
            .expect("bounded batch");
    });
    service.close();
}

async fn compare(service: &Service) {
    let api = service.core.control().api_bridge().expect("listener");
    let (full, compact) = weneed_api::api_runtime::ApiControlBridge::operation_limits_for_test();
    assert!(full > 2 && compact > full);
    let mut client = Client::connect(service.port).await;
    let initial = api.event_bus.current_seq();
    let mut costs = Vec::with_capacity(compact);
    let mut probe = checkpoint_socket();
    confirm_checkpoint(probe.as_mut(), 0);
    let begin = Instant::now();
    let mut retries = 0;
    for sequence in 0..compact {
        let id = format!("kick-{sequence}");
        let start = Instant::now();
        if sequence % 8 == 1 {
            http_kick(service, &id);
        } else {
            rpc_kick(&mut client, service, &id).await;
        }
        costs.push(start.elapsed().as_nanos());
        if sequence % 8 == 1 {
            rpc_kick(&mut client, service, &id).await;
            retries += 1;
        } else if sequence.is_multiple_of(8) {
            http_kick(service, &id);
            retries += 1;
        }
        if [1, 128, 512, full, full + 1, 2048, 4096, compact].contains(&(sequence + 1)) {
            confirm_checkpoint(probe.as_mut(), sequence + 1);
        }
        if sequence == full - 1 || sequence == full || sequence == compact - 1 {
            let first = get_http(service, "kick-0");
            assert_eq!(first["detailsAvailable"], sequence < full);
            assert_eq!(
                first["kickedSessions"].as_u64(),
                (sequence < full).then_some(0)
            );
            eprintln!(
                "BATCH admitted={} age_ms={} oldest_detail={}",
                sequence + 1,
                begin.elapsed().as_millis(),
                first["detailsAvailable"]
            );
        }
    }
    let elapsed = begin.elapsed().as_nanos();
    drop(probe);
    assert_eq!(retries, compact / 4);
    eprintln!("RETRIES count={retries}");
    let after = api.event_bus.current_seq();
    assert_eq!(after - initial, u64::try_from(3 * compact).expect("events"));
    assert_eq!(service.version(), 1);
    let refused = client.call(KICK, &["no-room"], target(service)).await;
    assert_eq!(refused.code, 8);
    assert!(refused.id.is_none());
    assert_eq!(client.lookup("no-room").await.code, 5);
    let first = client.lookup("kick-0").await;
    assert_eq!(first.fields.text(2), Some("succeeded"));
    assert!(first.fields.integer(3).is_none());
    assert!(first.fields.integer(9).is_none());
    let replay = client.call(KICK, &["kick-0"], target(service)).await;
    assert_eq!(replay.code, 0);
    assert!(replay.fields.bytes(1).is_none());
    assert!(
        replay.fields.nested(4).is_none(),
        "no fabricated success details"
    );
    assert_eq!(replay.fields.text(2), Some("succeeded"));
    let repeated = request(
        service.port,
        "POST",
        &format!("{}/kick", service.path),
        "Weneed-Operation-Id: kick-0\r\n",
        "",
    );
    assert_eq!(repeated.status, 200);
    let progress = repeated.json();
    assert_eq!(progress["status"], "succeeded");
    assert_eq!(progress["detailsAvailable"], false);
    assert!(progress.get("kickedSessions").is_none());
    assert_eq!(service.patch("kick-0", r#"{"name":"other"}"#).status, 409);
    let mut rows = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..=full.div_ceil(256) {
        let mut query = Message::default().integer(1, 256);
        if let Some(value) = cursor {
            query = query.text(2, &value);
        }
        let page = client.call("ListOperations", &[], query).await;
        assert_eq!(page.code, 0);
        for item in page.fields.rows() {
            rows.push(item.text(1).expect("operation identifier").to_owned());
            assert!(item.integer(9).is_none());
        }
        cursor = page.fields.text(2).map(str::to_owned);
        if cursor.is_none() {
            break;
        }
    }
    assert!(cursor.is_none());
    let expected: Vec<_> = (compact - full..compact)
        .rev()
        .map(|index| format!("kick-{index}"))
        .collect();
    assert_eq!(rows, expected);
    assert_eq!(api.event_bus.current_seq(), after);
    let mut replay_events = client
        .events(
            Message::default()
                .text(1, api.event_bus.boot_id())
                .integer(2, initial)
                .integer(3, 1),
        )
        .await;
    let missing = replay_events.next().await;
    assert_eq!(missing["type"], "gap");
    assert_eq!(missing["reason"], "evicted");
    assert!(missing["droppedCount"].as_u64().expect("gap length") > 0);
    replay_events.close();
    assert_eq!(
        client.lookup("kick-0").await.fields.text(2),
        Some("succeeded")
    );
    costs.sort_unstable();
    eprintln!(
        "BATCH full={full} compact={compact} elapsed_ns={elapsed} median_ns={} p95_ns={} p99_ns={} retained={} notifications={}",
        costs[costs.len() / 2],
        costs[costs.len() * 95 / 100],
        costs[costs.len() * 99 / 100],
        rows.len(),
        after - initial
    );
    client.close().await;
}

async fn rpc_kick(client: &mut Client, service: &Service, id: &str) {
    let reply = client.call(KICK, &[id], target(service)).await;
    assert_eq!(reply.code, 0, "operation {id}");
    assert_eq!(reply.id.as_deref(), Some(id));
    assert_eq!(reply.fields.text(2), Some("succeeded"));
}

fn http_kick(service: &Service, id: &str) {
    let reply = request(
        service.port,
        "POST",
        &format!("{}/kick", service.path),
        &format!("Weneed-Operation-Id: {id}\r\n"),
        "",
    );
    assert_eq!(reply.status, 200);
    assert_eq!(reply.id(), Some(id));
    assert_eq!(reply.json()["kickedSessions"], 0);
}

fn checkpoint_socket() -> Option<TcpStream> {
    let raw = std::env::var_os("PEER_SAMPLE_PORT")?;
    let port = raw
        .to_str()
        .expect("port text")
        .parse::<u16>()
        .expect("port");
    let bound = Duration::from_secs(30);
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let socket = TcpStream::connect_timeout(&addr, bound).expect("sample collector");
    socket.set_write_timeout(Some(bound)).expect("write bound");
    socket.set_read_timeout(Some(bound)).expect("read bound");
    Some(socket)
}

fn confirm_checkpoint(socket: Option<&mut TcpStream>, count: usize) {
    if let Some(socket) = socket {
        let data = u64::try_from(count).expect("sample count").to_be_bytes();
        socket.write_all(&data).expect("publish completed count");
        let mut confirmation = [0_u8; 8];
        socket
            .read_exact(&mut confirmation)
            .expect("sample acknowledged");
        assert_eq!(confirmation, data);
    }
}
