// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Verify actual host totals against independent application and peer observations.

use std::io::ErrorKind;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use weneed_config_adapter::OutboundProtocolPlan;
use weneed_platform_net::ntp_clock::NtpClock;
use weneed_protocols::nowhere::Vector;
use weneed_protocols::socks_raw_async_session::RawUploadReady;
use weneed_protocols::vless_raw_native::{RawEndpointPrepareContext, RawEndpointRuntime};
use weneed_protocols::vless_raw_state::{
    RawCounters, RawSessionFacts, VlessRawFailureKind, VlessRawPhase,
};
use weneed_quic_transport::runtime::SessionOwners;
use weneed_routing_core::{Destination, Host, Network};

use super::{
    AllowAllSocketPolicy, PlatformNetwork, PlatformNetworkCoverage, documents, json,
    parse_native_config_json, portal, reserve_tcp,
};
use crate::{
    AsyncRawSocksSessionTermination as End, CancellationToken, CoreControl, CoreInstance,
    CoreSessionIngress,
};

const LIMIT: Duration = Duration::from_secs(45);

#[path = "portal_admission.rs"]
mod admission;

fn prepare(capacity: usize) -> (CoreInstance, Vector, SessionOwners) {
    prepare_portal(capacity, 1, false)
}

fn prepare_portal(
    capacity: usize,
    streams: usize,
    track_connections: bool,
) -> (CoreInstance, Vector, SessionOwners) {
    let reserved = crate::test_ports::reserve_v4_udp();
    let port = reserved.local_addr().expect("portal port").port();
    let (unused, reservation) = reserve_tcp();
    let (mut server, client) = documents(port, unused, true);
    server["general"]["limits"] = json!({"maxStreams":streams});
    if track_connections {
        server["general"]["stats"] = json!({"enabled":true,"connections":true});
    }
    let plan = parse_native_config_json(&client.to_string()).expect("client configuration");
    drop(reservation);
    let outbound = &plan.outbounds()[0];
    let OutboundProtocolPlan::Nowhere(remote) = outbound.protocol() else {
        panic!("expected a Nowhere endpoint");
    };
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    let mut ctx = RawEndpointPrepareContext::standalone(platform, Arc::new(RawCounters::default()));
    let clock = Arc::new(NtpClock::new(false));
    ctx.runtime = Some(RawEndpointRuntime::new(&clock));
    let vector = Vector::prepare(outbound, remote, ctx).expect("prepare client");
    let mut owners = SessionOwners::default();
    vector
        .register_pool(&mut owners)
        .expect("one parent registry");
    (portal(&server, capacity, reserved), vector, owners)
}

fn target(network: Network, port: u16) -> Destination {
    Destination::new(network, Host::Ip(Ipv4Addr::LOCALHOST.into()), port)
}

async fn wait(control: &CoreControl, count: usize, active: usize) {
    let mut scheduler = tokio::time::interval(Duration::from_millis(5));
    tokio::time::timeout(LIMIT, async {
        loop {
            let sample = control.native_raw_socks_snapshot().expect("live portal");
            assert!(
                sample.reports_completed <= count,
                "unexpected receipt: {sample:?}"
            );
            if sample.reports_completed == count
                && sample.active_sessions() == active
                && sample.registry_entries == active
            {
                break;
            }
            scheduler.tick().await;
        }
    })
    .await
    .unwrap_or_else(|err| {
        panic!(
            "pending portal {count}/{active}: {err}, {:?}",
            control.native_raw_socks_snapshot()
        )
    });
}

async fn business(vector: &Vector, control: &CoreControl, prior: usize, reset: bool) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("loopback target");
    let dest = target(
        Network::Tcp,
        listener.local_addr().expect("endpoint").port(),
    );
    let cancel = CancellationToken::new();
    let ready = vector
        .connect(
            &dest,
            Instant::now() + LIMIT,
            &cancel,
            Arc::new(RawSessionFacts::new()),
            None,
        )
        .await
        .expect("admitted flow");
    let RawUploadReady::External(stream) = ready else {
        panic!("expected QUIC stream")
    };
    let (mut reader, mut writer) = stream.into_split_boxed();
    assert_eq!(writer.0.write_boxed(b"x").await.expect("data"), 1);
    let (mut peer, _) = listener.accept().await.expect("forwarded connection");
    assert_eq!(peer.read_u8().await.expect("payload"), b'x');
    if prior == 0 {
        wait(control, 0, 1).await;
        let facts = Arc::new(RawSessionFacts::new());
        let rejected = vector
            .connect(
                &dest,
                Instant::now() + LIMIT,
                &cancel,
                Arc::clone(&facts),
                None,
            )
            .await
            .err()
            .expect("stream budget is occupied");
        assert_eq!(rejected.phase, VlessRawPhase::ResponseHeader);
        assert_eq!(
            rejected.kind,
            VlessRawFailureKind::Io(ErrorKind::WouldBlock)
        );
        wait(control, 1, 1).await;
        let snapshot = control.native_raw_socks_snapshot().expect("rejection");
        assert_eq!((snapshot.blocked, snapshot.session_errors), (1, 0));
    }
    if reset {
        socket2::SockRef::from(&peer)
            .set_linger(Some(Duration::ZERO))
            .expect("reset on close");
        drop(peer);
        wait(control, prior + 1, 0).await;
        assert_eq!(
            control
                .native_raw_socks_snapshot()
                .expect("transport error")
                .session_errors,
            1
        );
        return;
    }
    writer
        .0
        .finish_upload_boxed()
        .await
        .expect("finish request");
    let mut reply = [0u8; 1];
    assert_eq!(peer.read(&mut reply).await.expect("peer EOF"), 0);
    peer.write_all(b"y").await.expect("reply after EOF");
    peer.shutdown().await.expect("response FIN");
    assert_eq!(reader.0.read_boxed(&mut reply).await.expect("response"), 1);
    assert_eq!(reply, [b'y']);
    assert_eq!(
        reader.0.read_boxed(&mut reply).await.expect("response EOF"),
        0
    );
    wait(control, prior + 1 + usize::from(prior == 0), 0).await;
}

async fn running_association(
    vector: &Vector,
    server: CoreInstance,
    prior: usize,
) -> Arc<crate::CoreRunReport> {
    let control = server.control();
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("datagram target");
    let endpoint = target(Network::Udp, peer.local_addr().expect("UDP address").port());
    let connection = vector
        .associate(
            &endpoint,
            true,
            Instant::now() + LIMIT,
            &CancellationToken::new(),
            None,
        )
        .await
        .expect("associate");
    let Ok((mut incoming, mut outgoing)) = connection.try_into_multi_target() else {
        panic!("expected address-preserving connection");
    };
    for payload in [b"one".as_slice(), b"", b"two"] {
        outgoing.send_to(&endpoint, payload).await.expect("send");
        let mut buffer = [0u8; 32];
        let (received, origin) = peer.recv_from(&mut buffer).await.expect("delivery");
        assert_eq!(&buffer[..received], payload);
        assert_eq!(peer.send_to(payload, origin).await.expect("echo"), received);
        let (address, data) = incoming.recv_with_addr().await.expect("echo reply");
        assert_eq!(address, endpoint);
        assert_eq!(data, payload);
        let current = control
            .native_raw_socks_snapshot()
            .expect("active association");
        assert_eq!(
            (current.reports_completed, current.active_sessions()),
            (prior, 1)
        );
    }
    drop(peer);
    let stop = tokio::task::spawn_blocking(move || server.shutdown())
        .await
        .expect("stop portal")
        .expect("server report");
    drop((outgoing, incoming));
    stop
}

async fn exercise(capacity: usize) {
    let (server, vector, owners) = prepare(capacity);
    let control = server.control();
    Box::pin(business(&vector, &control, 0, false)).await;
    Box::pin(business(&vector, &control, 2, false)).await;
    let reset = usize::from(capacity == 16);
    if reset == 1 {
        Box::pin(business(&vector, &control, 3, true)).await;
    }
    let stopped = Box::pin(running_association(&vector, server, 3 + reset)).await;
    owners.shutdown(Duration::from_secs(5)).await;
    let mut client = None;
    owners.include_snapshot(&mut client);
    let client = client.expect("client counters");
    assert_eq!(client.connections_established, 1);
    assert!(client.clean(), "{client:?}");
    let terminal = stopped.native_raw_socks().expect("final portal");
    assert!(
        stopped.is_clean() && terminal.resource_cleanup_clean,
        "{stopped:?}"
    );
    let state = terminal.snapshot;
    assert_eq!(control.native_raw_socks_snapshot(), Some(state));
    assert_eq!(
        (
            state.active_sessions(),
            state.registry_entries,
            state.raw_io
        ),
        (0, 0, 0)
    );
    assert_eq!(control.quic_memory_snapshot().used_bytes, 0);
    assert_eq!(
        (
            state.reports_completed,
            state.directions_closed,
            state.blocked,
            state.cancelled,
            state.session_errors
        ),
        (4 + reset, 2, 1, 1, reset)
    );
    assert_eq!(state.records_dropped, if capacity == 1 { 3 } else { 0 });
    let records = control.drain_native_raw_socks_sessions();
    assert_eq!(records.len(), capacity.min(4 + reset));
    assert!(
        records
            .iter()
            .all(|r| r.ingress == CoreSessionIngress::NowhereQuic)
    );
    if capacity > 0 {
        assert_eq!(records[0].report.result, Ok(End::Blocked));
    }
    if capacity == 16 {
        assert_eq!(records[1].report.result, Ok(End::DirectionsClosed));
        assert_eq!(records[2].report.result, Ok(End::DirectionsClosed));
        assert!(records[3].report.result.is_err());
        let association = &records[4].report;
        assert_eq!(association.result, Ok(End::Cancelled));
        assert!(association.upload_end.is_none());
        assert_eq!(
            (
                association.counters.uplink.committed_bytes,
                association.counters.downlink.committed_bytes
            ),
            (6, 6)
        );
    }
    assert!(control.take_native_raw_socks_session().is_none());
    println!(
        "portal capacity={capacity} completed={} normal={} blocked={} cancelled={} errors={} retained={} dropped={} parents={}",
        state.reports_completed,
        state.directions_closed,
        state.blocked,
        state.cancelled,
        state.session_errors,
        records.len(),
        state.records_dropped,
        client.connections_established
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn registered_portal_outcomes_reach_the_same_bounded_host_history() {
    for capacity in [0, 1, 16] {
        tokio::time::timeout(Duration::from_secs(150), Box::pin(exercise(capacity)))
            .await
            .expect("host accounting deadline");
    }
}
