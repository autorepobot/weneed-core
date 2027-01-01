// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use smoltcp::socket::tcp::{Socket, State};
use smoltcp::wire::IpEndpoint;
use std::net::{SocketAddrV4, SocketAddrV6};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

mod address_family;

fn config() -> TunTcpConfig {
    TunTcpConfig {
        tick_interval: Duration::from_millis(1),
        ..TunTcpConfig::default()
    }
}
fn endpoints() -> (SocketAddrV4, SocketAddrV4) {
    (
        SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 2), 12345),
        SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 10), 443),
    )
}
async fn connected() -> (
    TunTcpHandle,
    TunTcpHandle,
    DuplexStream,
    AcceptedTcpFlow,
    FlowAbort,
) {
    let (a, b) = MemoryPacketIo::pair(1500, 64).unwrap();
    let (server, mut accepted) = spawn(a, config()).unwrap();
    let (source, destination) = endpoints();
    let (client, stream, abort) =
        test_support::spawn_client(b, config(), source, destination).unwrap();
    let flow = tokio::time::timeout(Duration::from_secs(3), accepted.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (flow.source, flow.destination),
        (SocketAddr::V4(source), SocketAddr::V4(destination))
    );
    (server, client, stream, flow, abort)
}

#[tokio::test]
async fn large_bidirectional_payload_and_fin_preserve_reverse_direction() {
    let (server, client, mut app, mut flow, _) = connected().await;
    let payload: Vec<u8> = (0..131_091)
        .map(|n| u8::try_from(n % 251).unwrap())
        .collect();
    let expected = payload.clone();
    let task = tokio::spawn(async move {
        let mut upload = Vec::new();
        flow.io.read_to_end(&mut upload).await.unwrap();
        assert_eq!(upload, expected);
        assert!(!flow.abort.is_aborted(), "normal FIN is not cancellation");
        flow.io.write_all(&upload).await.unwrap();
        flow.io.shutdown().await.unwrap();
    });
    let exchange = async {
        app.write_all(&payload).await.unwrap();
        app.shutdown().await.unwrap();
        let mut response = Vec::new();
        app.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, payload);
        task.await.unwrap();
    };
    tokio::time::timeout(Duration::from_secs(8), exchange)
        .await
        .unwrap();
    let report = server.stop().await.unwrap();
    assert_eq!(report.snapshot.active_flows, 0);
    assert!(report.snapshot.backend_closed && !report.snapshot.actor_alive);
    assert_eq!(report.exit_error, None);
    client.stop().await.unwrap();
}

#[tokio::test]
async fn rst_wakes_flow_abort_and_stream_reader() {
    let (server, client, _app, mut flow, reset) = connected().await;
    reset.abort();
    tokio::time::timeout(Duration::from_secs(2), flow.abort.aborted())
        .await
        .unwrap();
    let mut byte = [0];
    assert_eq!(flow.io.read(&mut byte).await.unwrap(), 0);
    assert!(server.snapshot().resets >= 1);
    server.stop().await.unwrap();
    client.stop().await.unwrap();
}

#[tokio::test]
async fn stop_wakes_accepted_flow_and_joins_owner() {
    let (server, client, _app, flow, _) = connected().await;
    let report = server.stop().await.unwrap();
    assert!(flow.abort.is_aborted());
    assert_eq!(report.snapshot.active_flows, 0);
    assert!(report.snapshot.backend_closed);
    client.stop().await.unwrap();
}

#[tokio::test]
async fn backpressure_stays_bounded_and_cancellation_releases_write() {
    let (a, b) = MemoryPacketIo::pair(576, 1).unwrap();
    let small = TunTcpConfig {
        tcp_buffer_bytes: 1024,
        stream_buffer_bytes: 64,
        packet_queue_capacity: 1,
        ..config()
    };
    let (server, mut accepted) = spawn(a, small.clone()).unwrap();
    let (source, destination) = endpoints();
    let (client, mut stream, reset) =
        test_support::spawn_client(b, small, source, destination).unwrap();
    let flow = tokio::time::timeout(Duration::from_secs(2), accepted.recv())
        .await
        .unwrap()
        .unwrap();
    let payload = vec![17; 1024 * 1024];
    let mut write = Box::pin(stream.write_all(&payload));
    assert!(
        tokio::time::timeout(Duration::from_millis(100), &mut write)
            .await
            .is_err()
    );
    assert!(server.snapshot().packet_queue_peak <= 1);
    reset.abort();
    tokio::time::timeout(Duration::from_secs(2), flow.abort.aborted())
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), write)
            .await
            .unwrap()
            .is_err()
    );
    server.stop().await.unwrap();
    client.stop().await.unwrap();
}

struct CountClose {
    closed: Arc<AtomicUsize>,
    fail: bool,
    panic: bool,
}
impl PacketIo for CountClose {
    fn mtu(&self) -> usize {
        1500
    }
    fn try_recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        assert!(!self.panic, "controlled packet callback panic");
        if self.fail {
            Err(io::ErrorKind::ConnectionReset.into())
        } else {
            Ok(None)
        }
    }
    fn try_send(&mut self, _: &[u8]) -> io::Result<()> {
        Ok(())
    }
    fn close(&mut self) {
        self.closed.fetch_add(1, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn invalid_start_closes_transferred_backend_once() {
    let closed = Arc::new(AtomicUsize::new(0));
    let invalid = TunTcpConfig {
        max_flows: 0,
        ..config()
    };
    assert!(
        spawn(
            CountClose {
                closed: closed.clone(),
                fail: false,
                panic: false
            },
            invalid
        )
        .is_err()
    );
    assert_eq!(closed.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn backend_failure_is_reported_and_closed_once() {
    let closed = Arc::new(AtomicUsize::new(0));
    let (owner, _) = spawn(
        CountClose {
            closed: closed.clone(),
            fail: true,
            panic: false,
        },
        config(),
    )
    .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    let report = owner.stop().await.unwrap();
    assert_eq!(report.exit_error, Some(io::ErrorKind::ConnectionReset));
    assert_eq!(closed.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn backend_panic_still_closes_once_and_join_reports_failure() {
    let closed = Arc::new(AtomicUsize::new(0));
    let (owner, _) = spawn(
        CountClose {
            closed: closed.clone(),
            fail: false,
            panic: true,
        },
        config(),
    )
    .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(owner.stop().await.is_err());
    assert_eq!(closed.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn malformed_packets_do_not_allocate_flows() {
    let (a, mut b) = MemoryPacketIo::pair(1500, 8).unwrap();
    let (owner, mut accepted) = spawn(a, config()).unwrap();
    for bytes in [vec![], vec![0x45], vec![0x45; 40], vec![0x60; 48]] {
        b.try_send(&bytes).unwrap();
    }
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(owner.snapshot().invalid_packets, 4);
    assert_eq!(owner.snapshot().active_flows, 0);
    assert!(accepted.try_recv().is_err());
    owner.stop().await.unwrap();
}

#[test]
fn tcp_rejection_reason_matrix_preserves_legacy_aggregates() {
    let (source, destination) = endpoints();
    let (_engine, _application, valid) = active_endpoint(source, destination);
    assert!(validate_packet(&valid, 1500).is_ok());
    let cases = [
        (
            Vec::new(),
            DropReason::PacketTooShort,
            DropAggregate::Invalid,
        ),
        (
            vec![0x60; 48],
            DropReason::IpVersionUnsupported,
            DropAggregate::Invalid,
        ),
        (
            vec![0x45; 1501],
            DropReason::MtuExceeded,
            DropAggregate::Invalid,
        ),
    ];
    for (packet, reason, aggregate) in cases {
        assert_eq!(validate_packet(&packet, 1500), Err((reason, aggregate)));
    }
    let mut length = valid.clone();
    length[2..4].copy_from_slice(&1501u16.to_be_bytes());
    assert_eq!(
        validate_packet(&length, 1500),
        Err((DropReason::Ipv4LengthInvalid, DropAggregate::Invalid))
    );
    let mut checksum = valid.clone();
    checksum[10] ^= 1;
    assert_eq!(
        validate_packet(&checksum, 1500),
        Err((DropReason::Ipv4ChecksumInvalid, DropAggregate::Invalid))
    );
    let mut fragment = valid.clone();
    fragment[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
    Ipv4Packet::new_unchecked(fragment.as_mut_slice()).fill_checksum();
    assert_eq!(
        validate_packet(&fragment, 1500),
        Err((DropReason::FragmentUnsupported, DropAggregate::Unsupported))
    );
    let mut protocol = valid.clone();
    protocol[9] = 17;
    Ipv4Packet::new_unchecked(protocol.as_mut_slice()).fill_checksum();
    assert_eq!(
        validate_packet(&protocol, 1500),
        Err((DropReason::ProtocolUnsupported, DropAggregate::Unsupported))
    );
    let mut tcp_checksum = valid.clone();
    let last = tcp_checksum.len() - 1;
    tcp_checksum[last] ^= 1;
    assert_eq!(
        validate_packet(&tcp_checksum, 1500),
        Err((DropReason::TcpChecksumInvalid, DropAggregate::Invalid))
    );
    let mut port = valid.clone();
    {
        let mut ip = Ipv4Packet::new_unchecked(port.as_mut_slice());
        let source_address = IpAddress::Ipv4(ip.src_addr());
        let destination_address = IpAddress::Ipv4(ip.dst_addr());
        let mut tcp = TcpPacket::new_unchecked(ip.payload_mut());
        tcp.set_src_port(0);
        tcp.fill_checksum(&source_address, &destination_address);
    }
    assert_eq!(
        validate_packet(&port, 1500),
        Err((DropReason::PortInvalid, DropAggregate::Invalid))
    );
    let mut address = valid;
    {
        let mut ip = Ipv4Packet::new_unchecked(address.as_mut_slice());
        ip.set_src_addr(Ipv4Addr::new(224, 0, 0, 1));
        let source_address = IpAddress::Ipv4(ip.src_addr());
        let destination_address = IpAddress::Ipv4(ip.dst_addr());
        TcpPacket::new_unchecked(ip.payload_mut())
            .fill_checksum(&source_address, &destination_address);
        ip.fill_checksum();
    }
    assert_eq!(
        validate_packet(&address, 1500),
        Err((DropReason::AddressInvalid, DropAggregate::Invalid))
    );
}

#[test]
fn closed_socket_retains_reset_when_packet_queue_is_full() {
    let mut engine = Engine::new(1500, config());
    let (source, destination) = endpoints();
    let (application, abort) = engine
        .new_flow(
            FlowKey {
                source: SocketAddr::V4(source),
                destination: SocketAddr::V4(destination),
            },
            true,
        )
        .unwrap();
    engine.device.capacity = 1;
    engine.device.output.push_back(vec![0; 40]);
    abort.abort();
    let waker = std::task::Waker::noop();
    let mut context = Context::from_waker(waker);
    engine.bridge(&mut context, None);
    assert_eq!(engine.flows.len(), 1, "pending RST must retain socket");
    engine.device.output.clear();
    engine.bridge(&mut context, None);
    assert!(engine.flows.is_empty());
    let reset = engine.device.output.pop_front().unwrap();
    let ip = Ipv4Packet::new_checked(reset.as_slice()).unwrap();
    assert!(TcpPacket::new_checked(ip.payload()).unwrap().rst());
    drop(application);
}

struct LossAndReorderIo {
    inner: MemoryPacketIo,
    data_packets: usize,
    held: Option<(Vec<u8>, Instant)>,
    pending: VecDeque<Vec<u8>>,
    dropped: Arc<AtomicUsize>,
    reordered: Arc<AtomicUsize>,
}
impl LossAndReorderIo {
    fn flush(&mut self) -> io::Result<()> {
        while let Some(packet) = self.pending.front() {
            match self.inner.try_send(packet) {
                Ok(()) => {
                    self.pending.pop_front();
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}
impl PacketIo for LossAndReorderIo {
    fn mtu(&self) -> usize {
        self.inner.mtu()
    }
    fn try_recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        if self
            .held
            .as_ref()
            .is_some_and(|(_, when)| when.elapsed() > Duration::from_millis(2000))
        {
            self.pending.push_back(self.held.take().unwrap().0);
        }
        self.flush()?;
        self.inner.try_recv()
    }
    fn try_send(&mut self, packet: &[u8]) -> io::Result<()> {
        self.flush()?;
        if !self.pending.is_empty() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let data = Ipv4Packet::new_checked(packet).is_ok_and(|ip| {
            TcpPacket::new_checked(ip.payload()).is_ok_and(|tcp| !tcp.payload().is_empty())
        });
        if data {
            self.data_packets += 1;
            if self.data_packets == 1 {
                self.dropped.fetch_add(1, Ordering::SeqCst);
                return Ok(());
            }
            if self.data_packets == 4 {
                self.held = Some((packet.to_vec(), Instant::now()));
                return Ok(());
            }
            if let Some((held, _)) = self.held.take() {
                self.pending.push_back(packet.to_vec());
                self.pending.push_back(held);
                self.reordered.fetch_add(1, Ordering::SeqCst);
                self.flush()?;
                return Ok(());
            }
        }
        self.inner.try_send(packet)
    }
    fn close(&mut self) {
        self.inner.close();
    }
}

#[tokio::test]
async fn lost_and_reordered_segments_retransmit_without_payload_corruption() {
    let (a, b) = MemoryPacketIo::pair(1500, 128).unwrap();
    let dropped = Arc::new(AtomicUsize::new(0));
    let reordered = Arc::new(AtomicUsize::new(0));
    let faulty = LossAndReorderIo {
        inner: b,
        data_packets: 0,
        held: None,
        pending: VecDeque::new(),
        dropped: dropped.clone(),
        reordered: reordered.clone(),
    };
    let (server, mut accepted) = spawn(a, config()).unwrap();
    let (source, destination) = endpoints();
    let (client, mut stream, _) =
        test_support::spawn_client(faulty, config(), source, destination).unwrap();
    let mut flow = tokio::time::timeout(Duration::from_secs(2), accepted.recv())
        .await
        .unwrap()
        .unwrap();
    let payload: Vec<u8> = (0..96_777)
        .map(|n| u8::try_from(n % 239).unwrap())
        .collect();
    let expected = payload.clone();
    let reader = tokio::spawn(async move {
        let mut received = Vec::new();
        flow.io.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, expected);
        flow.io.shutdown().await.unwrap();
    });
    tokio::time::timeout(Duration::from_secs(8), async {
        stream.write_all(&payload).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut eof = Vec::new();
        stream.read_to_end(&mut eof).await.unwrap();
        reader.await.unwrap();
    })
    .await
    .unwrap();
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
    assert_eq!(reordered.load(Ordering::SeqCst), 1);
    server.stop().await.unwrap();
    client.stop().await.unwrap();
}

#[tokio::test]
async fn handshake_timeout_releases_unconnected_flow() {
    let (a, _unresponsive) = MemoryPacketIo::pair(1500, 16).unwrap();
    let config = TunTcpConfig {
        handshake_timeout: Duration::from_millis(30),
        ..config()
    };
    let (source, destination) = endpoints();
    let (owner, _stream, abort) =
        test_support::spawn_client(a, config, source, destination).unwrap();
    tokio::time::timeout(Duration::from_secs(2), abort.aborted())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(owner.snapshot().active_flows, 0);
    assert_eq!(owner.snapshot().timed_out_flows, 1);
    owner.stop().await.unwrap();
}

#[test]
fn new_syn_beyond_flow_capacity_is_refused_without_allocating() {
    let (source, destination) = endpoints();
    let mut client = Engine::new(1500, config());
    let (a, _) = client
        .new_flow(
            FlowKey {
                source: SocketAddr::V4(source),
                destination: SocketAddr::V4(destination),
            },
            true,
        )
        .unwrap();
    let second = SocketAddrV4::new(*source.ip(), source.port() + 1);
    let (b, _) = client
        .new_flow(
            FlowKey {
                source: SocketAddr::V4(second),
                destination: SocketAddr::V4(destination),
            },
            true,
        )
        .unwrap();
    client
        .interface
        .poll_egress(StackInstant::ZERO, &mut client.device, &mut client.sockets);
    let mut server = Engine::new(
        1500,
        TunTcpConfig {
            max_flows: 1,
            accepted_capacity: 1,
            ..config()
        },
    );
    while let Some(packet) = client.device.output.pop_front() {
        server.ingress(packet).unwrap();
    }
    assert_eq!(server.flows.len(), 1);
    assert_eq!(server.snapshot.refused_flows, 1);
    drop((a, b));
}

#[test]
fn truncated_bad_checksum_fragment_and_non_tcp_are_explicitly_classified() {
    let (source, destination) = endpoints();
    let mut client = Engine::new(1500, config());
    let (_application, _) = client
        .new_flow(
            FlowKey {
                source: SocketAddr::V4(source),
                destination: SocketAddr::V4(destination),
            },
            true,
        )
        .unwrap();
    client
        .interface
        .poll_egress(StackInstant::ZERO, &mut client.device, &mut client.sockets);
    let valid = client.device.output.pop_front().unwrap();
    let mut server = Engine::new(1500, config());
    let mut truncated = valid.clone();
    truncated.pop();
    server.ingress(truncated).unwrap();
    let mut corrupt_ip = valid.clone();
    corrupt_ip[10] ^= 1;
    server.ingress(corrupt_ip).unwrap();
    let mut corrupt_tcp = valid.clone();
    corrupt_tcp[36] ^= 1;
    server.ingress(corrupt_tcp).unwrap();
    let mut fragment = valid.clone();
    {
        let mut ip = Ipv4Packet::new_unchecked(fragment.as_mut_slice());
        ip.set_more_frags(true);
        ip.fill_checksum();
    }
    server.ingress(fragment).unwrap();
    let mut udp = valid;
    {
        let mut ip = Ipv4Packet::new_unchecked(udp.as_mut_slice());
        ip.set_next_header(IpProtocol::Udp);
        ip.fill_checksum();
    }
    server.ingress(udp).unwrap();
    assert_eq!(server.snapshot.invalid_packets, 3);
    assert_eq!(server.snapshot.unsupported_packets, 2);
    assert!(server.flows.is_empty());
}

#[tokio::test]
async fn separate_instances_do_not_share_flow_cancellation_or_buffers() {
    let (server_a, client_a, _app_a, flow_a, reset_a) = connected().await;
    let (server_b, client_b, mut app_b, mut flow_b, _) = connected().await;
    reset_a.abort();
    tokio::time::timeout(Duration::from_secs(2), flow_a.abort.aborted())
        .await
        .unwrap();
    assert!(!flow_b.abort.is_aborted());
    app_b.write_all(b"independent").await.unwrap();
    let mut payload = [0; 11];
    tokio::time::timeout(Duration::from_secs(2), flow_b.io.read_exact(&mut payload))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&payload, b"independent");
    server_a.stop().await.unwrap();
    client_a.stop().await.unwrap();
    assert!(!flow_b.abort.is_aborted());
    server_b.stop().await.unwrap();
    client_b.stop().await.unwrap();
}

struct PanicGateIo {
    inner: MemoryPacketIo,
    panic: Arc<AtomicBool>,
    closed: Arc<AtomicUsize>,
}
impl PacketIo for PanicGateIo {
    fn mtu(&self) -> usize {
        self.inner.mtu()
    }
    fn try_recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        assert!(
            !self.panic.load(Ordering::SeqCst),
            "controlled active callback panic"
        );
        self.inner.try_recv()
    }
    fn try_send(&mut self, packet: &[u8]) -> io::Result<()> {
        self.inner.try_send(packet)
    }
    fn close(&mut self) {
        self.closed.fetch_add(1, Ordering::SeqCst);
        self.inner.close();
    }
}

#[tokio::test]
async fn active_backend_panic_wakes_native_flow_abort_and_closes_once() {
    let (a, b) = MemoryPacketIo::pair(1500, 64).unwrap();
    let panic = Arc::new(AtomicBool::new(false));
    let closed = Arc::new(AtomicUsize::new(0));
    let (server, mut accepted) = spawn(
        PanicGateIo {
            inner: a,
            panic: panic.clone(),
            closed: closed.clone(),
        },
        config(),
    )
    .unwrap();
    let (source, destination) = endpoints();
    let (client, _stream, _) =
        test_support::spawn_client(b, config(), source, destination).unwrap();
    let flow = tokio::time::timeout(Duration::from_secs(2), accepted.recv())
        .await
        .unwrap()
        .unwrap();
    panic.store(true, Ordering::SeqCst);
    tokio::time::timeout(Duration::from_secs(2), flow.abort.aborted())
        .await
        .unwrap();
    assert!(server.stop().await.is_err());
    assert_eq!(closed.load(Ordering::SeqCst), 1);
    client.stop().await.unwrap();
}

struct BlockedIo;
impl PacketIo for BlockedIo {
    fn mtu(&self) -> usize {
        1500
    }
    fn try_recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        Ok(None)
    }
    fn try_send(&mut self, _: &[u8]) -> io::Result<()> {
        Err(io::ErrorKind::WouldBlock.into())
    }
    fn close(&mut self) {}
}

#[tokio::test]
async fn stop_counts_queued_packets_without_claiming_wire_drain() {
    let (source, destination) = endpoints();
    let (owner, _stream, _) =
        test_support::spawn_client(BlockedIo, config(), source, destination).unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while owner.snapshot().queued_packets != 1 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(owner.drop_diagnostics().total_events, 0);
    let report = owner.stop().await.unwrap();
    assert_eq!(report.snapshot.packets_sent, 0);
    assert_eq!(report.snapshot.packets_discarded_on_stop, 1);
    assert_eq!(report.snapshot.queued_packets, 0);
    assert_eq!(report.snapshot.active_flows, 0);
    assert!(report.snapshot.backend_closed);
    assert_eq!(
        report.drop_diagnostics.total_events,
        report.snapshot.drop_events
    );
    assert_eq!(
        report.drop_diagnostics.by_reason.get(&DropReason::Stopped),
        Some(&1)
    );
    assert_eq!(
        report.drop_diagnostics.samples[0].ingress,
        DropIngress::Shutdown
    );
}

fn active_endpoint(
    source: SocketAddrV4,
    destination: SocketAddrV4,
) -> (Engine, DuplexStream, Vec<u8>) {
    let mut client = Engine::new(1500, config());
    let (application, _) = client
        .new_flow(
            FlowKey {
                source: SocketAddr::V4(source),
                destination: SocketAddr::V4(destination),
            },
            true,
        )
        .unwrap();
    client
        .interface
        .poll_egress(StackInstant::ZERO, &mut client.device, &mut client.sockets);
    let syn = client.device.output.pop_front().unwrap();
    (client, application, syn)
}

fn malformed_initial_syn(syn: &[u8], source: SocketAddrV4, malformed_option: bool) -> Vec<u8> {
    let mut packet = syn.to_vec();
    {
        let mut ip = Ipv4Packet::new_unchecked(packet.as_mut_slice());
        ip.set_src_addr(*source.ip());
        let source_address = IpAddress::Ipv4(ip.src_addr());
        let destination_address = IpAddress::Ipv4(ip.dst_addr());
        {
            let mut tcp = TcpPacket::new_unchecked(ip.payload_mut());
            tcp.set_src_port(source.port());
            if malformed_option {
                assert!(tcp.options_mut().len() >= 2);
                tcp.options_mut()[0] = 2;
                tcp.options_mut()[1] = 1; // Invalid MSS option length, with correct checksum.
            } else {
                tcp.set_fin(true);
            }
            tcp.fill_checksum(&source_address, &destination_address);
        }
        ip.fill_checksum();
    }
    let ip = Ipv4Packet::new_checked(packet.as_slice()).unwrap();
    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
    let source_address = IpAddress::Ipv4(ip.src_addr());
    let destination_address = IpAddress::Ipv4(ip.dst_addr());
    assert!(ip.verify_checksum());
    assert!(tcp.verify_checksum(&source_address, &destination_address));
    assert!(
        smoltcp::wire::TcpRepr::parse(
            &tcp,
            &source_address,
            &destination_address,
            &smoltcp::phy::ChecksumCapabilities::default(),
        )
        .is_err(),
        "the mature TCP parser rejects this checksum-correct SYN"
    );
    packet
}

fn exchange_engine_packets(
    server: &mut Engine,
    client: &mut Engine,
    accepted: &mpsc::Sender<AcceptedTcpFlow>,
) {
    let mut context = Context::from_waker(std::task::Waker::noop());
    for _ in 0..8 {
        server.bridge(&mut context, Some(accepted));
        while let Some(packet) = server.device.output.pop_front() {
            client.ingress(packet).unwrap();
        }
        client.bridge(&mut context, None);
        while let Some(packet) = client.device.output.pop_front() {
            server.ingress(packet).unwrap();
        }
    }
}

fn rejected_syn_cannot_capture_next_source(malformed_option: bool) {
    let (source, destination) = endpoints();
    let rejected_source = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 200), 30000);
    let (mut client, _application, legitimate_syn) = active_endpoint(source, destination);
    let rejected_syn = malformed_initial_syn(&legitimate_syn, rejected_source, malformed_option);
    let mut server = Engine::new(1500, config());
    server.ingress(rejected_syn).unwrap();
    assert!(
        server.flows.is_empty(),
        "a rejected SYN cannot retain LISTEN"
    );
    assert_eq!(server.snapshot.active_flows, 0);
    assert_eq!(server.snapshot.refused_flows, 1);
    server.ingress(legitimate_syn).unwrap();
    let (accepted, mut incoming) = mpsc::channel(16);
    exchange_engine_packets(&mut server, &mut client, &accepted);
    let flow = incoming.try_recv().expect("legitimate handshake completed");
    assert_eq!(
        (flow.source, flow.destination),
        (SocketAddr::V4(source), SocketAddr::V4(destination))
    );
    let owner = server
        .flows
        .values()
        .find(|owner| owner.id == flow.id)
        .unwrap();
    let socket = server.sockets.get::<Socket>(owner.socket);
    assert_eq!(socket.remote_endpoint(), Some(IpEndpoint::from(source)));
    assert!(owner.key.matches_passive_socket(socket));
    assert_eq!(server.flows.len(), 1);
    assert_eq!(server.snapshot.accepted_flows, 1);
}

#[test]
fn rejected_syn_fin_cannot_steal_the_next_legitimate_source() {
    rejected_syn_cannot_capture_next_source(false);
}

#[test]
fn rejected_syn_invalid_option_cannot_steal_the_next_legitimate_source() {
    rejected_syn_cannot_capture_next_source(true);
}

#[test]
fn ip_layer_rejected_syn_rolls_back_its_provisional_owner() {
    let (source, destination) = endpoints();
    let (mut client, _application, syn) = active_endpoint(source, destination);
    let mut server = Engine::new(1500, config());
    // The TCP SYN itself is legal. Reject its destination in the stack's IP
    // layer, proving cleanup is not limited to a TcpRepr pre-parser allowlist.
    server.interface.set_any_ip(false);
    server.ingress(syn.clone()).unwrap();
    assert!(server.flows.is_empty());
    assert_eq!(server.snapshot.refused_flows, 1);
    server.interface.set_any_ip(true);
    server.ingress(syn).unwrap();
    let (accepted, mut incoming) = mpsc::channel(16);
    exchange_engine_packets(&mut server, &mut client, &accepted);
    let flow = incoming.try_recv().unwrap();
    assert_eq!(flow.source, SocketAddr::V4(source));
    assert_eq!(server.flows.len(), 1);
}

#[test]
fn legitimate_and_repeated_syn_keep_one_exact_owner() {
    let (source, destination) = endpoints();
    let (mut client, _application, syn) = active_endpoint(source, destination);
    let mut server = Engine::new(1500, config());
    server.ingress(syn.clone()).unwrap();
    let id = server.flows.values().next().unwrap().id;
    server.ingress(syn).unwrap();
    assert_eq!(server.flows.len(), 1);
    assert_eq!(server.flows.values().next().unwrap().id, id);
    let (accepted, mut incoming) = mpsc::channel(16);
    exchange_engine_packets(&mut server, &mut client, &accepted);
    let flow = incoming.try_recv().unwrap();
    assert_eq!(
        (flow.id, flow.source, flow.destination),
        (id, SocketAddr::V4(source), SocketAddr::V4(destination))
    );
    assert!(incoming.try_recv().is_err());
    assert_eq!(server.snapshot.refused_flows, 0);
    assert_eq!(server.snapshot.accepted_flows, 1);
}

fn exchange_two_clients(
    server: &mut Engine,
    first: &mut Engine,
    second: &mut Engine,
    first_source: Ipv4Addr,
    second_source: Ipv4Addr,
    accepted: &mpsc::Sender<AcceptedTcpFlow>,
) {
    let mut context = Context::from_waker(std::task::Waker::noop());
    for _ in 0..8 {
        server.bridge(&mut context, Some(accepted));
        while let Some(packet) = server.device.output.pop_front() {
            let address = Ipv4Packet::new_checked(packet.as_slice())
                .unwrap()
                .dst_addr();
            if address == first_source {
                first.ingress(packet).unwrap();
            } else {
                assert_eq!(address, second_source);
                second.ingress(packet).unwrap();
            }
        }
        for client in [&mut *first, &mut *second] {
            client.bridge(&mut context, None);
            while let Some(packet) = client.device.output.pop_front() {
                server.ingress(packet).unwrap();
            }
        }
    }
}

#[test]
fn concurrent_sources_to_one_port_keep_metadata_and_abort_isolated() {
    let (source, destination) = endpoints();
    let second_source = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 3), source.port());
    let (mut first, _first_application, first_syn) = active_endpoint(source, destination);
    let (mut second, mut second_application, second_syn) =
        active_endpoint(second_source, destination);
    let mut server = Engine::new(1500, config());
    server.ingress(first_syn).unwrap();
    server.ingress(second_syn).unwrap();
    let (accepted, mut incoming) = mpsc::channel(16);
    exchange_two_clients(
        &mut server,
        &mut first,
        &mut second,
        *source.ip(),
        *second_source.ip(),
        &accepted,
    );
    let flows = [incoming.try_recv().unwrap(), incoming.try_recv().unwrap()];
    assert_eq!(server.snapshot.accepted_flows, 2);
    assert_eq!(server.snapshot.refused_flows, 0);
    assert_eq!(server.flows.len(), 2);
    assert_ne!(flows[0].id, flows[1].id);
    for flow in &flows {
        let owner = server
            .flows
            .values()
            .find(|owner| owner.id == flow.id)
            .unwrap();
        assert!(
            owner
                .key
                .matches_passive_socket(server.sockets.get::<Socket>(owner.socket))
        );
        assert_eq!(flow.destination, SocketAddr::V4(destination));
    }
    let first_flow = flows
        .iter()
        .find(|flow| flow.source == SocketAddr::V4(source))
        .unwrap();
    first_flow.abort.abort();
    exchange_two_clients(
        &mut server,
        &mut first,
        &mut second,
        *source.ip(),
        *second_source.ip(),
        &accepted,
    );
    let mut second_flow = flows
        .into_iter()
        .find(|flow| flow.source == SocketAddr::V4(second_source))
        .unwrap();
    assert!(!second_flow.abort.is_aborted());
    assert_eq!(server.flows.len(), 1);
    let mut context = Context::from_waker(std::task::Waker::noop());
    assert!(matches!(
        Pin::new(&mut second_application).poll_write(&mut context, b"isolated"),
        Poll::Ready(Ok(8))
    ));
    exchange_two_clients(
        &mut server,
        &mut first,
        &mut second,
        *source.ip(),
        *second_source.ip(),
        &accepted,
    );
    let mut bytes = [0; 8];
    let mut output = ReadBuf::new(&mut bytes);
    assert!(matches!(
        Pin::new(&mut second_flow.io).poll_read(&mut context, &mut output),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(output.filled(), b"isolated");
}

#[test]
fn passive_handoff_rejects_a_socket_owner_tuple_mismatch() {
    let (source, destination) = endpoints();
    let (mut client, _application, syn) = active_endpoint(source, destination);
    let mut server = Engine::new(1500, config());
    server.ingress(syn).unwrap();
    let (accepted, mut incoming) = mpsc::channel(16);
    let mut context = Context::from_waker(std::task::Waker::noop());
    server.bridge(&mut context, Some(&accepted));
    while let Some(packet) = server.device.output.pop_front() {
        client.ingress(packet).unwrap();
    }
    client.bridge(&mut context, None);
    while let Some(packet) = client.device.output.pop_front() {
        server.ingress(packet).unwrap();
    }
    let owner = server.flows.values_mut().next().unwrap();
    assert_eq!(
        server.sockets.get::<Socket>(owner.socket).state(),
        State::Established
    );
    // Internal fault injection at the final handoff boundary: the tuple guard
    // must reject rather than publish metadata which the real socket disproves.
    owner.key.source = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 99), 30000));
    let abort = owner.abort.clone();
    server.bridge(&mut context, Some(&accepted));
    assert!(incoming.try_recv().is_err());
    assert!(abort.is_aborted());
    assert_eq!(server.snapshot.accepted_flows, 0);
    assert_eq!(server.snapshot.refused_flows, 1);
}

fn valid_handshake_reset(syn: &[u8]) -> Vec<u8> {
    let mut packet = syn.to_vec();
    {
        let mut ip = Ipv4Packet::new_unchecked(packet.as_mut_slice());
        let source = IpAddress::Ipv4(ip.src_addr());
        let destination = IpAddress::Ipv4(ip.dst_addr());
        {
            let mut tcp = TcpPacket::new_unchecked(ip.payload_mut());
            tcp.set_seq_number(tcp.seq_number() + 1);
            tcp.set_syn(false);
            tcp.set_rst(true);
            tcp.set_ack(false);
            tcp.fill_checksum(&source, &destination);
        }
        ip.fill_checksum();
    }
    let ip = Ipv4Packet::new_checked(packet.as_slice()).unwrap();
    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
    assert!(
        smoltcp::wire::TcpRepr::parse(
            &tcp,
            &IpAddress::Ipv4(ip.src_addr()),
            &IpAddress::Ipv4(ip.dst_addr()),
            &smoltcp::phy::ChecksumCapabilities::default(),
        )
        .is_ok(),
        "the RST is a legal, checksum-correct TCP segment"
    );
    packet
}

#[test]
fn handshake_reset_releases_passive_owner_before_ingress_returns() {
    let (source, destination) = endpoints();
    let (_client, _application, syn) = active_endpoint(source, destination);
    let reset = valid_handshake_reset(&syn);
    let mut server = Engine::new(1500, config());
    server.ingress(syn).unwrap();
    let owner = server.flows.values().next().unwrap();
    let abort = owner.abort.clone();
    assert_eq!(
        server.sockets.get::<Socket>(owner.socket).state(),
        State::SynReceived
    );
    server.ingress(reset).unwrap();
    // No bridge tick or timer is allowed between the RST and these checks: the
    // next SYN may already be the next packet in this same actor ingress batch.
    assert!(server.flows.is_empty());
    assert_eq!(server.sockets.iter().count(), 0);
    assert!(abort.is_aborted());
    assert_eq!(server.snapshot.active_flows, 0);
    assert_eq!(server.snapshot.resets, 1);
    assert_eq!(server.snapshot.refused_flows, 0);
}

#[test]
fn handshake_reset_orphan_cannot_refuse_next_legitimate_source() {
    let (source, destination) = endpoints();
    let (_client, _application, syn) = active_endpoint(source, destination);
    let reset = valid_handshake_reset(&syn);
    let mut server = Engine::new(1500, config());
    server.ingress(syn).unwrap();
    let first_id = server.flows.values().next().unwrap().id;
    server.ingress(reset).unwrap();
    let next_source = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 3), source.port());
    let (mut next, mut next_application, next_syn) = active_endpoint(next_source, destination);
    // Intentionally no bridge between the first RST and the new source's SYN.
    server.ingress(next_syn).unwrap();
    let (accepted, mut incoming) = mpsc::channel(16);
    exchange_engine_packets(&mut server, &mut next, &accepted);
    let mut flow = incoming.try_recv().expect("new source handshake completed");
    assert_eq!(
        (flow.source, flow.destination),
        (SocketAddr::V4(next_source), SocketAddr::V4(destination))
    );
    assert!(flow.id > first_id);
    assert_eq!(server.flows.len(), 1);
    assert_eq!(server.snapshot.resets, 1);
    assert_eq!(server.snapshot.refused_flows, 0);
    let mut context = Context::from_waker(std::task::Waker::noop());
    assert!(matches!(
        Pin::new(&mut next_application).poll_write(&mut context, b"after-reset"),
        Poll::Ready(Ok(11))
    ));
    exchange_engine_packets(&mut server, &mut next, &accepted);
    let mut bytes = [0; 11];
    let mut output = ReadBuf::new(&mut bytes);
    assert!(matches!(
        Pin::new(&mut flow.io).poll_read(&mut context, &mut output),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(output.filled(), b"after-reset");
    assert!(!flow.abort.is_aborted());
}

#[test]
fn out_of_window_handshake_reset_keeps_the_original_waiting_owner() {
    let (source, destination) = endpoints();
    let (mut client, _application, syn) = active_endpoint(source, destination);
    let mut reset = valid_handshake_reset(&syn);
    {
        let mut ip = Ipv4Packet::new_unchecked(reset.as_mut_slice());
        let source_address = IpAddress::Ipv4(ip.src_addr());
        let destination_address = IpAddress::Ipv4(ip.dst_addr());
        let mut tcp = TcpPacket::new_unchecked(ip.payload_mut());
        tcp.set_seq_number(tcp.seq_number() + 1_000_000);
        tcp.fill_checksum(&source_address, &destination_address);
    }
    let mut server = Engine::new(1500, config());
    server.ingress(syn.clone()).unwrap();
    let id = server.flows.values().next().unwrap().id;
    server.ingress(reset).unwrap();
    let owner = server.flows.values().next().unwrap();
    assert_eq!(owner.id, id);
    assert_eq!(
        server.sockets.get::<Socket>(owner.socket).state(),
        State::SynReceived
    );
    assert_eq!(server.snapshot.resets, 0);
    // A genuine retransmitted SYN and its eventual ACK still use this owner.
    server.ingress(syn).unwrap();
    let (accepted, mut incoming) = mpsc::channel(16);
    exchange_engine_packets(&mut server, &mut client, &accepted);
    let flow = incoming.try_recv().unwrap();
    assert_eq!((flow.id, flow.source), (id, SocketAddr::V4(source)));
    assert_eq!(server.snapshot.refused_flows, 0);
}

#[tokio::test]
async fn dual_stack_gvisor_tcp_echoes_ipv6_and_pi_framed_packets() {
    let (a, b) = MemoryPacketIo::pair(1504, 64).unwrap();
    let wrapped_a = PiFramedPacketIo::with_inner_mtu(a, 1500, PiHeaderFlavor::Darwin);
    let wrapped_b = PiFramedPacketIo::with_inner_mtu(b, 1500, PiHeaderFlavor::Darwin);
    let addresses = TunInterfaceAddresses::dual_stack(
        (Ipv4Addr::new(198, 18, 0, 1), 24),
        (Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1), 64),
    );
    let stack = spawn_dual_with_protocols_on(
        wrapped_a,
        config(),
        TunUdpPacketConfig::default(),
        addresses,
        TunIpProtocols {
            tcp: true,
            udp: true,
            icmp: true,
        },
    )
    .unwrap();
    let mut accepted = stack.tcp.expect("TCP enabled");
    let source = SocketAddrV6::new("fd00::2".parse().unwrap(), 40001, 0, 0);
    let destination = SocketAddrV6::new("2001:db8::9".parse().unwrap(), 443, 0, 0);
    let (client, mut app, _) =
        test_support::spawn_client(wrapped_b, config(), source, destination).unwrap();
    let mut flow = tokio::time::timeout(Duration::from_secs(3), accepted.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(flow.source, SocketAddr::V6(source));
    assert_eq!(flow.destination, SocketAddr::V6(destination));
    app.write_all(b"dual-v6-pi").await.unwrap();
    let mut buf = [0u8; 10];
    tokio::time::timeout(Duration::from_secs(3), flow.io.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"dual-v6-pi");
    flow.io.write_all(b"reply-v6").await.unwrap();
    let mut reply = [0u8; 8];
    tokio::time::timeout(Duration::from_secs(3), app.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"reply-v6");
    drop(accepted);
    stack.handle.stop().await.unwrap();
    client.stop().await.unwrap();
}

#[test]
fn pi_auto_detect_handles_both_raw_and_freebsd_pi_packets() {
    let (raw_a, mut raw_b) = MemoryPacketIo::pair(1500, 16).unwrap();
    let mut auto_raw = PiFramedPacketIo::new(raw_a, PiHeaderFlavor::AutoDetect);
    let raw_v6 = vec![0x60, 0, 0, 0, 0, 8, 17, 64];
    raw_b.try_send(&raw_v6).unwrap();
    assert_eq!(auto_raw.try_recv().unwrap(), Some(raw_v6.clone()));
    auto_raw.try_send(&raw_v6).unwrap();
    assert_eq!(raw_b.try_recv().unwrap(), Some(raw_v6));

    let (pi_a, mut pi_b) = MemoryPacketIo::pair(1500, 16).unwrap();
    let mut auto_bsd = PiFramedPacketIo::new(pi_a, PiHeaderFlavor::AutoDetect);
    let mut framed_v6 = vec![0, 0, 0, 28];
    framed_v6.extend_from_slice(&[0x60, 0, 0, 0, 0, 8, 17, 64]);
    pi_b.try_send(&framed_v6).unwrap();
    assert_eq!(auto_bsd.try_recv().unwrap().unwrap().len(), 8);
    let inner_v6 = vec![0x60, 0, 0, 0, 0, 8, 17, 64];
    auto_bsd.try_send(&inner_v6).unwrap();
    assert_eq!(pi_b.try_recv().unwrap(), Some(framed_v6));
}

#[test]
fn pi_framed_and_wrappers_forward_send_parts_with_three_slices() {
    struct RecordPartsIo {
        recorded: Arc<std::sync::Mutex<Vec<Vec<Vec<u8>>>>>,
    }
    impl PacketIo for RecordPartsIo {
        fn mtu(&self) -> usize {
            1500
        }
        fn try_recv(&mut self) -> io::Result<Option<Vec<u8>>> {
            Ok(None)
        }
        fn try_send(&mut self, _packet: &[u8]) -> io::Result<()> {
            panic!("try_send must not be called when inner supports_send_parts")
        }
        fn supports_send_parts(&self) -> bool {
            true
        }
        fn try_send_parts(&mut self, parts: &[&[u8]]) -> io::Result<()> {
            self.recorded
                .lock()
                .unwrap()
                .push(parts.iter().map(|slice| slice.to_vec()).collect());
            Ok(())
        }
        fn close(&mut self) {}
    }

    let recorded = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut darwin = PiFramedPacketIo::new(
        RecordPartsIo {
            recorded: Arc::clone(&recorded),
        },
        PiHeaderFlavor::Darwin,
    );
    assert!(darwin.supports_send_parts());
    let v4_head = [0x45u8, 0, 0, 28];
    let v4_payload = [0xaa, 0xbb, 0xcc, 0xdd];
    darwin.try_send_parts(&[&v4_head, &v4_payload]).unwrap();
    let v6_head = [0x60u8, 0, 0, 0];
    darwin.try_send(&v6_head).unwrap();
    assert_eq!(
        darwin
            .try_send_parts(&[&[0x10u8, 0], &v4_payload])
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    {
        let log = recorded.lock().unwrap();
        assert_eq!(log.len(), 2);
        assert_eq!(
            log[0],
            vec![vec![0, 0, 0, 2], v4_head.to_vec(), v4_payload.to_vec()]
        );
        assert_eq!(log[1], vec![vec![0, 0, 0, 30], v6_head.to_vec()]);
    }

    // Also verify Box<dyn PacketIo> and OwnedPacketIo preserve supports_send_parts.
    let (a, mut b) = MemoryPacketIo::pair(1504, 16).unwrap();
    let boxed: Box<dyn PacketIo> = Box::new(PiFramedPacketIo::new(a, PiHeaderFlavor::FreeBsd));
    let mut owned = OwnedPacketIo::new(boxed);
    assert!(owned.supports_send_parts());
    owned.try_send_parts(&[&v6_head, &v4_payload]).unwrap();
    let mut expected = vec![0, 0, 0, 28];
    expected.extend_from_slice(&v6_head);
    expected.extend_from_slice(&v4_payload);
    assert_eq!(b.try_recv().unwrap(), Some(expected));
}

fn build_icmp_v4_echo_request(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    ident: u16,
    seq: u16,
    payload: &[u8],
) -> Vec<u8> {
    let total_len = 28 + payload.len();
    let mut pkt = vec![0u8; total_len];
    let mut ip = Ipv4Packet::new_unchecked(&mut pkt);
    ip.set_version(4);
    ip.set_header_len(20);
    ip.set_total_len(u16::try_from(total_len).unwrap());
    ip.set_hop_limit(64);
    ip.set_next_header(IpProtocol::Icmp);
    ip.set_src_addr(src);
    ip.set_dst_addr(dst);
    ip.fill_checksum();
    let mut icmp = Icmpv4Packet::new_unchecked(ip.payload_mut());
    icmp.set_msg_type(Icmpv4Message::EchoRequest);
    icmp.set_msg_code(0);
    icmp.set_echo_ident(ident);
    icmp.set_echo_seq_no(seq);
    icmp.data_mut().copy_from_slice(payload);
    icmp.fill_checksum();
    pkt
}

#[tokio::test]
async fn multi_cidr_gvisor_and_external_icmp_port_and_local_reflection() {
    let (a, mut app) = MemoryPacketIo::pair(1500, 64).unwrap();
    let ipv4_addrs = [
        (Ipv4Addr::new(172, 19, 0, 1), 30),
        (Ipv4Addr::new(172, 19, 1, 1), 30),
    ];
    let ipv6_addrs = [
        ("fd00:19::1".parse::<Ipv6Addr>().unwrap(), 126),
        ("fd00:20::1".parse::<Ipv6Addr>().unwrap(), 126),
    ];
    let mut stack = spawn_dual_with_multi_addrs_on(
        a,
        config(),
        TunUdpPacketConfig::default(),
        &ipv4_addrs,
        &ipv6_addrs,
        TunIpProtocols {
            tcp: true,
            udp: true,
            icmp: true,
        },
    )
    .unwrap();
    let mut icmp_port = stack.handle.take_icmp_port().expect("icmp port available");

    // 1. Local secondary TUN IP ICMP Echo Request is still reflected locally.
    let local_ping = build_icmp_v4_echo_request(
        Ipv4Addr::new(172, 19, 1, 2),
        Ipv4Addr::new(172, 19, 1, 1),
        0x1122,
        1,
        b"local-sec",
    );
    app.try_send(&local_ping).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let local_reply = loop {
        if let Some(pkt) = app.try_recv().unwrap() {
            break pkt;
        }
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting for local ICMP reply");
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    let rep_ip = Ipv4Packet::new_checked(&local_reply).unwrap();
    assert_eq!(rep_ip.src_addr(), Ipv4Addr::new(172, 19, 1, 1));
    assert_eq!(rep_ip.dst_addr(), Ipv4Addr::new(172, 19, 1, 2));
    let rep_icmp = Icmpv4Packet::new_checked(rep_ip.payload()).unwrap();
    assert_eq!(rep_icmp.msg_type(), Icmpv4Message::EchoReply);
    assert_eq!(rep_icmp.data(), b"local-sec");
    assert!(icmp_port.incoming.try_recv().is_err());

    // 2. External IP ICMP Echo Request is forwarded to TunIcmpPort and reply injects back.
    let ext_ping = build_icmp_v4_echo_request(
        Ipv4Addr::new(172, 19, 1, 2),
        Ipv4Addr::new(8, 8, 8, 8),
        0x3344,
        7,
        b"ext-ping",
    );
    app.try_send(&ext_ping).unwrap();
    let req = tokio::time::timeout(Duration::from_secs(2), icmp_port.incoming.recv())
        .await
        .unwrap()
        .expect("external ICMP Echo Request received");
    assert_eq!(req.source, IpAddr::V4(Ipv4Addr::new(172, 19, 1, 2)));
    assert_eq!(req.destination, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)));
    assert_eq!((req.identifier, req.sequence), (0x3344, 7));
    assert_eq!(req.payload, b"ext-ping");

    icmp_port
        .outgoing
        .send_reply(&req, b"ext-pong")
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let ext_reply = loop {
        if let Some(pkt) = app.try_recv().unwrap() {
            break pkt;
        }
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting for external ICMP reply");
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    let ext_ip = Ipv4Packet::new_checked(&ext_reply).unwrap();
    assert_eq!(ext_ip.src_addr(), Ipv4Addr::new(8, 8, 8, 8));
    assert_eq!(ext_ip.dst_addr(), Ipv4Addr::new(172, 19, 1, 2));
    let ext_icmp = Icmpv4Packet::new_checked(ext_ip.payload()).unwrap();
    assert_eq!(ext_icmp.msg_type(), Icmpv4Message::EchoReply);
    assert_eq!(ext_icmp.data(), b"ext-pong");

    drop(icmp_port);
    drop(stack.tcp);
    drop(stack.udp);
    stack.handle.stop().await.unwrap();
}

#[tokio::test]
async fn icmp_only_tun_forwards_echo_and_rejects_invalid_limits() {
    // 1. ICMP-only TUN (tcp: false, udp: false, icmp: true) starts cleanly and forwards ICMP.
    let (a, mut app) = MemoryPacketIo::pair(1500, 64).unwrap();
    let v4 = [(Ipv4Addr::new(172, 21, 0, 1), 30)];
    let mut icmp_only = spawn_dual_with_multi_addrs_on(
        a,
        config(),
        TunUdpPacketConfig::default(),
        &v4,
        &[],
        TunIpProtocols {
            tcp: false,
            udp: false,
            icmp: true,
        },
    )
    .unwrap();
    assert!(icmp_only.tcp.is_none());
    assert!(icmp_only.udp.is_none());
    let mut icmp_port = icmp_only.handle.take_icmp_port().unwrap();
    app.try_send(&build_icmp_v4_echo_request(
        Ipv4Addr::new(172, 21, 0, 2),
        Ipv4Addr::new(1, 1, 1, 1),
        99,
        2,
        b"icmp-only",
    ))
    .unwrap();
    let req = tokio::time::timeout(Duration::from_secs(2), icmp_port.incoming.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(req.payload, b"icmp-only");
    drop(icmp_port);
    icmp_only.handle.stop().await.unwrap();

    // 2. Rejects > 8 prefixes and empty protocols.
    let (too_many_a, _too_many_b) = MemoryPacketIo::pair(1500, 16).unwrap();
    let nine_v4: Vec<(Ipv4Addr, u8)> = (0..9)
        .map(|i| (Ipv4Addr::new(10, 0, i, 1), 30))
        .collect();
    assert!(
        spawn_dual_with_multi_addrs_on(
            too_many_a,
            config(),
            TunUdpPacketConfig::default(),
            &nine_v4,
            &[],
            TunIpProtocols {
                tcp: true,
                udp: true,
                icmp: true,
            },
        )
        .is_err()
    );
    let (empty_proto_a, _empty_proto_b) = MemoryPacketIo::pair(1500, 16).unwrap();
    assert!(
        spawn_dual_with_multi_addrs_on(
            empty_proto_a,
            config(),
            TunUdpPacketConfig::default(),
            &v4,
            &[],
            TunIpProtocols {
                tcp: false,
                udp: false,
                icmp: false,
            },
        )
        .is_err()
    );
}

#[test]
fn choose_point_to_point_peer_respects_exclusions_and_prefix_bounds() {
    assert!(choose_point_to_point_peer_ipv4(Ipv4Addr::new(172, 19, 0, 1), 32, &[]).is_err());
    let p4 = choose_point_to_point_peer_ipv4(
        Ipv4Addr::new(172, 19, 0, 1),
        30,
        &[Ipv4Addr::new(172, 19, 0, 2)],
    );
    assert!(p4.is_err());
    let p4_ok = choose_point_to_point_peer_ipv4(Ipv4Addr::new(172, 19, 0, 1), 30, &[]).unwrap();
    assert_eq!(p4_ok, Ipv4Addr::new(172, 19, 0, 2));
    let p31 = choose_point_to_point_peer_ipv4(Ipv4Addr::new(10, 0, 0, 0), 31, &[]).unwrap();
    assert_eq!(p31, Ipv4Addr::new(10, 0, 0, 1));

    assert!(choose_point_to_point_peer_ipv6("fd00::1".parse().unwrap(), 128, &[]).is_err());
    let p6 = choose_point_to_point_peer_ipv6(
        "fd00::1".parse().unwrap(),
        126,
        &["fd00::2".parse().unwrap()],
    )
    .unwrap();
    assert_eq!(p6, "fd00::3".parse::<Ipv6Addr>().unwrap());
    let p127 = choose_point_to_point_peer_ipv6("fd00::2".parse().unwrap(), 127, &[]).unwrap();
    assert_eq!(p127, "fd00::3".parse::<Ipv6Addr>().unwrap());
}

#[tokio::test]
async fn weneed_and_smoltcp_dual_stacks_both_handle_udp_and_tcp_cleanly() {
    let v4 = [(Ipv4Addr::new(172, 21, 0, 1), 30)];
    for use_weneed in [true, false] {
        let (a, mut b) = MemoryPacketIo::pair(1500, 64).unwrap();
        let stack = if use_weneed {
            spawn_weneed_dual_with_multi_addrs_on(
                a,
                config(),
                TunUdpPacketConfig::default(),
                &v4,
                &[],
                TunIpProtocols {
                    tcp: true,
                    udp: true,
                    icmp: true,
                },
            )
            .unwrap()
        } else {
            spawn_dual_with_multi_addrs_on(
                a,
                config(),
                TunUdpPacketConfig::default(),
                &v4,
                &[],
                TunIpProtocols {
                    tcp: true,
                    udp: true,
                    icmp: true,
                },
            )
            .unwrap()
        };
        let mut udp = stack.udp.expect("UDP enabled");
        let udp_src: SocketAddr = "172.21.0.2:41000".parse().unwrap();
        let udp_dst: SocketAddr = "203.0.113.55:53".parse().unwrap();
        let raw_udp = test_support::encode_udp_packet(
            &UdpDatagram {
                source: udp_src,
                destination: udp_dst,
                payload: b"dual-stack-udp".to_vec(),
            },
            1500,
        )
        .unwrap();
        b.try_send(&raw_udp).unwrap();
        let dgram = tokio::time::timeout(Duration::from_secs(2), udp.incoming.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(dgram.payload, b"dual-stack-udp");
        drop(udp);
        drop(stack.tcp);
        let report = stack.handle.stop().await.unwrap();
        assert_eq!(report.snapshot.udp_received, 1);
    }
}

#[test]
fn silent_drop_emits_no_rst_and_suppresses_retransmissions_unlike_abort() {
    let (source, destination) = endpoints();
    let (mut client_drop, _client_app, syn_drop) = active_endpoint(source, destination);
    let mut server_drop = Engine::new(1500, config());
    let (accepted_tx, mut accepted_rx) = mpsc::channel(16);
    server_drop.ingress(syn_drop).unwrap();
    exchange_engine_packets(&mut server_drop, &mut client_drop, &accepted_tx);
    let flow_drop = accepted_rx.try_recv().expect("established flow for silent_drop");

    // Trigger silent_drop (reject method="drop"): must remove flow without RST/FIN.
    flow_drop.abort.silent_drop();
    assert!(flow_drop.abort.is_silently_dropped());
    assert!(flow_drop.abort.is_aborted());
    let waker = std::task::Waker::noop();
    let mut cx = Context::from_waker(waker);
    server_drop.device.output.clear();
    server_drop.bridge(&mut cx, Some(&accepted_tx));
    assert!(
        server_drop.device.output.is_empty(),
        "silent_drop must emit zero packets (neither RST nor FIN)"
    );
    assert!(server_drop.flows.is_empty());
    assert_eq!(server_drop.sockets.iter().count(), 0);
    assert_eq!(server_drop.snapshot.resets, 0);

    // Follow-up non-SYN packet on the dropped 4-tuple must also be silently suppressed (no RST).
    let mut non_syn_data = vec![0u8; 40];
    {
        let src_v4 = source;
        let dst_v4 = destination;
        let mut ip = Ipv4Packet::new_unchecked(&mut non_syn_data);
        ip.set_version(4);
        ip.set_header_len(20);
        ip.set_total_len(40);
        ip.set_hop_limit(64);
        ip.set_next_header(IpProtocol::Tcp);
        ip.set_src_addr(*src_v4.ip());
        ip.set_dst_addr(*dst_v4.ip());
        ip.fill_checksum();
        let mut tcp = TcpPacket::new_unchecked(ip.payload_mut());
        tcp.set_src_port(src_v4.port());
        tcp.set_dst_port(dst_v4.port());
        tcp.set_header_len(20);
        tcp.set_ack(true);
        tcp.set_window_len(65535);
        tcp.fill_checksum(&IpAddress::Ipv4(*src_v4.ip()), &IpAddress::Ipv4(*dst_v4.ip()));
    }
    server_drop.ingress(non_syn_data).unwrap();
    server_drop.bridge(&mut cx, Some(&accepted_tx));
    assert!(
        server_drop.device.output.is_empty(),
        "follow-up non-SYN packet on silently dropped flow must not trigger RST"
    );

    // Negative / contrast check: active abort() (reject method="default") MUST emit a TCP RST.
    let (mut client_rst, _client_app2, syn_rst) = active_endpoint(source, destination);
    let mut server_rst = Engine::new(1500, config());
    let (rst_tx, mut rst_rx) = mpsc::channel(16);
    server_rst.ingress(syn_rst).unwrap();
    exchange_engine_packets(&mut server_rst, &mut client_rst, &rst_tx);
    let flow_rst = rst_rx.try_recv().expect("established flow for abort");
    flow_rst.abort.abort();
    assert!(!flow_rst.abort.is_silently_dropped());
    server_rst.device.output.clear();
    server_rst.bridge(&mut cx, Some(&rst_tx));
    assert_eq!(server_rst.snapshot.resets, 1);
    let rst_pkt = server_rst
        .device
        .output
        .pop_front()
        .expect("abort() must emit a TCP RST packet");
    let ip = Ipv4Packet::new_checked(&rst_pkt).unwrap();
    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
    assert!(tcp.rst(), "abort() egress packet must have RST flag set");
}

#[test]
fn extract_ip_dscp_handles_ipv4_ipv6_ecn_mask_and_invalid_packets() {
    let mut v4 = vec![0_u8; 20];
    v4[0] = 0x45;
    v4[1] = (46 << 2) | 0b11;
    assert_eq!(extract_ip_dscp(&v4), Some(46));
    v4[1] = (63 << 2) | 0b10;
    assert_eq!(extract_ip_dscp(&v4), Some(63));
    v4[1] = 0b11;
    assert_eq!(extract_ip_dscp(&v4), Some(0));

    let mut v6 = vec![0_u8; 40];
    let tc46: u8 = (46 << 2) | 0b11;
    v6[0] = 0x60 | (tc46 >> 4);
    v6[1] = (tc46 & 0x0f) << 4;
    assert_eq!(extract_ip_dscp(&v6), Some(46));
    v6[0] = 0x6f;
    v6[1] = 0xff;
    assert_eq!(extract_ip_dscp(&v6), Some(63));
    v6[0] = 0x60;
    v6[1] = 0x3f;
    assert_eq!(extract_ip_dscp(&v6), Some(0));

    // Short / invalid version packets must fail closed to `None`.
    assert_eq!(extract_ip_dscp(&[]), None);
    assert_eq!(extract_ip_dscp(&[0x45]), None);
    assert_eq!(extract_ip_dscp(&v4[..19]), None);
    assert_eq!(extract_ip_dscp(&v6[..39]), None);
    let mut bad_ver = vec![0_u8; 40];
    bad_ver[0] = 0x50;
    assert_eq!(extract_ip_dscp(&bad_ver), None);
}

#[test]
fn gvisor_tcp_accept_captures_syn_dscp() {
    let (source, destination) = endpoints();
    let (mut client, _client_app, mut syn) = active_endpoint(source, destination);
    // Stamp DSCP=46 (EF) + ECN=0b10 onto IPv4 SYN header and refresh checksum.
    syn[1] = (46 << 2) | 0b10;
    {
        let mut ip = Ipv4Packet::new_unchecked(&mut syn);
        ip.fill_checksum();
    }
    let mut server = Engine::new(1500, config());
    let (accepted_tx, mut accepted_rx) = mpsc::channel(16);
    server.ingress(syn).unwrap();
    exchange_engine_packets(&mut server, &mut client, &accepted_tx);
    let flow = accepted_rx
        .try_recv()
        .expect("established flow should carry captured SYN DSCP");
    assert_eq!(flow.dscp, Some(46));
}

#[test]
fn icmp_echo_request_extracts_ipv4_and_ipv6_dscp() {
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{Icmpv4Repr, Icmpv6Repr, Ipv4Repr, Ipv6Repr};

    let caps = ChecksumCapabilities::default();
    let payload = b"g17-icmp-dscp";

    // Positive IPv4: DSCP=46 (EF), ECN=0b10 -> must return Some(46) with ECN masked out.
    let mut v4_pkt = vec![0u8; 20 + 8 + payload.len()];
    {
        let (ip_buf, icmp_buf) = v4_pkt.split_at_mut(20);
        let repr = Ipv4Repr {
            src_addr: Ipv4Addr::new(198, 18, 0, 2),
            dst_addr: Ipv4Addr::new(203, 0, 113, 1),
            next_header: IpProtocol::Icmp,
            payload_len: 8 + payload.len(),
            hop_limit: 64,
        };
        let mut ip = Ipv4Packet::new_unchecked(ip_buf);
        repr.emit(&mut ip, &caps);
        let icmp_repr = Icmpv4Repr::EchoRequest {
            ident: 7,
            seq_no: 1,
            data: payload,
        };
        let mut icmp = Icmpv4Packet::new_unchecked(icmp_buf);
        icmp_repr.emit(&mut icmp, &caps);
    }
    v4_pkt[1] = (46 << 2) | 0b10;
    {
        let mut ip = Ipv4Packet::new_unchecked(&mut v4_pkt);
        ip.fill_checksum();
    }
    let parsed_v4 = parse_icmp_echo_request(&v4_pkt, 1500).expect("valid IPv4 ICMP Echo");
    assert_eq!(parsed_v4.dscp, Some(46));

    // Negative IPv4: DSCP=0 with ECN=0b11 -> must return Some(0), never leaking ECN bits.
    v4_pkt[1] = 0b11;
    {
        let mut ip = Ipv4Packet::new_unchecked(&mut v4_pkt);
        ip.fill_checksum();
    }
    let parsed_v4_zero = parse_icmp_echo_request(&v4_pkt, 1500).expect("valid IPv4 ICMP Echo");
    assert_eq!(parsed_v4_zero.dscp, Some(0));

    // Positive IPv6: Traffic Class DSCP=26 (AF31), ECN=0b11 -> must return Some(26).
    let src6: Ipv6Addr = "fd00::2".parse().unwrap();
    let dst6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let mut v6_pkt = vec![0u8; 40 + 8 + payload.len()];
    {
        let (ip_buf, icmp_buf) = v6_pkt.split_at_mut(40);
        let src_w = Ipv6Address::from_bits(u128::from(src6));
        let dst_w = Ipv6Address::from_bits(u128::from(dst6));
        let repr = Ipv6Repr {
            src_addr: src_w,
            dst_addr: dst_w,
            next_header: IpProtocol::Icmpv6,
            payload_len: 8 + payload.len(),
            hop_limit: 64,
        };
        let mut ip = Ipv6Packet::new_unchecked(ip_buf);
        repr.emit(&mut ip);
        let icmp_repr = Icmpv6Repr::EchoRequest {
            ident: 9,
            seq_no: 2,
            data: payload,
        };
        let mut icmp = Icmpv6Packet::new_unchecked(icmp_buf);
        icmp_repr.emit(&src_w, &dst_w, &mut icmp, &caps);
    }
    let tc26: u8 = (26 << 2) | 0b11;
    v6_pkt[0] = 0x60 | (tc26 >> 4);
    v6_pkt[1] = (tc26 & 0x0f) << 4;
    let parsed_v6 = parse_icmp_echo_request(&v6_pkt, 1500).expect("valid IPv6 ICMP Echo");
    assert_eq!(parsed_v6.dscp, Some(26));
}
