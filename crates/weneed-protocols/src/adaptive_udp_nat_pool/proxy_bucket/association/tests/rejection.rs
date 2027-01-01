// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

fn address(port: u16) -> Destination {
    Destination::new(Network::Udp, Host::Ip([127, 0, 0, 1].into()), port)
}

fn reply_path() -> (ReplyPath, mpsc::Receiver<AdaptiveUdpReply>) {
    let (replies, inbound) = mpsc::channel(3);
    (
        ReplyPath {
            lifetime: None,
            outbound_index: 4,
            aliases: crate::adaptive_udp_nat_pool::aliases::ReplyScope::default(),
            max_payload: 1024,
            replies,
            counters: Arc::new(PoolCounters::default()),
            last_active: Arc::new(AtomicU64::new(0)),
            bucket_active: None,
            rate_limiter: None,
            created_at: Instant::now(),
        },
        inbound,
    )
}

fn refused() -> UdpDispatchError {
    UdpDispatchError::DatagramTooLarge {
        actual: 17,
        maximum: 16,
    }
}

struct Quiet;

impl ProtocolUdpReader for Quiet {
    fn recv(&mut self) -> NativeFuture<'_, Result<Vec<u8>, UdpDispatchError>> {
        Box::pin(std::future::pending())
    }
}

struct Limited(mpsc::Sender<u8>);

impl ProtocolUdpWriter for Limited {
    fn send<'a>(&'a mut self, data: &'a [u8]) -> NativeFuture<'a, Result<(), UdpDispatchError>> {
        Box::pin(async move {
            if data.len() > 16 {
                return Err(refused());
            }
            if data == [0] {
                return Err(UdpDispatchError::Wire);
            }
            self.0.try_send(data[0]).expect("accepted payload");
            Ok(())
        })
    }
    fn close(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        Box::pin(async { Ok(()) })
    }
    fn finish(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        self.close()
    }
}

#[tokio::test]
async fn fixed_rejections_do_not_cancel_accepted_data_but_wire_errors_remain_terminal() {
    let (path, _replies) = reply_path();
    let counters = Arc::clone(&path.counters);
    let (tx, input) = mpsc::channel(5);
    for data in [vec![1], vec![2; 17], vec![3], vec![0], vec![4]] {
        tx.try_send(crate::udp_hooks::submission::Completion::Queued.prepare(data).0.into()).expect("seed fixed upload");
    }
    drop(tx);
    let (accepted, mut output) = mpsc::channel(3);
    let stop = CancellationToken::new();
    tokio::time::timeout(
        Duration::from_secs(15),
        path.fixed(
            &stop,
            FixedInput::Fallback(input),
            crate::udp_hooks::submission::Completion::Queued.prepare(vec![5; 17]).0.into(),
            address(53),
            UdpReader::new(Box::new(Quiet)),
            UdpWriter::new(Box::new(Limited(accepted))),
        ),
    )
    .await
    .expect("association must exit on fatal wire error");
    assert_eq!(output.recv().await, Some(1));
    assert_eq!(output.recv().await, Some(3));
    assert_eq!(output.recv().await, None);
    assert_eq!(counters.filtered_drops.load(Ordering::Relaxed), 2);
}

struct Replies(mpsc::Receiver<(Destination, Vec<u8>)>);

impl ProtocolMultiTargetUdpReader for Replies {
    fn recv_with_addr(
        &mut self,
    ) -> NativeFuture<'_, Result<(Destination, Vec<u8>), UdpDispatchError>> {
        Box::pin(async { self.0.recv().await.ok_or(UdpDispatchError::Wire) })
    }
}

struct Addressed(mpsc::Sender<(Destination, Vec<u8>)>);

impl ProtocolMultiTargetUdpWriter for Addressed {
    fn send_to<'a>(
        &'a mut self,
        target: &'a Destination,
        data: &'a [u8],
    ) -> NativeFuture<'a, Result<(), UdpDispatchError>> {
        Box::pin(async move {
            if data.len() > 16 {
                return Err(refused());
            }
            self.0
                .try_send((address(9000), vec![0]))
                .expect("reply for refused target");
            self.0
                .try_send((target.clone(), data.to_vec()))
                .expect("valid reply");
            Ok(())
        })
    }
    fn close(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        Box::pin(async { Ok(()) })
    }
}

#[tokio::test]
async fn rejected_target_does_not_authorize_a_reverse_mapping() {
    let packet = |port, payload| ProxyAssocDatagram {
        original_dest: address(port - 1),
        effective_dest: address(port),
        disable_domain_unmapping: false,
        payload: crate::udp_hooks::submission::Completion::Queued.prepare(payload).0.into(),
    };
    let (path, mut replies) = reply_path();
    let counters = Arc::clone(&path.counters);
    let (outgoing, packets) = mpsc::channel(1);
    outgoing
        .try_send(packet(9010, vec![7]))
        .expect("second target");
    let (echo, sink) = mpsc::channel(2);
    let cancel = CancellationToken::new();
    let run = path.addressed(
        &cancel,
        AddressedInput {
            first: packet(9000, vec![1; 17]),
            packets,
            filtering: NativeTunUdpNatPolicy::AddressAndPortDependent,
            domain_only: false,
        },
        Box::new(Replies(sink)),
        Box::new(Addressed(echo)),
    );
    let check = async {
        let reply = replies
            .recv()
            .await
            .expect("valid reply after refused target");
        assert_eq!(reply.payload, vec![7]);
        assert_eq!(reply.source, address(9009));
        drop(outgoing);
    };
    tokio::time::timeout(Duration::from_secs(15), async { tokio::join!(run, check) })
        .await
        .expect("addressed association must make progress");
    assert_eq!(counters.filtered_drops.load(Ordering::Relaxed), 2);
    assert_eq!(counters.mapped_replies.load(Ordering::Relaxed), 1);
}
