// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::tuic::protocol::{CMD_DISSOCIATE, encode_packet_uni};
use crate::tuic::uni::{UdpCommand, UdpReplyMode, run_server_uni_loop};
use tokio::sync::mpsc;

const GUARD: Duration = Duration::from_secs(20);

async fn open(pair: &LoopbackPair, prefix: &[u8]) -> quinn::SendStream {
    let mut stream = pair.client_conn.open_uni().await.expect("open uni stream");
    stream.write_all(prefix).await.expect("send prefix");
    stream
}

async fn authenticate(pair: &LoopbackPair) -> AuthenticatedPreAuth {
    open(pair, &valid_auth_frame(&pair.client_conn))
        .await
        .finish()
        .expect("finish auth");
    wait_for_authentication(
        &pair.server_conn,
        None,
        &pair.runtime,
        Duration::from_secs(10),
        pair.uni_limit,
        &CancellationToken::new(),
    )
    .await
    .expect("authenticate")
}

struct Session {
    rx: mpsc::Receiver<UdpCommand>,
    stop: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl Session {
    fn run(pair: &LoopbackPair, auth: AuthenticatedPreAuth, limit: usize) -> Self {
        let (tx, rx) = mpsc::channel(64);
        let stop = CancellationToken::new();
        let task = tokio::spawn(run_server_uni_loop(
            pair.server_conn.clone(),
            auth.staged,
            |_| true,
            Some(tx),
            limit,
            stop.clone(),
        ));
        Self { rx, stop, task }
    }

    async fn next(&mut self) -> UdpCommand {
        self.rx.recv().await.expect("session produced a command")
    }

    async fn finish(mut self) {
        self.stop.cancel();
        self.task.await.expect("session reader joined");
        assert!(
            self.rx.recv().await.is_none(),
            "unexpected duplicate delivery"
        );
    }
}

#[tokio::test]
async fn partial_packet_and_control_resume_once_through_the_session_loop() {
    tokio::time::timeout(GUARD, async {
        let pair = setup_loopback_pair().await;
        let address = TuicAddress::Socket("192.0.2.1:443".parse().expect("target"));
        let data = [0xab; 100];
        let frame = encode_packet_uni(7, 9, &address, &data).expect("packet");
        let (prefix, tail) = frame.split_at(frame.len() - 95);
        let mut slow = open(&pair, prefix).await;
        let mut control = open(&pair, &[TUIC_VERSION]).await;
        open(&pair, &[TUIC_VERSION, CMD_DISSOCIATE, 0, 8])
            .await
            .finish()
            .expect("finish early control");
        let auth = authenticate(&pair).await;
        assert_eq!(auth.staged.len(), 3);
        let mut session = Session::run(&pair, auth, 3);
        assert!(matches!(session.next().await, UdpCommand::Dissociate(8)));
        control
            .write_all(&[CMD_DISSOCIATE, 0x12, 0x34])
            .await
            .expect("control tail");
        control.finish().expect("finish control");
        assert!(matches!(
            session.next().await,
            UdpCommand::Dissociate(0x1234)
        ));
        slow.write_all(tail)
            .await
            .expect("packet tail after authentication");
        slow.finish().expect("finish packet");
        let UdpCommand::Packet {
            header,
            payload,
            reply_mode,
        } = session.next().await
        else {
            panic!("expected packet after completing its tail");
        };
        assert_eq!((header.assoc_id, header.pkt_id, header.size), (7, 9, 100));
        assert_eq!(header.addr, address);
        assert_eq!(payload.as_ref(), data);
        assert_eq!(reply_mode, UdpReplyMode::QuicUniStream);
        session.finish().await;
    })
    .await
    .expect("bounded packet and control handoff");
}

#[tokio::test]
async fn last_slot_auth_drains_every_complete_packet_under_a_smaller_session_limit() {
    tokio::time::timeout(GUARD, async {
        let pair = setup_loopback_pair().await;
        let address = TuicAddress::Socket("192.0.2.2:53".parse().expect("target"));
        let count = MAX_PRE_AUTH_UNI_STREAMS - 1;
        for index in 0..count {
            let id = u16::try_from(index).expect("packet id");
            let frame = encode_packet_uni(10, id, &address, &id.to_be_bytes()).expect("packet");
            open(&pair, &frame).await.finish().expect("finish packet");
        }
        let auth = authenticate(&pair).await;
        assert_eq!(auth.staged.len(), count);
        let mut session = Session::run(&pair, auth, 2);
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..count {
            let UdpCommand::Packet {
                header, payload, ..
            } = session.next().await
            else {
                panic!("expected packet from admitted stream");
            };
            assert!(usize::from(header.pkt_id) < count && seen.insert(header.pkt_id));
            assert_eq!(payload.as_ref(), header.pkt_id.to_be_bytes());
        }
        assert_eq!(seen.len(), count);
        session.finish().await;
    })
    .await
    .expect("all admitted packets must drain");
}

#[tokio::test]
async fn incomplete_auth_or_duplicate_never_reaches_udp() {
    tokio::time::timeout(GUARD, async {
        let pair = setup_loopback_pair().await;
        let mut duplicate = open(&pair, &[TUIC_VERSION]).await;
        let auth = authenticate(&pair).await;
        assert_eq!(auth.staged.len(), 1);
        let session = Session::run(&pair, auth, 1);
        duplicate
            .write_all(&[crate::tuic::protocol::CMD_AUTHENTICATE])
            .await
            .expect("duplicate");
        session.stop.cancelled().await;
        assert!(pair.server_conn.close_reason().is_some());
        session.finish().await;
    })
    .await
    .expect("duplicate must terminate the reader");
}

#[tokio::test]
async fn cancellation_while_waiting_for_a_tail_joins_the_reader() {
    tokio::time::timeout(GUARD, async {
        let pair = setup_loopback_pair().await;
        let partial = open(&pair, &[TUIC_VERSION, CMD_PACKET]).await;
        let auth = authenticate(&pair).await;
        let (ready, mut admitted) = mpsc::channel(1);
        let (tx, mut rx) = mpsc::channel(1);
        let cancel = CancellationToken::new();
        let task = tokio::spawn(run_server_uni_loop(
            pair.server_conn.clone(),
            auth.staged,
            move |_| ready.try_send(()).is_ok(),
            Some(tx),
            1,
            cancel.clone(),
        ));
        admitted.recv().await.expect("reader admitted");
        cancel.cancel();
        task.await.expect("all readers joined");
        assert!(rx.recv().await.is_none());
        assert!(partial.stopped().await.expect("peer stop").is_some());
    })
    .await
    .expect("cancellation guard");
}

#[tokio::test]
async fn maximum_size_declarations_preserve_the_wire_without_reserving_payloads() {
    tokio::time::timeout(GUARD, async {
        let pair = setup_loopback_pair().await;
        let mut senders = Vec::new();
        let declared = [
            0,
            7,
            0,
            5,
            1,
            0,
            0xff,
            0xff,
            crate::tuic::protocol::ADDR_NONE,
        ];
        for _ in 1..MAX_PRE_AUTH_UNI_STREAMS {
            let mut prefix = vec![TUIC_VERSION, CMD_PACKET];
            prefix.extend_from_slice(&declared);
            senders.push(open(&pair, &prefix).await);
        }
        let auth = authenticate(&pair).await;
        assert_eq!(auth.staged.len(), senders.len());
        for mut stream in auth.staged {
            assert!(
                stream.retained_capacity() <= 16,
                "a declaration must not reserve its payload"
            );
            let cmd = poll_fn(|cx| stream.poll_command(cx))
                .await
                .expect("packet prefix");
            assert_eq!(cmd, Command::Packet);
            let mut remaining = [0; 9];
            stream
                .into_body()
                .read_exact(&mut remaining)
                .await
                .expect("intact packet header");
            assert_eq!(remaining, declared);
        }
        drop(senders);
    })
    .await
    .expect("maximum declaration handoff");
}

#[tokio::test]
async fn duplicate_auth_headers_in_the_admitted_set_fail_before_verification() {
    tokio::time::timeout(GUARD, async {
        let pair = setup_loopback_pair().await;
        let mut pending = PendingCommands::new(pair.uni_limit);
        for _ in 0..2 {
            open(&pair, &valid_auth_frame(&pair.client_conn))
                .await
                .finish()
                .expect("auth");
            let recv = pair.server_conn.accept_uni().await.expect("accept command");
            let mut incoming = IncomingUni::new(recv);
            assert_eq!(
                poll_fn(|cx| incoming.poll_command(cx)).await,
                Ok(Command::Authenticate)
            );
            pending.streams.push(incoming);
            pending.accepted += 1;
        }
        assert!(poll_fn(|cx| pending.poll_auth_index(cx)).await.is_none());
    })
    .await
    .expect("duplicate command guard");
}

#[tokio::test]
async fn unauthenticated_capacity_is_not_replenished_by_non_auth_commands() {
    tokio::time::timeout(GUARD, async {
        let pair = setup_loopback_pair().await;
        for _ in 0..MAX_PRE_AUTH_UNI_STREAMS {
            open(&pair, &[TUIC_VERSION, CMD_DISSOCIATE, 0, 1])
                .await
                .finish()
                .expect("control");
        }
        let mut pending = PendingCommands::new(pair.uni_limit);
        assert!(pending.receive_auth(&pair.server_conn).await.is_none());
        assert_eq!(pending.accepted, MAX_PRE_AUTH_UNI_STREAMS);
    })
    .await
    .expect("full non-auth set must terminate");
}

#[tokio::test]
async fn invalid_credentials_and_pre_cancel_never_publish_staged_commands() {
    tokio::time::timeout(GUARD, async {
        for cancel in [false, true] {
            let pair = setup_loopback_pair().await;
            let mut auth = valid_auth_frame(&pair.client_conn);
            let stop = CancellationToken::new();
            if cancel {
                stop.cancel();
            } else {
                auth[49] ^= 1;
            }
            open(&pair, &[TUIC_VERSION, CMD_DISSOCIATE, 0, 3])
                .await
                .finish()
                .expect("control");
            open(&pair, &auth).await.finish().expect("auth");
            assert!(
                wait_for_authentication(
                    &pair.server_conn,
                    None,
                    &pair.runtime,
                    Duration::from_secs(10),
                    pair.uni_limit,
                    &stop,
                )
                .await
                .is_none()
            );
        }
    })
    .await
    .expect("auth rejection guard");
}

#[tokio::test]
async fn connect_and_datagram_remain_available_after_authentication() {
    tokio::time::timeout(GUARD, async {
        let pair = setup_loopback_pair().await;
        let address = TuicAddress::Socket("192.0.2.8:443".parse().expect("target"));
        let frame = crate::tuic::protocol::encode_connect(&address).expect("connect frame");
        let (mut send, _reply) = pair.client_conn.open_bi().await.expect("open connect");
        send.write_all(&frame).await.expect("write connect");
        let packet = encode_packet_uni(12, 1, &address, b"udp").expect("packet");
        pair.client_conn
            .send_datagram(packet.clone().into())
            .expect("send datagram");
        let auth = authenticate(&pair).await;
        assert_eq!(auth.staged.len(), 0);
        let (_send, mut recv) = pair
            .server_conn
            .accept_bi()
            .await
            .expect("post-auth connect");
        let mut bytes = vec![0; frame.len()];
        recv.read_exact(&mut bytes)
            .await
            .expect("complete connect header");
        assert_eq!(bytes, frame);
        assert_eq!(
            pair.server_conn
                .read_datagram()
                .await
                .expect("post-auth datagram"),
            packet
        );
    })
    .await
    .expect("other transport queues remain untouched");
}

#[path = "pre_auth_credit_tests.rs"]
mod credit;
