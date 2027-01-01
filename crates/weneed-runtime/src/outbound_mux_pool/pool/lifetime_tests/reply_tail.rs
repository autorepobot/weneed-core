// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The last peer FIN may arrive after the client has closed its transmit side.
//! Exercise the actual raw carrier and the pool's final retirement receipt.

use super::super::retirement::Retirements;
use super::*;
use crate::sing_mux::SingMuxProtocol;
use crate::vless_raw_io::{OwnedRawIo, RawIo, split_direct};
use crate::vless_raw_state::RawCounters;
use tokio::io::{AsyncWriteExt, DuplexStream};

const SMUX_FIN: &[u8] = &[1, 1, 0, 0, 1, 0, 0, 0];
const YAMUX_FIN: &[u8] = &[0, 0, 0, 4, 0, 0, 0, 1, 0, 0, 0, 0];
// HashiCorp yamux v0.1.2 closes with a WINDOW_UPDATE carrying FIN and a zero delta.
const YAMUX_WINDOW_FIN: &[u8] = &[0, 1, 0, 4, 0, 0, 0, 1, 0, 0, 0, 0];

async fn framed_carrier(
    protocol: SingMuxProtocol,
    packet_without_fin: bool,
) -> (CarrierEntry, DuplexStream) {
    let (tx, peer) = tokio::io::duplex(4096);
    let counters = Arc::new(RawCounters::default());
    let facts = Arc::new(RawSessionFacts::new());
    let io = OwnedRawIo::new(RawIo::TestStream(tx), Arc::clone(&facts), &counters)
        .expect("own raw test carrier");
    let (reader, writer) = split_direct(io, facts, counters);
    let (loan, returned) =
        carrier_end::Returned::lend(RawMuxCarrierIo::new(reader, writer), packet_without_fin);
    let cancel = CancellationToken::new();
    let client = SingMuxClientSession::connect(loan, protocol, false, cancel.clone())
        .await
        .expect("start framed session");
    let target = route_dest_to_vless(&destination());
    let stream = client
        .open_stream(&StreamRequest {
            flags: STREAM_FLAG_UDP,
            destination: target.clone(),
        })
        .await
        .expect("open first UDP stream");
    let mut packets = SingMuxUdpStream::new(stream, false, target.clone());
    packets
        .send_packet(&target, b"x")
        .await
        .expect("publish datagram");
    drop(packets);
    let mut entry = CarrierEntry::new_sing_mux(
        client,
        cancel,
        None,
        crate::vless_raw_state::CarrierReuse::default(),
    );
    entry.returned = Some(returned);
    (entry, peer)
}

async fn retire(entry: CarrierEntry) -> bool {
    let retired = Retirements::default();
    let changed = Arc::new(Notify::new());
    retired.push(Arc::new(entry), &changed);
    loop {
        let wake = changed.notified();
        tokio::pin!(wake);
        wake.as_mut().enable();
        if retired.occupied(&changed) == 0 {
            break;
        }
        wake.await;
    }
    retired.stop();
    retired.shutdown_bounded(Instant::now() + BOUND).await
}

async fn receipt(protocol: SingMuxProtocol, reply: &[u8]) -> bool {
    tokio::time::timeout(BOUND, async {
        let (entry, mut peer) = framed_carrier(protocol, false).await;
        let end = if protocol == SingMuxProtocol::Smux {
            SMUX_FIN
        } else {
            YAMUX_FIN
        };
        let remote = async {
            let mut request = Vec::new();
            peer.read_to_end(&mut request)
                .await
                .expect("wait for request EOF");
            assert!(request.ends_with(end), "missing local FIN: {request:?}");
            peer.write_all(reply).await.expect("publish peer tail");
            peer.shutdown().await.expect("finish peer response");
        };
        let (clean, ()) = tokio::join!(retire(entry), remote);
        clean
    })
    .await
    .expect("framed retirement timed out")
}

#[tokio::test]
async fn a_packet_carrier_without_response_fin_does_not_wait_for_an_extra_read() {
    for protocol in [SingMuxProtocol::Smux, SingMuxProtocol::Yamux] {
        tokio::time::timeout(BOUND, async {
            let (entry, mut peer) = framed_carrier(protocol, true).await;
            let mut request = Vec::new();
            let (clean, read) = tokio::join!(retire(entry), peer.read_to_end(&mut request));
            assert!(read.expect("request through local half-close") > 0);
            assert!(clean, "response side has no FIN contract");
        })
        .await
        .expect("bounded single-direction retirement");
    }
}

#[tokio::test]
async fn smux_accepts_the_last_peer_fin_after_request_eof() {
    assert!(receipt(SingMuxProtocol::Smux, SMUX_FIN).await);
}

#[tokio::test]
async fn yamux_accepts_the_last_peer_fin_after_request_eof() {
    assert!(receipt(SingMuxProtocol::Yamux, YAMUX_FIN).await);
}

#[tokio::test]
async fn yamux_accepts_the_zero_delta_window_fin_after_request_eof() {
    assert!(receipt(SingMuxProtocol::Yamux, YAMUX_WINDOW_FIN).await);
}

// If the driver's last read finishes before retirement starts, the raw
// transport has observed EOF in both cases. Only the decoder knows whether
// that EOF was at a frame boundary.
async fn response_before_retirement(protocol: SingMuxProtocol, reply: &[u8]) -> bool {
    tokio::time::timeout(BOUND, async {
        let (entry, mut peer) = framed_carrier(protocol, false).await;
        entry.drain_writer().await.expect("flush the local request");
        peer.write_all(reply).await.expect("publish early response");
        peer.shutdown().await.expect("end peer writes");
        entry.wait_transport_end().await;
        retire(entry).await
    })
    .await
    .expect("bounded retirement after peer shutdown")
}

#[tokio::test]
async fn a_complete_response_may_finish_before_retirement() {
    for (protocol, end) in [
        (SingMuxProtocol::Smux, SMUX_FIN),
        (SingMuxProtocol::Yamux, YAMUX_WINDOW_FIN),
    ] {
        assert!(response_before_retirement(protocol, &[]).await);
        assert!(response_before_retirement(protocol, end).await);
    }
}

#[tokio::test]
async fn a_truncated_smux_response_cannot_turn_into_clean_transport_eof() {
    assert!(!response_before_retirement(SingMuxProtocol::Smux, &SMUX_FIN[..3]).await);
}

#[tokio::test]
async fn a_write_failure_after_early_response_eof_stays_visible_to_retirement() {
    for protocol in [SingMuxProtocol::Smux, SingMuxProtocol::Yamux] {
        tokio::time::timeout(BOUND, async {
            let (entry, mut peer) = framed_carrier(protocol, false).await;
            entry.drain_writer().await.expect("flush the first request");
            let CarrierBackend::SingMux(session) = &entry.backend else {
                panic!("expected a framed carrier");
            };
            let mut stream = session
                .open_stream(&StreamRequest {
                    flags: 0,
                    destination: route_dest_to_vless(&destination()),
                })
                .await
                .expect("second stream");
            // More than the whole physical pipe. The driver still owns
            // bytes when the peer first finishes and then stops reading.
            stream
                .write_all(&[1; 8192])
                .await
                .expect("queue the request");
            drop(stream);
            peer.shutdown().await.expect("normal response EOF");
            entry.wait_transport_end().await;
            drop(peer);
            session
                .flush_pending_frames()
                .await
                .expect_err("unfinished request");
            assert!(matches!(
                entry.returned.as_ref().and_then(|io| io.driver_error()),
                Some(carrier_end::EndFailure::Write(_))
            ));
            assert!(
                !retire(entry).await,
                "lost a late {protocol:?} write failure"
            );
        })
        .await
        .expect("bounded retirement after a failed final write");
    }
}

#[tokio::test]
async fn a_truncated_yamux_response_cannot_turn_into_clean_transport_eof() {
    assert!(!response_before_retirement(SingMuxProtocol::Yamux, &YAMUX_WINDOW_FIN[..11]).await);
}

#[tokio::test]
async fn a_rejected_frame_before_retirement_survives_transport_handoff() {
    for (protocol, mut frame) in [
        (SingMuxProtocol::Smux, SMUX_FIN.to_vec()),
        (SingMuxProtocol::Yamux, YAMUX_FIN.to_vec()),
    ] {
        frame[0] = 0x7f;
        assert!(!response_before_retirement(protocol, &frame).await);
    }
}

#[tokio::test]
async fn yamux_accepts_the_acknowledging_fin_on_data_and_zero_delta_window_update() {
    for fin in [YAMUX_FIN, YAMUX_WINDOW_FIN] {
        let mut ack_fin = fin.to_vec();
        ack_fin[3] = 6;
        assert!(
            receipt(SingMuxProtocol::Yamux, &ack_fin).await,
            "frame: {ack_fin:?}"
        );
    }
}

#[tokio::test]
async fn a_sealed_yamux_tail_requires_a_known_terminal_frame_without_new_credit() {
    for (flags, sid, delta) in [
        (0u16, 1u32, 0u32),
        (2, 1, 0),
        (4, 0, 0),
        (4, 2, 0),
        (4, 3, 0),
        (5, 1, 0),
        (8, 1, 0),
        (12, 1, 0),
        (14, 1, 0),
        (20, 1, 0),
        (0x8004, 1, 0),
        (4, 1, 1),
        (6, 1, 1024),
    ] {
        let mut frame = vec![0, 1];
        frame.extend_from_slice(&flags.to_be_bytes());
        frame.extend_from_slice(&sid.to_be_bytes());
        frame.extend_from_slice(&delta.to_be_bytes());
        assert!(
            !receipt(SingMuxProtocol::Yamux, &frame).await,
            "frame: {frame:?}"
        );
    }
    assert!(!receipt(SingMuxProtocol::Yamux, &YAMUX_WINDOW_FIN[..11]).await);
}

#[tokio::test]
async fn a_partial_header_unknown_stream_or_late_payload_still_fails_retirement() {
    for (protocol, fin, data) in [
        (
            SingMuxProtocol::Smux,
            SMUX_FIN,
            &[1, 2, 1, 0, 1, 0, 0, 0, 7][..],
        ),
        (
            SingMuxProtocol::Yamux,
            YAMUX_FIN,
            &[0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 7][..],
        ),
    ] {
        assert!(receipt(protocol, &[]).await, "boundary EOF: {protocol:?}");
        let mut unknown = fin.to_vec();
        unknown[if protocol == SingMuxProtocol::Smux {
            4
        } else {
            7
        }] = 3;
        for bytes in [&fin[..3], &unknown[..], data] {
            assert!(
                !receipt(protocol, bytes).await,
                "tail accepted: {protocol:?} {bytes:?}"
            );
        }
    }
}
