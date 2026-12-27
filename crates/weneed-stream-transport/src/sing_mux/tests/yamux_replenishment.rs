// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::super::{feedback::ReadCredit, frames::Framing};
use super::*;
use tokio::io::DuplexStream;

const BOUND: Duration = Duration::from_secs(30);

#[test]
fn aligned_yamux_grants_trigger_on_consumption_of_a_quarter_window() {
    let window = YAMUX_INITIAL_WINDOW;
    let payload = 16_384 - YAMUX_HEADER_LEN;
    let width = u32::try_from(payload).expect("bounded payload");
    let mut feedback = ReadCredit::new(Framing::Yamux);
    for _ in 0..4 {
        assert_eq!(feedback.consumed(width, payload), None);
    }
    assert_eq!(
        feedback.consumed(width, payload),
        Some(5 * width - window % width),
        "a full-size write was held beyond the aligned feedback point"
    );
    for _ in 0..3 {
        assert_eq!(feedback.consumed(width, payload), None);
    }
    assert_eq!(feedback.consumed(width, payload), Some(4 * width));

    // A frame size that tiles the window, or a peer using another size,
    // uses the standard half-window cadence and never leaves a remainder.
    for hint in [16_384, payload] {
        let mut other = ReadCredit::new(Framing::Yamux);
        for _ in 0..7 {
            assert_eq!(other.consumed(16_384, hint), None);
        }
        assert_eq!(other.consumed(16_384, hint), Some(window / 2));
    }
}

#[test]
fn yamux_mixed_consumption_neither_creates_credit_nor_delays_a_grant() {
    let window = u64::from(YAMUX_INITIAL_WINDOW);
    for hint in [1_u32, 256, 4093, 8192, 15_988, 16_372, 32_768] {
        let mut consumed = 0_u64;
        let mut granted = 0_u64;
        let mut matched = false;
        let mut feedback = ReadCredit::new(Framing::Yamux);
        let mut rng = 1729_u32;
        for i in 0..50_000 {
            rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let available = window + granted - consumed;
            let input = match i % 5 {
                0 => hint,
                1 => 1,
                _ => 1 + rng % 32_768,
            };
            assert!(u64::from(input) <= available);
            consumed += u64::from(input);
            matched |= input == hint && !window.is_multiple_of(u64::from(hint));
            let threshold = if matched { window / 4 } else { window / 2 };
            let payment = feedback.consumed(input, hint as usize);
            assert_eq!(payment.is_some(), consumed - granted >= threshold);
            if let Some(n) = payment {
                assert!(u64::from(n) > threshold - u64::from(hint));
                granted += u64::from(n);
                assert!(granted <= consumed && consumed - granted < u64::from(hint));
                assert_eq!(
                    consumed - granted,
                    if matched { window % u64::from(hint) } else { 0 }
                );
                matched = false;
            }
        }
    }
}

#[test]
fn split_peer_frames_can_repeatedly_match_the_local_hint_without_accumulating_debt() {
    let hint = 16_384 - YAMUX_HEADER_LEN;
    let first = u32::try_from(hint).expect("bounded read");
    let tail = 24 * 1024 - first;
    let carry = YAMUX_INITIAL_WINDOW % first;
    let mut feedback = ReadCredit::new(Framing::Yamux);
    let mut balance = 0;
    let mut grants = 0;
    for _ in 0..512 {
        for part in [first, tail] {
            balance += part;
            if let Some(credit) = feedback.consumed(part, hint) {
                assert_eq!(credit, balance - carry);
                balance -= credit;
                grants += 1;
            }
        }
    }
    assert!(grants > 100, "the same split must exercise repeated grants");
    // Complete any matched interval, then stop matching the hint.
    for _ in 0..2 {
        let grant = feedback
            .consumed(YAMUX_INITIAL_WINDOW / 2, hint)
            .expect("half window grant");
        balance += YAMUX_INITIAL_WINDOW / 2;
        assert!(grant <= balance);
        balance -= grant;
    }
    assert_eq!(
        balance, 0,
        "unmatched reads must recover the entire balance"
    );
}

#[test]
fn smux_v1_has_no_grants_and_v2_reports_cumulative_wrapping_positions() {
    let mut unmetered = ReadCredit::new(Framing::SmuxV1);
    let mut cumulative = ReadCredit::new(Framing::SmuxV2);
    assert_eq!(cumulative.consumed(7, 16_376), Some(7));
    let mut total = 7_u32;
    for _ in 0..131_074 {
        assert_eq!(unmetered.consumed(32_768, 16_376), None);
        total = total.wrapping_add(32_768);
        assert_eq!(cumulative.consumed(32_768, 16_376), Some(total));
    }
}

async fn connection(
    budget: usize,
) -> (
    SingMuxClientSession,
    SingMuxClientStream<TrackedMuxStream>,
    DuplexStream,
) {
    let (client_io, mut peer) = tokio::io::duplex(2 * YAMUX_INITIAL_WINDOW as usize);
    let client = SingMuxClientSession::connect_with_record_budget(
        client_io,
        SingMuxProtocol::Yamux,
        false,
        Some(budget),
        CancellationToken::new(),
    )
    .await
    .expect("connect");
    let request = StreamRequest {
        flags: 0,
        destination: Destination {
            address: Address::Domain("credit.test".to_owned()),
            port: 443,
        },
    };
    let mut stream = client.open_stream(&request).await.expect("open");
    stream.flush().await.expect("send request");
    let mut session = [0; 3];
    peer.read_exact(&mut session)
        .await
        .expect("session preface");
    let mut syn = [0; YAMUX_HEADER_LEN];
    peer.read_exact(&mut syn).await.expect("open frame");
    assert_eq!(syn[1], YAMUX_TYPE_WINDOW_UPDATE);
    let mut header = [0; YAMUX_HEADER_LEN];
    peer.read_exact(&mut header).await.expect("request header");
    assert_eq!(header[1], YAMUX_TYPE_DATA);
    let mut raw = vec![0; request.encode().expect("request bytes").len()];
    peer.read_exact(&mut raw).await.expect("request data");
    assert_eq!(raw, request.encode().expect("request"));
    (client, stream, peer)
}

async fn send_and_receive(
    stream: &mut (impl AsyncRead + Unpin),
    peer: &mut DuplexStream,
    size: usize,
    value: u8,
) {
    let mut header = [0; YAMUX_HEADER_LEN];
    header[0] = YAMUX_VERSION;
    header[1] = YAMUX_TYPE_DATA;
    header[4..8].copy_from_slice(&1_u32.to_be_bytes());
    header[8..].copy_from_slice(&u32::try_from(size).expect("bounded count").to_be_bytes());
    peer.write_all(&header).await.expect("send header");
    let mut input = vec![value; size];
    if value == 0 {
        input[0] = STREAM_STATUS_SUCCESS;
    }
    peer.write_all(&input).await.expect("send frame");
    if value == 0 {
        return;
    }
    let mut output = vec![0; size];
    stream.read_exact(&mut output).await.expect("read frame");
    assert_eq!(output, input);
}

async fn read_grant(peer: &mut DuplexStream) -> usize {
    assert_eq!(peer.read_u8().await.expect("version"), YAMUX_VERSION);
    assert_eq!(
        peer.read_u8().await.expect("type"),
        YAMUX_TYPE_WINDOW_UPDATE
    );
    assert_eq!(peer.read_u16().await.expect("flags"), 0);
    assert_eq!(peer.read_u32().await.expect("stream"), 1);
    peer.read_u32().await.expect("grant size") as usize
}

#[tokio::test]
async fn yamux_replenishment_preserves_complete_frame_capacity_without_overcredit() {
    tokio::time::timeout(BOUND, async {
        for budget in [16_384, 16_000, 8192] {
            let (client, mut stream, mut peer) = connection(budget).await;
            let packet = budget - YAMUX_HEADER_LEN;
            let max = YAMUX_INITIAL_WINDOW as usize;
            send_and_receive(&mut stream, &mut peer, 1, 0).await;
            let mut remaining = max - 1;
            for _ in 0..24 {
                while max - remaining < max / 4 {
                    send_and_receive(&mut stream, &mut peer, packet, 3).await;
                    remaining -= packet;
                }
                let returned = read_grant(&mut peer).await;
                assert!(
                    returned > 0 && returned <= max - remaining,
                    "peer cannot be over-credited"
                );
                remaining += returned;
                assert_eq!(
                    remaining % packet,
                    0,
                    "replenishment split the next complete frame"
                );
                assert!(remaining > max - packet);
            }
            drop(stream);
            client.shutdown().await;
        }
    })
    .await
    .expect("window update is never postponed to wait for a larger read");
}

#[tokio::test]
async fn yamux_different_peer_sizes_return_the_outstanding_balance() {
    tokio::time::timeout(BOUND, async {
        let (client, mut stream, mut peer) = connection(16_384).await;
        send_and_receive(&mut stream, &mut peer, 1, 0).await;
        let window = YAMUX_INITIAL_WINDOW as usize;
        let mut paid = 0;
        let mut consumed = 1;
        for width in [
            16_384 - YAMUX_HEADER_LEN,
            8192,
            32_768,
            4095,
            16_384 - YAMUX_HEADER_LEN,
            4096,
        ] {
            let before = paid;
            let expected = if width == 16_384 - YAMUX_HEADER_LEN {
                window % width
            } else {
                0
            };
            let threshold = if expected == 0 {
                window / 2
            } else {
                window / 4
            };
            while consumed - paid < threshold {
                assert!(consumed + width <= paid + window);
                send_and_receive(&mut stream, &mut peer, width, 5).await;
                consumed += width;
            }
            paid += read_grant(&mut peer).await;
            assert!(paid > before && paid <= consumed);
            assert_eq!(
                consumed - paid,
                expected,
                "stale or duplicate credit after a width change"
            );
        }
        drop(stream);
        client.shutdown().await;
    })
    .await
    .expect("no extra receive needed to publish a grant");
}

#[tokio::test]
async fn yamux_replenishment_survives_the_tail_of_an_exhausted_peer_window() {
    tokio::time::timeout(BOUND, async {
        let (client, mut stream, mut peer) = connection(16_384).await;
        let payload = 16_384 - YAMUX_HEADER_LEN;
        let window = YAMUX_INITIAL_WINDOW as usize;
        send_and_receive(&mut stream, &mut peer, 1, 0).await;
        for _ in 0..5 {
            send_and_receive(&mut stream, &mut peer, payload, 17).await;
        }
        let first = read_grant(&mut peer).await;
        // The peer already sent all initial credit before seeing our grant.
        for _ in 5..16 {
            send_and_receive(&mut stream, &mut peer, payload, 42).await;
        }
        let tail = window - 16 * payload - 1;
        send_and_receive(&mut stream, &mut peer, tail, 53).await;
        send_and_receive(&mut stream, &mut peer, payload - tail, 54).await;
        let mut paid = first;
        for _ in 0..3 {
            paid += read_grant(&mut peer).await;
        }
        let delivered = 17 * payload + 1;
        assert!(paid <= delivered);
        assert_eq!(
            (window + paid - delivered) % payload,
            0,
            "a split read lost the active grant size"
        );
        drop(stream);
        client.shutdown().await;
    })
    .await
    .expect("crossing the first window cannot stall further grants");
}
