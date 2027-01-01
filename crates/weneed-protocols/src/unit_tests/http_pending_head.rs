// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The second request-head write, not the first body write, is held pending.

use super::*;

const PREFIX: usize = 9;

// The controller releases a pending request head in small steps. A zero
// grant only wakes the writer, without completing the write or adding bytes.
struct PacedHead {
    accepted: Vec<u8>,
    permits: tokio::sync::mpsc::Receiver<usize>,
    progress: tokio::sync::watch::Sender<usize>,
    aborted: CancellationToken,
}

impl NativeSocksWrite for PacedHead {
    fn session_id(&self) -> Option<&str> {
        None
    }

    async fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let permit = if self.accepted.is_empty() {
            PREFIX
        } else {
            loop {
                let n = self.permits.recv().await.ok_or(io::ErrorKind::BrokenPipe)?;
                if n > 0 {
                    break n;
                }
                self.progress.send_replace(self.accepted.len());
            }
        };
        let n = permit.min(data.len());
        self.accepted.extend_from_slice(&data[..n]);
        self.progress.send_replace(self.accepted.len());
        Ok(n)
    }

    fn close_session(&mut self) -> impl Future<Output = io::Result<()>> + Send + '_ {
        std::future::ready(Ok(()))
    }
    fn abort_session(&self) {
        self.aborted.cancel();
    }
}

impl NativeStreamingWrite for PacedHead {
    type EndObservation = ();
    fn finish_upload(&mut self) -> impl Future<Output = io::Result<()>> + Send + '_ {
        std::future::ready(Ok(()))
    }
}

async fn paced_completion(directional: bool, finish: bool) {
    let (mut peer, mut client) = stream(256);
    let (mut origin, up) = tokio::io::duplex(256);
    let (control, permits) = tokio::sync::mpsc::channel(1);
    let (progress, mut seen) = tokio::sync::watch::channel(0);
    let aborted = CancellationToken::new();
    let mut writer = PacedHead {
        accepted: Vec::new(),
        permits,
        progress,
        aborted: aborted.clone(),
    };
    let (_, live) = monitor(None);
    let limit = Duration::from_secs(5);
    let policy = Arc::new(AsyncPolicyMonitor::new(
        None,
        Some(EffectiveStreamTimeouts {
            conn_idle: (!directional).then_some(limit),
            uplink_only: directional.then_some(limit),
            downlink_only: None,
            udp_idle: None,
            buffer_bytes: 4096,
            live_counters: Some(live.clone()),
        }),
    ));
    let exchange = Box::pin(async {
        execute_http_exchange_on_upstream(
            &mut client,
            &mut Vec::new(),
            request(GET, HttpBodyFraming::None),
            true,
            &mut Reader(up),
            &mut writer,
            Some(&policy),
            &CancellationToken::new(),
            &[],
        )
        .await
    });
    let reply = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nok";
    let steps = async {
        seen.wait_for(|offset| *offset == PREFIX)
            .await
            .expect("submitted head prefix");
        origin
            .write_all(b"HTTP/1.1 200 OK\r\n\r\nok")
            .await
            .expect("early reply");
        origin.shutdown().await.expect("real response EOF");
        let mut wire = Vec::new();
        peer.read_to_end(&mut wire).await.expect("forwarded EOF");
        assert_eq!(wire, reply);
        let start = Clock::now();
        let amounts: &[usize] = if finish { &[1, 1, GET.len()] } else { &[1, 0] };
        let mut expected = PREFIX;
        for amount in amounts {
            tokio::time::advance(Duration::from_secs(4)).await;
            control.send(*amount).await.expect("writer grant");
            tokio::select! {
                biased;
                () = aborted.cancelled() => break,
                result = seen.changed() => result.expect("writer acknowledgment"),
            }
            expected = (expected + amount).min(GET.len());
            assert_eq!(*seen.borrow_and_update(), expected);
            assert_eq!(live.uplink_bytes.load(Ordering::Relaxed), 0);
        }
        start
    };
    let (result, start) = timeout(BOUND, async { tokio::join!(exchange, steps) })
        .await
        .expect("bounded head submission");
    assert_eq!(live.uplink_bytes.load(Ordering::Relaxed), 0);
    assert_eq!(live.downlink_bytes.load(Ordering::Relaxed), 2);
    if finish {
        let done = result.unwrap_or_else(|e| {
            panic!(
                "header progress failed: directional={directional}, elapsed={:?}, accepted={}: {e}",
                start.elapsed(),
                writer.accepted.len()
            )
        });
        assert_eq!(writer.accepted, GET);
        assert_eq!(done.uplink_bytes, GET.len() as u64);
        assert_eq!(done.downlink_bytes, reply.len() as u64);
        assert!(!done.keep_alive);
        assert!(!aborted.is_cancelled());
    } else {
        assert_eq!(
            result.err().expect("idle upload").kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert_eq!(writer.accepted, &GET[..=PREFIX]);
        // In paused time the real byte at t=4 moves expiry from 5 to 9.
        // A wake without a byte at t=8 must not move it again to 13.
        let elapsed = start.elapsed();
        assert!(
            (Duration::from_secs(9)..Duration::from_secs(13)).contains(&elapsed),
            "wrong idle origin: {elapsed:?} directional={directional}"
        );
        assert!(aborted.is_cancelled());
    }
}

#[tokio::test(start_paused = true)]
async fn confirmed_head_progress_refreshes_connection_idle_after_early_eof() {
    paced_completion(false, true).await;
}

#[tokio::test(start_paused = true)]
async fn confirmed_head_progress_refreshes_uplink_idle_after_early_eof() {
    paced_completion(true, true).await;
}

#[tokio::test(start_paused = true)]
async fn a_writer_wakeup_without_progress_cannot_refresh_header_idle() {
    for directional in [false, true] {
        paced_completion(directional, false).await;
    }
}
const REFUSAL: &[u8] =
    b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 2\r\n\r\nno";
const DENIED: &[u8] = b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\nContent-Length: 2\r\n\r\nno";
const SUCCESS: &[u8] = b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 4\r\n\r\ndata";

#[derive(Clone, Copy, Debug)]
enum Finish {
    Never,
    Short,
    Error(io::ErrorKind),
    Cancel,
}

struct Record {
    result: io::Result<HttpExchangeOutcome>,
    writer: Writer,
    input: Vec<u8>,
    response: Vec<u8>,
    live: ActiveConnectionCounters,
}

async fn race(has_body: bool, success: bool, finish: Finish) -> Record {
    let (mut peer, mut client) = stream(1024);
    let (mut origin, up) = tokio::io::duplex(1024);
    let mut writer = Writer {
        first_limit: Some(PREFIX),
        gate_after: Some(PREFIX),
        gate_error: match finish {
            Finish::Error(kind) => Some(kind),
            _ => None,
        },
        ..Writer::default()
    };
    let submitted = writer.submitted.clone();
    let release = writer.release.clone();
    let (policy, live) = monitor(None);
    let caller = CancellationToken::new();
    let req = if has_body {
        request(POST, HttpBodyFraming::ContentLength(4))
    } else {
        request(GET, HttpBodyFraming::None)
    };
    let mut input = if has_body {
        b"dataNEXT".to_vec()
    } else {
        b"NEXT".to_vec()
    };
    let work = Box::pin(async {
        execute_http_exchange_on_upstream(
            &mut client,
            &mut input,
            req,
            true,
            &mut Reader(up),
            &mut writer,
            Some(&policy),
            &caller,
            &[],
        )
        .await
    });
    let mut response = Vec::new();
    let events = async {
        submitted.cancelled().await;
        if matches!(finish, Finish::Cancel) {
            caller.cancel();
            return;
        }
        let (send, want) = if success {
            (RESPONSE, SUCCESS)
        } else {
            (REFUSAL, DENIED)
        };
        origin
            .write_all(send)
            .await
            .expect("origin replies before reading the rest of the head");
        match finish {
            Finish::Short => {
                while response.len() < want.len() {
                    response.push(peer.read_u8().await.expect("early response reaches client"));
                }
                assert_eq!(response, want);
                release.cancel();
            }
            Finish::Error(_) => release.cancel(),
            Finish::Never | Finish::Cancel => {}
        }
    };
    let (result,())=timeout(BOUND,async{tokio::join!(work,events)}).await
        .unwrap_or_else(|_|panic!("request head stalled: body={has_body} success={success} finish={finish:?} accepted={} received={}",writer.bytes.len(),response.len()));
    drop(client);
    peer.read_to_end(&mut response)
        .await
        .expect("remaining client response");
    assert_eq!(
        writer.gate_calls, 1,
        "the pending write must not be resubmitted"
    );
    Record {
        result,
        writer,
        input,
        response,
        live,
    }
}

#[tokio::test(start_paused = true)]
async fn pending_head_cannot_hide_a_refusal_when_the_origin_never_reads_again() {
    for body in [true, false] {
        let before = Clock::now();
        let record = race(body, false, Finish::Never).await;
        assert!(before.elapsed() >= HTTP_CLOSE_GRACE);
        let done = record
            .result
            .expect("complete refusal despite pending write");
        assert!(!done.keep_alive);
        assert_eq!(done.uplink_bytes, PREFIX as u64);
        assert_eq!(done.downlink_bytes, DENIED.len() as u64);
        assert_eq!(record.response, DENIED);
        assert_eq!(
            record.writer.bytes,
            &(if body { POST } else { GET })[..PREFIX]
        );
        assert!(record.writer.aborted.is_cancelled());
        assert!(!record.writer.finishing.is_cancelled());
        assert_eq!(record.live.uplink_bytes.load(Ordering::Relaxed), 0);
        assert_eq!(record.live.downlink_bytes.load(Ordering::Relaxed), 2);
    }
}

#[tokio::test(start_paused = true)]
async fn rejection_counts_only_confirmed_head_bytes_and_keeps_read_ahead_intact() {
    for (finish, accepted) in [
        (Finish::Short, PREFIX + 1),
        (Finish::Error(io::ErrorKind::BrokenPipe), PREFIX),
    ] {
        let record = race(true, false, finish).await;
        let done = record.result.expect("deliver queued rejection");
        assert!(!done.keep_alive);
        assert_eq!(done.uplink_bytes, accepted as u64);
        assert_eq!(done.downlink_bytes, DENIED.len() as u64);
        assert_eq!(record.writer.bytes, &POST[..accepted]);
        assert_eq!(record.input, b"dataNEXT");
        assert_eq!(record.response, DENIED);
        assert_eq!(record.live.uplink_bytes.load(Ordering::Relaxed), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn a_peer_stop_during_head_submission_preserves_a_queued_refusal() {
    let record = race(false, false, Finish::Error(io::ErrorKind::ConnectionReset)).await;
    let done = record
        .result
        .expect("head stop must not hide an available 431");
    assert_eq!(done.uplink_bytes, PREFIX as u64);
    assert!(!done.keep_alive);
    assert_eq!(record.response, DENIED);
    assert_eq!(record.input, b"NEXT");
}

#[tokio::test(start_paused = true)]
async fn early_success_still_requires_exactly_one_complete_request() {
    for body in [true, false] {
        let record = race(body, true, Finish::Short).await;
        let done = record.result.expect("complete request after early 200");
        let expected = if body {
            [POST, b"data"].concat()
        } else {
            GET.to_vec()
        };
        assert_eq!(record.writer.bytes, expected);
        assert_eq!(record.input, b"NEXT");
        assert_eq!(record.response, SUCCESS);
        assert!(!done.keep_alive);
        assert_eq!(done.uplink_bytes, expected.len() as u64);
        assert_eq!(done.downlink_bytes, SUCCESS.len() as u64);
        assert_eq!(
            record.live.uplink_bytes.load(Ordering::Relaxed),
            if body { 4 } else { 0 }
        );
        assert_eq!(record.live.downlink_bytes.load(Ordering::Relaxed), 4);
        assert!(record.writer.finishing.is_cancelled() && record.writer.closing.is_cancelled());
    }
    let record = race(true, true, Finish::Error(io::ErrorKind::BrokenPipe)).await;
    assert_eq!(
        record
            .result
            .err()
            .expect("incomplete head cannot become success")
            .kind(),
        io::ErrorKind::BrokenPipe
    );
    assert_eq!(record.input, b"dataNEXT");
}

#[tokio::test(start_paused = true)]
async fn a_stopped_head_write_still_allows_a_later_final_reply_and_slow_body() {
    let (mut peer, mut client) = stream(512);
    let (mut origin, up) = tokio::io::duplex(512);
    let mut writer = Writer {
        first_limit: Some(PREFIX),
        gate_after: Some(PREFIX),
        gate_error: Some(io::ErrorKind::BrokenPipe),
        ..Writer::default()
    };
    let finishing = writer.finishing.clone();
    writer.release.cancel();
    let mut input = b"dataNEXT".to_vec();
    let exchange = Box::pin(async {
        execute_http_exchange_on_upstream(
            &mut client,
            &mut input,
            request(POST, HttpBodyFraming::ContentLength(4)),
            true,
            &mut Reader(up),
            &mut writer,
            None,
            &CancellationToken::new(),
            &[],
        )
        .await
    });
    let interim = b"HTTP/1.1 103 Early Hints\r\n\r\n";
    let final_head =
        b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 2\r\n\r\n";
    let reply = async {
        finishing.cancelled().await;
        origin.write_all(interim).await.expect("interim");
        read_exact(&mut peer, interim).await;
        origin
            .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 2\r\n\r\n")
            .await
            .expect("refusal");
        read_exact(&mut peer, final_head).await;
        tokio::time::advance(HTTP_CLOSE_GRACE * 2).await;
        origin.write_all(b"no").await.expect("delayed body");
        read_exact(&mut peer, b"no").await;
    };
    let (result, ()) = timeout(BOUND, async { tokio::join!(exchange, reply) })
        .await
        .expect("late refusal after peer write stop");
    let result = result.expect("preserve the delivered response");
    assert_eq!(result.uplink_bytes, PREFIX as u64);
    assert_eq!(
        result.downlink_bytes,
        (interim.len() + final_head.len() + 2) as u64
    );
    assert!(!result.keep_alive);
    assert_eq!(input, b"dataNEXT");
    assert_eq!(writer.bytes, &POST[..PREFIX]);
    assert_eq!(writer.gate_calls, 1);
}

#[tokio::test(start_paused = true)]
async fn local_head_error_and_session_cancellation_remain_observable() {
    for (finish, error) in [
        (
            Finish::Error(io::ErrorKind::InvalidData),
            io::ErrorKind::InvalidData,
        ),
        (Finish::Cancel, io::ErrorKind::Interrupted),
    ] {
        let record = race(true, false, finish).await;
        assert_eq!(
            record.result.err().expect("independent failure").kind(),
            error
        );
        assert_eq!(record.writer.bytes, &POST[..PREFIX]);
        assert_eq!(record.input, b"dataNEXT");
        if matches!(finish, Finish::Cancel) {
            assert!(record.writer.aborted.is_cancelled());
            assert!(
                record.response.is_empty(),
                "unexpected bytes after caller cancellation: {:?}",
                record.response
            );
        }
    }
}
