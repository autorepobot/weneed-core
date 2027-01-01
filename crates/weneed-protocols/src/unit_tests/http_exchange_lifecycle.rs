// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Token gates distinguish a submitted upload write from subsequent submissions.
use super::*;
use crate::connection_policy::EffectiveStreamTimeouts;
use crate::http_proxy_inbound::{HTTP_CLOSE_GRACE, execute_http_exchange_on_upstream};
use crate::native_socks_relay::AsyncPolicyMonitor;
use crate::native_socks_transport::{
    NativeSocksRead, NativeSocksWrite, NativeStreamingWrite, StreamEndPolicy, StreamEndWatch,
};
use crate::policy_types::GroupCancellation;
use crate::socks_raw_async_session::DetourStreamReady;
use crate::stats_hooks::ActiveConnectionCounters;
use std::sync::atomic::Ordering;
use tokio::io::{AsyncWriteExt, DuplexStream};
use tokio::time::{Instant as Clock, timeout};

#[path = "http_exchange_boundaries.rs"]
mod boundaries;
#[path = "http_carrier_idle.rs"]
mod carrier_idle;
#[path = "http_pending_head.rs"]
mod pending_head;

const BOUND: Duration = Duration::from_secs(45);
const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: test.invalid\r\n\r\n";
const POST: &[u8] = b"POST / HTTP/1.1\r\nHost: test.invalid\r\nContent-Length: 4\r\n\r\n";
const CHUNKED: &[u8] =
    b"POST / HTTP/1.1\r\nHost: test.invalid\r\nTransfer-Encoding: chunked\r\n\r\n";
const REJECT: &[u8] = b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 2\r\n\r\nno";
const REJECT_WIRE: &[u8] =
    b"HTTP/1.1 413 Content Too Large\r\nConnection: close\r\nContent-Length: 2\r\n\r\nno";
const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndata";
const RESPONSE_HEAD: &[u8] =
    b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: 4\r\n\r\n";

fn stream(size: usize) -> (DuplexStream, InboundClientIo) {
    let (peer, transport) = tokio::io::duplex(size);
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
    (peer, InboundClientIo::from_plain(transport, addr, addr))
}

fn request(head: &[u8], framing: HttpBodyFraming) -> PreparedForwardHttpRequest<'_> {
    PreparedForwardHttpRequest {
        head_bytes: head,
        framing,
        host_port_label: "test.invalid",
        is_head: false,
        client_http11: true,
        expect_continue: false,
    }
}

fn monitor(idle: Option<Duration>) -> (Arc<AsyncPolicyMonitor>, ActiveConnectionCounters) {
    let counts = ActiveConnectionCounters {
        uplink_bytes: Arc::default(),
        downlink_bytes: Arc::default(),
    };
    let limits = EffectiveStreamTimeouts {
        conn_idle: idle,
        uplink_only: None,
        downlink_only: None,
        udp_idle: None,
        buffer_bytes: 4096,
        live_counters: Some(counts.clone()),
    };
    (
        Arc::new(AsyncPolicyMonitor::new(None, Some(limits))),
        counts,
    )
}

struct Reader(DuplexStream);
impl NativeSocksRead for Reader {
    async fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.0.read(output).await
    }
}

#[derive(Default)]
struct Writer {
    bytes: Vec<u8>,
    first_limit: Option<usize>,
    gate_after: Option<usize>,
    gate_error: Option<io::ErrorKind>,
    gate_calls: usize,
    progress: Option<tokio::sync::watch::Sender<usize>>,
    cancel_on_short_write: Option<CancellationToken>,
    submitted: CancellationToken,
    release: CancellationToken,
    finishing: CancellationToken,
    closing: CancellationToken,
    aborted: CancellationToken,
    stall_finish: bool,
    stall_close: bool,
    end: StreamEndPolicy,
    carrier_stop: Option<CancellationToken>,
    #[cfg(feature = "transport-mkcp")]
    peer_stop: Option<CancellationToken>,
}

impl NativeSocksWrite for Writer {
    #[cfg(feature = "transport-mkcp")]
    fn peer_upload_stop(&self) -> Option<CancellationToken> {
        self.peer_stop.clone()
    }

    fn session_id(&self) -> Option<&str> {
        None
    }
    async fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = if self.gate_after == Some(self.bytes.len()) {
            self.gate_calls += 1;
            self.submitted.cancel();
            self.release.cancelled().await;
            if let Some(kind) = self.gate_error {
                return Err(kind.into());
            }
            1
        } else if self.bytes.is_empty() {
            self.first_limit.map_or(bytes.len(), |n| n.min(bytes.len()))
        } else {
            bytes.len()
        };
        self.bytes.extend_from_slice(&bytes[..n]);
        if let Some(progress) = &self.progress {
            progress.send_replace(self.bytes.len());
        }
        if n < bytes.len()
            && let Some(cancel) = &self.cancel_on_short_write
        {
            cancel.cancel();
        }
        Ok(n)
    }
    async fn close_session(&mut self) -> io::Result<()> {
        self.closing.cancel();
        if self.stall_close {
            std::future::pending().await
        } else {
            Ok(())
        }
    }
    fn abort_session(&self) {
        self.aborted.cancel();
    }
}
impl NativeStreamingWrite for Writer {
    type EndObservation = ();
    fn end_policy(&self) -> StreamEndPolicy {
        self.end
    }
    fn end_watch(&self) -> StreamEndWatch {
        self.carrier_stop
            .clone()
            .map_or(StreamEndWatch::None, StreamEndWatch::CarrierClose)
    }
    async fn finish_upload(&mut self) -> io::Result<()> {
        self.finishing.cancel();
        if self.stall_finish {
            std::future::pending().await
        } else {
            Ok(())
        }
    }
}

async fn read_exact(peer: &mut DuplexStream, expected: &[u8]) {
    let mut received = vec![0; expected.len()];
    peer.read_exact(&mut received)
        .await
        .expect("complete message");
    assert_eq!(received, expected);
}

#[tokio::test(start_paused = true)]
async fn a_rejection_finishes_one_started_write_without_submitting_its_tail() {
    for (head, framing, data, prefix) in [
        (
            POST,
            HttpBodyFraming::ContentLength(4),
            b"data".as_slice(),
            b"".as_slice(),
        ),
        (
            CHUNKED,
            HttpBodyFraming::Chunked,
            b"4\r\ndata\r\n0\r\n\r\n",
            b"4\r\n",
        ),
    ] {
        let (mut peer, mut client) = stream(256);
        let (mut origin, up) = tokio::io::duplex(256);
        let mut reader = Reader(up);
        let mut writer = Writer {
            gate_after: Some(head.len() + prefix.len()),
            ..Writer::default()
        };
        let admitted = writer.submitted.clone();
        let resume = writer.release.clone();
        let (policy, counts) = monitor(None);
        let mut prebuf = data.to_vec();
        let cancel = CancellationToken::new();
        let forward = Box::pin(execute_http_exchange_on_upstream(
            &mut client,
            &mut prebuf,
            request(head, framing),
            true,
            &mut reader,
            &mut writer,
            Some(&policy),
            &cancel,
            &[],
        ));
        let response = async {
            admitted.cancelled().await;
            origin.write_all(REJECT).await.expect("reject upload");
            read_exact(&mut peer, REJECT_WIRE).await;
            resume.cancel();
        };
        let (result, ()) = timeout(BOUND, async { tokio::join!(forward, response) })
            .await
            .expect("no stalled exchange");
        let result = result.expect("complete rejection");
        assert!(!result.keep_alive);
        assert_eq!(result.downlink_bytes, REJECT_WIRE.len() as u64);
        assert_eq!(
            writer.bytes,
            [head, prefix, b"d"].concat(),
            "a new write followed rejection"
        );
        assert_eq!(result.uplink_bytes, head.len() as u64 + 1);
        assert_eq!(counts.uplink_bytes.load(Ordering::Relaxed), 1);
        assert_eq!(counts.downlink_bytes.load(Ordering::Relaxed), 2);
    }
}

#[tokio::test(start_paused = true)]
async fn cancellation_during_a_short_write_forbids_resubmitting_the_suffix() {
    for cancel_group in [false, true] {
        let (_peer, mut client) = stream(256);
        let (_origin, up) = tokio::io::duplex(256);
        let caller = CancellationToken::new();
        let group = CancellationToken::new();
        let guards = [GroupCancellation::from_tokens(vec![group.clone()]).expect("group")];
        let mut writer = Writer {
            gate_after: Some(POST.len()),
            cancel_on_short_write: Some(if cancel_group { group } else { caller.clone() }),
            ..Writer::default()
        };
        writer.release.cancel();
        let (policy, live) = monitor(None);
        let result = timeout(BOUND, async {
            execute_http_exchange_on_upstream(
                &mut client,
                &mut b"data".to_vec(),
                request(POST, HttpBodyFraming::ContentLength(4)),
                true,
                &mut Reader(up),
                &mut writer,
                Some(&policy),
                &caller,
                &guards,
            )
            .await
        })
        .await
        .expect("cancellation observed");
        let kind = if cancel_group {
            io::ErrorKind::ConnectionAborted
        } else {
            io::ErrorKind::Interrupted
        };
        assert_eq!(result.err().expect("interrupted exchange").kind(), kind);
        assert_eq!(writer.bytes, [POST, b"d"].concat(), "group={cancel_group}");
        assert_eq!(live.uplink_bytes.load(Ordering::Relaxed), 1);
        assert!(writer.aborted.is_cancelled());
        assert!(!writer.finishing.is_cancelled());
    }
}

#[tokio::test(start_paused = true)]
async fn carrier_stop_bounds_a_pending_write_without_cutting_off_the_final_body() {
    for reply in [true, false] {
        let (mut peer, mut client) = stream(256);
        let (mut origin, up) = tokio::io::duplex(256);
        let carrier = CancellationToken::new();
        let mut writer = Writer {
            gate_after: Some(POST.len()),
            carrier_stop: Some(carrier.clone()),
            ..Writer::default()
        };
        let submitted = writer.submitted.clone();
        let work = Box::pin(async {
            execute_http_exchange_on_upstream(
                &mut client,
                &mut b"data".to_vec(),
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
        let events = async {
            submitted.cancelled().await;
            carrier.cancel();
            let info = b"HTTP/1.1 103 Early Hints\r\n\r\n";
            origin.write_all(info).await.expect("advisory");
            read_exact(&mut peer, info).await;
            if reply {
                origin
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n")
                    .await
                    .expect("final head");
                read_exact(
                    &mut peer,
                    b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\n",
                )
                .await;
                tokio::time::advance(HTTP_CLOSE_GRACE * 2).await;
                origin.write_all(b"ok").await.expect("late body");
                read_exact(&mut peer, b"ok").await;
            }
        };
        let (result, ()) = timeout(BOUND, async { tokio::join!(work, events) })
            .await
            .unwrap_or_else(|_| panic!("carrier stopped with pending write, reply={reply}"));
        if reply {
            assert_eq!(
                result.expect("delivered response").uplink_bytes,
                POST.len() as u64
            );
        } else {
            assert_eq!(
                result.err().expect("no final head").kind(),
                io::ErrorKind::TimedOut
            );
        }
        assert!(writer.aborted.is_cancelled());
        assert_eq!(writer.bytes, POST);
    }
}

#[tokio::test(start_paused = true)]
async fn cancellation_group_and_policy_stop_cannot_block_in_session_close() {
    for mode in ["caller", "group", "idle"] {
        let (_peer, mut client) = stream(256);
        let (_origin, up) = tokio::io::duplex(256);
        let mut writer = Writer {
            stall_close: true,
            ..Writer::default()
        };
        let started = writer.finishing.clone();
        let cancel = CancellationToken::new();
        let group = CancellationToken::new();
        let groups = [GroupCancellation::from_tokens(vec![group.clone()]).expect("outbound guard")];
        let (policy, _) = monitor((mode == "idle").then_some(Duration::from_secs(2)));
        let result = timeout(BOUND, async {
            let work = Box::pin(async {
                execute_http_exchange_on_upstream(
                    &mut client,
                    &mut Vec::new(),
                    request(GET, HttpBodyFraming::None),
                    true,
                    &mut Reader(up),
                    &mut writer,
                    Some(&policy),
                    &cancel,
                    &groups,
                )
                .await
            });
            let stop = async {
                started.cancelled().await;
                match mode {
                    "caller" => cancel.cancel(),
                    "group" => group.cancel(),
                    _ => {}
                }
            };
            tokio::join!(work, stop).0
        })
        .await
        .unwrap_or_else(|_| panic!("blocked close after {mode}"));
        let error = result
            .err()
            .expect("cancellation is not a completed exchange");
        assert_eq!(
            error.kind(),
            if mode == "caller" {
                io::ErrorKind::Interrupted
            } else {
                io::ErrorKind::ConnectionAborted
            }
        );
        assert!(
            writer.aborted.is_cancelled(),
            "unreleased carrier after {mode}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn completed_response_bounds_upload_finish_and_carrier_close() {
    for (end, stall_finish) in [
        (StreamEndPolicy::Duplex, true),
        (StreamEndPolicy::WholeSession, true),
        (StreamEndPolicy::Duplex, false),
    ] {
        let (mut peer, mut client) = stream(256);
        let (mut origin, up) = tokio::io::duplex(256);
        let mut writer = Writer {
            end,
            stall_finish,
            stall_close: true,
            ..Writer::default()
        };
        origin.write_all(RESPONSE).await.expect("ready response");
        let start = Clock::now();
        let result = timeout(BOUND, async {
            execute_http_exchange_on_upstream(
                &mut client,
                &mut Vec::new(),
                request(GET, HttpBodyFraming::None),
                true,
                &mut Reader(up),
                &mut writer,
                None,
                &CancellationToken::new(),
                &[],
            )
            .await
        })
        .await
        .unwrap_or_else(|_| panic!("unbounded close end={end:?} finish={stall_finish}"));
        let result = result.expect("framed response delivered");
        assert_eq!(result.downlink_bytes, RESPONSE_HEAD.len() as u64 + 4);
        assert!(writer.aborted.is_cancelled(), "unreleased carrier");
        assert!(writer.finishing.is_cancelled());
        assert_eq!(writer.closing.is_cancelled(), !stall_finish);
        let elapsed = start.elapsed();
        assert!(
            (HTTP_CLOSE_GRACE..HTTP_CLOSE_GRACE * 2).contains(&elapsed),
            "expected one shared virtual cleanup deadline, saw {elapsed:?}"
        );
        read_exact(&mut peer, RESPONSE_HEAD).await;
        read_exact(&mut peer, b"data").await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_close_delimited_final_reaches_eof_before_the_remaining_upload() {
    let (mut peer, mut client) = stream(256);
    let (mut origin, io) = tokio::io::duplex(256);
    let DetourStreamReady {
        mut reader,
        mut writer,
    } = DetourStreamReady::new(io, CancellationToken::new());
    let mut prebuf = b"da".to_vec();
    let cancel = CancellationToken::new();
    let work = Box::pin(execute_http_exchange_on_upstream(
        &mut client,
        &mut prebuf,
        request(POST, HttpBodyFraming::ContentLength(4)),
        true,
        &mut reader,
        &mut writer,
        None,
        &cancel,
        &[],
    ));
    let play = async {
        read_exact(&mut origin, POST).await;
        read_exact(&mut origin, b"da").await;
        origin
            .write_all(b"HTTP/1.1 200 OK\r\n\r\nok")
            .await
            .expect("reply");
        origin.shutdown().await.expect("upstream half-close");
        let mut response = Vec::new();
        peer.read_to_end(&mut response)
            .await
            .expect("client sees response EOF");
        assert_eq!(response, b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nok");
        tokio::time::advance(HTTP_CLOSE_GRACE * 2).await;
        peer.write_all(b"ta")
            .await
            .expect("valid tail after response");
        read_exact(&mut origin, b"ta").await;
    };
    let (result, ()) = timeout(BOUND, async { tokio::join!(work, play) })
        .await
        .expect("client EOF must not depend on request EOF");
    let result = result.expect("successful half-close");
    assert!(!result.keep_alive);
    assert_eq!(result.uplink_bytes, POST.len() as u64 + 4);
}

#[tokio::test(start_paused = true)]
async fn client_backpressure_reports_the_written_prefix_before_cancellation() {
    let (mut peer, mut client) = stream(1);
    let (mut origin, up) = tokio::io::duplex(256);
    origin.write_all(RESPONSE).await.expect("prepare response");
    let cancel = CancellationToken::new();
    let (policy, counts) = monitor(None);
    let mut writer = Writer::default();
    let work = Box::pin(async {
        execute_http_exchange_on_upstream(
            &mut client,
            &mut Vec::new(),
            request(GET, HttpBodyFraming::None),
            true,
            &mut Reader(up),
            &mut writer,
            Some(&policy),
            &cancel,
            &[],
        )
        .await
    });
    let peer_work = async {
        read_exact(&mut peer, RESPONSE_HEAD).await;
        read_exact(&mut peer, b"d").await;
        let seen = counts.downlink_bytes.load(Ordering::Relaxed);
        cancel.cancel();
        seen
    };
    let (result, seen) = timeout(BOUND, async { tokio::join!(work, peer_work) })
        .await
        .expect("bounded partial response");
    assert_eq!(
        result.err().expect("caller cancelled").kind(),
        io::ErrorKind::Interrupted
    );
    assert_eq!(seen, 1, "prefix already visible at client");
    assert_eq!(counts.downlink_bytes.load(Ordering::Relaxed), 1);
}

#[tokio::test(start_paused = true)]
async fn http10_receives_decoded_content_without_interim_heads_or_transfer_coding() {
    let (mut peer, mut client) = stream(4096);
    let (mut origin, up) = tokio::io::duplex(4096);
    let mut writer = Writer::default();
    let mut prebuf = Vec::new();
    let cancel = CancellationToken::new();
    peer.write_all(b"GET http://test.invalid/ HTTP/1.0\r\nConnection: keep-alive\r\n\r\n")
        .await
        .expect("legacy request");
    let req = read_proxy_request(&mut client, &mut prebuf, BOUND, &cancel)
        .await
        .expect("valid request")
        .expect("request");
    let mut prepared = request(GET, req.framing);
    prepared.client_http11 = req.is_http11;
    origin
        .write_all(
            concat!(
                "HTTP/1.1 103 Early Hints\r\n\r\n",
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
                "2\r\nab\r\n1\r\nc\r\n0\r\nX-Final: yes\r\n\r\n",
            )
            .as_bytes(),
        )
        .await
        .expect("chunked reply");
    let result = timeout(
        BOUND,
        execute_http_exchange_on_upstream(
            &mut client,
            &mut prebuf,
            prepared,
            req.keep_alive,
            &mut Reader(up),
            &mut writer,
            None,
            &cancel,
            &[],
        ),
    )
    .await
    .expect("bounded exchange")
    .expect("legacy forwarding");
    drop(client);
    let mut received = String::new();
    peer.read_to_string(&mut received)
        .await
        .expect("all response bytes");
    assert_eq!(received, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nabc");
    assert!(!result.keep_alive);
    assert_eq!(result.downlink_bytes, received.len() as u64);
}
