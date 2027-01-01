// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::http_proxy_inbound::{HTTP_CLOSE_GRACE, execute_http_exchange_on_upstream};
use crate::native_socks_transport::{NativeSocksWrite, NativeStreamingWrite};
use crate::socks_raw_async_session::{DetourStreamReady, DetourStreamWriter};
use std::borrow::Cow;
use tokio::io::{AsyncWriteExt, DuplexStream};

struct FaultWriter {
    inner: DetourStreamWriter,
    stop: Option<(usize, io::ErrorKind)>,
    closed: bool,
    submitted: usize,
    full_after: usize,
    blocked: CancellationToken,
}

impl NativeSocksWrite for FaultWriter {
    fn session_id(&self) -> Option<&str> {
        None
    }

    async fn write<'a>(&'a mut self, input: &'a [u8]) -> io::Result<usize> {
        if let Some((0, kind)) = self.stop {
            return Err(kind.into());
        }
        let sending = self.inner.write(input);
        tokio::pin!(sending);
        let n = std::future::poll_fn(|cx| {
            let result = sending.as_mut().poll(cx);
            if result.is_pending() && self.submitted == self.full_after {
                self.blocked.cancel();
            }
            result
        })
        .await?;
        self.submitted += n;
        if let Some((remaining, _)) = &mut self.stop {
            *remaining = remaining.saturating_sub(n);
        }
        Ok(n)
    }

    fn close_session(&mut self) -> impl Future<Output = io::Result<()>> + Send + '_ {
        self.closed = true;
        self.inner.close_session()
    }

    fn abort_session(&self) {
        self.inner.abort_session();
    }
}

impl NativeStreamingWrite for FaultWriter {
    type EndObservation = <DetourStreamWriter as NativeStreamingWrite>::EndObservation;

    fn finish_upload(
        &mut self,
    ) -> impl Future<Output = io::Result<Self::EndObservation>> + Send + '_ {
        self.inner.finish_upload()
    }
}

const CONTINUE: &str = "HTTP/1.1 100 Continue\r\n\r\n";
const HINTS: &str = "HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 100 Continue\r\n\r\n";
const OK: &str = "200 OK";
const REJECT: &str = "413 Content Too Large";
const FIXED: HttpBodyFraming = HttpBodyFraming::ContentLength(4);
const CHUNKED: HttpBodyFraming = HttpBodyFraming::Chunked;
const WINDOW: usize = 4096;

enum Step<'a> {
    Upload(&'a str, &'a str),
    Download(Cow<'a, str>, Cow<'a, str>),
    Delay(Duration),
    UploadBlocked,
    Eof,
}

use Step::{Delay, Eof, Upload};

fn download<'a>(sent: impl Into<Cow<'a, str>>, expected: impl Into<Cow<'a, str>>) -> Step<'a> {
    Step::Download(sent.into(), expected.into())
}

fn reply(status: &str, connection: &str, body: &str, prefix: (&str, &str)) -> Step<'static> {
    let (sent, forwarded) = prefix;
    let tail = format!("Content-Length: 2\r\n\r\n{body}");
    download(
        format!("{sent}HTTP/1.1 {status}\r\n{tail}"),
        format!("{forwarded}HTTP/1.1 {status}\r\nConnection: {connection}\r\n{tail}"),
    )
}

fn close_reply(status: &str, body: &str) -> Step<'static> {
    reply(status, "close", body, ("", ""))
}

async fn play(
    client: &mut DuplexStream,
    origin: &mut DuplexStream,
    head: &str,
    steps: &[Step<'_>],
    blocked: &CancellationToken,
) -> u64 {
    let mut downlink = 0;
    let request = Upload("", head);
    for step in std::iter::once(&request).chain(steps) {
        let (from, to, sent, expected, count) = match step {
            Upload(sent, expected) => (&mut *client, &mut *origin, *sent, *expected, 0),
            Step::Download(sent, expected) => (
                &mut *origin,
                &mut *client,
                sent.as_ref(),
                expected.as_ref(),
                expected.len() as u64,
            ),
            Delay(duration) => {
                tokio::time::advance(*duration).await;
                continue;
            }
            Step::UploadBlocked => {
                blocked.cancelled().await;
                continue;
            }
            Eof => {
                assert_eq!(origin.read(&mut [0_u8; 1]).await.expect("upload EOF"), 0);
                continue;
            }
        };
        from.write_all(sent.as_bytes())
            .await
            .expect("write wire data");
        let mut actual = vec![0; expected.len()];
        to.read_exact(&mut actual)
            .await
            .expect("complete wire message");
        assert_eq!(actual, expected.as_bytes());
        downlink += count;
    }
    downlink
}

async fn wire_case(
    framing: HttpBodyFraming,
    http11: bool,
    expect: bool,
    prefix: &[u8],
    steps: &[Step<'_>],
    error: Option<io::ErrorKind>,
    expected: Result<(bool, std::ops::RangeInclusive<u64>), io::ErrorKind>,
) -> (bool, bool) {
    let (mut client, transport) = tokio::io::duplex(4096);
    let addr = |port| std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let mut inbound = InboundClientIo::from_plain(transport, addr(8080), addr(12345));
    let (mut origin, transport) = tokio::io::duplex(WINDOW);
    let aborted = CancellationToken::new();
    let DetourStreamReady { mut reader, writer } =
        DetourStreamReady::new(transport, aborted.clone());
    let body_header = match framing {
        HttpBodyFraming::ContentLength(n) => format!("Content-Length: {n}\r\n"),
        HttpBodyFraming::Chunked => "Transfer-Encoding: chunked\r\n".to_owned(),
        HttpBodyFraming::None => String::new(),
    };
    let expectation = if expect {
        "Expect: 100-continue\r\n"
    } else {
        ""
    };
    let head = format!("POST / HTTP/1.1\r\nHost: test.invalid\r\n{expectation}{body_header}\r\n");
    let blocked = CancellationToken::new();
    let mut writer = FaultWriter {
        inner: writer,
        stop: error.map(|kind| (head.len(), kind)),
        closed: false,
        submitted: 0,
        full_after: head.len() + WINDOW,
        blocked: blocked.clone(),
    };
    let req = PreparedForwardHttpRequest {
        head_bytes: head.as_bytes(),
        framing,
        host_port_label: "test.invalid",
        is_head: false,
        client_http11: http11,
        expect_continue: expect,
    };
    let work = async {
        execute_http_exchange_on_upstream(
            &mut inbound,
            &mut prefix.to_vec(),
            req,
            true,
            &mut reader,
            &mut writer,
            None,
            &CancellationToken::new(),
            &[],
        )
        .await
    };
    let (outcome, downlink) = Box::pin(tokio::time::timeout(
        Duration::from_secs(45),
        async { tokio::join!(work, play(&mut client, &mut origin, &head, steps, &blocked)) },
    ))
    .await
    .unwrap_or_else(|_| {
        panic!(
            "stalled exchange: {framing:?}, http11={http11}, expect={expect}, pending={}, accepted={}",
            blocked.is_cancelled(),
            writer.submitted
        )
    });
    let state = (aborted.is_cancelled(), writer.closed);
    let outcome = outcome.map_err(|error| error.kind());
    let Ok((keep_alive, payload)) = expected else {
        assert_eq!(outcome.err(), expected.err());
        return state;
    };
    let outcome = outcome.expect("exchange succeeds");
    assert_eq!(outcome.keep_alive, keep_alive);
    assert_eq!(outcome.downlink_bytes, downlink);
    let actual = outcome.uplink_bytes - head.len() as u64;
    assert!(
        payload.contains(&actual),
        "payload {actual} not in {payload:?}"
    );
    state
}

#[tokio::test(start_paused = true)]
async fn non_rejecting_responses_allow_body_progress() {
    const CHUNK: &str = "4\r\ndata\r\n0\r\n\r\n";
    const PART: &str = "HTTP/1.1 103";
    const REST: &str = " Early Hints\r\n\r\nHTTP/1.1 100 Continue\r\n\r\n";
    for (framing, body, http11, first, before, rest, after) in [
        (FIXED, "data", true, HINTS, HINTS, "", ""),
        (CHUNKED, CHUNK, true, HINTS, HINTS, "", ""),
        (FIXED, "data", true, PART, "", REST, HINTS),
        (CHUNKED, CHUNK, true, PART, "", REST, HINTS),
        (FIXED, "data", false, PART, "", REST, ""),
    ] {
        let connection = if http11 { "keep-alive" } else { "close" };
        wire_case(
            framing,
            http11,
            http11,
            b"",
            &[
                download(first, before),
                Upload(body, body),
                reply(OK, connection, "ok", (rest, after)),
            ],
            None,
            Ok((http11, 4..=4)),
        )
        .await;
    }
    let slow = HTTP_CLOSE_GRACE + Duration::from_secs(1);
    for ((expect, ack), (first, tail, delay)) in [(false, ""), (true, ""), (true, CONTINUE)]
        .into_iter()
        .flat_map(|mode| [(mode, ("o", "k", Duration::ZERO)), (mode, ("ok", "", slow))])
    {
        let (aborted, _) = wire_case(
            FIXED,
            true,
            expect,
            b"",
            &[
                download(ack, ack),
                Upload("da", "da"),
                close_reply(OK, first),
                Delay(delay),
                Upload("ta", "ta"),
                download(tail, tail),
            ],
            None,
            Ok((false, 4..=4)),
        )
        .await;
        assert!(!aborted);
    }
    // The first read must distinguish an early final response from 100 + 200.
    for (ack, end, expected) in [("", Eof, 0), (CONTINUE, Upload("data", "data"), 4)] {
        wire_case(
            FIXED,
            true,
            true,
            b"",
            &[
                reply(OK, "close", "", (ack, ack)),
                end,
                download("ok", "ok"),
            ],
            None,
            Ok((false, expected..=expected)),
        )
        .await;
    }
}

#[tokio::test(start_paused = true)]
async fn rejection_stops_upload_with_bounded_cleanup() {
    const FAILED: &str = "417 Expectation Failed";
    const BUSY: &str = "503 Service Unavailable";
    for (framing, buffered, live, forwarded, ack, status) in [
        (FIXED, "", "", "", "", FAILED),
        (FIXED, "da", "", "da", "", FAILED),
        (FIXED, "", "da", "da", CONTINUE, REJECT),
        (FIXED, "", "da", "da", "", BUSY),
        (CHUNKED, "", "4\r\nda", "4\r\nda", CONTINUE, REJECT),
        (CHUNKED, "", "2\r\nda", "2\r\nda", "", BUSY),
        (CHUNKED, "", "2\r\nda\r\n", "2\r\nda\r\n", "", BUSY),
        (CHUNKED, "", "2\r\nda\r\n0\r\n", "2\r\nda\r\n", "", BUSY),
    ] {
        let payload = if forwarded.is_empty() { 0 } else { 2 };
        wire_case(
            framing,
            true,
            status != BUSY,
            buffered.as_bytes(),
            &[
                download(ack, ack),
                Upload(live, forwarded),
                close_reply(status, ""),
                Eof,
                download("no", "no"),
            ],
            None,
            Ok((false, payload..=payload)),
        )
        .await;
    }
    let start = tokio::time::Instant::now();
    // Wait until an actual subsequent write is pending on a completely
    // filled transport. A rejection before that write must prevent it.
    let state = wire_case(
        HttpBodyFraming::ContentLength(8192),
        true,
        false,
        &[b'x'; 8192],
        &[
            Step::UploadBlocked,
            close_reply(REJECT, ""),
            Delay(HTTP_CLOSE_GRACE + Duration::from_secs(1)),
            download("no", "no"),
        ],
        None,
        Ok((false, WINDOW as u64..=WINDOW as u64)),
    )
    .await;
    assert!(start.elapsed() >= HTTP_CLOSE_GRACE * 2 + Duration::from_secs(1));
    assert_eq!(state, (true, false));
}

#[tokio::test(start_paused = true)]
async fn upstream_write_stop_preserves_or_bounds_final_response() {
    wire_case(
        FIXED,
        true,
        false,
        b"data",
        &[
            Eof,
            Delay(Duration::from_millis(1)),
            close_reply(REJECT, ""),
            Delay(HTTP_CLOSE_GRACE + Duration::from_secs(1)),
            download("no", "no"),
        ],
        Some(io::ErrorKind::BrokenPipe),
        Ok((false, 0..=0)),
    )
    .await;
    for kind in [io::ErrorKind::BrokenPipe, io::ErrorKind::InvalidData] {
        let start = tokio::time::Instant::now();
        wire_case(FIXED, true, false, b"data", &[], Some(kind), Err(kind)).await;
        assert_eq!(
            start.elapsed() >= HTTP_CLOSE_GRACE,
            kind == io::ErrorKind::BrokenPipe
        );
    }
}
