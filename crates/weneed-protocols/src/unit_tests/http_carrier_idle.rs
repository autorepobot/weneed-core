// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Verify a refreshing next-input wait, never a lifetime on an active upload.

use super::*;
use crate::native_socks_transport::{PacketEnd, ResponseRetirement};

const IDLE: Duration = Duration::from_secs(5);
const SLOW: Duration = Duration::from_secs(9);
const ENFORCED: Duration = Duration::from_secs(13);
const PACKETS: [StreamEndPolicy; 2] = [
    StreamEndPolicy::Packets {
        idle_after_response: IDLE,
        end: PacketEnd::NoMarker,
    },
    StreamEndPolicy::Packets {
        idle_after_response: IDLE,
        end: PacketEnd::Protocol(ResponseRetirement::AfterResponseFraming),
    },
];

fn stream(split: bool) -> StreamEndPolicy {
    StreamEndPolicy::RequestBody {
        suffix_limit: Duration::from_secs(1),
        unmonitored_idle: split.then_some(IDLE),
        retirement: ResponseRetirement::AfterUpload,
    }
}

#[derive(Debug, Clone, Copy)]
enum Monitor {
    Absent,
    NoTimeouts,
    Unlimited,
    Enforced,
}

impl Monitor {
    fn policy(self) -> Option<Arc<AsyncPolicyMonitor>> {
        let timeouts = match self {
            Self::Absent => return None,
            Self::NoTimeouts => None,
            Self::Unlimited | Self::Enforced => Some(EffectiveStreamTimeouts {
                conn_idle: None,
                uplink_only: matches!(self, Self::Enforced).then_some(ENFORCED),
                downlink_only: None,
                udp_idle: None,
                buffer_bytes: 4096,
                live_counters: None,
            }),
        };
        Some(Arc::new(AsyncPolicyMonitor::new(None, timeouts)))
    }
}

#[derive(Debug, Clone, Copy)]
enum Input {
    Silent,
    Refresh,
    Short,
    Slow,
    Framed,
    Owned,
}

async fn inspect(
    end: StreamEndPolicy,
    monitor: Monitor,
    input: Input,
) -> Result<u64, io::ErrorKind> {
    let (mut peer, mut client) = super::stream(512);
    let (mut origin, up) = tokio::io::duplex(512);
    let (progress, mut seen) = tokio::sync::watch::channel(0);
    let mut writer = Writer {
        end,
        progress: Some(progress),
        gate_after: matches!(input, Input::Owned).then_some(POST.len()),
        ..Writer::default()
    };
    let started = writer.submitted.clone();
    let release = writer.release.clone();
    let policy = monitor.policy();
    let work = Box::pin(async {
        execute_http_exchange_on_upstream(
            &mut client,
            &mut Vec::new(),
            request(POST, HttpBodyFraming::ContentLength(4)),
            true,
            &mut Reader(up),
            &mut writer,
            policy.as_ref(),
            &CancellationToken::new(),
            &[],
        )
        .await
    });
    let events = async {
        seen.wait_for(|n| *n == POST.len())
            .await
            .expect("request head submitted");
        if matches!(input, Input::Framed) {
            origin
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .expect("framed reply");
            read_exact(
                &mut peer,
                b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok",
            )
            .await;
        } else {
            origin
                .write_all(b"HTTP/1.1 200 OK\r\n\r\nok")
                .await
                .expect("close-delimited reply");
            origin.shutdown().await.expect("real response EOF");
            let mut wire = Vec::new();
            peer.read_to_end(&mut wire).await.expect("forwarded EOF");
            assert_eq!(wire, b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nok");
        }
        let start = Clock::now();
        match input {
            Input::Silent => {}
            Input::Refresh => {
                for n in 1..=3 {
                    tokio::time::advance(Duration::from_secs(4)).await;
                    peer.write_all(b"x").await.expect("ongoing upload");
                    seen.wait_for(|count| *count == POST.len() + n)
                        .await
                        .expect("each write accepted");
                }
            }
            Input::Short => {
                peer.write_all(b"x").await.expect("partial upload");
                peer.shutdown().await.expect("client EOF");
            }
            Input::Slow | Input::Framed => {
                tokio::time::advance(SLOW).await;
                peer.write_all(b"data")
                    .await
                    .expect("legitimate slow upload");
            }
            Input::Owned => {
                peer.write_all(b"data").await.expect("already owned bytes");
                started.cancelled().await;
                tokio::time::advance(SLOW).await;
                release.cancel();
            }
        }
        start
    };
    let (result, start) = timeout(BOUND, async { tokio::join!(work, events) })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "retained {end:?} {monitor:?} {input:?} after {} accepted bytes",
                writer.bytes.len()
            )
        });
    let elapsed = start.elapsed();
    if matches!(input, Input::Silent | Input::Refresh) {
        let idle = if matches!(monitor, Monitor::Enforced) {
            ENFORCED
        } else {
            IDLE
        };
        let active = if matches!(input, Input::Refresh) {
            Duration::from_secs(12)
        } else {
            Duration::ZERO
        };
        assert!(
            elapsed >= active + idle,
            "early expiry {end:?} {monitor:?} {input:?}: {elapsed:?}"
        );
        assert_eq!(
            &writer.bytes[POST.len()..],
            if matches!(input, Input::Refresh) {
                b"xxx".as_slice()
            } else {
                b""
            }
        );
    }
    assert!(writer.closing.is_cancelled() || writer.aborted.is_cancelled());
    result
        .map(|done| {
            assert!(!done.keep_alive);
            assert_eq!(writer.bytes, [POST, b"data"].concat());
            done.uplink_bytes - POST.len() as u64
        })
        .map_err(|error| error.kind())
}

#[tokio::test(start_paused = true)]
async fn packet_upload_retires_after_no_more_input_for_both_marker_modes() {
    for end in PACKETS {
        for monitor in [Monitor::Absent, Monitor::NoTimeouts, Monitor::Unlimited] {
            assert_eq!(
                inspect(end, monitor, Input::Silent).await,
                Err(io::ErrorKind::TimedOut)
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn split_stream_fallback_requires_absent_effective_timeouts() {
    for monitor in [Monitor::Absent, Monitor::NoTimeouts] {
        assert_eq!(
            inspect(stream(true), monitor, Input::Silent).await,
            Err(io::ErrorKind::TimedOut)
        );
    }
    assert_eq!(
        inspect(stream(true), Monitor::Unlimited, Input::Slow).await,
        Ok(4)
    );
}

#[tokio::test(start_paused = true)]
async fn input_refreshes_idle_and_actual_client_truncation_remains_an_error() {
    for end in [PACKETS[0], PACKETS[1], stream(true)] {
        assert_eq!(
            inspect(end, Monitor::Absent, Input::Refresh).await,
            Err(io::ErrorKind::TimedOut)
        );
        assert_eq!(
            inspect(end, Monitor::Absent, Input::Short).await,
            Err(io::ErrorKind::UnexpectedEof)
        );
    }
}

#[tokio::test(start_paused = true)]
async fn fallback_uses_the_carrier_interval_instead_of_the_http_close_budget() {
    let longer = Duration::from_secs(17);
    for end in [
        StreamEndPolicy::Packets {
            idle_after_response: longer,
            end: PacketEnd::NoMarker,
        },
        StreamEndPolicy::RequestBody {
            suffix_limit: Duration::from_secs(1),
            unmonitored_idle: Some(longer),
            retirement: ResponseRetirement::AfterUpload,
        },
    ] {
        assert_eq!(inspect(end, Monitor::Absent, Input::Slow).await, Ok(4));
        let start = Clock::now();
        assert_eq!(
            inspect(end, Monitor::Absent, Input::Silent).await,
            Err(io::ErrorKind::TimedOut)
        );
        assert!(start.elapsed() >= longer);
    }
}

#[tokio::test(start_paused = true)]
async fn empty_reset_observes_origin_eof_before_a_blocked_client_write() {
    let (_peer, mut client) = super::stream(1);
    let (mut origin, up) = tokio::io::duplex(256);
    origin
        .write_all(b"HTTP/1.1 205 Reset Content\r\n\r\n")
        .await
        .expect("empty reset");
    origin.shutdown().await.expect("EOF ends the 205");
    let mut writer = Writer {
        end: PACKETS[0],
        ..Writer::default()
    };
    let result = timeout(BOUND, async {
        execute_http_exchange_on_upstream(
            &mut client,
            &mut Vec::new(),
            request(POST, HttpBodyFraming::ContentLength(4)),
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
    .expect("input idle after confirmed empty response EOF");
    assert_eq!(
        result.err().expect("unfinished input").kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(writer.bytes, POST);
}

#[tokio::test(start_paused = true)]
async fn no_timer_on_framed_replies_owned_writes_duplex_or_single_streams() {
    for end in [PACKETS[0], PACKETS[1], stream(true)] {
        for input in [Input::Framed, Input::Owned] {
            assert_eq!(inspect(end, Monitor::Absent, input).await, Ok(4));
        }
        assert_eq!(inspect(end, Monitor::Enforced, Input::Slow).await, Ok(4));
        assert_eq!(
            inspect(end, Monitor::Enforced, Input::Silent).await,
            Err(io::ErrorKind::ConnectionAborted)
        );
    }
    for end in [stream(false), StreamEndPolicy::Duplex] {
        assert_eq!(inspect(end, Monitor::Absent, Input::Slow).await, Ok(4));
    }
}
