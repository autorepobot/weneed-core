#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use h2::server::SendResponse;
use http::header::CONTENT_TYPE;
use http::{HeaderMap, HeaderValue, Response, StatusCode};
use tokio::task::JoinSet;
use weneed_reality_server_flight::CancellationToken;

use super::events::{EventFeed, StreamAccess, StreamEnd};
use crate::event_bus::EventDelivery;
use crate::stats_runtime::{StatsConnectionsDisabledError, UserCounterSnapshot};

use super::handlers::{
    ReloadDispatchError, StreamKind, execute_reload_op, handle_mode_select, render_reload_outcome,
    render_weneed_connections, render_weneed_groups, render_weneed_mode, render_weneed_stats,
    render_weneed_status, total_bytes,
};
use super::http_wire::MAX_HEAD_BYTES;
use super::listener_io::BoxedApiIo;
use super::{ApiEndpointState, ApiPhysicalListener, ConnSessionMeta};
use crate::log_runtime::push_json_str;

const MAX_GRPC_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
const H2_STREAM_BODY_TIMEOUT: Duration = Duration::from_secs(15);
/// Concurrent streams one management H2 connection may hold, bounding per-connection
/// buffering and handler tasks (the `h2` default is unbounded).
pub(super) const MAX_CONCURRENT_STREAMS_PER_CONNECTION: u32 = 32;

const GRPC_OK: &str = "0";
const GRPC_INVALID_ARGUMENT: &str = "3";
const GRPC_NOT_FOUND: &str = "5";
const GRPC_PERMISSION_DENIED: &str = "7";
const GRPC_FAILED_PRECONDITION: &str = "9";
const GRPC_ABORTED: &str = "10";
const GRPC_UNIMPLEMENTED: &str = "12";
const GRPC_INTERNAL: &str = "13";
const GRPC_UNAVAILABLE: &str = "14";
const GRPC_UNAUTHENTICATED: &str = "16";

pub(super) async fn serve_h2_connection(
    phys: Arc<ApiPhysicalListener>,
    io: BoxedApiIo,
    meta: ConnSessionMeta,
    stop: CancellationToken,
) {
    let mut builder = h2::server::Builder::new();
    builder.max_header_list_size(u32::try_from(MAX_HEAD_BYTES).unwrap_or(u32::MAX));
    builder.max_concurrent_streams(MAX_CONCURRENT_STREAMS_PER_CONNECTION);
    let hs = tokio::select! {
        biased;
        () = stop.cancelled() => return,
        res = tokio::time::timeout(H2_STREAM_BODY_TIMEOUT, builder.handshake::<_, Bytes>(io)) => res,
    };
    let Ok(Ok(mut conn)) = hs else {
        return;
    };

    let meta = Arc::new(meta);
    let mut active_streams = JoinSet::new();

    loop {
        let cur_state = phys.current_state();
        let accepted = tokio::select! {
            biased;
            () = stop.cancelled() => {
                conn.graceful_shutdown();
                break;
            }
            () = cur_state.auth_revoke.cancelled() => {
                conn.graceful_shutdown();
                break;
            }
            _ = active_streams.join_next(), if !active_streams.is_empty() => continue,
            next = conn.accept() => next,
        };
        let Some(Ok((req, respond))) = accepted else {
            break;
        };
        let p = Arc::clone(&phys);
        let m = Arc::clone(&meta);
        let s = stop.clone();
        active_streams.spawn(async move {
            handle_h2_stream(p, req, respond, m, s).await;
        });
    }
    let timeout = if phys.has_reload_reply() {
        super::API_RELOAD_REPLY_TIMEOUT
    } else {
        Duration::from_secs(2)
    };
    let drain_deadline = tokio::time::sleep(timeout);
    tokio::pin!(drain_deadline);
    let mut conn_closed = false;
    while !active_streams.is_empty() || !conn_closed {
        tokio::select! {
            biased;
            () = &mut drain_deadline => break,
            res = active_streams.join_next(), if !active_streams.is_empty() => {
                let _ = res;
            }
            res = std::future::poll_fn(|cx| conn.poll_closed(cx)), if !conn_closed => {
                let _ = res;
                conn_closed = true;
            }
        }
    }
    active_streams.shutdown().await;
}

fn send_h2_json_err(
    respond: &mut SendResponse<Bytes>,
    status: StatusCode,
    msg: &str,
    cors_headers: &[(String, String)],
    is_head: bool,
) {
    let mut s = String::with_capacity(msg.len() + 24);
    s.push_str("{\"error\":");
    push_json_str(&mut s, msg);
    s.push('}');
    send_h2_raw_response(
        respond,
        status,
        Some("application/json; charset=utf-8"),
        cors_headers,
        s.into_bytes(),
        is_head,
    );
}

fn send_h2_raw_response(
    respond: &mut SendResponse<Bytes>,
    status: StatusCode,
    content_type: Option<&'static str>,
    extra_headers: &[(String, String)],
    body: Vec<u8>,
    is_head: bool,
) {
    let mut builder = Response::builder().status(status);
    if let Some(ct) = content_type {
        builder = builder.header(CONTENT_TYPE, ct);
    }
    for (k, v) in extra_headers {
        builder = builder.header(k.as_str(), v.as_str());
    }
    let has_body = !is_head && !body.is_empty();
    let Ok(resp) = builder.body(()) else {
        return;
    };
    let Ok(mut send) = respond.send_response(resp, !has_body) else {
        return;
    };
    if has_body {
        let _ = send.send_data(Bytes::from(body), true);
    }
}

struct H2StreamCtx<'a> {
    phys: Arc<ApiPhysicalListener>,
    state: Arc<ApiEndpointState>,
    conn_meta: &'a ConnSessionMeta,
    stop: CancellationToken,
}

fn start_h2_stream_response(
    respond: &mut SendResponse<Bytes>,
    content_type: &'static str,
    extra_headers: &[(String, String)],
) -> Option<h2::SendStream<Bytes>> {
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, content_type)
        .header("cache-control", "no-cache");
    for (k, v) in extra_headers {
        builder = builder.header(k.as_str(), v.as_str());
    }
    let resp = builder.body(()).ok()?;
    respond.send_response(resp, false).ok()
}

async fn run_h2_stream(
    phys: Arc<ApiPhysicalListener>,
    respond: &mut SendResponse<Bytes>,
    kind: StreamKind,
    extra_headers: &[(String, String)],
    state: Arc<ApiEndpointState>,
    conn_meta: &ConnSessionMeta,
    stop: CancellationToken,
) {
    let ctx = H2StreamCtx {
        phys,
        state,
        conn_meta,
        stop,
    };
    match kind {
        StreamKind::EventsWs { .. } => {
            send_h2_json_err(
                respond,
                StatusCode::BAD_REQUEST,
                "WebSocket upgrade requires HTTP/1.1 connection",
                extra_headers,
                false,
            );
        }
        StreamKind::EventsSse { resume } => {
            run_h2_events_sse(respond, resume.as_ref(), extra_headers, ctx).await;
        }
        StreamKind::ClashTraffic { .. } => {
            run_h2_clash_traffic(respond, extra_headers, ctx).await;
        }
        StreamKind::ClashLogs { .. } => {
            run_h2_clash_logs(respond, extra_headers, ctx).await;
        }
    }
}

impl H2StreamCtx<'_> {
    fn access(&self) -> StreamAccess<'_> {
        StreamAccess::new(&self.state, Some(&self.phys), self.conn_meta, &self.stop)
    }
}

async fn run_h2_events_sse(
    respond: &mut SendResponse<Bytes>,
    resume: Option<&(Option<String>, u64)>,
    extra_headers: &[(String, String)],
    ctx: H2StreamCtx<'_>,
) {
    let mut feed = EventFeed::new(ctx.access(), resume);
    let Some(mut send) =
        start_h2_stream_response(respond, "text/event-stream; charset=utf-8", extra_headers)
    else {
        return;
    };
    let encode =
        |event: &EventDelivery| Bytes::from(ctx.state.bridge.event_bus.format_sse_frame(event));
    if let Some(end) = event_output::pump(&mut send, &mut feed, encode).await {
        let last = if end == StreamEnd::Revoked {
            encode(&feed.changed_gap())
        } else {
            Bytes::new()
        };
        event_output::finish(&mut send, last);
    }
}

async fn run_h2_clash_traffic(
    respond: &mut SendResponse<Bytes>,
    extra_headers: &[(String, String)],
    ctx: H2StreamCtx<'_>,
) {
    let Some(mut send) =
        start_h2_stream_response(respond, "application/json; charset=utf-8", extra_headers)
    else {
        return;
    };
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut prev_up = 0u64;
    let mut prev_down = 0u64;
    let mut access = ctx.access();
    loop {
        tokio::select! {
            biased;
            _ = std::future::poll_fn(|cx| send.poll_reset(cx)) => return,
            _ = access.closed() => break,
            _ = ticker.tick() => {
                #[cfg(unix)]
                if !super::listener_io::enforce_unix_acl_tick(&ctx.phys) {
                    break;
                }
                let cur = ctx.phys.current_state();
                if !ctx.conn_meta.still_authorized(&cur) {
                    break;
                }
                let (up_tot, down_tot) = total_bytes(&cur);
                let up_rate = up_tot.saturating_sub(prev_up);
                let down_rate = down_tot.saturating_sub(prev_down);
                prev_up = up_tot;
                prev_down = down_tot;
                let payload = format!(
                    "{{\"up\":{up_rate},\"down\":{down_rate},\"uploadTotal\":{up_tot},\"downloadTotal\":{down_tot}}}\n"
                );
                if !event_output::write(&mut send, &mut access, Bytes::from(payload)).await {
                    return;
                }
            }
        }
    }
    event_output::finish(&mut send, Bytes::new());
}

async fn run_h2_clash_logs(
    respond: &mut SendResponse<Bytes>,
    extra_headers: &[(String, String)],
    ctx: H2StreamCtx<'_>,
) {
    let mut feed = EventFeed::new(ctx.access(), None).for_logs();
    let Some(mut send) =
        start_h2_stream_response(respond, "application/json; charset=utf-8", extra_headers)
    else {
        return;
    };
    let encode = |event: &EventDelivery| {
        let raw = ctx.state.bridge.event_bus.format_delivery_json(event);
        let mut line = String::from("{\"type\":\"info\",\"payload\":");
        push_json_str(&mut line, &raw);
        line.push_str("}\n");
        Bytes::from(line)
    };
    if event_output::pump(&mut send, &mut feed, encode)
        .await
        .is_some()
    {
        event_output::finish(&mut send, Bytes::new());
    }
}

mod admission;
#[cfg(test)]
mod body_admission_tests;
mod event_output;
mod rpc_handlers;
use admission::handle_h2_stream;
