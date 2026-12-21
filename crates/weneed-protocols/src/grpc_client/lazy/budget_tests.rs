// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::grpc_transport::StreamLease;
use crate::native_socks_transport::NativeSocksWrite;
use crate::vless_raw_io::{OwnedRawIo, RawIo, split_trojan};
use crate::vless_raw_state::RawCounters;
use std::time::Duration;
use weneed_stream_transport::grpc_wire::{GrpcMode, StatusPolicy};

struct Lease;
impl StreamLease for Lease {}

async fn check_budget(mode: GrpcMode, cap: Option<usize>, expected: Option<usize>) {
    // Admit a real H2 stream after the raw owner has already split. The
    // in-memory peer has ample space for this one bounded request.
    let (socket, _peer) = tokio::io::duplex(128 * 1024);
    let (mut sender, connection) = h2::client::handshake(socket).await.expect("client preface");
    let request = http::Request::post("https://rpc.test/service")
        .body(())
        .expect("request");
    let (response, send) = sender.send_request(request, false).expect("open stream");
    let stream = GrpcStream::client(
        response,
        send,
        mode,
        StatusPolicy::Strict,
        None,
        Box::new(Lease),
    )
    .with_max_h2_frame_size(cap);
    assert_eq!(stream.preferred_write_chunk(), expected);

    let facts = Arc::new(RawSessionFacts::new());
    let counters = Arc::new(RawCounters::default());
    let deadlines = GrpcDeadlineHandle::default();
    let lazy = GrpcClientIo {
        state: State::Opening(Opening {
            future: Box::pin(async move { Ok(stream) }),
            write_chunk: None,
            deadline: Instant::now() + Duration::from_secs(30),
            rpc_is_first_deadline: false,
            timer: GrpcLocalTimer::default(),
        }),
        cancellation: CancellationToken::new(),
        facts: Arc::clone(&facts),
        scheduler: deadlines.io_waker(),
        deadlines,
        read_timer: GrpcLocalTimer::default(),
        write_timer: GrpcLocalTimer::default(),
    };
    let owner =
        OwnedRawIo::new(RawIo::Grpc(Box::new(lazy)), Arc::clone(&facts), &counters).expect("owner");
    let (_reader, mut writer) = split_trojan(owner, b"header".to_vec(), facts, counters);
    assert_eq!(writer.preferred_write_chunk(), None);
    tokio::select! {
        result = connection => panic!("early connection exit: {result:?}"),
        result = writer.write(b"data") => assert_eq!(result.expect("deferred write"), 4),
    }
    assert_eq!(writer.preferred_write_chunk(), expected);
}

#[tokio::test]
async fn trojan_split_uses_the_admitted_rpc_budget_without_guessing() {
    tokio::time::timeout(Duration::from_secs(30), async {
        check_budget(GrpcMode::Tun, Some(16_375), Some(16_367)).await;
        check_budget(GrpcMode::TunMulti, Some(16_375), Some(16_364)).await;
        check_budget(GrpcMode::Tun, Some(4_087), Some(4_079)).await;
        check_budget(GrpcMode::Tun, None, None).await;
    })
    .await
    .expect("deferred header must finish");
}
