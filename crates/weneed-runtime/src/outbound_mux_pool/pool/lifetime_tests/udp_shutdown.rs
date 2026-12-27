// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::sing_mux::SingMuxProtocol;

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("independent runtime")
}

async fn launch(
    state: &mut MuxPoolState,
) -> (
    SingMuxClientSession,
    MuxUdpReader,
    MuxUdpWriter,
    tokio::io::DuplexStream,
) {
    let (io, peer) = tokio::io::duplex(4096);
    let cancel = CancellationToken::new();
    let client = SingMuxClientSession::connect(io, SingMuxProtocol::Smux, false, cancel.clone())
        .await
        .expect("session");
    let dest = route_dest_to_vless(&destination());
    let stream = client
        .open_stream(&StreamRequest {
            flags: STREAM_FLAG_UDP,
            destination: dest.clone(),
        })
        .await
        .expect("stream");
    let (reader, writer) = state.start_udp(
        SingMuxUdpStream::new(stream, false, dest.clone()),
        dest,
        false,
        CancellationToken::new(),
        cancel,
    );
    (client, reader, writer, peer)
}

#[test]
fn unexpected_runtime_loss_stays_failed_with_or_without_a_replacement() {
    for replace in [false, true] {
        let owner = runtime();
        let replacement = runtime();
        let mut state = MuxPoolState::default();
        let (client, _reader, mut writer, _peer) = owner.block_on(launch(&mut state));
        drop(owner);
        replacement.block_on(async {
            assert!(writer.close().await.is_err());
            if replace {
                let (fresh, _other, mut active, _peer) = launch(&mut state).await;
                active.close().await.expect("close replacement");
                assert!(fresh.shutdown_bounded(Instant::now() + BOUND).await);
            }
            for _ in 0..2 {
                assert!(
                    !state.join_udp(Instant::now() + BOUND).await,
                    "replacement={replace}"
                );
                assert_eq!(state.udp_drivers.len(), 0);
            }
        });
        drop(client);
    }
}

#[test]
fn an_owner_requested_abort_is_not_a_failed_executor() {
    let owner = runtime();
    let observer = runtime();
    let mut state = MuxPoolState::default();
    let (client, _reader, mut writer, _peer) = owner.block_on(launch(&mut state));
    observer.block_on(async {
        assert!(!state.join_udp(Instant::now()).await);
        assert_eq!(state.udp_drivers.len(), 1);
    });
    owner.block_on(async {
        assert!(state.join_udp(Instant::now() + BOUND).await);
        assert_eq!(state.udp_drivers.len(), 0);
        assert!(writer.close().await.is_err());
        assert!(client.shutdown_bounded(Instant::now() + BOUND).await);
    });
}
