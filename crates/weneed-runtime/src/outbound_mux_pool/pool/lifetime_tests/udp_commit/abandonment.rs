// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

async fn exercise(protocol: SingMuxProtocol, recover: bool, explicit_close: bool) {
    let wire = Wire::default();
    let cancel = CancellationToken::new();
    let client = SingMuxClientSession::connect(wire.clone(), protocol, false, cancel.clone())
        .await
        .expect("established carrier");
    let address = route_dest_to_vless(&target(53));
    let request = StreamRequest {
        flags: STREAM_FLAG_UDP,
        destination: address.clone(),
    };
    let first = client
        .open_stream(&request)
        .await
        .expect("first logical stream");
    let mut state = MuxPoolState::default();
    let (_inbox, mut writer) = state.start_udp(
        SingMuxUdpStream::new(first, false, address.clone()),
        address.clone(),
        false,
        CancellationToken::new(),
        cancel.clone(),
    );
    wire.set(Mode::BlockFlush);
    let mut sending = Box::pin(writer.send(DATA));
    tokio::select! {
        status=&mut sending=>panic!("packet escaped before flush: {status:?}"),
        ()=wire.blocked()=>{}
    }
    drop(sending);
    assert!(
        !client.is_closed(),
        "abandonment must give a healthy writer a chance to finish"
    );
    if recover {
        wire.set(Mode::Pass);
    }
    if explicit_close {
        let closed = writer.close().await;
        assert_eq!(closed.is_ok(), recover, "{protocol:?} close: {closed:?}");
    }
    drop(writer);
    let drained = state.join_udp(Instant::now() + BOUND).await;
    assert_eq!(state.udp_drivers.len(), 0);
    if recover {
        assert!(
            drained,
            "successful local completion must release the driver"
        );
        assert!(!client.is_closed());
        let sibling = client
            .open_stream(&request)
            .await
            .expect("new logical stream after drain");
        let mut resume = SingMuxUdpStream::new(sibling, false, address.clone());
        resume
            .send_packet(&address, b"sibling")
            .await
            .expect("unblocked sibling");
    } else {
        cancel.cancelled().await;
        assert!(
            client.is_closed(),
            "{protocol:?} timed out but still usable"
        );
        assert!(client.open_stream(&request).await.is_err());
        assert!(!drained, "abandoned wire timeout must reach the owner");
    }
    assert_eq!(wire.copies(), 1, "uncertain writes must not be replayed");
    assert!(client.shutdown_bounded(Instant::now() + BOUND).await);
}

#[tokio::test]
async fn a_recovered_write_leaves_every_sing_mux_backend_reusable() {
    tokio::time::timeout(BOUND + BOUND, async {
        for protocol in [
            SingMuxProtocol::Smux,
            SingMuxProtocol::Yamux,
            SingMuxProtocol::H2Mux,
        ] {
            for explicit in [false, true] {
                exercise(protocol, true, explicit).await;
            }
        }
    })
    .await
    .expect("bounded successful recovery");
}

#[tokio::test]
async fn abandoned_stalled_writes_fence_all_sing_mux_backends_with_or_without_close() {
    tokio::time::timeout(BOUND + BOUND, async {
        tokio::join!(
            exercise(SingMuxProtocol::Smux, false, false),
            exercise(SingMuxProtocol::Yamux, false, false),
            exercise(SingMuxProtocol::H2Mux, false, false),
            exercise(SingMuxProtocol::Smux, false, true),
            exercise(SingMuxProtocol::Yamux, false, true),
            exercise(SingMuxProtocol::H2Mux, false, true),
        );
    })
    .await
    .expect("bounded failed drain");
}
