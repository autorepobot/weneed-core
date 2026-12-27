// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::ReadBuf;
use weneed_reality_server_flight::CancellationToken;
use weneed_stream_transport::sing_mux::SingMuxProtocol;

const BOUND: Duration = Duration::from_secs(20);

mod commit;
mod transport;

struct HeldReader {
    _owner: Arc<()>,
    polled: Option<tokio::sync::oneshot::Sender<()>>,
}

impl AsyncRead for HeldReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(tx) = self.polled.take() {
            tx.send(()).expect("observer awaiting the blocked read");
        }
        Poll::Pending
    }
}

#[tokio::test]
async fn mux_shutdown_releases_the_carrier_even_with_a_pending_read() {
    for protocol in [
        SingMuxProtocol::Smux,
        SingMuxProtocol::Yamux,
        SingMuxProtocol::H2Mux,
    ] {
        let owner = Arc::new(());
        let (tx, rx) = tokio::sync::oneshot::channel();
        let reader = ClientStreamReader::new(
            HeldReader {
                _owner: Arc::clone(&owner),
                polled: Some(tx),
            },
            ShadowsocksMethod::None,
            Zeroizing::new(Vec::new()),
            None,
            Arc::new(PingPongBloomFilter::new_client()),
            None,
        );
        let writer = ClientStreamWriter {
            io: tokio::io::sink(),
            mode: ClientWriterMode::None,
        };
        let bridge = ClientMuxBridge::new(reader, writer);
        let session = tokio::time::timeout(
            BOUND,
            bridge.connect(protocol, false, CancellationToken::new()),
        )
        .await
        .expect("bounded mux startup")
        .expect("mux session");
        tokio::time::timeout(BOUND, rx)
            .await
            .expect("carrier read reached")
            .expect("signal");
        assert!(
            session.shutdown_bounded(Instant::now() + BOUND).await,
            "{protocol:?}"
        );
        assert_eq!(
            Arc::strong_count(&owner),
            1,
            "{protocol:?} retained the underlying reader after joining"
        );
    }
}

#[tokio::test]
async fn pending_peer_read_does_not_outlive_the_final_reply() {
    let owner = Arc::new(());
    let (tx, rx) = tokio::sync::oneshot::channel();
    let reader = ServerStreamReader::new(
        HeldReader {
            _owner: Arc::clone(&owner),
            polled: Some(tx),
        },
        ShadowsocksMethod::None,
        None,
        Vec::new(),
    );
    let (wire, mut peer) = tokio::io::duplex(64);
    let writer = ServerStreamWriter::new(
        wire,
        ShadowsocksMethod::None,
        Zeroizing::new(Vec::new()),
        None,
        None,
    );
    let (mut stream, bridge) = server_bridge(reader, writer);
    let service = async move {
        rx.await.expect("read was pending");
        stream
            .write_all(b"final bytes")
            .await
            .expect("queue final reply");
        Ok(crate::AsyncRawSocksSessionTermination::DirectionsClosed)
    };
    let cancel = CancellationToken::new();
    let result = tokio::time::timeout(BOUND, bridge.serve(service, &cancel, BOUND))
        .await
        .expect("join both halves")
        .expect("send final reply");
    assert_eq!(
        result,
        crate::AsyncRawSocksSessionTermination::DirectionsClosed
    );
    assert_eq!(Arc::strong_count(&owner), 1);
    let mut reply = Vec::new();
    tokio::time::timeout(BOUND, peer.read_to_end(&mut reply))
        .await
        .expect("wire closed")
        .expect("drain response");
    assert_eq!(reply, b"final bytes");
}

#[tokio::test]
async fn server_bridge_keeps_reply_direction_open_after_clean_read_eof() {
    let reader = ServerStreamReader::new(
        tokio::io::empty(),
        ShadowsocksMethod::None,
        None,
        b"request".to_vec(),
    );
    let (wire, mut remote) = tokio::io::duplex(32);
    let writer = ServerStreamWriter::new(
        wire,
        ShadowsocksMethod::None,
        Zeroizing::new(Vec::new()),
        None,
        None,
    );
    let (mut stream, bridge) = server_bridge(reader, writer);
    let app = async move {
        let mut request = Vec::new();
        stream
            .read_to_end(&mut request)
            .await
            .expect("read through half-close");
        assert_eq!(request, b"request");
        stream
            .write_all(b"reply")
            .await
            .expect("send response after FIN");
        Ok(crate::AsyncRawSocksSessionTermination::DirectionsClosed)
    };
    let cancel = CancellationToken::new();
    tokio::time::timeout(BOUND, bridge.serve(app, &cancel, BOUND))
        .await
        .expect("bounded relay")
        .expect("clean relay");
    let mut response = Vec::new();
    tokio::time::timeout(BOUND, remote.read_to_end(&mut response))
        .await
        .expect("bounded read")
        .expect("read response");
    assert_eq!(response, b"reply");
}

#[tokio::test]
async fn server_bridge_reports_a_failed_final_write() {
    let reader = ServerStreamReader::new(
        tokio::io::empty(),
        ShadowsocksMethod::None,
        None,
        Vec::new(),
    );
    let (wire, remote) = tokio::io::duplex(32);
    drop(remote);
    let writer = ServerStreamWriter::new(
        wire,
        ShadowsocksMethod::None,
        Zeroizing::new(Vec::new()),
        None,
        None,
    );
    let (mut stream, bridge) = server_bridge(reader, writer);
    let app = async move {
        stream.write_all(b"reply").await.expect("queue reply");
        Ok(crate::AsyncRawSocksSessionTermination::DirectionsClosed)
    };
    let cancel = CancellationToken::new();
    let error = tokio::time::timeout(BOUND, bridge.serve(app, &cancel, BOUND))
        .await
        .expect("bounded relay")
        .expect_err("closed transport rejects final reply");
    assert_eq!(
        error,
        crate::AsyncSocksSessionError::from(crate::SocksSessionError::RelayIo {
            direction: crate::SocksRelayDirection::Downlink,
            operation: crate::SocksRelayOperation::Write,
            kind: io::ErrorKind::BrokenPipe,
        })
    );
}
