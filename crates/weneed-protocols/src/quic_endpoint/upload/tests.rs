// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use rustls::pki_types::PrivatePkcs8KeyDer;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

struct Pair {
    local: quinn::Connection,
    remote: quinn::Connection,
    _client: quinn::Endpoint,
    _server: quinn::Endpoint,
}

impl Pair {
    async fn connect() -> Self {
        let identity = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("generate loopback identity");
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(identity.cert.der().clone())
            .expect("add test root");
        let key = PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der());
        let config =
            quinn::ServerConfig::with_single_cert(vec![identity.cert.der().clone()], key.into())
                .expect("server TLS");
        let bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let server = quinn::Endpoint::server(config, bind).expect("server");
        let mut client = quinn::Endpoint::client(bind).expect("client");
        client.set_default_client_config(
            quinn::ClientConfig::with_root_certificates(Arc::new(roots)).expect("client TLS"),
        );
        let connecting = client
            .connect(server.local_addr().expect("address"), "localhost")
            .expect("dial");
        let (local, remote) = tokio::join!(connecting, async {
            server.accept().await.expect("incoming").await
        });
        Self {
            local: local.expect("client connected"),
            remote: remote.expect("server accepted"),
            _client: client,
            _server: server,
        }
    }

    async fn stream(&self, lease: Arc<()>) -> (QuicStreamWriter, quinn::RecvStream) {
        let (send, _response) = self.local.open_bi().await.expect("open stream");
        let mut writer = QuicStreamWriter::new(
            send,
            "test".to_owned(),
            Arc::new(RawSessionFacts::new()),
            Arc::new(RawCounters::default()),
            lease,
            |at| StreamUploadEnd::RequestTerminalFlushed { at },
        );
        assert_eq!(writer.write(b"q").await.expect("write opening byte"), 1);
        let (_reply, mut peer) = self.remote.accept_bi().await.expect("accept stream");
        let mut byte = [0];
        peer.read_exact(&mut byte).await.expect("read opening byte");
        assert_eq!(byte, *b"q");
        (writer, peer)
    }
}

#[tokio::test]
async fn remote_stop_cannot_be_reported_as_fin_and_another_stream_can_complete() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let pair = Pair::connect().await;
        // The default Quinn API deliberately treats prior STOP_SENDING as harmless.
        // Keep that behavior for all callers that do not require a FIN receipt.
        let (mut ordinary, mut read) = pair.stream(Arc::new(())).await;
        read.stop(19u32.into()).expect("ordinary stop");
        assert_eq!(
            ordinary.send.stopped().await.expect("stop observed"),
            Some(19u32.into())
        );
        ordinary
            .send
            .finish()
            .expect("ordinary finish remains compatible");
        drop(ordinary);

        let lease = Arc::new(());
        let (mut stopped, mut receiver) = pair.stream(Arc::clone(&lease)).await;
        receiver.stop(23u32.into()).expect("stop sender");
        assert_eq!(
            stopped.send.stopped().await.expect("remote stop"),
            Some(23u32.into())
        );
        for _ in 0..2 {
            let failure = stopped.finish_upload().await.expect_err("peer stopped");
            assert_eq!(failure.kind(), io::ErrorKind::ConnectionReset);
        }
        let snapshot = stopped.facts.snapshot();
        assert_eq!(snapshot.payload_write_accepted_bytes, 1);
        assert!(snapshot.write_shutdown_at.is_none());
        assert_eq!(
            snapshot.first_failure.expect("failure recorded").phase,
            VlessRawPhase::Shutdown
        );
        assert!(stopped.close_session().await.is_err());
        assert_eq!(Arc::strong_count(&lease), 2);
        drop(stopped);
        assert_eq!(Arc::strong_count(&lease), 1);

        let (mut live, mut receiver) = pair.stream(Arc::new(())).await;
        drop(live.finish_upload());
        assert_eq!(live.write(b"tail").await.expect("unpolled FIN is inert"), 4);
        let completed = live.finish_upload().await.expect("valid FIN");
        assert_eq!(
            live.finish_upload().await.expect("idempotent FIN"),
            completed
        );
        let StreamUploadEnd::RequestTerminalFlushed { at } = completed else {
            panic!("unexpected stream receipt");
        };
        assert_eq!(live.facts.snapshot().write_shutdown_at, Some(at));
        assert_eq!(
            receiver.read_to_end(16).await.expect("clean stream"),
            b"tail"
        );
        live.close_session().await.expect("close");
        assert!(live.write(b"late").await.is_err());
    })
    .await
    .expect("live QUIC stream completion");
}

#[tokio::test]
async fn cancellation_resets_only_unfinished_uploads_including_a_dropped_writer() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let pair = Pair::connect().await;
        for explicit in [true, false] {
            let (mut writer, mut receiver) = pair.stream(Arc::new(())).await;
            let facts = Arc::clone(&writer.facts);
            writer.skip_graceful_close();
            if explicit {
                writer
                    .close_session()
                    .await
                    .expect("release cancelled stream");
                let error = writer.finish_upload().await.expect_err("not a FIN");
                assert_eq!(error.kind(), io::ErrorKind::Interrupted);
            }
            drop(writer);
            assert_eq!(
                receiver.received_reset().await.expect("reset"),
                Some(0u32.into())
            );
            assert!(facts.snapshot().write_shutdown_at.is_none());
        }
        let (mut stream, mut receiver) = pair.stream(Arc::new(())).await;
        stream.finish_upload().await.expect("committed");
        stream.abort_session();
        drop(stream);
        assert_eq!(receiver.read(&mut [0]).await.expect("FIN preserved"), None);
    })
    .await
    .expect("cancellation must release every stream");
}

#[tokio::test]
async fn closed_parent_cannot_publish_a_successful_local_fin() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let pair = Pair::connect().await;
        let (mut writer, _receiver) = pair.stream(Arc::new(())).await;
        pair.remote.close(21u32.into(), b"retired");
        let _reason = pair.local.closed().await;
        assert!(writer.finish_upload().await.is_err());
        assert!(writer.facts.snapshot().write_shutdown_at.is_none());
    })
    .await
    .expect("peer close");
}
