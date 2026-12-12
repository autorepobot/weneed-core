// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! TUN diagnostics preserve writer identity without inventing a protocol ID
//! from the physical path lease. These are local owner/metadata checks only.
use super::*;
use crate::socks_raw_async_session::VlessRawUploadReady;
use crate::vless_raw_io::{OwnedRawIo, RawIo, split_direct};
use crate::vless_raw_state::RawSessionFacts;

#[tokio::test]
async fn raw_writer_without_protocol_identity_keeps_physical_lease_only() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socket = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (peer, _) = listener.accept().await.unwrap();
    let authority = NetworkAuthority::default();
    let lease = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let lease_id = lease.id();
    let counters = Arc::new(RawCounters::default());
    let facts = Arc::new(RawSessionFacts::new());
    let io = OwnedRawIo::new(
        RawIo::with_network_lease(RawIo::Plain(socket), lease),
        Arc::clone(&facts),
        &counters,
    )
    .unwrap();
    let (reader, writer) = split_direct(io, facts, Arc::clone(&counters));
    let ready = RawUploadReady::Vless(VlessRawUploadReady {
        reader,
        writer,
        #[cfg(feature = "transport-ws")]
        maintenance: None,
    });
    assert_eq!(upload_identity(&ready), (Some(lease_id), None));
    drop((ready, peer));
    assert_eq!(counters.io.values().0, 0);
}

#[cfg(feature = "transport-anytls")]
#[tokio::test]
async fn anytls_reused_physical_lease_retains_distinct_actual_stream_identities() {
    use crate::anytls_client::{AnyTlsClient, AnyTlsConnection, AnyTlsConnector};
    use tokio::io::AsyncWriteExt;
    use weneed_anytls_session::{Command, TargetAddress, encode_frame};

    let authority = NetworkAuthority::default();
    let (send, mut peers) = tokio::sync::mpsc::unbounded_channel();
    let connector: AnyTlsConnector = {
        let authority = authority.clone();
        Arc::new(move |_, _, _, _| {
            let lease = authority
                .commit_candidate(authority.begin_candidate().unwrap())
                .unwrap();
            authority.publish_candidate(&lease).unwrap();
            let (client, peer) = tokio::io::duplex(1024 * 1024);
            send.send(peer).unwrap();
            let authority = authority.clone();
            Box::pin(async move {
                Ok(AnyTlsConnection::new_with_network(
                    Box::new(client),
                    None,
                    authority,
                    lease,
                ))
            })
        })
    };
    let client = AnyTlsClient::new(
        connector,
        Arc::new(RawCounters::default()),
        b"diagnostic-unit-test-password",
        Duration::from_hours(1),
        Duration::from_hours(1),
        0,
    );
    let cancel = CancellationToken::new();
    let open = || {
        client.open(
            TargetAddress::domain("example.test", 443).unwrap(),
            Instant::now() + Duration::from_secs(5),
            &cancel,
            Arc::new(RawSessionFacts::new()),
            None,
        )
    };
    let mut first = RawUploadReady::AnyTls(open().await.unwrap());
    let first_identity = upload_identity(&first);
    assert!(first_identity.0.is_some());
    assert_eq!(first_identity.1.as_deref(), Some("anytls-1-1"));
    let mut peer = peers.recv().await.unwrap();
    peer.write_all(&encode_frame(Command::Fin, 1, &[]).unwrap())
        .await
        .unwrap();
    if let RawUploadReady::AnyTls(ready) = &mut first {
        use crate::native_socks_transport::NativeSocksRead;
        let mut buffer = [0u8; 1];
        assert_eq!(ready.reader.read(&mut buffer).await.unwrap(), 0);
        ready.writer.close_session().await.unwrap();
    }
    let second = RawUploadReady::AnyTls(open().await.unwrap());
    let second_identity = upload_identity(&second);
    assert_eq!(second_identity.0, first_identity.0);
    assert_eq!(second_identity.1.as_deref(), Some("anytls-1-2"));
    assert!(peers.try_recv().is_err(), "physical session must be reused");
    assert_ne!(first_identity.1, second_identity.1);
    assert_eq!(upload_identity(&first), first_identity);
    drop((first, second, peer));
    client.shutdown().await;
}
