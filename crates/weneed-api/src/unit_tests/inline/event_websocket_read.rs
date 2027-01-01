// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! An event interrupts a Ping whose first mask byte came with the upgrade.
use super::*;
use tokio::io::DuplexStream;

async fn response(io: &mut DuplexStream) -> (u8, Vec<u8>) {
    let opcode = io.read_u8().await.expect("server frame");
    let len = match io.read_u8().await.expect("server length") {
        126 => usize::from(io.read_u16().await.expect("extended length")),
        n => usize::from(n),
    };
    let mut payload = vec![0; len];
    io.read_exact(&mut payload).await.expect("response payload");
    (opcode, payload)
}

async fn run_events(mut io: DuplexStream, mut prefix: Vec<u8>, state: Arc<ApiEndpointState>) {
    let meta = ConnSessionMeta {
        conn_auth_gen: state.auth_gen,
        initial_client_auth_gen: state.auth_fingerprint.server_client_auth_gen,
        mtls_admission: ClientCertificateAdmission::default(),
        has_client_cert: false,
        is_tls: false,
    };
    handlers::run_stream(
        &mut io,
        &mut prefix,
        handlers::StreamKind::EventsWs {
            resume: None,
            key: "local-test".into(),
        },
        handlers::StreamIoCtx {
            extra_headers: Vec::new(),
            state,
            conn_meta: &meta,
            shutdown: CancellationToken::new(),
            listener: None,
        },
    )
    .await;
}

#[tokio::test]
async fn event_between_ping_fragments_preserves_pong_and_close() {
    let state = test_state(true, None, &[]);
    let bus = Arc::clone(&state.bridge.event_bus);
    let (io, mut peer) = tokio::io::duplex(4096);
    let events = run_events(io, vec![0x89, 0x82, 1], state);
    let interact = async {
        let mut upgrade = Vec::new();
        while !upgrade.ends_with(b"\r\n\r\n") {
            assert!(upgrade.len() < 4096);
            upgrade.push(peer.read_u8().await.expect("upgrade"));
        }
        assert!(upgrade.starts_with(b"HTTP/1.1 101 "));
        bus.publish("sample", "{}".into());
        let (kind, body) = response(&mut peer).await;
        assert_eq!(kind, 0x81);
        assert!(body.windows(6).any(|item| item == b"sample"));
        peer.write_all(&[2, 3, 4, b'o' ^ 1, b'k' ^ 2, 0x88, 0x80, 5, 6, 7, 8])
            .await
            .expect("complete Ping, then Close");
        peer.shutdown().await.expect("finish input");
        assert_eq!(response(&mut peer).await, (0x8a, b"ok".to_vec()));
        assert_eq!(response(&mut peer).await, (0x88, Vec::new()));
        assert_eq!(peer.read(&mut [0]).await.expect("clean EOF"), 0);
    };
    tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(events, interact);
    })
    .await
    .expect("event and control frames must finish");
}

#[tokio::test]
async fn event_stream_never_echoes_an_oversized_pong() {
    let (io, mut peer) = tokio::io::duplex(4096);
    let mut prefix = vec![0x89, 0xfd, 1, 1, 1, 1];
    prefix.extend([0x41; 125]);
    prefix.extend([0x89, 0xfe, 0, 126, 1, 1, 1, 1]);
    prefix.extend([0x42; 126]);
    prefix.extend([0x88, 0x80, 1, 1, 1, 1]);
    let events = run_events(io, prefix, test_state(true, None, &[]));
    let interact = async {
        let mut upgrade = Vec::new();
        while !upgrade.ends_with(b"\r\n\r\n") {
            assert!(upgrade.len() < 4096);
            upgrade.push(peer.read_u8().await.expect("upgrade"));
        }
        assert!(upgrade.starts_with(b"HTTP/1.1 101 "));
        assert_eq!(response(&mut peer).await, (0x8a, vec![0x40; 125]));
        assert_eq!(response(&mut peer).await, (0x88, Vec::new()));
        assert_eq!(peer.read(&mut [0]).await.expect("clean EOF"), 0);
    };
    tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(events, interact);
    })
    .await
    .expect("bounded control frame handling");
}
