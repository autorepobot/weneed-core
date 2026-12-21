// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Keep the carrier's initial response, the inner handshake and the total
//! RPC lifetime separate. Expire clocks only at observed protocol boundaries.
use super::*;
use crate::vless_raw_state::RawSessionFacts;

#[tokio::test]
async fn established_header_only_stream_retires_only_the_initial_deadline() {
    bounded(async {
        let mut connection = Connection::new(SMALL_WINDOW).await;
        for mode in [GrpcMode::Tun, GrpcMode::TunMulti] {
            let (client, accepted) = connection.open(mode, StatusPolicy::Strict, None).await;
            let facts = Arc::new(RawSessionFacts::new());
            let mut client = client
                .with_deadline_handle(GrpcDeadlineHandle::through_response_headers())
                .with_establishment_deadline(Instant::now() + BOUND);
            client.observe_session(Arc::clone(&facts));
            let mut peer = accepted.stream(mode);
            peer.write_all(b"ok").await.expect("receive valid headers");
            peer.flush().await.expect("submit first response");
            let mut data = [0; 2];
            client.read_exact(&mut data).await.expect("first response");
            assert_eq!(data, *b"ok");
            assert!(client.response.is_none());
            assert!(!facts.response_validated());

            client.establishment_deadline = Some(past_deadline());
            client.write_all(b"go").await.expect("established stream");
            client.flush().await.expect("submit later request");
            peer.read_exact(&mut data).await.expect("later request");
            assert_eq!(data, *b"go");
            assert!(client.establishment_deadline.is_none());
            assert!(!facts.response_validated());

            client.rpc_deadline = Some(past_deadline());
            let error = client.read_u8().await.expect_err("absolute RPC timeout");
            assert!(matches!(typed_error(&error), GrpcIoError::RpcDeadline));
        }
        connection.close().await;
    })
    .await;
}

#[tokio::test]
async fn header_only_stream_cannot_retire_deadline_before_headers() {
    bounded(async {
        let mut connection = Connection::new(SMALL_WINDOW).await;
        let (client, pending) = connection
            .open(GrpcMode::Tun, StatusPolicy::Strict, None)
            .await;
        let mut client = client
            .with_deadline_handle(GrpcDeadlineHandle::through_response_headers())
            .with_establishment_deadline(past_deadline());
        client.observe_session(Arc::new(RawSessionFacts::new()));
        let error = client
            .read_u8()
            .await
            .expect_err("pending response headers");
        assert!(matches!(
            typed_error(&error),
            GrpcIoError::EstablishmentDeadline
        ));
        drop((pending, client));
        connection.close().await;
    })
    .await;
}

#[tokio::test]
async fn valid_outer_headers_cannot_complete_a_required_inner_response() {
    bounded(async {
        let mut connection = Connection::new(SMALL_WINDOW).await;
        for verified in [false, true] {
            let (mut client, accepted) = connection
                .open(GrpcMode::Tun, StatusPolicy::Strict, None)
                .await;
            let facts = Arc::new(RawSessionFacts::new());
            client.observe_session(Arc::clone(&facts));
            let mut peer = accepted.stream(GrpcMode::Tun);
            peer.write_all(b"ab").await.expect("begin response");
            peer.flush().await.expect("submit response");
            assert_eq!(client.read_u8().await.expect("first response"), b'a');
            if verified {
                facts.update(|state| state.response_validated_at = Some(Instant::now()));
            }
            client.establishment_deadline = Some(past_deadline());
            let result = client.write_all(b"v").await;
            if verified {
                result.expect("both layers ready");
                client.flush().await.expect("submit verified request");
                assert_eq!(peer.read_u8().await.expect("accepted upload"), b'v');
            } else {
                let error = result.expect_err("inner response still pending");
                assert!(matches!(
                    typed_error(&error),
                    GrpcIoError::EstablishmentDeadline
                ));
            }
        }
        connection.close().await;
    })
    .await;
}
