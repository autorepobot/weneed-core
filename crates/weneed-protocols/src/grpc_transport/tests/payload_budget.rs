// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

fn encoded(mode: GrpcMode, size: usize) -> Bytes {
    let payload = Bytes::from(vec![0x5a; size]);
    if mode == GrpcMode::TunMulti && size > 1 {
        let split = size.div_ceil(2);
        encode_message(
            mode,
            &[payload.slice(..split), payload.slice(split..)],
            WireLimits::default(),
        )
        .expect("encode two protobuf fields")
    } else {
        encode_chunk(&payload, WireLimits::default()).expect("encode one protobuf field")
    }
}

#[test]
fn payload_budget_is_maximal_at_varint_and_nested_frame_boundaries() {
    for mode in [GrpcMode::Tun, GrpcMode::TunMulti] {
        for frame in (0..=270).chain([4_087, 16_313, 16_344, 16_375, 16_384, 16_392, 32_779]) {
            let n = max_grpc_payload_for_h2_frame(mode, frame).unwrap_or_default();
            assert!(
                n == 0 || encoded(mode, n).len() <= frame,
                "{mode:?} {frame}"
            );
            assert!(encoded(mode, n + 1).len() > frame, "{mode:?} {frame}");
        }
    }
}

#[test]
fn payload_budget_does_not_wrap_at_the_machine_word_limit() {
    // The helper accepts usize, independently of HTTP/2's smaller wire limit.
    let width = usize::try_from(usize::BITS.div_ceil(7)).expect("varint width");
    let half_width = usize::try_from((usize::BITS - 1).div_ceil(7)).expect("half width");
    for frame in [usize::MAX - 1, usize::MAX] {
        assert_eq!(
            max_grpc_payload_for_h2_frame(GrpcMode::Tun, frame),
            Some(frame - 5 - 1 - width)
        );
        assert_eq!(
            max_grpc_payload_for_h2_frame(GrpcMode::TunMulti, frame),
            Some(frame - 5 - 2 * (1 + half_width))
        );
    }
}

#[tokio::test]
async fn nested_multi_budget_preserves_prefix_and_request_end_under_backpressure() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut connection = Connection::new(SMALL_WINDOW).await;
        let (client, accepted) = connection
            .open(GrpcMode::TunMulti, StatusPolicy::Strict, None)
            .await;
        let mut client = client.with_max_h2_frame_size(Some(16_344));
        let (mut request, mut response) = accepted.raw();
        assert_eq!(client.preferred_write_chunk(), Some(16_333));
        let input = vec![0x5a; 16_334];
        let count = client
            .write(&input)
            .await
            .expect("accept one bounded prefix");
        assert_eq!(count, 16_333);
        let expected = encoded(GrpcMode::TunMulti, count);
        assert_eq!(client.output, expected);
        let ((), received) = tokio::join!(
            async {
                client.write_all(b"!").await.expect("submit the last byte");
                client.shutdown().await.expect("end request");
            },
            async {
                let mut bytes = BytesMut::new();
                while let Some(frame) = request.data().await {
                    let data = frame.expect("receive fragmented request");
                    bytes.extend_from_slice(&data);
                    request
                        .flow_control()
                        .release_capacity(data.len())
                        .expect("credit consumed bytes");
                }
                bytes
            }
        );
        let tail = encode_chunk(b"!", WireLimits::default()).expect("encode tail");
        assert_eq!(received.len(), expected.len() + tail.len());
        assert!(received.starts_with(&expected) && received.ends_with(&tail));
        response
            .send_trailers(trailers("0"))
            .expect("finish response");
        let mut reply = Vec::new();
        client
            .read_to_end(&mut reply)
            .await
            .expect("successful status");
        assert_eq!(reply, Vec::<u8>::new());
        connection.close().await;
    })
    .await
    .expect("bounded nested gRPC exchange");
}
