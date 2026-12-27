// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

fn pair(security: Security, options: BodyOptions) -> (BodyEncoder, BodyDecoder) {
    let keys = BodyDirectionKeys {
        body_key: [0x31; 16],
        body_iv: [0x62; 16],
        request_key: [0x31; 16],
        request_iv: [0x62; 16],
        response_key: [0x45; 16],
        response_iv: [0x76; 16],
        is_uplink: true,
    };
    (
        BodyEncoder::new_configured(security, options, keys),
        BodyDecoder::new_configured(security, options, keys),
    )
}

fn assert_packets(encoder: &mut BodyEncoder, decoder: &mut BodyDecoder, sizes: &[usize]) {
    let mut transport = Vec::new();
    let mut expected = Vec::new();
    for (index, &len) in sizes.iter().enumerate() {
        let payload = vec![u8::try_from(index).expect("small packet count"); len];
        let before = encoder.counter;
        let frame = encoder.encode_packet(&payload).expect("one datagram");
        assert_eq!(encoder.counter, before + 1);
        transport.extend_from_slice(&frame);
        expected.push(payload);
    }
    transport.extend_from_slice(&encoder.finish().expect("terminal"));
    let mut observed = Vec::new();
    for part in transport.chunks(4079) {
        observed.extend(decoder.decode(part).expect("fragmented packet batch"));
    }
    assert_eq!(observed.len(), expected.len());
    for (actual, packet) in observed.iter().zip(expected) {
        assert_eq!(actual.len(), packet.len());
        assert_eq!(actual, &packet);
    }
    assert!(decoder.is_terminated());
    decoder.finish().expect("complete datagrams");
}

#[test]
fn datagrams_preserve_boundaries_past_the_stream_chunk_size() {
    for security in [
        Security::Aes128Gcm,
        Security::ChaCha20Poly1305,
        Security::None,
    ] {
        for auth_len in [
            VmessAuthLengthMode::Off,
            VmessAuthLengthMode::Legacy,
            VmessAuthLengthMode::Strict,
        ] {
            if !security.is_aead() && auth_len != VmessAuthLengthMode::Off {
                continue;
            }
            for global_padding in [false, true] {
                let (mut encoder, mut decoder) = pair(
                    security,
                    BodyOptions {
                        global_padding,
                        auth_len,
                        ..BodyOptions::default()
                    },
                );
                assert_packets(
                    &mut encoder,
                    &mut decoder,
                    &[1, 8174, 8191, 8192, 16_385, 32_769, 65_400, 7],
                );
            }
        }
    }
}

#[test]
fn datagram_limit_applies_to_the_value_in_the_length_field() {
    for auth_len in [
        VmessAuthLengthMode::Off,
        VmessAuthLengthMode::Legacy,
        VmessAuthLengthMode::Strict,
    ] {
        let (mut encoder, mut decoder) = pair(
            Security::Aes128Gcm,
            BodyOptions {
                global_padding: false,
                auth_len,
                ..BodyOptions::default()
            },
        );
        let max = usize::from(u16::MAX)
            - if auth_len == VmessAuthLengthMode::Off {
                AEAD_OVERHEAD
            } else {
                0
            };
        assert_eq!(encoder.max_packet_plaintext(), max);
        assert_eq!(
            encoder.encode_packet(&vec![0; max + 1]),
            Err(VmessError::PacketTooLarge {
                actual: max + 1,
                maximum: max
            })
        );
        assert_packets(&mut encoder, &mut decoder, &[max, 23]);
    }
}

#[test]
fn rejected_padded_datagram_preserves_the_next_packet_and_terminal() {
    let (mut encoder, mut decoder) = pair(Security::Aes128Gcm, BodyOptions::default());
    let limit = encoder.max_packet_plaintext();
    let padding = usize::from(ShakeMask::new(&[0x62; 16]).next_padding());
    assert!(
        padding > 0,
        "the first padding draw must exercise the boundary"
    );
    for _ in 0..2 {
        assert!(matches!(
            encoder.encode_packet(&vec![0; limit]),
            Err(VmessError::PacketTooLarge { .. })
        ));
        assert_eq!(encoder.counter, 0);
    }
    assert_packets(&mut encoder, &mut decoder, &[limit - padding, 3]);
}
