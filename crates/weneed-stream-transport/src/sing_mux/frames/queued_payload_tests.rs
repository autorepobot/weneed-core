// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[test]
fn merging_two_small_writes_does_not_allocate_a_complete_carrier_frame() {
    for framing in [Framing::SmuxV1, Framing::SmuxV2] {
        let mut data = QueuedPsh::new(framing, 3, b"a");
        let before = data.bytes.capacity();
        let budget = 16_384 - SMUX_HEADER_LEN;
        assert_eq!(data.append(framing, budget, b"b"), b"");
        assert!(
            data.bytes.capacity() <= before * 2,
            "two bytes reserved {} bytes",
            data.bytes.capacity()
        );
        assert_eq!(data.encoded(), framing.data(3, b"ab").as_ref());
    }
}

#[test]
fn queued_psh_sizes_track_exact_wire_bytes_across_many_appends() {
    for limit in [3, 255, 256, 8192, 15_992, 16_376, SMUX_MAX_FRAME_SIZE - 1] {
        let mut frame = QueuedPsh::new(Framing::SmuxV2, 0x0403_0201, b"z");
        let mut payload = vec![b'z'];
        let mut seed = 37_u32;
        loop {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let fragment = vec![seed.to_le_bytes()[0]; 1 + seed as usize % 257];
            let n = fragment.len().min(limit - payload.len());
            let remaining = frame.append(Framing::SmuxV2, limit, &fragment);
            assert_eq!(remaining, &fragment[n..]);
            payload.extend_from_slice(&fragment[..n]);
            let wire = frame.encoded();
            assert_eq!(wire[0..2], [2, SMUX_CMD_PSH]);
            assert_eq!(wire[4..8], [1, 2, 3, 4]);
            assert_eq!(
                usize::from(u16::from_le_bytes([wire[2], wire[3]])),
                payload.len()
            );
            assert_eq!(&wire[SMUX_HEADER_LEN..], payload);
            assert!(frame.bytes.capacity() <= limit + SMUX_HEADER_LEN);
            if payload.len() == limit {
                break;
            }
        }
        let wire = frame.encoded().to_vec();
        assert_eq!(frame.append(Framing::SmuxV2, limit, b"suffix"), b"suffix");
        assert_eq!(
            frame.append(Framing::SmuxV1, limit, b"different"),
            b"different"
        );
        assert_eq!(frame.encoded(), wire);
    }
}
