// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::panic::{AssertUnwindSafe, catch_unwind};

use weneed_dns::doh_h1_wire::{H1ChunkDecoder, H1CodecLimits};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n).expect("n fits")).expect("modulo fits")
    }
    fn byte(&mut self) -> u8 {
        u8::try_from(self.next() & 0xff).expect("byte fits")
    }
}

fn to_hex(bytes: &[u8]) -> String {
    {
        use std::fmt::Write as _;
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            write!(out, "{b:02x}").expect("write to String never fails");
        }
        out
    }
}

fn random_mutate(rng: &mut Rng, base: &[u8], max_len: usize) -> Vec<u8> {
    let mut v = base.to_vec();
    match rng.below(5) {
        0 => {
            if !v.is_empty() {
                v.truncate(rng.below(v.len() + 1));
            }
        }
        1 => {
            let extra = rng.below(32);
            for _ in 0..extra {
                v.push(rng.byte());
            }
        }
        2 => {
            for _ in 0..=rng.below(6) {
                if !v.is_empty() {
                    let i = rng.below(v.len());
                    v[i] = rng.byte();
                }
            }
        }
        3 => {
            let len = rng.below(max_len);
            return (0..len).map(|_| rng.byte()).collect();
        }
        _ => {
            for _ in 0..=rng.below(3) {
                if !v.is_empty() {
                    let i = rng.below(v.len());
                    v[i] = [0x0d, 0x0a, 0x3b, 0x30, 0x66, 0x20, 0x80][rng.below(7)];
                }
            }
        }
    }
    v
}

fn build_chunked(rng: &mut Rng, body: &[u8], with_ext: bool, trailers: usize) -> Vec<u8> {
    let mut out = Vec::new();
    if body.is_empty() {
        out.extend_from_slice(b"0\r\n");
    } else {
        let mut pos = 0_usize;
        while pos < body.len() {
            let n = (1 + rng.below(97)).min(body.len() - pos);
            let hex_line = format!("{n:x}");
            out.extend_from_slice(hex_line.as_bytes());
            if with_ext {
                out.extend_from_slice(b";foo=bar;a=\"b;c\"");
            }
            out.extend_from_slice(b"\r\n");
            out.extend_from_slice(&body[pos..pos + n]);
            out.extend_from_slice(b"\r\n");
            pos += n;
        }
        out.extend_from_slice(b"0\r\n");
    }
    for i in 0..trailers {
        out.extend_from_slice(format!("X-Trail-{i}: value-{i}\r\n").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out
}

fn limits() -> H1CodecLimits {
    H1CodecLimits::new(16 * 1024, 128, 1 << 20, 1024, 4096, 64).expect("limits")
}

#[test]
fn h1_chunk_decoder_is_split_invariant_and_makes_progress() {
    let mut rng = Rng(0x3141_5926_5358_9793);

    for _ in 0..4_000 {
        let body_len = rng.below(2_000);
        let mut body = vec![0_u8; body_len];
        for b in &mut body {
            *b = rng.byte();
        }
        let with_ext = rng.below(2) == 0;
        let trailers = rng.below(4);
        let wire = build_chunked(&mut rng, &body, with_ext, trailers);

        let mut whole = H1ChunkDecoder::new(limits());
        let mut whole_out = Vec::new();
        let pw = whole
            .decode(&wire, &mut whole_out)
            .expect("valid chunked decodes");
        assert!(
            pw.is_complete(),
            "single decode of complete chunked body should be complete"
        );
        assert_eq!(whole_out, body, "single decode output mismatch");
        assert_eq!(pw.consumed(), wire.len());

        let mut by1 = H1ChunkDecoder::new(limits());
        let mut by1_out = Vec::new();
        for byte in &wire {
            let mut tmp = Vec::new();
            let p = by1
                .decode(&[*byte], &mut tmp)
                .expect("byte-at-time decode ok");
            by1_out.append(&mut tmp);
            assert!(
                p.is_complete() || p.consumed() > 0,
                "byte-at-time made zero progress"
            );
        }
        assert!(by1.is_complete(), "byte-by-byte did not complete");
        assert_eq!(by1_out, body, "byte-by-byte output mismatch");

        let mut rs = H1ChunkDecoder::new(limits());
        let mut rs_out = Vec::new();
        let mut rem = wire.as_slice();
        while !rem.is_empty() {
            let take = (1 + rng.below(37)).min(rem.len());
            let mut tmp = Vec::new();
            let p = rs
                .decode(&rem[..take], &mut tmp)
                .expect("random split decode ok");
            assert!(p.consumed() <= take);
            assert!(
                p.is_complete() || p.consumed() > 0,
                "Ok(0) progress on non-empty remaining input"
            );
            rs_out.append(&mut tmp);
            rem = &rem[p.consumed()..];
            if rs.is_complete() {
                break;
            }
        }
        assert!(rs.is_complete());
        assert_eq!(rs_out, body, "random split output mismatch");

        for _ in 0..20 {
            let mutated = random_mutate(&mut rng, &wire, 4_096);
            let r = catch_unwind(AssertUnwindSafe(|| {
                let mut dec = H1ChunkDecoder::new(limits());
                let mut out = Vec::new();
                let mut rem = mutated.as_slice();
                let mut guard = 0_usize;
                while !rem.is_empty() && !dec.is_complete() && guard < 100_000 {
                    guard += 1;
                    let Ok(p) = dec.decode(rem, &mut out) else {
                        break;
                    };
                    assert!(p.consumed() <= rem.len());
                    assert!(
                        p.is_complete() || p.consumed() > 0,
                        "decoder made 0 progress on non-empty input"
                    );
                    rem = &rem[p.consumed()..];
                    if p.is_complete() {
                        break;
                    }
                }
            }));
            assert!(
                r.is_ok(),
                "chunk decoder panic/livelock on mutated wire hex={}",
                to_hex(&mutated)
            );
        }
    }
}
