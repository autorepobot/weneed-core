// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::panic::{AssertUnwindSafe, catch_unwind};

use weneed_netstack_proto::wire::ip::{IpAddress, IpPacket};
use weneed_netstack_proto::wire::transport::{
    SackBlocks, TcpSegment, UdpDatagram, decode_sack_blocks,
};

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
    match rng.below(6) {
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
        4 => {
            for _ in 0..=rng.below(4) {
                if !v.is_empty() {
                    let i = rng.below(v.len());
                    v[i] = [0, 1, 2, 4, 20, 60, 0x40, 0x7f, 0x80, 0xc0, 0xff][rng.below(11)];
                }
            }
        }
        _ => {
            let len = rng.below(300);
            return vec![rng.byte(); len];
        }
    }
    v
}

fn repair_ipv4_checksum(pkt: &mut [u8]) {
    if pkt.len() < 20 {
        return;
    }
    let ihl = pkt[0] & 0x0f;
    let ihl_us = usize::from(ihl) * 4;
    if ihl < 20 || ihl_us > pkt.len() {
        return;
    }
    pkt[10] = 0;
    pkt[11] = 0;
    let mut sum = 0_u32;
    let (words, _) = pkt[..ihl_us].as_chunks::<2>();
    for word in words {
        sum += u32::from(u16::from_be_bytes(*word));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let cs = u16::try_from(!sum & 0xffff).expect("cs fits");
    pkt[10..12].copy_from_slice(&cs.to_be_bytes());
}

fn build_ipv4_tcp() -> Vec<u8> {
    let mut v = vec![
        0x45, 0, 0, 47, 0x12, 0x34, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
    ];
    v.extend_from_slice(&[
        0x1f, 0x90, 0x01, 0xbb, 0, 0, 0, 1, 0, 0, 0, 2, 0x50, 0x12, 0x20, 0, 0, 0, 0, 0,
    ]);
    v.extend_from_slice(b"abcdefg");
    let total = v.len();
    v[2..4].copy_from_slice(&u16::try_from(total).expect("fits").to_be_bytes());
    repair_ipv4_checksum(&mut v);
    v
}

#[test]
fn netstack_wire_parsers_never_panic_and_options_terminate() {
    let mut rng = Rng(0x7777_8888_9999_0000);
    let ipv4 = build_ipv4_tcp();
    let mut ipv6 = vec![0x60, 0, 0, 0, 0, 27, 6, 64];
    ipv6.extend_from_slice(&[1_u8; 32]);
    ipv6.extend_from_slice(&ipv4[20..]);
    let mut ipv4_frag = ipv4.clone();
    ipv4_frag[6] = 0x20;
    repair_ipv4_checksum(&mut ipv4_frag);
    let mut ext_chain = vec![0x60, 0, 0, 0, 1, 0, 43, 64];
    ext_chain.extend_from_slice(&[2_u8; 16]);
    ext_chain.extend_from_slice(&[3_u8; 16]);
    for _ in 0..12 {
        ext_chain.extend_from_slice(&[60, 0, 1, 0, 0, 0, 0, 0]);
    }

    let bases = [ipv4, ipv6, ipv4_frag, ext_chain];
    for _ in 0..250_000 {
        let base = &bases[rng.below(bases.len())];
        let mut input = random_mutate(&mut rng, base, 3_000);
        if rng.below(2) == 0 {
            repair_ipv4_checksum(&mut input);
        }

        let r_ip = catch_unwind(AssertUnwindSafe(|| {
            if let Some(pkt) = IpPacket::parse(&input) {
                assert!(pkt.payload.len() <= input.len());
            }
        }));
        assert!(
            r_ip.is_ok(),
            "IpPacket::parse invariant/panic on hex={}",
            to_hex(&input)
        );

        for verify in [false, true] {
            let src = IpAddress::V4([10, 0, 0, 1]);
            let dst = IpAddress::V4([10, 0, 0, 2]);
            let r_tcp = catch_unwind(AssertUnwindSafe(|| {
                if let Some(seg) = TcpSegment::parse(src, dst, &input, verify) {
                    let mut count = 0_usize;
                    for _opt in seg.option_iter() {
                        count += 1;
                        assert!(count <= 64, "TcpOptionIter did not terminate");
                    }
                }
            }));
            assert!(
                r_tcp.is_ok(),
                "TcpSegment::parse/option_iter panicked verify={verify} on hex={}",
                to_hex(&input)
            );

            let r_udp = catch_unwind(AssertUnwindSafe(|| {
                if let Some(d) = UdpDatagram::parse(src, dst, &input, verify) {
                    assert!(d.payload.len() <= input.len());
                }
            }));
            assert!(
                r_udp.is_ok(),
                "UdpDatagram::parse panicked on hex={}",
                to_hex(&input)
            );
        }

        let r_sack = catch_unwind(AssertUnwindSafe(|| {
            let mut sb = SackBlocks::new();
            let ok = decode_sack_blocks(&input, &mut sb);
            if ok {
                assert_eq!(input.len(), sb.len() * 8);
            }
        }));
        assert!(
            r_sack.is_ok(),
            "decode_sack_blocks panicked on hex={}",
            to_hex(&input)
        );
    }
}
