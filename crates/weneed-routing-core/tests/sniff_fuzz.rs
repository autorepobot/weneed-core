// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::panic::{AssertUnwindSafe, catch_unwind};

use weneed_routing_core::{
    DomainName, SniffProtocol, SniffProtocolMask, parse_client_hello_sni, sanitize_sniffed_domain,
    sniff_tcp_bytes, sniff_udp_datagram,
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
    let mode = rng.below(8);
    match mode {
        0 => {
            if !v.is_empty() {
                v.truncate(rng.below(v.len() + 1));
            }
        }
        1 => {
            let extra = rng.below(64);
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
                    v[i] = [0, 1, 2, 3, 4, 5, 0x3f, 0x40, 0x7f, 0x80, 0xc0, 0xff][rng.below(12)];
                }
            }
        }
        5 => {
            // Suffix append that must not alter an already Complete/Err decision
            let extra = rng.below(32);
            for _ in 0..extra {
                v.push(rng.byte());
            }
        }
        6 => {
            // Pure zeros or 0xff of arbitrary length
            let len = rng.below(max_len);
            let b = if rng.below(2) == 0 { 0_u8 } else { 0xff_u8 };
            return vec![b; len];
        }
        _ => {
            // Concatenate two bases
            let mut other = base.to_vec();
            if !other.is_empty() {
                other.truncate(rng.below(other.len() + 1));
            }
            v.extend_from_slice(&other);
            if v.len() > max_len {
                v.truncate(max_len);
            }
        }
    }
    v
}

fn sample_tls_record(sni: &str) -> Vec<u8> {
    let sb = sni.as_bytes();
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x11; 32]);
    body.push(0);
    body.extend_from_slice(&2_u16.to_be_bytes());
    body.extend_from_slice(&0x1301_u16.to_be_bytes());
    body.push(1);
    body.push(0);
    let mut exts = Vec::new();
    exts.extend_from_slice(&0_u16.to_be_bytes());
    exts.extend_from_slice(&u16::try_from(2 + 3 + sb.len()).expect("len").to_be_bytes());
    exts.extend_from_slice(&u16::try_from(3 + sb.len()).expect("len").to_be_bytes());
    exts.push(0);
    exts.extend_from_slice(&u16::try_from(sb.len()).expect("len").to_be_bytes());
    exts.extend_from_slice(sb);
    body.extend_from_slice(&u16::try_from(exts.len()).expect("len").to_be_bytes());
    body.extend_from_slice(&exts);
    let mut hs = vec![1_u8, 0, 0, u8::try_from(body.len()).unwrap_or(0)];
    hs.extend_from_slice(&body);
    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend_from_slice(&u16::try_from(hs.len()).expect("len").to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

#[test]
fn routing_sniffers_never_panic_on_malformed_and_mutated_bytes() {
    let mut rng = Rng(0x9999_1111_2222_3333);
    let tls = sample_tls_record("example.com");
    let h2_preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    let http = b"GET / HTTP/1.1\r\nHost: example.com:8080\r\n\r\n".to_vec();
    let ssh = b"SSH-2.0-OpenSSH_9.0\r\n".to_vec();
    let dns_tcp = vec![
        0x00, 0x20, 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 7, b'e', b'x', b'a',
        b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1,
    ];
    let stun = vec![
        0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
    ];

    let bases = [
        tls.clone(),
        h2_preface,
        http,
        ssh,
        dns_tcp.clone(),
        stun.clone(),
    ];

    for _ in 0..200_000 {
        let base = &bases[rng.below(bases.len())];
        let input = random_mutate(&mut rng, base, 2_048);
        let mask = SniffProtocolMask::ALL;
        assert!(
            catch_unwind(AssertUnwindSafe(|| sniff_tcp_bytes(&input, mask, true))).is_ok(),
            "sniff_tcp_bytes panicked on hex={}",
            to_hex(&input)
        );
        assert!(
            catch_unwind(AssertUnwindSafe(|| sniff_tcp_bytes(
                &input,
                SniffProtocolMask::from_slice(&[SniffProtocol::Tls, SniffProtocol::Http]),
                false
            )))
            .is_ok(),
            "sniff_tcp_bytes subset mask panicked"
        );
        assert!(
            catch_unwind(AssertUnwindSafe(|| sniff_udp_datagram(&input, mask))).is_ok(),
            "sniff_udp_datagram panicked on hex={}",
            to_hex(&input)
        );
        let hello = &input[rng.below(input.len() + 1)..];
        assert!(
            catch_unwind(AssertUnwindSafe(|| parse_client_hello_sni(hello))).is_ok(),
            "parse_client_hello_sni panicked on hex={}",
            to_hex(hello)
        );
        assert!(
            catch_unwind(AssertUnwindSafe(|| DomainName::new(
                String::from_utf8_lossy(&input).into_owned()
            )))
            .is_ok(),
            "DomainName::new panicked"
        );
        assert!(
            catch_unwind(AssertUnwindSafe(|| DomainName::from_hostname(
                &String::from_utf8_lossy(&input)
            )))
            .is_ok(),
            "DomainName::from_hostname panicked"
        );
    }

    for _ in 0..30_000 {
        let len = rng.below(80);
        let s: String = (0..len).map(|_| char::from(rng.byte())).collect();
        assert!(catch_unwind(AssertUnwindSafe(|| sanitize_sniffed_domain(&s))).is_ok());
    }
}
