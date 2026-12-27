// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::panic::{AssertUnwindSafe, catch_unwind};

use weneed_socks_wire::{
    DecodeStatus, decode_connect_request, decode_method_request, decode_password_request,
    decode_socks4_connect, decode_socks4_request, decode_socks5_request,
    decode_socks5_request_with_options, encode_connect_reply, encode_connect_reply_domain,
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
    match rng.below(8) {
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
            let extra = rng.below(32);
            for _ in 0..extra {
                v.push(rng.byte());
            }
        }
        6 => {
            let len = rng.below(max_len);
            let b = if rng.below(2) == 0 { 0_u8 } else { 0xff_u8 };
            return vec![b; len];
        }
        _ => {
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

type StatusDecoder = dyn Fn(&[u8]) -> Result<DecodeStatus<String>, String>;

fn check_contract(label: &str, input: &[u8], decode: &StatusDecoder) {
    let r1 = catch_unwind(AssertUnwindSafe(|| decode(input)))
        .unwrap_or_else(|_| panic!("PANIC in {label} on hex={}", to_hex(input)));
    match r1 {
        Ok(DecodeStatus::NeedMore { minimum }) => {
            assert!(
                minimum > input.len(),
                "{label}: NeedMore minimum={minimum} <= input len={} hex={}",
                input.len(),
                to_hex(input)
            );
        }
        Ok(DecodeStatus::Complete { value, consumed }) => {
            assert!(
                consumed > 0 && consumed <= input.len(),
                "{label}: bad consumed={consumed} len={} hex={}",
                input.len(),
                to_hex(input)
            );
            for extra in [0_usize, 1, 7, 64] {
                let mut ext = input.to_vec();
                ext.extend(std::iter::repeat_n(0x5a_u8, extra));
                match decode(&ext) {
                    Ok(DecodeStatus::Complete {
                        value: v2,
                        consumed: c2,
                    }) => {
                        assert_eq!(c2, consumed, "{label}: consumed changed on suffix append");
                        assert_eq!(v2, value, "{label}: value changed on suffix append");
                    }
                    _ => panic!(
                        "{label}: Complete turned into non-Complete on suffix append hex={}",
                        to_hex(input)
                    ),
                }
            }
        }
        Err(_) => {
            for extra in [1_usize, 5, 33] {
                let mut ext = input.to_vec();
                ext.extend(std::iter::repeat_n(0xa5_u8, extra));
                assert!(
                    decode(&ext).is_err(),
                    "{label}: Err turned into Ok on suffix append hex={}",
                    to_hex(input)
                );
            }
        }
    }
}

fn map_status<T>(
    r: Result<DecodeStatus<T>, impl ToString>,
    fmt: impl Fn(&T) -> String,
) -> Result<DecodeStatus<String>, String> {
    r.map_err(|e| e.to_string()).map(|s| match s {
        DecodeStatus::NeedMore { minimum } => DecodeStatus::NeedMore { minimum },
        DecodeStatus::Complete { value, consumed } => DecodeStatus::Complete {
            value: fmt(&value),
            consumed,
        },
    })
}

#[test]
fn socks_wire_parsers_hold_stream_contract_invariants() {
    let mut rng = Rng(0x1122_3344_5566_7788);

    let m5 = [5, 3, 0, 2, 0x80];
    let p5 = [1, 4, b'u', b's', b'e', b'r', 3, b'p', b'w', b'd'];
    let c5 = vec![
        5, 1, 0, 3, 11, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm', 0x01,
        0xbb,
    ];
    let mut c5v6 = vec![5, 1, 0, 4];
    c5v6.extend_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    c5v6.extend_from_slice(&443_u16.to_be_bytes());
    let s4 = [4, 1, 0, 80, 192, 0, 2, 1, b'u', 0];
    let s4a = [4, 1, 1, 187, 0, 0, 0, 1, b'u', 0, b'h', b'o', b's', b't', 0];

    for _ in 0..100_000 {
        for (lbl, base) in [
            ("method", &m5[..]),
            ("pass", &p5[..]),
            ("conn", &c5[..]),
            ("conn6", &c5v6[..]),
            ("s4", &s4[..]),
            ("s4a", &s4a[..]),
        ] {
            let input = random_mutate(&mut rng, base, 600);
            match lbl {
                "method" => check_contract(lbl, &input, &|b| {
                    map_status(decode_method_request(b), |v| {
                        format!(
                            "{:?}:{:?}:{:?}",
                            v,
                            v.supports(weneed_socks_wire::AuthMethod::NoAuth),
                            v.supports(weneed_socks_wire::AuthMethod::Password)
                        )
                    })
                }),
                "pass" => check_contract(lbl, &input, &|b| {
                    map_status(decode_password_request(b), |v| {
                        format!("u={:?};p={:?}", v.username(), v.password())
                    })
                }),
                "conn" | "conn6" => check_contract(lbl, &input, &|b| {
                    map_status(decode_connect_request(b), |v| {
                        format!("{:?}:{}", v.host(), v.port())
                    })
                }),
                _ => {}
            }

            if lbl.starts_with("s4") {
                let r1 = catch_unwind(AssertUnwindSafe(|| decode_socks4_request(&input)));
                assert!(r1.is_ok(), "socks4 request panicked on {}", to_hex(&input));
                if let Ok(Ok(st)) = r1 {
                    match st {
                        DecodeStatus::NeedMore { minimum } => assert!(minimum > input.len()),
                        DecodeStatus::Complete { consumed, .. } => {
                            assert!(consumed > 0 && consumed <= input.len());
                        }
                    }
                }
                let r2 = catch_unwind(AssertUnwindSafe(|| decode_socks4_connect(&input)));
                assert!(r2.is_ok(), "socks4 connect panicked on {}", to_hex(&input));
                if let Ok(Ok(st)) = r2 {
                    match st {
                        DecodeStatus::NeedMore { minimum } => assert!(minimum > input.len()),
                        DecodeStatus::Complete { consumed, .. } => {
                            assert!(consumed > 0 && consumed <= input.len());
                        }
                    }
                }
            } else {
                let r5 = catch_unwind(AssertUnwindSafe(|| decode_socks5_request(&input)));
                assert!(
                    r5.is_ok(),
                    "decode_socks5_request panicked on {}",
                    to_hex(&input)
                );
                let ro = catch_unwind(AssertUnwindSafe(|| {
                    decode_socks5_request_with_options(&input, true, true)
                }));
                assert!(
                    ro.is_ok(),
                    "decode_socks5_request_with_options panicked on {}",
                    to_hex(&input)
                );
                if let Ok(Ok(st)) = ro {
                    match st {
                        DecodeStatus::NeedMore { minimum } => assert!(minimum > input.len()),
                        DecodeStatus::Complete { consumed, .. } => {
                            assert!(consumed > 0 && consumed <= input.len());
                        }
                    }
                }
            }
        }
    }

    for len in 1..=255_usize {
        let domain: String = (0..len)
            .map(|i| char::from(b'a' + u8::try_from(i % 26).expect("fits")))
            .collect();
        if let Some(encoded) =
            encode_connect_reply_domain(weneed_socks_wire::SocksReplyCode::Succeeded, &domain, 443)
        {
            assert_eq!(encoded.len(), 7 + len);
        } else {
            panic!("valid domain reply rejected for len={len}");
        }
    }
    assert!(
        encode_connect_reply_domain(weneed_socks_wire::SocksReplyCode::Succeeded, "", 80).is_none()
    );
    assert!(
        encode_connect_reply_domain(
            weneed_socks_wire::SocksReplyCode::Succeeded,
            &"a".repeat(256),
            80
        )
        .is_none()
    );
    let _ = encode_connect_reply(
        weneed_socks_wire::SocksReplyCode::Succeeded,
        "127.0.0.1:8080".parse().expect("sa"),
    );
}
