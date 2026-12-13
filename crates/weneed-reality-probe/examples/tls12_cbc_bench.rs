// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Finite socket-free record benchmark; public fixed keys/fixtures only.
//! Key setup and fixture creation are outside timing. Each timed record includes
//! one full ciphertext reset copy and the actual existing decrypt implementation.
use std::hint::black_box;
use std::time::{Duration, Instant};

mod bench_support;

use aws_lc_rs::{cipher, hmac, iv::FixedLength};
use rustls::crypto::aws_lc_rs::cipher_suite;
use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, MessageDecrypter, OutboundChunks, OutboundPlainMessage,
};
use rustls::{ContentType, Error, ProtocolVersion, SupportedCipherSuite, Tls12CipherSuite};

fn key(bits: usize) -> AeadKey {
    if bits == 128 {
        AeadKey::from_128_bit(std::array::from_fn(|i| 0x10 + u8::try_from(i).unwrap()))
    } else {
        AeadKey::from(std::array::from_fn(|i| 0x10 + u8::try_from(i).unwrap()))
    }
}
fn suite(bits: usize, cbc: bool) -> &'static Tls12CipherSuite {
    let value = match (bits, cbc) {
        (128, true) => cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
        (256, true) => cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
        (128, false) => cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        (256, false) => cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        _ => panic!("outside benchmark scope"),
    };
    let SupportedCipherSuite::Tls12(s) = value else {
        panic!("TLS1.2 required")
    };
    s
}
fn fixture(bits: usize, n: usize, condition: &str) -> Vec<u8> {
    let plain: Vec<u8> = (0..n)
        .map(|i| u8::try_from((i * 29 + 37) % 251).unwrap())
        .collect();
    if condition == "gcm-valid" {
        let mut enc = suite(bits, false)
            .aead_alg
            .encrypter(key(bits), &[0u8; 4], &[0u8; 8]);
        return enc
            .encrypt(
                OutboundPlainMessage {
                    typ: ContentType::ApplicationData,
                    version: ProtocolVersion::TLSv1_2,
                    payload: OutboundChunks::Single(&plain),
                },
                0,
            )
            .unwrap()
            .payload
            .as_ref()
            .to_vec();
    }
    let mac_key: [u8; 20] = std::array::from_fn(|i| 0xa0 + u8::try_from(i).unwrap());
    let hkey = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &mac_key);
    let mut header = [0u8; 13];
    header[8] = 23;
    header[9..11].copy_from_slice(&[3, 3]);
    header[11..].copy_from_slice(&u16::try_from(n).unwrap().to_be_bytes());
    let mut ctx = hmac::Context::with_key(&hkey);
    ctx.update(&header);
    ctx.update(&plain);
    let mut tag = ctx.sign().as_ref().to_vec();
    if condition == "cbc-bad-mac" {
        tag[0] ^= 1;
    }
    let padding = 16 - (n + 20) % 16;
    let mut body = plain;
    body.extend_from_slice(&tag);
    body.extend(std::iter::repeat_n(
        u8::try_from(padding - 1).unwrap(),
        padding,
    ));
    if condition == "cbc-bad-padding" {
        let at = n + 20;
        body[at] ^= 1;
    }
    let algorithm = if bits == 128 {
        &cipher::AES_128
    } else {
        &cipher::AES_256
    };
    let material: Vec<u8> = (0..bits / 8)
        .map(|i| 0x10 + u8::try_from(i).unwrap())
        .collect();
    let enc =
        cipher::EncryptingKey::cbc(cipher::UnboundCipherKey::new(algorithm, &material).unwrap())
            .unwrap();
    let iv: [u8; 16] = std::array::from_fn(|i| 0x30 + u8::try_from(i).unwrap());
    enc.less_safe_encrypt(
        &mut body,
        cipher::EncryptionContext::Iv128(FixedLength::from(iv)),
    )
    .unwrap();
    let mut record = iv.to_vec();
    record.extend_from_slice(&body);
    record
}
struct Case {
    bits: usize,
    n: usize,
    condition: &'static str,
    copy_only: bool,
    record: Vec<u8>,
    work: Vec<u8>,
    dec: Box<dyn MessageDecrypter>,
    iterations: usize,
    candidates: usize,
    hmac_message_bytes: usize,
}
impl Case {
    fn new(bits: usize, n: usize, condition: &'static str, copy_only: bool) -> Self {
        let record = fixture(bits, n, condition);
        let mac_key: [u8; 20] = std::array::from_fn(|i| 0xa0 + u8::try_from(i).unwrap());
        let cbc = condition != "gcm-valid";
        let dec = if cbc {
            suite(bits, true)
                .aead_alg
                .decrypter_with_mac(key(bits), &[], &mac_key)
        } else {
            suite(bits, false).aead_alg.decrypter(key(bits), &[0u8; 4])
        };
        // One fixed-work HMAC. Padding candidates no longer each clone/sign.
        let candidates = usize::from(cbc && !copy_only);
        let hmac_message_bytes = if cbc && !copy_only { 13 + n } else { 0 };
        Self {
            bits,
            n,
            condition,
            copy_only,
            work: vec![0u8; record.len()],
            record,
            dec,
            iterations: 1,
            candidates,
            hmac_message_bytes,
        }
    }
    fn batch(&mut self, count: usize) -> (Duration, usize, usize) {
        let mut ok = 0;
        let mut rejected = 0;
        let mut consumed = 0usize;
        let start = Instant::now();
        for _ in 0..count {
            self.work.copy_from_slice(black_box(self.record.as_slice()));
            if self.copy_only {
                consumed ^= black_box(self.work.as_slice()).len();
                continue;
            }
            match self.dec.decrypt(
                InboundOpaqueMessage::new(
                    ContentType::ApplicationData,
                    ProtocolVersion::TLSv1_2,
                    black_box(self.work.as_mut_slice()),
                ),
                black_box(0),
            ) {
                Ok(plain) => {
                    ok += 1;
                    consumed ^= black_box(plain.payload.len());
                }
                Err(Error::DecryptError) => {
                    rejected += 1;
                    consumed ^= black_box(1);
                }
                Err(other) => panic!("unexpected record failure {other:?}"),
            }
        }
        let elapsed = start.elapsed();
        black_box(consumed);
        (elapsed, ok, rejected)
    }
    fn validate(&mut self, count: usize, ok: usize, rejected: usize) {
        if self.copy_only {
            assert_eq!((ok, rejected), (0, 0));
        } else if self.condition == "cbc-bad-mac" || self.condition == "cbc-bad-padding" {
            assert_eq!((ok, rejected), (0, count));
            assert!(self.work.iter().all(|&b| b == 0));
        } else {
            assert_eq!((ok, rejected), (count, 0));
        }
    }
}
// Calibration is outside every timed batch. Positive integer arithmetic avoids
// precision/sign/truncation casts; ties round up before the existing public cap.
fn iterations_for_target(
    elapsed: Duration,
    measured: usize,
    target: Duration,
    cap: usize,
) -> usize {
    let measured = u128::try_from(measured).unwrap();
    let elapsed_ns = elapsed.as_nanos().max(measured);
    let numerator = target.as_nanos() * measured;
    let rounded = (numerator + elapsed_ns / 2) / elapsed_ns;
    usize::try_from(rounded.clamp(1, u128::try_from(cap).unwrap())).unwrap()
}

fn calibrate_cases(cases: &mut [Case], target: Duration) {
    for (index, c) in cases.iter_mut().enumerate() {
        let (d, ok, errors) = c.batch(3);
        c.validate(3, ok, errors);
        let max_records = (64 * 1024 * 1024 / c.record.len()).max(1);
        let mut n = 1;
        loop {
            let (d, ok, errors) = c.batch(n);
            c.validate(n, ok, errors);
            println!("{{\"event\":\"calibration\",\"case\":{index},\"iterations\":{n},\"elapsed_ns\":{}}}",d.as_nanos());
            if d >= Duration::from_millis(3) || n >= max_records {
                c.iterations = iterations_for_target(d, n, target, max_records);
                break;
            }
            n = (n * 2).min(max_records);
        }
        println!("{{\"event\":\"case\",\"case\":{index},\"bits\":{},\"plaintext_bytes\":{},\"ciphertext_bytes\":{},\"condition\":\"{}\",\"operation\":\"{}\",\"iterations_per_sample\":{},\"candidate_HMACs_per_record\":{},\"HMAC_message_bytes_per_record\":{},\"warmup_elapsed_ns\":{}}}",c.bits,c.n,c.record.len(),c.condition,if c.copy_only{"copy-only"}else{"copy+decrypt"},c.iterations,c.candidates,c.hmac_message_bytes,d.as_nanos());
        let cbc_work = !c.copy_only && c.condition != "gcm-valid";
        let public_padding_candidates = if cbc_work {
            256.min(c.record.len() - 36)
        } else {
            0
        };
        let public_sha1_compressions = if cbc_work {
            (c.record.len() - 15).div_ceil(64) + 1
        } else {
            0
        };
        println!("{{\"event\":\"work_shape\",\"case\":{index},\"public_padding_candidates\":{public_padding_candidates},\"public_SHA1_compressions_per_record\":{public_sha1_compressions},\"context_clone_sign_candidates\":0,\"source_derived_not_instruction_trace\":true}}");
    }
}

fn arg(name: &str, default: usize) -> usize {
    let args: Vec<_> = std::env::args().collect();
    args.iter()
        .position(|s| s == name)
        .map_or(default, |i| args[i + 1].parse().unwrap())
}
fn main() {
    let samples = arg("--samples", 9);
    let sample_ms = arg("--sample-ms", 35);
    let max_seconds = arg("--max-seconds", 50);
    assert!(
        (3..=15).contains(&samples)
            && (10..=100).contains(&sample_ms)
            && (10..=60).contains(&max_seconds)
    );
    let global = Instant::now();
    let build = option_env!("CBC_BENCH_BUILD_PROFILE").unwrap_or("not-labelled");
    let cpu = bench_support::detect_cpu_crypto_features();
    let parallelism = std::thread::available_parallelism().unwrap().get();
    println!(
        "{{\"event\":\"config\",\"profile\":\"{build}\",\"samples\":{samples},\"target_sample_ms\":{sample_ms},\"key_setup_timed\":false,\"fixture_generation_timed\":false,\"ciphertext_reset_copy_timed\":true,\"external_buffer_allocation_timed\":false,\"internal_algorithm_work_included\":true,\"network\":false,\"target_arch\":\"{}\",\"aes_hardware\":{},\"pclmulqdq\":{},\"avx2\":{},\"sha_hardware\":{},\"logical_parallelism\":{parallelism}}}",
        cpu.target_arch, cpu.aes_hardware, cpu.pclmulqdq, cpu.avx2, cpu.sha_hardware
    );
    let mut cases = Vec::new();
    for n in [64, 1024, 16384] {
        for bits in [128, 256] {
            for condition in ["cbc-valid", "cbc-bad-mac", "cbc-bad-padding", "gcm-valid"] {
                cases.push(Case::new(bits, n, condition, false));
            }
        }
        for condition in ["cbc-valid", "gcm-valid"] {
            cases.push(Case::new(128, n, condition, true));
        }
    }
    calibrate_cases(
        &mut cases,
        Duration::from_millis(u64::try_from(sample_ms).unwrap()),
    );
    for round in 0..samples {
        for offset in 0..cases.len() {
            assert!(
                global.elapsed() < Duration::from_secs(u64::try_from(max_seconds).unwrap()),
                "finite benchmark process bound exceeded"
            );
            let rotated = (offset + round * 7) % cases.len();
            let index = if round % 2 == 0 {
                rotated
            } else {
                cases.len() - 1 - rotated
            };
            let c = &mut cases[index];
            let (d, ok, errors) = c.batch(c.iterations);
            c.validate(c.iterations, ok, errors);
            println!("{{\"event\":\"sample\",\"round\":{round},\"case\":{index},\"iterations\":{},\"elapsed_ns\":{},\"accepted\":{ok},\"rejected\":{errors},\"plaintext_equivalent_bytes\":{},\"ciphertext_bytes\":{}}}",c.iterations,d.as_nanos(),c.iterations*c.n,c.iterations*c.record.len());
        }
    }
    println!("{{\"event\":\"complete\",\"cases\":{},\"samples_per_case\":{samples},\"elapsed_ns\":{},\"TCP\":0}}",cases.len(),global.elapsed().as_nanos());
}
