// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use weneed_vmess_wire::{Address, ClientSession, Command, Destination, Security, SessionMaterial};

const UUID: [u8; 16] = [
    0xc4, 0xf1, 0xf1, 0xc1, 0x45, 0xf9, 0x4c, 0xd1, 0xb1, 0x9c, 0xb4, 0xe6, 0x8d, 0xba, 0xb1, 0x71,
];
const REQUEST: &[u8] = b"vmess-rust-go-exact";
const RESPONSE: &[u8] = b"vmess-go-rust-exact";

fn hex(input: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(input.len() * 2);
    for byte in input {
        output.push(char::from(DIGITS[usize::from(byte >> 4)]));
        output.push(char::from(DIGITS[usize::from(byte & 15)]));
    }
    output
}

fn unhex(input: &str) -> Vec<u8> {
    assert_eq!(input.len() % 2, 0);
    (0..input.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&input[index..index + 2], 16).unwrap())
        .collect()
}

fn session(security: Security, command: Command) -> ClientSession {
    let material = SessionMaterial {
        request_key: [0x11; 16],
        request_iv: [0x22; 16],
        response_header: 0x33,
        timestamp: i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
        .unwrap(),
        auth_id_random: [0x44; 4],
        connection_nonce: [0x55; 8],
        instruction_padding_length: 5,
        instruction_padding: [0x66; 15],
    };
    ClientSession::from_material(
        UUID,
        security,
        command,
        &Destination::new(Address::Domain("target.test".to_owned()), 1234),
        material,
    )
    .unwrap()
}

fn main() {
    let mode = std::env::args().nth(1).expect("dump or check");
    let security = match std::env::var("VMESS_SECURITY").as_deref() {
        Ok("aes") => Security::Aes128Gcm,
        Ok("chacha") => Security::ChaCha20Poly1305,
        other => panic!("invalid VMESS_SECURITY: {other:?}"),
    };
    let command = match std::env::var("VMESS_COMMAND").as_deref() {
        Ok("tcp") => Command::Tcp,
        Ok("udp") => Command::Udp,
        other => panic!("invalid VMESS_COMMAND: {other:?}"),
    };
    let client = session(security, command);
    if mode == "dump" {
        println!("HEADER={}", hex(client.header()));
        let (_header, mut upload, _response) = client.into_parts();
        let mut body = match command {
            Command::Tcp => upload.encode_stream(REQUEST).unwrap(),
            Command::Udp => upload.encode_packet(REQUEST).unwrap(),
            Command::Mux => unreachable!("oracle example exercises tcp/udp"),
        };
        body.extend_from_slice(&upload.finish().unwrap());
        println!("BODY={}", hex(&body));
        println!("EXPECTED={}", hex(REQUEST));
        return;
    }
    assert_eq!(mode, "check");
    let wire = unhex(&std::env::var("GO_RESPONSE").unwrap());
    let (_header, _upload, mut response) = client.into_parts();
    let (_metadata, consumed) = response.decode_header(&wire).unwrap().unwrap();
    let frames = response.decode_body(&wire[consumed..]).unwrap();
    assert!(response.is_terminated());
    assert_eq!(frames.concat(), RESPONSE);
    println!("Rust accepted Go response for {security:?} {command:?}");
}
