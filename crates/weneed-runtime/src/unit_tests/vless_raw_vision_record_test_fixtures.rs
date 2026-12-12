// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

fn tls_record(content_type: u8, version: [u8; 2], payload: &[u8]) -> Vec<u8> {
    let mut wire = vec![content_type, version[0], version[1]];
    wire.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
    wire.extend_from_slice(payload);
    wire
}
fn tls_handshake(handshake_type: u8, body: &[u8]) -> Vec<u8> {
    let length = u32::try_from(body.len()).unwrap().to_be_bytes();
    let mut out = vec![handshake_type, length[1], length[2], length[3]];
    out.extend_from_slice(body);
    out
}
/// `ClientHello` uses 03 03, 32 bytes of 0x11, an empty session ID, cipher 0x1301 and compression 0.
/// Extension 0x002b has length 5 and offers 0x0304 and 0x0303 as 04 03 04 03 03.
pub(crate) fn tls13_client_hello_record() -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x11; 32]);
    body.push(0);
    body.extend_from_slice(&2_u16.to_be_bytes());
    body.extend_from_slice(&0x1301_u16.to_be_bytes());
    body.push(1);
    body.push(0);
    let versions = [0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03];
    body.extend_from_slice(&u16::try_from(versions.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&versions);
    tls_record(22, [0x03, 0x01], &tls_handshake(1, &body))
}
/// `ServerHello` uses 03 03, 32 bytes of 0x22, an empty session ID, cipher 0x1301 and compression 0.
/// Extension 0x002b has length 2 and selects 03 04 (TLS 1.3 with a Direct cipher).
pub(crate) fn tls13_server_hello_record() -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x22; 32]);
    body.push(0);
    body.extend_from_slice(&0x1301_u16.to_be_bytes());
    body.push(0);
    let versions = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
    body.extend_from_slice(&u16::try_from(versions.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&versions);
    tls_record(22, [0x03, 0x03], &tls_handshake(2, &body))
}
/// A complete `application_data` record has header `17 03 03 LLLL` followed by the payload.
/// See the boundary tracker in writer.rs:186-257.
pub(crate) fn tls13_app_record(payload: &[u8]) -> Vec<u8> {
    tls_record(23, [0x03, 0x03], payload)
}
