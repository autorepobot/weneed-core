// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use http::header::TE;

fn values<const N: usize>(values: [&[u8]; N]) -> Vec<Vec<u8>> {
    values.into_iter().map(<[u8]>::to_vec).collect()
}

fn normalize_test_headers<'a, I>(
    target: &mut http::HeaderMap,
    method: &Method,
    fields: I,
    content_length: u64,
) -> Result<(), PacketRequestBuildError>
where
    I: IntoIterator<Item = (&'a str, Vec<Vec<u8>>)>,
{
    let mut state = HeaderNormalizationState::default();
    for (name, values) in fields {
        append_normalized_header(target, &mut state, name, &values)?;
    }
    finish_normalized_headers(target, method, content_length, &state)
}

#[test]
fn normalizes_go_h2_transport_owned_headers() {
    let mut headers = http::HeaderMap::new();
    normalize_test_headers(
        &mut headers,
        &Method::POST,
        [
            ("Host", values([b"ignored.example"])),
            ("Content-Length", values([b"999"])),
            ("Connection", values([b"keep-alive"])),
            ("Proxy-Connection", values([b"keep-alive"])),
            ("Transfer-Encoding", values([b"chunked"])),
            ("Upgrade", values([b"chunked"])),
            ("TE", values([b"gzip"])),
            ("Cookie", values([b"a=1; b=2"])),
        ],
        7,
    )
    .unwrap();

    assert_eq!(headers[CONTENT_LENGTH], "7");
    assert_eq!(headers[ACCEPT_ENCODING], "gzip");
    assert_eq!(headers[USER_AGENT], GO_H2_DEFAULT_USER_AGENT);
    assert_eq!(headers[TE], "gzip");
    assert!(!headers.contains_key(HOST));
    assert!(!headers.contains_key(CONNECTION));
    assert!(!headers.contains_key(TRANSFER_ENCODING));
    assert!(!headers.contains_key(UPGRADE));
    assert_eq!(
        headers
            .get_all(COOKIE)
            .iter()
            .map(http::HeaderValue::as_bytes)
            .collect::<Vec<_>>(),
        vec![b"a=1".as_slice(), b"b=2".as_slice()]
    );
}

#[test]
fn explicit_empty_user_agent_disables_default() {
    let mut headers = http::HeaderMap::new();
    normalize_test_headers(
        &mut headers,
        &Method::POST,
        [("User-Agent", values([b""]))],
        0,
    )
    .unwrap();

    assert!(!headers.contains_key(USER_AGENT));
    assert_eq!(headers[CONTENT_LENGTH], "0");
}

#[test]
fn requires_exact_chunked_transfer_encoding_like_go_h2() {
    let mut headers = http::HeaderMap::new();
    assert_eq!(
        normalize_test_headers(
            &mut headers,
            &Method::POST,
            [("Transfer-Encoding", values([b"ChUnKeD"]))],
            0,
        ),
        Err(PacketRequestBuildError::InvalidHeaderValue)
    );
}
