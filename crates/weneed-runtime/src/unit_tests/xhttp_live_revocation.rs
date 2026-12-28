// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Stop both live transfers on a real client trust withdrawal. All request
//! and application data is delivered before publishing the replacement.
use super::*;

async fn confirm_h1(tls: &mut Tls) {
    let mut buffer = read_h1_head(tls).await;
    let mut decoder = H1ChunkDecoder::new_streaming(H1CodecLimits::default());
    let mut prefix = Vec::new();
    loop {
        let progress = decoder.decode(&buffer, &mut prefix).expect("H1 prefix");
        assert_eq!(progress.consumed(), buffer.len());
        assert!(!progress.is_complete());
        if prefix.len() >= 7 {
            break;
        }
        buffer.clear();
        assert_ne!(tls.read_buf(&mut buffer).await.expect("H1 data"), 0);
    }
    assert_eq!(prefix, b"\x00\x00ready");
}

async fn confirm_h2(response: h2::client::ResponseFuture) -> h2::RecvStream {
    let response = response.await.expect("H2 GET");
    assert_eq!(response.status(), StatusCode::OK);
    let mut body = response.into_body();
    let mut prefix = Vec::new();
    while prefix.len() < 7 {
        let bytes = body
            .data()
            .await
            .expect("active H2 stream")
            .expect("H2 data");
        prefix.extend_from_slice(&bytes);
    }
    assert_eq!(prefix, b"\x00\x00ready");
    assert!(!body.is_end_stream());
    body
}

async fn revoke(core: &CoreInstance, client: &Client, dir: &Path, warm: Option<&str>) {
    let ActiveDownloads {
        mut h1,
        mut h1_app,
        mut h2_app,
        response,
        sender,
        driver,
    } = open_downloads(client).await;
    for app in [&mut h1_app, &mut h2_app] {
        app.write_all(b"ready")
            .await
            .expect("start active response");
    }
    let ((), mut h2) = tokio::join!(confirm_h1(&mut h1), confirm_h2(response));
    if let Some(extended) = warm {
        advance_generation(core, dir, extended).await;
        observe_goaway(&sender).await;
        let more = extended.to_owned() + &pem("CERTIFICATE", issuer("still-valid").der());
        advance_generation(core, dir, &more).await;
    }
    let replacement = pem("CERTIFICATE", issuer("replacement").der());
    advance_generation(core, dir, &replacement).await;
    // Both responses are known to be active. A trusted rotation would allow
    // the targets to finish during the 30-second drain. They stay open here.
    let mut remaining = Vec::new();
    let (eof, terminal) = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(h1.read_to_end(&mut remaining), h2.data())
    })
    .await
    .expect("explicit revocation must stop both responses before the ordinary drain limit");
    assert_eq!(eof.expect("H1 retirement"), 0);
    assert_eq!(remaining.as_slice(), b"");
    let error = terminal
        .expect("cancelled H2 body")
        .expect_err("expected an H2 reset");
    assert!(error.is_remote() && error.is_reset(), "{error:?}");
    assert_eq!(error.reason(), Some(h2::Reason::CANCEL));
    drop((h2, sender));
    driver
        .await
        .expect("H2 driver joined")
        .expect("H2 shutdown");
}

#[test]
fn explicit_trust_withdrawal_stops_ongoing_h1_and_h2_downloads() {
    with_listener(
        "vless",
        Authentication::Mutual,
        async |core, client, dir, _| {
            revoke(core, client, dir, None).await;
        },
    );
}

#[test]
fn later_trust_withdrawal_interrupts_both_ongoing_drains() {
    with_listener(
        "vless",
        Authentication::Mutual,
        async |core, client, dir, next| {
            revoke(core, client, dir, Some(next)).await;
        },
    );
}
