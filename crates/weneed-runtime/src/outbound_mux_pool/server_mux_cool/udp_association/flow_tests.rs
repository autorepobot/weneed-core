// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::super::prune_closed_subs;
use super::test_support::{Carrier, Fixture, LIMIT};

async fn roundtrip(global: bool, tail: Option<&[u8]>) {
    let mut fixture = Fixture::new().await;
    let mut carrier = Carrier::new(7);
    carrier.open(&fixture, global, b"first").await;
    fixture.request_started().await;
    carrier.reject_reuse(&fixture).await;
    carrier.keep(&fixture, b"keep").await;
    carrier.finish(&fixture, tail);
    carrier.reject_reuse(&fixture).await;
    assert!(carrier.ends.contains(7));
    assert_eq!(fixture.permits(), (1, 1));
    tokio::select! {
        biased;
        next=carrier.ends.next()=>panic!("END overtook the first write: {next:?}"),
        ()=std::future::ready(())=>{}
    }
    fixture.release();
    carrier.complete(&mut fixture, false).await;
    let source = fixture.receive(b"first").await;
    assert_eq!(fixture.receive(b"keep").await, source);
    if let Some(data) = tail {
        assert_eq!(fixture.receive(data).await, source);
    }
}

#[tokio::test]
async fn end_drains_the_accepted_prefix_before_optional_data_on_both_udp_routes() {
    tokio::time::timeout(LIMIT, async {
        for global in [false, true] {
            for tail in [None, Some(b"tail".as_slice()), Some([].as_slice())] {
                roundtrip(global, tail).await;
            }
        }
    })
    .await
    .expect("upload drain stalled");
}

#[tokio::test]
async fn migration_preserves_earlier_admissions_but_excludes_stale_keep_and_end() {
    tokio::time::timeout(LIMIT, async {
        for id in [3, 5] {
            let mut fixture = Fixture::new().await;
            let mut old = Carrier::new(3);
            let mut new = Carrier::new(id);
            old.open(&fixture, true, b"initial").await;
            fixture.request_started().await;
            old.keep(&fixture, b"accepted").await;
            new.open(&fixture, true, b"takeover").await;
            assert_eq!(fixture.permits(), (1, 1));
            old.keep(&fixture, b"stale").await;
            if id == 3 {
                old.finish(&fixture, Some(b"stale tail"));
            } else {
                prune_closed_subs(&mut old.subs);
                assert!(
                    old.subs.is_empty(),
                    "a moved route must not occupy the old carrier"
                );
            }
            new.keep(&fixture, b"current").await;
            new.finish(&fixture, Some(b"suffix"));
            fixture.release();
            new.complete(&mut fixture, false).await;
            let source = fixture.receive(b"initial").await;
            for expected in [b"accepted".as_slice(), b"takeover", b"current", b"suffix"] {
                assert_eq!(fixture.receive(expected).await, source);
            }
            assert!(old.ends.empty());
        }
    })
    .await
    .expect("migrated upload did not finish");
}

#[tokio::test]
async fn local_eof_drains_but_global_carrier_loss_preserves_the_session() {
    tokio::time::timeout(LIMIT, async {
        for global in [false, true] {
            let mut fixture = Fixture::new().await;
            let mut old = Carrier::new(3);
            old.open(&fixture, global, b"prior").await;
            fixture.request_started().await;
            old.subs.clear();
            let mut last = if global {
                assert!(!old.ends.contains(3));
                let mut current = Carrier::new(5);
                current.open(&fixture, true, b"rebound").await;
                current.finish(&fixture, None);
                current
            } else {
                old
            };
            fixture.release();
            last.complete(&mut fixture, false).await;
            let source = fixture.receive(b"prior").await;
            if global {
                assert_eq!(fixture.receive(b"rebound").await, source);
            }
        }
    })
    .await
    .expect("carrier EOF changed session ownership");
}
