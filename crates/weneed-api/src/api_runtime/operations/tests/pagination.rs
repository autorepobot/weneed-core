// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Wire-size tests include the continuation and the surrounding envelope.
use super::*;

fn scope() -> Scope {
    Scope {
        auth_epoch: 1,
        read_only: false,
        certificate_epoch: 0,
    }
}

fn names(
    host: &Registry,
    scope: Scope,
    filter: &Filter,
    size: usize,
    cursor: Option<&str>,
) -> Result<Page, ListError> {
    host.page(
        scope,
        filter,
        size,
        cursor,
        |item| item.id.text().as_bytes().to_vec(),
        |n, c| n + c,
    )
}

#[tokio::test]
async fn newest_boundary_and_subscription_are_independent_of_completion_order() {
    // Four finished writes evict the first finished detail. The outstanding
    // request remains visible without consuming one of the three slots.
    let host = host(3, 8);
    let slow = pending(&host, "slow").await;
    let later = pending(&host, "later").await;
    pending(&host, "early-finish").await.finish(complete(3));
    pending(&host, "last").await.finish(complete(5));
    let matching = Filter::default();
    let first = names(&host, scope(), &matching, 2, None).expect("front");
    assert_eq!(first.rows, [b"last".as_slice(), b"early-finish"]);
    let cursor = first.next.as_deref().expect("more");
    later.finish(complete(7));
    pending(&host, "inserted").await.finish(complete(11));
    assert!(matches!(
        host.lookup(&id("early-finish")),
        Some(Snapshot::Compact(Terminal::Succeeded))
    ));
    let more = host
        .page(
            scope(),
            &matching,
            2,
            Some(cursor),
            |item| format!("{}:{}", item.id.text(), item.status.name()).into_bytes(),
            |n, c| n + c,
        )
        .expect("boundary was evicted");
    assert_eq!(more.rows, [b"later:succeeded".as_slice(), b"slow:pending"]);
    assert!(more.next.is_none());
    let fresh = names(&host, scope(), &matching, 2, None).expect("refresh");
    assert_eq!(fresh.rows[0], b"inserted");
    drop(slow);
}

#[tokio::test]
async fn continuation_binds_the_filter_permissions_host_and_normalized_limit() {
    let first_host = host(4, 4);
    let other = host(4, 4);
    for value in ["a", "b", "c"] {
        pending(&first_host, value).await.finish(complete(1));
    }
    let matching = Filter::default();
    let first = names(&first_host, scope(), &matching, 1, None).expect("front");
    let cursor = first.next.as_deref();
    assert!(cursor.is_some());
    let changed = Filter {
        endpoint: Some("other".into()),
        ..Filter::default()
    };
    for rejected in [
        names(&first_host, scope(), &changed, 1, cursor),
        names(
            &first_host,
            Scope {
                read_only: true,
                ..scope()
            },
            &matching,
            1,
            cursor,
        ),
        names(
            &first_host,
            Scope {
                auth_epoch: 2,
                ..scope()
            },
            &matching,
            1,
            cursor,
        ),
        names(&first_host, scope(), &matching, 2, cursor),
        names(&other, scope(), &matching, 1, cursor),
        names(&first_host, scope(), &matching, 1, Some("")),
    ] {
        assert!(matches!(rejected, Err(ListError::InvalidCursor)));
    }
    assert_eq!(
        names(&first_host, scope(), &matching, 1, cursor)
            .expect("still valid")
            .rows[0],
        b"b"
    );
}

#[tokio::test]
async fn limits_apply_after_filtering_and_never_yield_an_empty_continuation() {
    let host = host(260, 260);
    for i in 0..258 {
        pending(&host, &format!("item-{i}"))
            .await
            .finish(complete(i));
    }
    let all = Filter::default();
    let first = names(&host, scope(), &all, 0, None).expect("default");
    assert_eq!(first.rows.len(), 50);
    let second = names(&host, scope(), &all, 50, first.next.as_deref()).expect("normalized");
    assert_eq!(second.rows[0], b"item-207");
    let largest = names(&host, scope(), &all, 256, None).expect("maximum");
    assert_eq!(largest.rows.len(), 256);
    assert_eq!(
        names(&host, scope(), &all, 256, largest.next.as_deref())
            .expect("tail")
            .rows
            .len(),
        2
    );
    assert!(matches!(
        names(&host, scope(), &all, 257, None),
        Err(ListError::InvalidSize)
    ));
    let failed = Filter {
        status: Some(Status::Failed),
        ..Filter::default()
    };
    let empty = names(&host, scope(), &failed, 256, None).expect("empty");
    assert!(empty.rows.is_empty() && empty.next.is_none());
    let bytes = 2 * 1024 * 1024;
    let first = host
        .page(
            scope(),
            &all,
            256,
            None,
            |_| vec![0; bytes - 64 - 10],
            |_, c| c + 10,
        )
        .expect("exact fit");
    assert_eq!(first.rows.len(), 1);
    let cursor = first.next.as_deref().expect("more");
    assert_eq!(cursor.len(), 64);
    assert_eq!(
        names(&host, scope(), &all, 256, Some(cursor))
            .expect("next")
            .rows[0],
        b"item-256"
    );
    let oversized = host.page(
        scope(),
        &all,
        256,
        None,
        |_| vec![0; bytes - 64 - 9],
        |_, c| c + 10,
    );
    assert!(matches!(oversized, Err(ListError::ItemTooLarge)));
}
