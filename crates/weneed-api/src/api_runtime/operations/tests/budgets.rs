// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Separate the admission window from finished history and bounded success payloads.
use super::*;

#[tokio::test]
async fn an_unfinished_write_never_displaces_the_last_finished_result() {
    let host = host(1, 6);
    pending(&host, "old").await.finish(complete(42));
    let first = pending(&host, "first").await;
    assert!(matches!(
        host.lookup(&id("old")),
        Some(Snapshot::Full(_, Some(_)))
    ));
    let second = pending(&host, "second").await;
    second.finish(complete(36));
    assert!(matches!(
        host.lookup(&id("first")),
        Some(Snapshot::Full(_, None))
    ));
    assert!(matches!(
        host.lookup(&id("second")),
        Some(Snapshot::Full(_, Some(_)))
    ));
    first.finish(complete(24));
    assert!(matches!(
        host.lookup(&id("first")),
        Some(Snapshot::Full(_, Some(_)))
    ));
    assert_eq!(host.current().listed.len(), 1);
}

#[tokio::test]
async fn an_oversize_success_cannot_flush_other_completed_results() {
    let bytes = complete(7).replay_bytes();
    let host = Registry::with_limits(
        &Arc::new(EventBus::new()),
        Limits {
            replay_bytes: bytes,
            ..RETENTION
        },
    );
    pending(&host, "small").await.finish(complete(7));
    let mut oversized = complete(9);
    if let Answer::Success { account, .. } = &mut oversized {
        *account = "peers".into();
    }
    assert_eq!(oversized.replay_bytes(), bytes + 1);
    let reply = pending(&host, "large").await.finish(oversized);
    assert_eq!(reply.status(), Status::Succeeded);
    assert!(matches!(
        host.lookup(&id("small")),
        Some(Snapshot::Full(_, Some(_)))
    ));
    assert_eq!(
        host.lookup(&id("large")).expect("kept ID").status(),
        Status::Succeeded
    );
    assert_eq!(host.current().listed.len(), 1);
}

#[tokio::test]
async fn a_published_drop_in_capacity_protects_unfinished_and_existing_identities() {
    use weneed_config_adapter::ManagementOperationLimits as Config;
    let host = host(3, 5);
    let holding = claim(&host, "reserved").await;
    let pending_write = pending(&host, "pending").await;
    let first = pending(&host, "first").await.finish(complete(1));
    let old = Arc::downgrade(&first);
    drop(first);
    pending(&host, "second").await.finish(complete(2));
    host.publish_limits(
        Config {
            registrations: 2,
            details: 1,
            replay_bytes: 0,
        },
        true,
    );
    assert!(old.upgrade().is_none());
    assert!(matches!(
        host.lookup(&id("first")),
        Some(Snapshot::Compact(Terminal::Succeeded))
    ));
    assert!(matches!(
        host.lookup(&id("second")),
        Some(Snapshot::Full(_, Some(_)))
    ));
    assert!(matches!(
        host.lookup(&id("pending")),
        Some(Snapshot::Full(_, None))
    ));
    assert!(matches!(
        host.begin(id("second"), subject(), tag(&host, "same"))
            .await,
        Ok(Admission::Replay(_))
    ));
    assert!(matches!(
        host.begin(id("first"), subject(), tag(&host, "other"))
            .await,
        Err(AdmissionError::Conflict)
    ));
    assert!(matches!(
        host.begin(id("next"), subject(), tag(&host, "same")).await,
        Err(AdmissionError::Full)
    ));
    let submitted = holding.accept();
    pending_write.finish(complete(3));
    assert!(host.completed(&submitted.key()).is_none());
    host.publish_limits(Config::default(), true);
    pending(&host, "next").await.finish(complete(4));
    assert!(matches!(
        host.lookup(&id("first")),
        Some(Snapshot::Compact(Terminal::Succeeded))
    ));
    let submitted_key = submitted.key();
    submitted.finish(complete(5));
    assert_eq!(
        host.completed(&submitted_key)
            .expect("original submission")
            .status(),
        Status::Succeeded
    );
    assert_eq!(host.current().listed.len(), 3);
}

#[tokio::test]
async fn admission_has_its_own_upper_bound_and_withdrawal_releases_it() {
    let host = host(1, RETENTION.in_flight + 4);
    let mut reservations = Vec::new();
    let held = pending(&host, "submitted").await;
    for i in 1..RETENTION.in_flight {
        reservations.push(claim(&host, &format!("op-{i}")).await);
    }
    let full = || host.begin(id("next"), subject(), tag(&host, "same"));
    assert!(matches!(full().await, Err(AdmissionError::Full)));
    assert!(matches!(
        host.begin(id("submitted"), subject(), tag(&host, "same"))
            .await,
        Ok(Admission::Replay(_))
    ));
    drop(reservations.pop().expect("one reservation"));
    let next = claim(&host, "next").await;
    assert!(matches!(
        host.begin(id("more"), subject(), tag(&host, "same")).await,
        Err(AdmissionError::Full)
    ));
    held.finish(complete(0));
    drop(claim(&host, "more").await);
    drop((reservations, next));
    assert_eq!(host.current().listed.len(), 1);
}

#[tokio::test]
async fn compact_outcomes_keep_a_typed_class_without_the_message() {
    let host = host(1, 8);
    let cases = [
        ("busy", Failure::Busy),
        ("offline", Failure::Unavailable),
        ("stale", Failure::Superseded),
        ("denied", Failure::Rejected("retired diagnostic")),
    ];
    for (key, failure) in cases {
        pending(&host, key).await.finish(Answer::Refused(failure));
    }
    pending(&host, "latest").await.finish(complete(0));
    for (key, failure) in cases {
        let expected = Terminal::Failed(failure.kind());
        assert!(matches!(
            host.lookup(&id(key)),
            Some(Snapshot::Compact(actual)) if actual == expected
        ));
        assert!(matches!(
            host.begin(id(key), subject(), tag(&host,"same")).await,
            Ok(Admission::Replay(Snapshot::Compact(actual))) if actual == expected
        ));
    }
    assert_eq!(host.current().listed.len(), 1);
}

#[test]
fn management_history_configuration_is_bounded_and_independent() {
    use serde_json::json;
    use weneed_config_adapter::{ManagementOperationLimits as Config, parse_native_config_json};
    let parse = |limits| {
        let config = json!({
            "general": {"schema":{"major":1,"minor":0}, "limits":limits},
            "inbound":[{"tag":"s","protocol":"socks",
                "listen":{"address":"127.0.0.1","port":1080},
                "settings":{"versions":["5"],"udpRelay":false}}],
            "outbound":[{"tag":"d","protocol":"direct"}], "route":{"final":"d"}
        });
        parse_native_config_json(&config.to_string())
            .map(|v| v.limits().management_operations.effective())
    };
    let defaults = parse(json!({})).expect("management defaults");
    assert_eq!(defaults, Config::DEFAULTS);
    assert_eq!(defaults.registrations, 8192);
    assert_eq!(defaults.details, 1024);
    assert_eq!(defaults.replay_bytes, 8 * 1024 * 1024);
    for (name, maximum) in [
        ("maxManagementOperations", Config::MAX_REGISTRATIONS),
        ("maxManagementOperationDetails", Config::MAX_DETAILS),
        (
            "maxManagementOperationReplayBytes",
            Config::MAX_REPLAY_BYTES,
        ),
    ] {
        assert_eq!(
            parse(json!({(name):0})).expect("zero selects default"),
            defaults
        );
        assert_ne!(
            parse(json!({(name):maximum})).expect("upper bound"),
            defaults
        );
        for invalid in [
            json!(maximum + 1),
            json!(-1),
            json!(1.25),
            json!(false),
            json!(null),
        ] {
            assert!(parse(json!({(name):invalid})).is_err(), "{name}: {invalid}");
        }
    }
    let expanded = parse(json!({"maxManagementOperations":32768})).expect("expand only total");
    assert_eq!(expanded.details, defaults.details);
    assert_eq!(expanded.replay_bytes, defaults.replay_bytes);
    let small = parse(json!({"maxManagementOperations":1})).expect("low total");
    assert_eq!(small.registrations, 1);
    assert_eq!(small.details, defaults.details);
}
