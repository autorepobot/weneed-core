// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Equivalent requests are compared by parsed content, including sensitive
//! fields that cannot appear in a receipt or notification.
use super::content::Change;
use super::{Action, MatchTag, Subject};
use crate::api_runtime::operations::Registry;
use crate::event_bus::EventBus;
use std::sync::Arc;

#[test]
fn normalized_request_identity_binds_all_operational_inputs() {
    let host = Registry::new(&Arc::new(EventBus::new()));
    let signature = |action, tag: &str, account: &str, cas, raw: &str| -> MatchTag {
        let input =
            Change::parse(action, raw.as_bytes()).unwrap_or_else(|_| panic!("valid test payload"));
        let subject = Subject {
            action,
            endpoint: tag.into(),
            account: Some(account.into()),
        };
        let expected = input
            .version(cas)
            .unwrap_or_else(|_| panic!("compatible generation"));
        input
            .fingerprint(&host, &subject, expected)
            .unwrap_or_else(|_| panic!("local operation identity"))
    };
    let base = r#"{"name":"test","enabled":true,"preSharedKey":"synthetic-payload-one","endpoint":{"address":"127.0.0.1","port":81}}"#;
    let expected = signature(Action::Patch, "wg", "first", Some(4), base);
    let equivalent = r#"{"expectedConfigGen":4, "endpoint": {"port":81, "address":"127.0.0.1"}, "preSharedKey":"synthetic-payload-one", "enabled":true, "name":"test"}"#;
    assert!(expected.matches(&signature(Action::Patch, "wg", "first", None, equivalent)));
    for changed in [
        signature(Action::Patch, "wg", "other", Some(4), base),
        signature(Action::Patch, "other", "first", Some(4), base),
        signature(Action::Patch, "wg", "first", None, base),
        signature(Action::Patch, "wg", "first", Some(5), base),
        signature(
            Action::Patch,
            "wg",
            "first",
            Some(4),
            &base.replace("payload-one", "payload-two"),
        ),
        signature(
            Action::Patch,
            "wg",
            "first",
            Some(4),
            &base.replace("true", "false"),
        ),
        signature(
            Action::Patch,
            "wg",
            "first",
            Some(4),
            &base.replace("81", "82"),
        ),
        signature(Action::Kick, "wg", "first", Some(4), ""),
    ] {
        assert!(!expected.matches(&changed));
    }
    let omitted = signature(Action::Patch, "wg", "first", None, r#"{"name":"test"}"#);
    let clear = signature(
        Action::Patch,
        "wg",
        "first",
        None,
        r#"{"name":"test","preSharedKey":null}"#,
    );
    assert!(!omitted.matches(&clear));
}

#[test]
fn typed_peer_option_equivalence_does_not_hide_invalid_or_distinct_changes() {
    let host = Registry::new(&Arc::new(EventBus::new()));
    for action in [Action::Create, Action::Patch] {
        let key = |body: &str| {
            let input = Change::parse(action, body.as_bytes())
                .unwrap_or_else(|_| panic!("synthetic peer fields"));
            let subject = Subject {
                action,
                endpoint: "wg".into(),
                account: (action == Action::Patch).then(|| "peer".into()),
            };
            input
                .fingerprint(&host, &subject, None)
                .unwrap_or_else(|_| panic!("host identity"))
        };
        for (original, alias) in [
            (r#"{"reserved":[1,2,3]}"#, r#"{"reserved":"AQID"}"#),
            (
                r#"{"persistentKeepaliveSecs":15}"#,
                r#"{"persistentKeepaliveSecs":{"min":15,"max":15}}"#,
            ),
        ] {
            assert!(key(original).matches(&key(alias)), "{action:?} {original}");
        }
        let bytes = key(r#"{"reserved":[1,2,3]}"#);
        let networks = key(r#"{"allowedIps":["192.0.2.0/24","2001:db8::/48"]}"#);
        let equivalent = key(
            r#"{"allowedIps":["192.0.2.25/24","2001:0db8::1/48","192.0.2.0/24","2001:db8::/48"]}"#,
        );
        assert!(networks.matches(&equivalent), "{action:?}");
        for alternate in [
            "{}",
            r#"{"allowedIps":[]}"#,
            r#"{"allowedIps":["2001:db8::/48","192.0.2.0/24"]}"#,
            r#"{"allowedIps":["192.0.2.0/25","2001:db8::/48"]}"#,
            r#"{"allowedIps":["192.0.2.0/24","2001:db8::/48","bad"]}"#,
            r#"{"allowedIps":["::ffff:192.0.2.0/120","2001:db8::/48"]}"#,
        ] {
            assert!(!networks.matches(&key(alternate)), "{action:?} {alternate}");
        }
        assert!(!key("{}").matches(&key(r#"{"allowedIps":[]}"#)));
        assert!(!key(r#"{"allowedIps":["invalid"]}"#).matches(&key(r#"{"allowedIps":["bad"]}"#)));
        for alternate in [
            "{}",
            r#"{"reserved":[1,2,4]}"#,
            r#"{"reserved":"AQI="}"#,
            r#"{"reserved":"!!!!"}"#,
            r#"{"reserved":[1,2,3],"enabled":false}"#,
        ] {
            assert!(!bytes.matches(&key(alternate)), "{action:?} {alternate}");
        }
        let fixed = key(r#"{"persistentKeepaliveSecs":15}"#);
        for alternate in [
            "{}",
            r#"{"persistentKeepaliveSecs":16}"#,
            r#"{"persistentKeepaliveSecs":{"min":15,"max":16}}"#,
            r#"{"persistentKeepaliveSecs":{"min":15,"max":15,"unknown":true}}"#,
        ] {
            assert!(!fixed.matches(&key(alternate)), "{action:?} {alternate}");
        }
        for invalid in [0, 65536] {
            let scalar = format!(r#"{{"persistentKeepaliveSecs":{invalid}}}"#);
            let range =
                format!(r#"{{"persistentKeepaliveSecs":{{"min":{invalid},"max":{invalid}}}}}"#);
            assert!(!key(&scalar).matches(&key(&range)), "{action:?} {invalid}");
        }
    }
}
