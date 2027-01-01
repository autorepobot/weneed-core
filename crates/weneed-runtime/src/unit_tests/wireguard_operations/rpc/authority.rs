// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Sharing an operation index cannot confer the writer's privileges.
use super::super::access::{MONITOR, SECONDARY, Subscription, additional_listener};
use super::{Client, Message, PATCH, Service, get_http, json, rename, run};

#[test]
fn http_and_grpc_share_the_same_accepted_identity_after_independent_key_checks() {
    let service = Service::start();
    let monitor = additional_listener(&service, MONITOR, true);
    let alternate = additional_listener(&service, SECONDARY, false);
    run(async {
        let mut writer = Client::connect(alternate.addrs()[0].port()).await;
        writer.secret = SECONDARY;
        let mut observer = Client::connect(monitor.addrs()[0].port()).await;
        observer.secret = MONITOR;
        let mut stream = observer.events(Message::default()).await;
        let mut native = Subscription::new(monitor.addrs()[0].port(), MONITOR, None);
        let body = r#"{"name":"across-keys","expectedConfigGen":1}"#;
        let response = service.patch("shared", body);
        assert_eq!(response.status, 200);
        for kind in ["operationChanged", "userMutation", "operationChanged"] {
            let event = stream.next().await;
            assert_eq!(event["kind"], kind);
            assert_eq!(native.next(), event);
            if kind == "operationChanged" {
                assert_eq!(event["data"]["operationId"], "shared");
                assert_eq!(event["data"].as_object().expect("payload").len(), 2);
            }
        }
        let details = observer.lookup("shared").await;
        assert_eq!(details.fields.text(2), Some("succeeded"));
        assert_eq!(details.fields.integer(10), Some(2));
        let replay = writer
            .call(
                PATCH,
                &["shared"],
                rename(&service, "across-keys").integer(4, 1),
            )
            .await;
        assert_eq!(replay.code, 0);
        assert_eq!(replay.id.as_deref(), Some("shared"));
        let denied = observer
            .call(
                PATCH,
                &["shared"],
                rename(&service, "across-keys").integer(4, 1),
            )
            .await;
        assert_eq!(denied.code, 7);
        assert!(denied.id.is_none());
        assert_eq!(get_http(&service, "shared")["kickedSessions"], json!(0));
        assert_eq!(service.version(), 2);
        stream.close();
        drop(native);
        observer.close().await;
        writer.close().await;
    });
    assert!(monitor.shutdown());
    assert!(alternate.shutdown());
    service.close();
}
