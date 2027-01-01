// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Separate validated listeners exercise one shared host without extending
//! the user configuration format with an additional credential field.
use super::support::{BOUND, SECRET, Service, request, with_secret};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use weneed_api::api_runtime::{ApiServerOwner, PreparedApiServer};
use weneed_config_adapter::parse_native_config_json;
use weneed_reality_server_flight::CancellationToken;

pub(super) const SECONDARY: &str = "secondary-local-listener";
pub(super) const MONITOR: &str = "monitor-local-listener";

pub(super) fn additional_listener(
    service: &Service,
    secret: &str,
    read_only: bool,
) -> ApiServerOwner {
    let api = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("reserve alternate API");
    let inbound = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("reserve plan-only listener");
    let config = json!({
        "general":{"schema":{"major":1,"minor":0},"api":{
            "enabled":true,"secret":secret,"readOnly":read_only,"protocols":["weneedHttp","grpc"],
            "listen":{"address":"127.0.0.1","port":api.local_addr().expect("port").port()},
            "cors":{"allowOrigins":["https://panel.example"]}
        }},
        "inbound":[{"tag":"stub","protocol":"socks","listen":{
            "address":"127.0.0.1","port":inbound.local_addr().expect("inbound port").port()
        },"settings":{"versions":["5"],"udpRelay":false}}],
        "outbound":[{"tag":"d","protocol":"direct"}],"route":{"final":"d"}
    });
    let plan = parse_native_config_json(&config.to_string()).expect("listener plan");
    let bridge = service.core.control().api_bridge().expect("host bridge");
    let prepared =
        PreparedApiServer::prepare(&plan, bridge).expect("alternate management listener");
    drop((api, inbound));
    prepared
        .start(CancellationToken::new())
        .expect("activate isolated listener")
}

#[test]
fn independent_credentials_share_results_but_not_write_access_or_host_scope() {
    let first = Service::start();
    let other = Service::start();
    let write = additional_listener(&first, SECONDARY, false);
    let read = additional_listener(&first, MONITOR, true);
    let writer = write.addrs()[0].port();
    let reader = read.addrs()[0].port();
    let body = r#"{"name":"updated","expectedConfigGen":1}"#;
    let header = "Weneed-Operation-Id: once\r\n";
    let detail = "/api/v1/operations/detail?operationId=once";
    let original = first.patch("once", body);
    assert_eq!(original.status, 200);
    let reply = with_secret(writer, SECONDARY, "PATCH", &first.path, header, body);
    assert_eq!(reply.id(), Some("once"));
    assert_eq!(reply.json(), original.json());
    let visible = with_secret(reader, MONITOR, "GET", detail, "", "");
    assert_eq!(visible.status, 200);
    assert_eq!(visible.json()["status"], "succeeded");
    let denied = with_secret(reader, MONITOR, "PATCH", &first.path, header, body);
    assert_eq!(denied.status, 403);
    assert!(denied.id().is_none() && !denied.body.contains("updated"));
    for path in [detail, "/api/v1/operations", "/api/v1/events"] {
        let denied = with_secret(reader, SECONDARY, "GET", path, "", "");
        assert_eq!(denied.status, 401);
        assert!(!denied.body.contains("once"));
    }
    assert_eq!(request(other.port, "GET", detail, "", "").status, 404);
    assert_eq!(other.patch("once", r#"{"name":"independent"}"#).status, 200);
    assert_eq!(first.get().json()["peer"]["name"], "updated");
    assert_eq!(other.get().json()["peer"]["name"], "independent");
    assert_eq!((first.version(), other.version()), (2, 2));
    assert!(read.shutdown());
    assert!(write.shutdown());
    other.close();
    first.close();
}

#[test]
fn approved_cors_exposes_only_the_accepted_response_header() {
    let service = Service::start();
    let api = additional_listener(&service, SECONDARY, false);
    let port = api.addrs()[0].port();
    let preflight = "Origin: https://panel.example\r\nAccess-Control-Request-Method: PATCH\r\nAccess-Control-Request-Headers: Weneed-Operation-Id, Weneed-Operation-Wait\r\n";
    let ready = with_secret(port, SECONDARY, "OPTIONS", &service.path, preflight, "");
    assert!(matches!(ready.status, 200 | 204));
    assert_eq!(
        ready.header("access-control-allow-origin"),
        Some("https://panel.example")
    );
    assert!(
        ready
            .header("access-control-allow-headers")
            .expect("allowed names")
            .split(',')
            .any(|name| name.trim().eq_ignore_ascii_case("weneed-operation-id"))
    );
    assert!(
        ready
            .header("access-control-allow-headers")
            .expect("allowed names")
            .split(',')
            .any(|name| name.trim().eq_ignore_ascii_case("weneed-operation-wait"))
    );
    let allowed = "Origin: https://panel.example\r\nWeneed-Operation-Id: authorized\r\n";
    let changed = with_secret(
        port,
        SECONDARY,
        "PATCH",
        &service.path,
        allowed,
        r#"{"name":"browser"}"#,
    );
    assert_eq!(changed.status, 200);
    assert_eq!(
        changed.header("access-control-expose-headers"),
        Some("Weneed-Operation-Id")
    );
    assert_eq!(changed.id(), Some("authorized"));
    let refused = with_secret(
        port,
        SECONDARY,
        "PATCH",
        &service.path,
        "Origin: https://unlisted.example\r\nWeneed-Operation-Id: never\r\n",
        r#"{"name":"not-executed"}"#,
    );
    assert_eq!(refused.status, 403);
    assert!(refused.header("access-control-allow-origin").is_none() && refused.id().is_none());
    assert_eq!(service.version(), 2);
    assert!(api.shutdown());
    service.close();
}

pub(super) struct Subscription(BufReader<TcpStream>);

impl Subscription {
    pub(super) fn new(port: u16, secret: &str, after: Option<(&str, u64)>) -> Self {
        let mut channel = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("SSE socket");
        channel.set_read_timeout(Some(BOUND)).expect("SSE deadline");
        channel.set_write_timeout(Some(BOUND)).expect("write bound");
        let resume = after.map_or_else(String::new, |(boot, seq)| {
            format!("Last-Event-ID: {boot}:{seq}\r\n")
        });
        write!(
            channel,
            "GET /api/v1/events HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
            Authorization: Bearer {secret}\r\nAccept: text/event-stream\r\n{resume}\r\n"
        )
        .expect("subscribe");
        let mut stream = Self(BufReader::new(channel));
        assert!(stream.line().starts_with("HTTP/1.1 200"));
        while !stream.line().trim().is_empty() {}
        stream
    }

    fn line(&mut self) -> String {
        let mut line = String::new();
        assert_ne!(
            self.0.read_line(&mut line).expect("SSE response"),
            0,
            "unexpected stream end"
        );
        line
    }

    pub(super) fn next(&mut self) -> Value {
        for _ in 0..8 {
            let line = self.line();
            if let Some(json) = line.strip_prefix("data: ") {
                return serde_json::from_str(json.trim()).expect("SSE JSON");
            }
        }
        panic!("event has no payload")
    }
}

#[test]
fn event_resume_recovers_the_business_and_operation_events_once() {
    let service = Service::start();
    let mut events = Subscription::new(service.port, SECRET, None);
    let result = service.patch("stream", r#"{"name":"new-value"}"#);
    let pending = events.next();
    assert_eq!(
        pending["data"],
        json!({"operationId":"stream","status":"pending"})
    );
    let business = events.next();
    assert_eq!(business["kind"], "userMutation");
    let done = events.next();
    assert_eq!(
        done["data"],
        json!({"operationId":"stream","status":"succeeded"})
    );
    assert!(!done.to_string().contains("new-value"));
    drop(events);
    let mut resume = Subscription::new(
        service.port,
        SECRET,
        Some((
            pending["bootId"].as_str().expect("boot ID"),
            pending["seq"].as_u64().expect("sequence"),
        )),
    );
    assert_eq!(resume.next(), business);
    assert_eq!(resume.next(), done);
    assert_eq!(result.id(), Some("stream"));
    drop(resume);
    service.close();
}
