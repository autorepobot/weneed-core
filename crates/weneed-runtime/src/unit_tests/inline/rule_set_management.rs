// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real management transports sharing one worker and its durable-in-memory receipts.

use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use serde_json::{Value, json};
use tokio::net::TcpStream;
use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::FirstAddress;

use super::{grpc_frame, h2_grpc_call, pb_string};
use crate::rule_set_runtime_tests::TempDirGuard;
use crate::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, PlatformNetwork,
    PlatformNetworkCoverage, SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
};

const KEY: &str = "local-rule-management";
const LIST: &str = "/weneed.api.v1.ManagementService/ListRuleSets";
const REFRESH: &str = "/weneed.api.v1.ManagementService/RefreshRuleSet";
const URL: &str = "/api/v1/rulesets/files/refresh";
type Sender = h2::client::SendRequest<Bytes>;

fn policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(10);
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(15), poll).expect("handshake");
    let session =
        SocksSessionPolicy::new(handshake, Duration::from_secs(30), poll).expect("session");
    let listener =
        SocksListenerPolicy::new(8, 8, poll, Duration::from_secs(15), session).expect("listener");
    CoreHostPolicy::new(4, listener, poll, poll, Duration::from_secs(30)).expect("host limits")
}

fn write_file(file: &Path, body: &str) {
    let staged = file.with_extension("staged");
    fs::write(&staged, body).expect("stage rule content");
    fs::rename(staged, file).expect("replace rule content");
}

async fn request(sender: &mut Sender, method: &str, path: &str) -> (u16, Value) {
    let request = http::Request::builder()
        .uri(format!("http://127.0.0.1{path}"))
        .method(method)
        .header(http::header::AUTHORIZATION, format!("Bearer {KEY}"))
        .body(())
        .expect("HTTP request");
    let (response, _) = sender.send_request(request, true).expect("send request");
    let response = response.await.expect("HTTP reply");
    let status = response.status().as_u16();
    let mut stream = response.into_body();
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.data().await {
        let chunk = chunk.expect("HTTP payload");
        bytes.extend_from_slice(&chunk);
        stream
            .flow_control()
            .release_capacity(chunk.len())
            .expect("release credits");
    }
    let result = serde_json::from_slice(&bytes).expect("JSON object");
    (status, result)
}

fn varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 128 {
        out.push(u8::try_from(value & 0x7f).expect("seven bits") | 0x80);
        value >>= 7;
    }
    out.push(u8::try_from(value).expect("final group"));
}

fn encoded(row: &Value) -> Vec<u8> {
    let mut data = Vec::new();
    for (i, key) in [
        "tag",
        "source",
        "loaded",
        "version",
        "autoReload",
        "updateMode",
        "degradation",
        "observedRevision",
        "lastCheckedUnixSecs",
        "lastUpdatedUnixSecs",
        "result",
        "lastFailure",
        "lastFailedUnixSecs",
        "retainedPrevious",
    ]
    .iter()
    .enumerate()
    {
        let number = u8::try_from(i + 1).expect("field number");
        if let Some(s) = row[key].as_str() {
            data.extend_from_slice(&pb_string(u32::from(number), s));
        } else if let Some(n) = row[key]
            .as_u64()
            .or_else(|| row[key].as_bool().map(u64::from))
            && n != 0
        {
            data.push(number << 3);
            varint(&mut data, n);
        }
    }
    assert_eq!(row["safetyConsumers"], json!([]));
    data
}

async fn list(sender: &mut Sender) -> Value {
    let (status, rows) = request(sender, "GET", "/api/v1/rulesets").await;
    assert_eq!(status, 200);
    let rows = rows["ruleSets"].as_array().expect("rule set catalog");
    assert_eq!(rows.len(), 2);
    let mut expected = Vec::new();
    for item in rows {
        let line = encoded(item);
        expected.push(10);
        varint(
            &mut expected,
            u64::try_from(line.len()).expect("wire length"),
        );
        expected.extend_from_slice(&line);
    }
    let (_, status, data) = h2_grpc_call(sender, LIST, Some(KEY), &[]).await;
    assert_eq!(status.as_deref(), Some("0"));
    assert_eq!(data, grpc_frame(&expected));
    rows.iter()
        .find(|r| r["tag"] == "files")
        .expect("file status")
        .clone()
}

async fn exercise(sender: &mut Sender, path: &Path) {
    let before = list(sender).await;
    assert_eq!(before["version"], 1);
    assert_eq!(before["autoReload"], false);
    assert_eq!(before["updateMode"], "manual");
    assert!(before["lastCheckedUnixSecs"].is_null());
    let args = pb_string(1, "files");
    let (_, code, data) = h2_grpc_call(sender, REFRESH, Some(KEY), &args).await;
    assert_eq!(code.as_deref(), Some("0"));
    let applied = list(sender).await;
    assert_eq!(data, grpc_frame(&encoded(&applied)));
    assert_eq!(applied["version"], 2);
    assert_eq!(applied["result"], "updated");
    assert!(applied["lastUpdatedUnixSecs"].is_number());
    assert!(applied["lastCheckedUnixSecs"].is_number());
    let (status, same) = request(sender, "POST", URL).await;
    assert_eq!(status, 200);
    assert_eq!(same["version"], 2);
    assert_eq!(same["result"], "unchanged");
    write_file(path, "invalid-and-private-fixture\n");
    let (status, failed) = request(sender, "POST", URL).await;
    assert_eq!(status, 200);
    assert_eq!(failed["version"], 2);
    assert_eq!(failed["observedRevision"], 3);
    assert_eq!(failed["retainedPrevious"], true);
    assert_eq!(failed["result"], "failed");
    assert_eq!(failed["lastFailure"], "invalidPayload");
    assert_eq!(
        failed["lastUpdatedUnixSecs"],
        applied["lastUpdatedUnixSecs"]
    );
    let rendered = failed.to_string();
    assert!(
        !rendered.contains("invalid-and-private-fixture") && !rendered.contains("private-path")
    );
    assert_eq!(failed, list(sender).await);
    write_file(path, "203.0.113.0/24\n");
    let (status, restored) = request(sender, "POST", URL).await;
    assert_eq!(status, 200);
    assert_eq!(restored["version"], 2);
    assert_eq!(restored["result"], "unchanged");
    assert_eq!(restored["retainedPrevious"], false);
    assert_eq!(restored["autoReload"], false);
    for (tag, http, rpc) in [("inline", 409, "9"), ("missing", 404, "5")] {
        let path = format!("/api/v1/rulesets/{tag}/refresh");
        assert_eq!(request(sender, "POST", &path).await.0, http);
        let (_, status, _) = h2_grpc_call(sender, REFRESH, Some(KEY), &pb_string(1, tag)).await;
        assert_eq!(status.as_deref(), Some(rpc));
    }
    let mut duplicate = args.clone();
    duplicate.extend_from_slice(&args);
    let (_, code, _) = h2_grpc_call(sender, REFRESH, Some(KEY), &duplicate).await;
    assert_eq!(code.as_deref(), Some("3"));
}

#[test]
fn http_and_grpc_refresh_the_same_manual_file_and_retain_last_good_status() {
    let directory = TempDirGuard::new("management");
    let path = directory.path().join("private-path");
    write_file(&path, "192.0.2.0/24\n");
    let port = crate::test_ports::free_v4_tcp_port();
    let read_only = crate::test_ports::free_v4_tcp_port();
    let config = json!({
        "general":{"schema":{"major":1,"minor":0},"api":{
            "enabled":true,"secret":KEY,"protocols":["weneedHttp","grpc"],"listen":[
                {"address":"127.0.0.1","port":port},
                {"address":"127.0.0.1","port":read_only,"readOnly":true}
            ]
        }},
        "ruleSets":[
            {"tag":"inline","type":"inline","settings":{"rules":[{"ip":["198.51.100.0/24"]}]}},
            {"tag":"files","type":"local","settings":{"path":path,"format":"textIp","autoReload":false}}
        ],
        "outbound":[{"tag":"direct","protocol":"direct"}],
        "route":{"final":"direct","rules":[{"when":{"ruleSet":["files"]},"action":{"type":"route","outbound":"direct"}}]}
    });
    let plan = parse_native_config_json(&config.to_string()).expect("valid control-only host");
    let live = Arc::clone(&plan.rule_sets().expect("rules").local_reloads[0].live);
    write_file(&path, "203.0.113.0/24\n");
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    let core = ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, policy())
        .prepare()
        .expect("prepare")
        .start()
        .expect("start");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("driver");
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(60), async {
            for address in [read_only, port] {
                let io = TcpStream::connect((Ipv4Addr::LOCALHOST, address))
                    .await
                    .expect("management");
                let (mut sender, worker) = h2::client::handshake(io).await.expect("h2 client");
                let driver = tokio::spawn(worker);
                if address == read_only {
                    assert_eq!(request(&mut sender, "POST", URL).await.0, 403);
                    let (_, rpc_status, _) =
                        h2_grpc_call(&mut sender, REFRESH, Some(KEY), &pb_string(1, "files")).await;
                    assert_eq!(rpc_status.as_deref(), Some("7"));
                    assert_eq!(live.version(), 1);
                } else {
                    exercise(&mut sender, &path).await;
                    assert_eq!(live.version(), 2);
                }
                drop(sender);
                driver.await.expect("join h2").expect("close h2");
            }
        })
        .await
        .expect("bounded refresh sequence");
    });
    let report = core.shutdown().expect("stop core");
    assert!(report.is_clean(), "{report:?}");
}
