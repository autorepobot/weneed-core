// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One command queue per generation and resource kind. The second check
//! must cover a request received during an older download.

use super::{
    Arc, AtomicUsize, ConfiguredCoreInstanceBuilder, Duration, FirstAddress, LoopbackHttpServer,
    Mutex, Ordering, ScriptedHttpResponse, TempDirGuard, core_policy, free_loopback_port, fs, json,
    parse_plan, socks_inbound, test_platform,
};
use crate::api_runtime::{
    ApiRuleSetControl, RuleSetCheck, RuleSetRefreshError, RuleSetRefreshFuture, RuleSetStatus,
};
use std::sync::mpsc;
use std::task::{Context, Waker};

const BOUND: Duration = Duration::from_secs(30);

fn queued(control: &Arc<dyn ApiRuleSetControl>) -> RuleSetRefreshFuture {
    let mut future = control.refresh();
    let result = future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()));
    assert!(
        result.is_pending(),
        "request did not remain queued: {result:?}"
    );
    future
}

fn receipt(future: RuleSetRefreshFuture) -> RuleSetStatus {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("driver")
        .block_on(async {
            tokio::time::timeout(BOUND, future)
                .await
                .expect("bounded receipt")
        })
        .expect("refresh handled")
}

fn blocked_origin() -> (
    LoopbackHttpServer,
    mpsc::Receiver<()>,
    mpsc::SyncSender<()>,
    Arc<AtomicUsize>,
) {
    let count = Arc::new(AtomicUsize::new(0));
    let calls = Arc::clone(&count);
    let (started, begin) = mpsc::sync_channel(1);
    let (release, resume) = mpsc::sync_channel(1);
    let wait = Mutex::new(resume);
    let origin = LoopbackHttpServer::spawn(None, move |request| {
        let conditional = request
            .headers
            .iter()
            .any(|(h, _)| h.eq_ignore_ascii_case("if-none-match"));
        match calls.fetch_add(1, Ordering::SeqCst) {
            0 => ScriptedHttpResponse::ok(b"192.0.2.0/24\n", Some("\"first\""), None),
            1 => {
                assert!(
                    conditional,
                    "the matching original tag may use its validator"
                );
                started.send(()).expect("signal blocked download");
                wait.lock()
                    .expect("release gate")
                    .recv_timeout(BOUND)
                    .expect("release download");
                ScriptedHttpResponse::ok(b"198.51.100.0/24\n", Some("\"second\""), None)
            }
            2 => {
                assert!(
                    !conditional,
                    "unrefreshed tag still references different bytes"
                );
                ScriptedHttpResponse::ok(b"203.0.113.0/24\n", Some("\"third\""), None)
            }
            3 => {
                assert!(conditional, "all selected tags are current");
                ScriptedHttpResponse::not_modified()
            }
            _ => ScriptedHttpResponse::ok(b"broken-private-body\n", None, None),
        }
    });
    (origin, begin, release, count)
}

#[test]
fn refresh_coalesces_pending_requests_without_losing_a_later_change() {
    let (server, started, release, count) = blocked_origin();
    let directory = TempDirGuard::new("refresh");
    let path = directory.path().join("rules.txt");
    fs::write(&path, b"198.51.100.0/24\n").expect("initial local input");
    let url = server.url("http", "/shared.txt");
    let plan = parse_plan(&json!({
        "general":{"schema":{"major":1,"minor":0},"api":{
            "enabled":true,"secret":"test-control","protocols":["weneedHttp"],
            "listen":{"address":"127.0.0.1","port":free_loopback_port()}
        }},
        "ruleSets":[
            {"tag":"one","type":"remote","settings":{"url":url,"format":"textIp","updateIntervalSecs":0,"timeoutSecs":60}},
            {"tag":"two","type":"remote","settings":{"url":url,"format":"textIp","updateIntervalSecs":0,"timeoutSecs":60}},
            {"tag":"local","type":"local","settings":{"path":path,"format":"textIp"}}
        ],
        "inbound":[socks_inbound("socks",free_loopback_port(),None)],
        "outbound":[{"tag":"direct","protocol":"direct"}],
        "route":{"final":"direct","rules":[{"when":{"ruleSet":["one","two","local"]},"action":{"type":"route","outbound":"direct"}}]}
    }));
    let plans = plan.rule_sets().expect("rule plans");
    assert_eq!(plans.remote_groups.len(), 1, "one shared network identity");
    let core =
        ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, test_platform(), core_policy())
            .prepare()
            .expect("prepare")
            .start()
            .expect("start worker");
    let handles = core.control().api_bridge().expect("management").handles();
    let get = |name: &str| {
        Arc::clone(
            handles
                .rule_sets
                .iter()
                .find(|r| r.tag.as_ref() == name)
                .and_then(|r| r.control.as_ref())
                .expect("managed source"),
        )
    };
    let (first, second, local) = (get("one"), get("two"), get("local"));
    assert_eq!(first.snapshot().mode, "manual");
    assert_eq!(count.load(Ordering::SeqCst), 1);
    let initial = queued(&first);
    started.recv_timeout(BOUND).expect("request reached origin");
    let again = queued(&first);
    let other = queued(&second);
    let duplicate = queued(&second);
    let pending = path.with_extension("next");
    fs::write(&pending, b"203.0.113.0/24\n").expect("next local content");
    fs::rename(pending, &path).expect("replace local input");
    let local_result = receipt(local.refresh());
    assert_eq!(
        (local_result.version, local_result.check),
        (2, RuleSetCheck::Updated)
    );
    assert_eq!(second.snapshot().version, 1);
    release.send(()).expect("permit download");
    let one = receipt(initial);
    assert_eq!((one.version, one.check), (2, RuleSetCheck::Updated));
    let final_first = receipt(again);
    let final_second = receipt(other);
    assert_eq!(final_second, receipt(duplicate));
    assert_eq!((final_first.version, final_second.version), (3, 2));
    assert_eq!(count.load(Ordering::SeqCst), 3);
    let same = receipt(first.refresh());
    assert_eq!((same.version, same.check), (3, RuleSetCheck::Unchanged));
    assert_eq!(same.last_updated, final_first.last_updated);
    let invalid = receipt(second.refresh());
    assert_eq!(invalid.check, RuleSetCheck::Failed);
    assert_eq!(invalid.version, 2);
    assert_eq!(invalid.last_failure, Some("invalidPayload"));
    assert!(invalid.retained_previous);
    assert_eq!(first.snapshot(), same);
    assert_eq!(count.load(Ordering::SeqCst), 5);
    let report = core.shutdown().expect("stop worker");
    assert!(report.is_clean(), "{report:?}");
    assert_eq!(first.snapshot().mode, "stopped");
    let mut late = first.refresh();
    assert_eq!(
        late.as_mut().poll(&mut Context::from_waker(Waker::noop())),
        std::task::Poll::Ready(Err(RuleSetRefreshError::Unavailable))
    );
}
