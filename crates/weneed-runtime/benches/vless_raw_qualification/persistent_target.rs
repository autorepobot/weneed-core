// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::common::{self, Config, EventSink, IO};
use super::persistent_protocol as wire;
use weneed_reality_server_flight::CancellationToken;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
#[derive(Default)]
struct State {
    sessions: BTreeMap<u64, CancellationToken>,
    expected_cancels: BTreeSet<u64>,
    rows: Vec<Value>,
    accepted: usize,
    joined: usize,
    peak: usize,
    errors: usize,
}
type Shared = Arc<Mutex<State>>;
async fn session(
    mut socket: TcpStream,
    shared: Shared,
    abort: CancellationToken,
) -> io::Result<Value> {
    let started = Instant::now();
    let first=tokio::select!{biased;()=abort.cancelled()=>return Err(io::ErrorKind::Interrupted.into()),first=tokio::time::timeout(IO,wire::header(&mut socket))=>first.map_err(io::Error::other)??}.ok_or_else(||io::Error::other("persistent target empty connection"))?;
    let id = u64::from_le_bytes(first[..8].try_into().expect("fixed header"));
    let fault = CancellationToken::new();
    {
        let mut state = shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.sessions.insert(id, fault.clone()).is_some() {
            return Err(io::Error::other(
                "persistent target duplicate connection identity",
            ));
        }
    }
    let mut frames = 0;
    let mut sent = 0;
    let mut eof = false;
    let result = {
        let work = async {
            let mut first = Some(first);
            loop {
                let Some(prefix) = first.take() else {
                    unreachable!("header supplied");
                };
                let sequence = if wire::is_long(id) { frames + 1 } else { 0 };
                wire::receive(&mut socket, id, sequence, false, Some(prefix)).await?;
                frames += 1;
                wire::send(&mut socket, id, sequence, true).await?;
                sent += 1;
                if !wire::is_long(id) {
                    socket.shutdown().await?;
                }
                first = wire::header(&mut socket).await?;
                if first.is_none() {
                    eof = true;
                    break;
                }
                if !wire::is_long(id) {
                    return Err(io::Error::other("short connection sent extra frame"));
                }
            }
            socket.shutdown().await?;
            Ok::<(), io::Error>(())
        };
        tokio::pin!(work);
        tokio::select! {biased;()=abort.cancelled()=>Err(io::Error::from(io::ErrorKind::Interrupted)),()=fault.cancelled()=>Err(io::Error::new(io::ErrorKind::ConnectionAborted,"registered target connection fault")),result=&mut work=>result}
    };
    drop(socket);
    shared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .sessions
        .remove(&id);
    Ok(
        json!({"id":id,"long":wire::is_long(id),"frames_received":frames,"frames_sent":sent,"up_verified":frames*4096,"down_submitted":sent*4096,"eof":eof,"injected_fault":fault.is_cancelled(),"error_kind":result.as_ref().err().map(|e|format!("{:?}",e.kind())),"result":result.as_ref().err().map(ToString::to_string),"elapsed_us":started.elapsed().as_micros()}),
    )
}
fn joined(result: Result<io::Result<Value>, tokio::task::JoinError>, shared: &Shared) {
    let mut state = shared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    state.joined += 1;
    match result {
        Ok(Ok(mut row)) => {
            let expected = row["id"]
                .as_u64()
                .is_some_and(|id| state.expected_cancels.contains(&id));
            row["expected_core_cancel"] = json!(expected);
            let cancelled_end = expected
                && matches!(
                    row["error_kind"].as_str(),
                    Some("ConnectionReset" | "ConnectionAborted")
                );
            if row["result"].as_str().is_some() && row["injected_fault"] != true && !cancelled_end {
                state.errors += 1;
            }
            state.rows.push(row);
        }
        other => {
            state.errors += 1;
            state.rows.push(json!({"owner_error":format!("{other:?}")}));
        }
    }
}
async fn accept(listener: TcpListener, shared: Shared, abort: CancellationToken) -> io::Result<()> {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {biased;()=abort.cancelled()=>break,
            result=tasks.join_next(),if !tasks.is_empty()=>{if let Some(result)=result{joined(result,&shared);}},
            result=listener.accept(),if tasks.len()<64=>{let (socket,_)=result?;tasks.spawn(session(socket,Arc::clone(&shared),abort.clone()));let mut state=shared.lock().unwrap_or_else(std::sync::PoisonError::into_inner);state.accepted+=1;state.peak=state.peak.max(tasks.len());}
        }
    }
    while let Some(result) = tasks.join_next().await {
        joined(result, &shared);
    }
    Ok(())
}
pub fn run(
    config: &Config,
    events: &EventSink,
    commands: &mpsc::Receiver<Value>,
    abort: &CancellationToken,
) -> io::Result<()> {
    let runtime = common::runtime("raw-persistent-target")?;
    let shared = Arc::new(Mutex::new(State::default()));
    let listener = runtime.block_on(TcpListener::bind(config.target))?;
    let task = runtime.spawn(accept(listener, Arc::clone(&shared), abort.clone()));
    let tls = if config.security == "reality" {
        let listener = runtime.block_on(TcpListener::bind(config.observation))?;
        Some(runtime.spawn(super::tls_observation::serve(listener, abort.clone())))
    } else {
        None
    };
    events.emit(
        "READY",
        json!({"target":config.target.to_string(),"worker_threads":2}),
    );
    let result = (|| -> io::Result<()> {
        loop {
            if abort.is_cancelled() || task.is_finished() {
                break;
            }
            let command = match commands.recv_timeout(Duration::from_millis(100)) {
                Ok(c) => c,
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            };
            match common::text(&command, "command")? {
                "FAULT" => {
                    let id = command
                        .get("id")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| io::Error::other("fault id absent"))?;
                    let token = shared
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .sessions
                        .get(&id)
                        .cloned();
                    if let Some(token) = &token {
                        token.cancel();
                    }
                    events.emit(
                        "FAULT_REQUESTED",
                        json!({"id":id,"requested":token.is_some()}),
                    );
                }
                "EXPECT_CANCEL" => {
                    let id = command
                        .get("id")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| io::Error::other("cancel id absent"))?;
                    let mut state = shared
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let active = state.sessions.contains_key(&id);
                    state.expected_cancels.insert(id);
                    events.emit("CANCEL_EXPECTED", json!({"id":id,"active":active}));
                }
                "STATUS" => {
                    let state = shared
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    events.emit("STATUS",json!({"accepted":state.accepted,"joined":state.joined,"active":state.sessions.len(),"errors":state.errors}));
                }
                "EXIT" | "ABORT" => break,
                _ => return Err(io::Error::other("unknown persistent target command")),
            }
        }
        Ok(())
    })();
    abort.cancel();
    let ended = runtime.block_on(task).map_err(io::Error::other)?;
    if let Some(tls) = tls {
        events.emit(
            "TLS_OBSERVATION_STOPPED",
            runtime.block_on(tls).map_err(io::Error::other)??,
        );
    }
    let state = shared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let final_state = json!({"accepted":state.accepted,"joined":state.joined,"active":state.sessions.len(),"task_peak":state.peak,"errors":state.errors,"rows":state.rows});
    common::write_json(&config.output.join("persistent-target.json"), &final_state)?;
    events.emit("STOPPED",json!({"accepted":state.accepted,"joined":state.joined,"active":state.sessions.len(),"errors":state.errors}));
    result.and(ended)
}
