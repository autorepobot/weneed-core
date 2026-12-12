// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::common::{self, Config, EventSink, IO};
use super::persistent_protocol as wire;
use weneed_reality_server_flight::CancellationToken;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
    mpsc,
};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

#[derive(Clone)]
struct Coordinator {
    pending: Arc<Mutex<BTreeMap<u64, oneshot::Sender<Value>>>>,
    next: Arc<AtomicU64>,
    events: EventSink,
}
impl Coordinator {
    async fn ask(&self, action: &str, data: Value) -> io::Result<Value> {
        let request = self.next.fetch_add(1, Ordering::Relaxed);
        let (send, receive) = oneshot::channel();
        self.pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(request, send);
        self.events.emit(
            "REQUEST",
            json!({"request":request,"action":action,"value":data}),
        );
        let result = tokio::time::timeout(Duration::from_secs(15), receive)
            .await
            .map_err(io::Error::other)?
            .map_err(io::Error::other)?;
        if result.get("ok").and_then(Value::as_bool) != Some(true) {
            return Err(io::Error::other(format!(
                "coordinator rejected {action}: {result}"
            )));
        }
        Ok(result)
    }
}
struct Slot {
    socket: TcpStream,
    id: u64,
    core_id: u64,
    local: String,
    frames: u64,
    opened_tick: u64,
}
async fn open_slot(
    config: &Config,
    ordinal: usize,
    opened: usize,
    tick: u64,
    coordinator: &Coordinator,
) -> io::Result<Slot> {
    let socket = tokio::time::timeout(IO, super::traffic::socks(config))
        .await
        .map_err(io::Error::other)??;
    let local = socket.local_addr()?.to_string();
    let id = wire::logical(ordinal, true)?;
    let mapping = coordinator
        .ask(
            "MAP",
            json!({"id":id,"socks_local":local,"expected_accepted":opened}),
        )
        .await?;
    let core_id = mapping
        .get("core_id")
        .and_then(Value::as_u64)
        .ok_or_else(|| io::Error::other("Core mapping omitted id"))?;
    Ok(Slot {
        socket,
        id,
        core_id,
        local,
        frames: 0,
        opened_tick: tick,
    })
}
async fn frame(mut slot: Slot, tick: u64) -> (Slot, io::Result<Value>) {
    let at = Instant::now();
    let next = slot.frames + 1;
    let result = tokio::time::timeout(IO, async {
        wire::send(&mut slot.socket, slot.id, next, false).await?;
        wire::receive(&mut slot.socket, slot.id, next, true, None).await?;
        Ok::<(), io::Error>(())
    })
    .await
    .map_err(io::Error::other)
    .and_then(|r| r);
    if result.is_ok() {
        slot.frames = next;
    }
    let value=result.map(|()|json!({"id":slot.id,"core_id":slot.core_id,"tick":tick,"sequence":next,"elapsed_us":at.elapsed().as_micros()}));
    (slot, value)
}
fn ended(slot: &Slot, reason: &str, tick: u64, observed: Option<&str>) -> Value {
    json!({"id":slot.id,"core_id":slot.core_id,"socks_local":slot.local,"long":true,"frames":slot.frames,"up_verified_prefix":slot.frames*4096,"down_verified":slot.frames*4096,"opened_tick":slot.opened_tick,"ended_tick":tick,"reason":reason,"peer_end":observed})
}
async fn short(config: Config, id: u64, tick: u64) -> io::Result<Value> {
    let started = Instant::now();
    let mut socket = tokio::time::timeout(IO, super::traffic::socks(&config))
        .await
        .map_err(io::Error::other)??;
    let local = socket.local_addr()?.to_string();
    tokio::time::timeout(IO, async {
        wire::send(&mut socket, id, 0, false).await?;
        wire::receive(&mut socket, id, 0, true, None).await?;
        socket.shutdown().await?;
        let mut extra = [0];
        if socket.read(&mut extra).await? != 0 {
            return Err(io::Error::other("persistent short extra byte"));
        }
        Ok::<(), io::Error>(())
    })
    .await
    .map_err(io::Error::other)??;
    Ok(
        json!({"id":id,"socks_local":local,"long":false,"frames":1,"tick":tick,"elapsed_us":started.elapsed().as_micros(),"up_verified_prefix":4096,"down_verified":4096,"reason":"short_complete"}),
    )
}
async fn close_slot(mut slot: Slot, tick: u64) -> io::Result<Value> {
    tokio::time::timeout(IO, async {
        slot.socket.shutdown().await?;
        let mut extra = [0];
        if slot.socket.read(&mut extra).await? != 0 {
            return Err(io::Error::other("long connection unexpected extra byte"));
        }
        Ok::<(), io::Error>(())
    })
    .await
    .map_err(io::Error::other)??;
    Ok(ended(&slot, "final_close", tick, None))
}
async fn short_burst(config:&Config,coordinator:&Coordinator,tick:u64,ordinal:&mut usize,opened:&mut usize,rows:&mut Vec<Value>)->io::Result<()>{
    let mut tasks = JoinSet::new();
    for _ in 0..2 {
        *ordinal += 1;
        let id = wire::logical(*ordinal, false)?;
        tasks.spawn(short(config.clone(), id, tick));
    }
    let mut connections = Vec::new();
    while let Some(row) = tasks.join_next().await {
        let row = row.map_err(io::Error::other)??;
        connections.push(json!({"id":row["id"],"socks_local":row["socks_local"]}));
        rows.push(row);
        *opened += 1;
    }
    let taken=coordinator.ask("TAKE",json!({"tick":tick,"expected_accepted":opened,"connections":connections})).await?;
    for mapping in taken
        .get("mappings")
        .and_then(Value::as_array)
        .ok_or_else(|| io::Error::other("short Core mappings missing"))?
    {
        let row = rows
            .iter_mut()
            .find(|row| row["id"] == mapping["id"])
            .ok_or_else(|| io::Error::other("short mapping identity unknown"))?;
        row["core_id"] = mapping["core_id"].clone();
    }
    Ok(())
}
#[allow(clippy::too_many_arguments,reason="Borrow the scheduler's existing owners and counters without creating another lifecycle authority")]
async fn fault_one(config:&Config,coordinator:&Coordinator,tick:u64,slots:&mut [Option<Slot>],ordinal:&mut usize,opened:&mut usize,faults:&mut u64,rows:&mut Vec<Value>)->io::Result<()>{
    let preferred = usize::try_from((*faults + 4) % 8).map_err(io::Error::other)?;
    // Cancellation can replace the preferred slot in this same tick. Its new
    // connection has not carried a frame yet, so the target cannot associate
    // its application identity. Fault an established, exercised long flow;
    // keep the registered tick, frame and replacement budgets unchanged.
    let index = (0..slots.len())
        .map(|offset| (preferred + offset) % slots.len())
        .find(|&index| {
            slots[index]
                .as_ref()
                .is_some_and(|slot| slot.opened_tick < tick && slot.frames > 0)
        })
        .ok_or_else(|| io::Error::other("no exercised long connection for target fault"))?;
    let mut old = slots[index]
        .take()
        .ok_or_else(|| io::Error::other("fault slot missing"))?;
    coordinator
        .ask(
            "FAULT",
            json!({"tick":tick,"id":old.id,"core_id":old.core_id}),
        )
        .await?;
    let mut end = [0];
    let observed =
        tokio::time::timeout(Duration::from_secs(8), old.socket.read(&mut end))
            .await
            .map_err(io::Error::other)?;
    let detail = match observed {
        Ok(0) => "EOF".to_owned(),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
            ) =>
        {
            format!("{:?}/{:?}", e.kind(), e.raw_os_error())
        }
        other => {
            return Err(io::Error::other(format!(
                "fault did not end connection: {other:?}"
            )));
        }
    };
    rows.push(ended(&old, "target_fault", tick, Some(&detail)));
    drop(old);
    *faults += 1;
    *ordinal += 1;
    *opened += 1;
    slots[index] =
        Some(open_slot(config, *ordinal, *opened, tick, coordinator).await?);
    Ok(())
}

async fn close_all(slots:&mut [Option<Slot>],tick:u64,rows:&mut Vec<Value>)->io::Result<()>{
    let mut closing=JoinSet::new();for slot in slots{let slot=slot.take().ok_or_else(||io::Error::other("final slot absent"))?;closing.spawn(close_slot(slot,tick));}
    while let Some(row)=closing.join_next().await{rows.push(row.map_err(io::Error::other)??);}Ok(())
}
async fn exercise(
    config: Config,
    coordinator: Coordinator,
    release: CancellationToken,
    abort: CancellationToken,
) -> io::Result<Value> {
    let mut slots = Vec::new();
    let mut opened = 0;
    let mut ordinal = 0;
    let mut rows = Vec::new();
    let mut ticks = Vec::new();
    let mut frames = Vec::new();
    let mut cancelled = 0;
    let mut faults = 0;
    for _ in 0..8 {
        ordinal += 1;
        opened += 1;
        slots.push(Some(
            open_slot(&config, ordinal, opened, 0, &coordinator).await?,
        ));
    }
    coordinator.events.emit(
        "PERSISTENT_READY",
        json!({"active_slots":8,"opened":opened}),
    );
    tokio::select! {biased;()=abort.cancelled()=>return Err(io::ErrorKind::Interrupted.into()),()=release.cancelled()=>{}}
    let origin = Instant::now();
    let result = {
        let work = async {
            for tick in 1..=config.duration_secs {
                tokio::time::sleep_until((origin + Duration::from_secs(tick)).into()).await;
                let began = origin.elapsed();
                let mut tasks = JoinSet::new();
                for (index, slot) in slots.iter_mut().enumerate() {
                    let slot = slot
                        .take()
                        .ok_or_else(|| io::Error::other("long slot absent"))?;
                    tasks.spawn(async move {
                        let (slot, result) = frame(slot, tick).await;
                        (index, slot, result)
                    });
                }
                while let Some(result) = tasks.join_next().await {
                    let (index, slot, result) = result.map_err(io::Error::other)?;
                    slots[index] = Some(slot);
                    frames.push(result?);
                }
                let done = origin.elapsed();
                ticks.push(json!({"tick":tick,"scheduled_us":tick*1_000_000,"started_us":began.as_micros(),"finished_us":done.as_micros(),"frames":8,"lateness_us":began.saturating_sub(Duration::from_secs(tick)).as_micros()}));
                coordinator.events.emit(
                    "TICK",
                    json!({"tick":tick,"frames":8,"finished_us":done.as_micros()}),
                );
                if tick < config.duration_secs && tick % 5 == 0 {
                    short_burst(&config,&coordinator,tick,&mut ordinal,&mut opened,&mut rows).await?;
                }
                if tick < config.duration_secs && tick % 30 == 0 {
                    let index = usize::try_from(cancelled % 8).map_err(io::Error::other)?;
                    let old = slots[index]
                        .take()
                        .ok_or_else(|| io::Error::other("cancel slot missing"))?;
                    coordinator
                        .ask(
                            "CANCEL",
                            json!({"tick":tick,"id":old.id,"core_id":old.core_id}),
                        )
                        .await?;
                    rows.push(ended(&old, "core_cancel", tick, None));
                    drop(old);
                    cancelled += 1;
                    ordinal += 1;
                    opened += 1;
                    slots[index] =
                        Some(open_slot(&config, ordinal, opened, tick, &coordinator).await?);
                }
                if tick < config.duration_secs && tick % 60 == 0 {
                    fault_one(&config,&coordinator,tick,&mut slots,&mut ordinal,&mut opened,&mut faults,&mut rows).await?;
                }
            }
            close_all(&mut slots,config.duration_secs,&mut rows).await?;
            coordinator
                .ask(
                    "TAKE",
                    json!({"tick":config.duration_secs,"expected_accepted":opened}),
                )
                .await?;
            Ok::<(), io::Error>(())
        };
        tokio::pin!(work);
        tokio::select! {biased;()=abort.cancelled()=>Err(io::Error::from(io::ErrorKind::Interrupted)),result=&mut work=>result}
    };
    drop(slots);
    let value = json!({"valid":result.is_ok(),"error":result.as_ref().err().map(ToString::to_string),"duration_secs":config.duration_secs,"elapsed_us":origin.elapsed().as_micros(),"opened":opened,"core_cancels":cancelled,"target_faults":faults,"ticks":ticks,"frames":frames,"connections":rows});
    common::write_json(&config.output.join("persistent-generator.json"), &value)?;
    result?;
    Ok(value)
}
pub fn run(
    config: &Config,
    events: &EventSink,
    commands: &mpsc::Receiver<Value>,
    abort: &CancellationToken,
) -> io::Result<()> {
    let runtime = common::runtime("raw-persistent-generator")?;
    let coordinator = Coordinator {
        pending: Arc::new(Mutex::new(BTreeMap::new())),
        next: Arc::new(AtomicU64::new(1)),
        events: events.clone(),
    };
    let release = CancellationToken::new();
    let mut job: Option<tokio::task::JoinHandle<io::Result<Value>>> = None;
    events.emit("READY", json!({"worker_threads":2}));
    let result = (|| -> io::Result<()> {
        loop {
            if abort.is_cancelled() {
                break;
            }
            if job
                .as_ref()
                .is_some_and(tokio::task::JoinHandle::is_finished)
            {
                let handle = job.take().expect("running persistent job");
                let value = runtime.block_on(handle).map_err(io::Error::other)??;
                events.emit("PERSISTENT_DONE",json!({"valid":value["valid"],"opened":value["opened"],"core_cancels":value["core_cancels"],"target_faults":value["target_faults"]}));
            }
            let command = match commands.recv_timeout(Duration::from_millis(100)) {
                Ok(v) => v,
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            };
            match common::text(&command, "command")? {
                "RUN" => {
                    if job.is_some() {
                        return Err(io::Error::other("persistent job already running"));
                    }
                    job = Some(runtime.spawn(exercise(
                        config.clone(),
                        coordinator.clone(),
                        release.clone(),
                        abort.clone(),
                    )));
                }
                "RELEASE" => release.cancel(),
                "ACK" => {
                    let id = command
                        .get("request")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| io::Error::other("coordinator request id missing"))?;
                    let sender = coordinator
                        .pending
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(&id)
                        .ok_or_else(|| io::Error::other("coordinator request unknown"))?;
                    sender
                        .send(
                            command
                                .get("value")
                                .cloned()
                                .ok_or_else(|| io::Error::other("coordinator value missing"))?,
                        )
                        .map_err(|_| io::Error::other("coordinator receiver ended"))?;
                }
                "EXIT" | "ABORT" => break,
                _ => return Err(io::Error::other("unknown persistent generator command")),
            }
        }
        Ok(())
    })();
    abort.cancel();
    if let Some(job) = job {
        runtime.block_on(job).map_err(io::Error::other)??;
    }
    events.emit("STOPPED",json!({"pending_coordinator_requests":coordinator.pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner).len()}));
    result
}
