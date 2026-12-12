// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Barrier;
use tokio::task::JoinSet;

use super::common::{self, Config, Events, Stage};
use super::protocol::{self, Request};

struct Shared {
    session: AtomicU64,
    business: AtomicU64,
    failed: AtomicBool,
}

#[derive(Debug, Default)]
struct WorkerResult {
    sessions: usize,
    rounds: usize,
    bytes: u64,
    setup_us: Vec<u64>,
    round_us: Vec<u64>,
}

async fn open(
    config: &Config,
    events: &Events,
    stage: &Stage,
    shared: &Shared,
) -> io::Result<(TcpStream, u64, u64)> {
    let session = shared.session.fetch_add(1, Ordering::AcqRel) + 1;
    let started = Instant::now();
    let socket = common::bounded(protocol::socks(config)).await?;
    let setup = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    events.emit(
        "CONNECTED",
        json!({"session":session,"phase":stage.name,"setup_us":setup}),
    );
    Ok((socket, session, setup))
}

async fn round(
    socket: &mut TcpStream,
    request: Request,
    config: &Config,
    events: &Events,
    stage: &Stage,
    shared: &Shared,
) -> io::Result<u64> {
    let total = u64::try_from(request.bytes).unwrap() * 2;
    shared
        .business
        .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
            current
                .checked_add(total)
                .filter(|next| *next <= config.byte_cap)
        })
        .map_err(|_| {
            common::fail(
                "profile application byte cap reached before completing its registered states",
            )
        })?;
    let started = Instant::now();
    let (up, down) = common::bounded(async {
        socket.write_all(&request.header()?).await?;
        let (mut reader, mut writer) = socket.split();
        let (up, down) = tokio::try_join!(
            protocol::send(&mut writer, request, 0),
            protocol::receive(&mut reader, request, 1)
        )?;
        let mut receipt = [0; 64];
        reader.read_exact(&mut receipt).await?;
        if receipt[..32] != up || receipt[32..] != down {
            return Err(common::fail("target receipt digest differed"));
        }
        Ok((up, down))
    })
    .await?;
    let elapsed = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    let mut receipt = protocol::receipt(request, &up, &down);
    receipt["phase"] = json!(stage.name);
    receipt["round_us"] = json!(elapsed);
    events.emit("ROUND", receipt);
    Ok(elapsed)
}

async fn close(mut socket: TcpStream) -> io::Result<()> {
    common::bounded(async {
        socket.write_all(protocol::END).await?;
        // gRPC request END_STREAM must reach the real target before its
        // terminal application acknowledgement and response EOF.
        socket.shutdown().await?;
        let mut ack = [0; 8];
        socket.read_exact(&mut ack).await?;
        if &ack != protocol::END_ACK {
            return Err(common::fail(
                "application completion acknowledgement differed",
            ));
        }
        let mut tail = [0; 1];
        if socket.read(&mut tail).await? != 0 {
            return Err(common::fail("unexpected data after application completion"));
        }
        Ok(())
    })
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "One finite worker receives explicit immutable stage ownership"
)]
async fn worker(
    config: Arc<Config>,
    stage: Arc<Stage>,
    events: Events,
    shared: Arc<Shared>,
    ticket: Arc<AtomicUsize>,
    barrier: Arc<Barrier>,
    deadline: Instant,
) -> io::Result<WorkerResult> {
    let mut result = WorkerResult::default();
    let mut first = true;
    loop {
        if shared.failed.load(Ordering::Acquire) {
            return Err(common::fail("another stage worker failed"));
        }
        if stage.sessions != 0 {
            if ticket.fetch_add(1, Ordering::AcqRel) >= stage.sessions {
                break;
            }
        } else if !first {
            break;
        }
        let (mut socket, session, setup) = open(&config, &events, &stage, &shared).await?;
        result.sessions += 1;
        result.setup_us.push(setup);
        if first {
            tokio::time::timeout(common::IO_TIMEOUT, barrier.wait())
                .await
                .map_err(|_| common::fail("concurrent SOCKS admission barrier timed out"))?;
            first = false;
        }
        let mut round_id = 0_u64;
        loop {
            if shared.failed.load(Ordering::Acquire) {
                return Err(common::fail("another stage worker failed"));
            }
            let request = Request {
                session,
                round: round_id,
                bytes: stage.bytes,
                slow_ms: stage.slow_ms,
            };
            let elapsed = round(&mut socket, request, &config, &events, &stage, &shared).await?;
            result.rounds += 1;
            result.bytes += u64::try_from(stage.bytes).unwrap() * 2;
            result.round_us.push(elapsed);
            round_id += 1;
            if stage.sessions != 0 || Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(stage.cadence_ms)).await;
        }
        close(socket).await?;
        events.emit(
            "SESSION_COMPLETE",
            json!({"session":session,"phase":stage.name,"rounds":round_id}),
        );
    }
    Ok(result)
}

async fn noise(config: &Config, stage: &Stage, events: &Events, index: usize) -> io::Result<()> {
    let response = common::bounded(async {
        let mut socket = TcpStream::connect(config.server).await?;
        socket
            .write_all(b"GET /wrong-resource-path HTTP/1.1\r\nHost: bad.invalid\r\n\r\n")
            .await?;
        socket.shutdown().await?;
        let mut response = Vec::new();
        let mut buffer = [0; 512];
        loop {
            match socket.read(&mut buffer).await {
                Ok(0) => break,
                Ok(count) => {
                    response.extend_from_slice(&buffer[..count]);
                    if response.len() > 4096 {
                        return Err(common::fail("malformed-connection response exceeded bound"));
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionReset
                            | io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::BrokenPipe
                    ) =>
                {
                    break;
                }
                Err(error) => return Err(error),
            }
        }
        Ok(response)
    })
    .await?;
    events.emit("NOISE",json!({"phase":stage.name,"index":index,"profile":config.profile,"kind":"malformed dedicated H2/security parent; existing RPCs must progress","response_bytes":response.len(),"business_bytes":0}));
    Ok(())
}

fn distribution(mut values: Vec<u64>) -> Value {
    values.sort_unstable();
    if values.is_empty() {
        return Value::Null;
    }
    let last = values.len() - 1;
    json!({"count":values.len(),"min":values[0],"p50":values[last/2],"p95":values[last*95/100],"max":values[last]})
}

async fn stage(
    config: Arc<Config>,
    stage: Stage,
    events: &Events,
    shared: Arc<Shared>,
) -> io::Result<Value> {
    common::phase(&config, &stage)?;
    let started = Instant::now();
    events.emit("PHASE_BEGIN",json!({"phase":stage.name,"concurrency":stage.concurrency,"duration_ms":stage.duration_ms,"sessions":stage.sessions,"bytes_each_direction":stage.bytes,"cadence_ms":stage.cadence_ms,"slow_ms":stage.slow_ms}));
    if stage.concurrency == 0 {
        tokio::time::sleep(Duration::from_millis(stage.duration_ms)).await;
        let result = json!({"phase":stage.name,"idle":true,"elapsed_ms":started.elapsed().as_millis(),"sessions":0,"rounds":0,"business_bytes":0});
        events.emit("PHASE_END", result.clone());
        return Ok(result);
    }
    if stage.sessions != 0 && stage.sessions < stage.concurrency {
        return Err(common::fail(
            "session count smaller than concurrent barrier",
        ));
    }
    let stage = Arc::new(stage);
    let deadline = started + Duration::from_millis(stage.duration_ms);
    let barrier = Arc::new(Barrier::new(stage.concurrency));
    let tickets = Arc::new(AtomicUsize::new(0));
    let mut tasks = JoinSet::new();
    for index in 0..stage.concurrency {
        let mut worker_stage = (*stage).clone();
        if index != 0 {
            worker_stage.slow_ms = 0;
        }
        tasks.spawn(worker(
            Arc::clone(&config),
            Arc::new(worker_stage),
            events.clone(),
            Arc::clone(&shared),
            Arc::clone(&tickets),
            Arc::clone(&barrier),
            deadline,
        ));
    }
    let noise_config = Arc::clone(&config);
    let noise_stage = Arc::clone(&stage);
    let noise_events = events.clone();
    let noise_task = tokio::spawn(async move {
        for index in 0..noise_stage.anomalies {
            tokio::time::sleep(Duration::from_millis(
                noise_stage.duration_ms / u64::try_from(noise_stage.anomalies + 1).unwrap(),
            ))
            .await;
            noise(&noise_config, &noise_stage, &noise_events, index).await?;
        }
        Ok::<_, io::Error>(())
    });
    let mut total = WorkerResult::default();
    let mut failure = None;
    while let Some(result) = tasks.join_next().await {
        match result {
            Ok(Ok(mut worker)) => {
                total.sessions += worker.sessions;
                total.rounds += worker.rounds;
                total.bytes += worker.bytes;
                total.setup_us.append(&mut worker.setup_us);
                total.round_us.append(&mut worker.round_us);
            }
            other => {
                shared.failed.store(true, Ordering::Release);
                failure.get_or_insert_with(|| common::fail(format!("generator worker: {other:?}")));
            }
        }
    }
    match noise_task.await {
        Ok(Ok(())) => {}
        other => {
            failure.get_or_insert_with(|| {
                common::fail(format!("abnormal-connection control: {other:?}"))
            });
        }
    }
    let elapsed = started.elapsed();
    let bytes_per_second = f64::from(u32::try_from(total.bytes).unwrap()) / elapsed.as_secs_f64();
    let result = json!({"phase":stage.name,"elapsed_ms":elapsed.as_millis(),"sessions":total.sessions,"rounds":total.rounds,"business_bytes":total.bytes,
        "concurrency":stage.concurrency,"setup_latency_us":distribution(total.setup_us),"round_latency_us":distribution(total.round_us),
        "throughput_bytes_per_second":bytes_per_second,"cadence_ms":stage.cadence_ms,"pacing_limited":true,"byte_cap":config.byte_cap,"anomalies":stage.anomalies,"failure":failure.as_ref().map(ToString::to_string)});
    events.emit("PHASE_END", result.clone());
    if let Some(failure) = failure {
        return Err(failure);
    }
    if total.rounds == 0 {
        return Err(common::fail("active stage had zero successful rounds"));
    }
    Ok(result)
}

pub fn run(config: &Config, events: &Events) -> io::Result<()> {
    let runtime = common::runtime("grpc-generator-apparatus")?;
    runtime.block_on(async{
        let started=Instant::now();let config=Arc::new(config.clone());
        let shared=Arc::new(Shared{session:AtomicU64::new(0),business:AtomicU64::new(0),failed:AtomicBool::new(false)});
        let ready=json!({"apparatus_workers":2,"byte_cap":config.byte_cap});config.ready(&ready)?;events.emit("READY",ready);
        let mut rows=Vec::new();let mut failure=None;
        for item in &config.stages {
            if config.stopped(started){failure=Some(common::fail("generator TTL or controller stop before registered completion"));break;}
            match stage(Arc::clone(&config),item.clone(),events,Arc::clone(&shared)).await {
                Ok(row)=>rows.push(row),Err(error)=>{failure=Some(error);break;}
            }
        }
        let value=json!({"valid":failure.is_none(),"stages":rows,"business_bytes_reserved":shared.business.load(Ordering::Acquire),"sessions":shared.session.load(Ordering::Acquire),"elapsed_ms":started.elapsed().as_millis(),"failure":failure.as_ref().map(ToString::to_string)});
        common::write_new(&config.output.join("generator.final.json"),&value)?;events.emit("COMPLETE",value);
        if let Some(failure)=failure{Err(failure)}else{Ok(())}
    })
}
