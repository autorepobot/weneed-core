// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::common::{self, BUFFER, CAPACITY, Config, EventSink, IO};
use weneed_reality_server_flight::CancellationToken;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

struct Wave {
    release: CancellationToken,
    data: Mutex<WaveData>,
}
struct WaveData {
    expected: usize,
    ready: BTreeSet<u64>,
    completed: usize,
    failed: usize,
    rows: Vec<Value>,
}
impl Wave {
    fn new(expected: usize) -> Self {
        Self {
            release: CancellationToken::new(),
            data: Mutex::new(WaveData {
                expected,
                ready: BTreeSet::new(),
                completed: 0,
                failed: 0,
                rows: Vec::new(),
            }),
        }
    }
    fn ready(&self, id: u64) -> io::Result<()> {
        let mut d = self
            .data
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if d.ready.len() >= d.expected || !d.ready.insert(id) {
            return Err(io::Error::other("duplicate/excess application identity"));
        }
        Ok(())
    }
    fn finished(&self, row: Value) {
        let mut d = self
            .data
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        d.completed += 1;
        d.failed += usize::from(row.get("valid").and_then(Value::as_bool) != Some(true));
        d.rows.push(row);
    }
    fn snapshot(&self) -> Value {
        let d = self
            .data
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        json!({"expected":d.expected,"ready":d.ready.len(),"completed":d.completed,"failed":d.failed,"released":self.release.is_cancelled()})
    }
    fn save(&self, path: &std::path::Path) -> io::Result<()> {
        let d = self
            .data
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if d.completed != d.expected {
            return Err(io::Error::other("original session owners not all joined"));
        }
        common::write_json(
            path,
            &json!({"expected":d.expected,"completed":d.completed,"failed":d.failed,"rows":d.rows}),
        )
    }
    fn save_terminal(&self, path: &std::path::Path) -> io::Result<()> {
        let d = self
            .data
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        common::write_json(
            path,
            &json!({"expected":d.expected,"ready":d.ready.len(),"completed":d.completed,"failed":d.failed,"complete":d.completed==d.expected,"rows":d.rows}),
        )
    }
}
type Waves = Arc<Mutex<BTreeMap<u64, Arc<Wave>>>>;
fn new_wave(waves: &Waves, command: &Value) -> io::Result<(u64, Arc<Wave>)> {
    let id = u64::try_from(common::integer(command, "wave")?).map_err(io::Error::other)?;
    let count = common::integer(command, "count")?;
    if id == 0 || id > u64::from(u32::MAX) || count == 0 || count > CAPACITY {
        return Err(io::Error::other("wave outside bounded scope"));
    }
    let wave = Arc::new(Wave::new(count));
    let mut map = waves
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if map.insert(id, Arc::clone(&wave)).is_some() {
        return Err(io::Error::other("wave id already used"));
    }
    Ok((id, wave))
}
fn find(waves: &Waves, id: u64) -> io::Result<Arc<Wave>> {
    waves
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&id)
        .cloned()
        .ok_or_else(|| io::Error::other("undefined application wave"))
}
fn all_stats(waves: &Waves) -> Value {
    let map = waves
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    Value::Array(
        map.iter()
            .map(|(id, w)| json!({"wave":id,"state":w.snapshot()}))
            .collect(),
    )
}

async fn send_body<W: AsyncWrite + Unpin>(
    writer: &mut W,
    id: u64,
    config: &Config,
    download: bool,
    offset: usize,
    written: &mut usize,
) -> io::Result<()> {
    let total = if download { config.down } else { config.up };
    let mut position = offset;
    let mut buffer = vec![0; BUFFER];
    while position < total {
        let len = BUFFER.min(total - position);
        common::fill(
            &mut buffer[..len],
            position,
            id,
            config.up,
            config.down,
            download,
        )?;
        let mut at = 0;
        while at < len {
            let n = writer.write(&buffer[at..len]).await?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            at += n;
            position += n;
            *written += n;
        }
    }
    writer.flush().await
}
async fn receive_body<R: AsyncRead + Unpin>(
    reader: &mut R,
    id: u64,
    config: &Config,
    download: bool,
    offset: usize,
    received: &mut usize,
) -> io::Result<()> {
    let total = if download { config.down } else { config.up };
    let mut position = offset;
    let mut buffer = vec![0; BUFFER];
    while position < total {
        let len = BUFFER.min(total - position);
        let n = reader.read(&mut buffer[..len]).await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        *received += n;
        common::verify(&buffer[..n], position, id, config.up, config.down, download)?;
        position += n;
    }
    Ok(())
}
pub(super) async fn socks(config: &Config) -> io::Result<TcpStream> {
    let mut s = TcpStream::connect(config.socks).await?;
    s.set_nodelay(true)?;
    s.write_all(&[5, 1, 0]).await?;
    let mut method = [0; 2];
    s.read_exact(&mut method).await?;
    if method != [5, 0] {
        return Err(io::Error::other("SOCKS authentication reply"));
    }
    let std::net::IpAddr::V4(target) = config.target.ip() else {
        return Err(io::Error::other("target not IPv4"));
    };
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&target.octets());
    request.extend_from_slice(&config.target.port().to_be_bytes());
    s.write_all(&request).await?;
    let mut reply = [0; 10];
    s.read_exact(&mut reply).await?;
    if reply[..4] != [5, 0, 0, 1] {
        return Err(io::Error::other(format!("SOCKS CONNECT failed {reply:?}")));
    }
    Ok(s)
}
async fn generate_session(
    id: u64,
    config: Config,
    wave: Arc<Wave>,
    abort: CancellationToken,
) -> Value {
    let started = Instant::now();
    let mut local = None;
    let mut up = 0;
    let mut down = 0;
    let mut success_at = None;
    let mut release_at = None;
    let mut verified_at = None;
    let result = {
        let result = async {
            let mut s = tokio::time::timeout(IO, socks(&config))
                .await
                .map_err(io::Error::other)??;
            local = Some(s.local_addr()?);
            success_at = Some(started.elapsed().as_micros());
            let prefix = common::header(id, config.up, config.down)?;
            s.write_all(&prefix).await?;
            up = prefix.len();
            wave.ready(id)?;
            tokio::select! {biased;()=abort.cancelled()=>return Err(io::ErrorKind::Interrupted.into()),()=wave.release.cancelled()=>{}}
            release_at = Some(started.elapsed().as_micros());
            tokio::time::timeout(IO, async {
                let (mut reader, mut writer) = s.split();
                tokio::try_join!(
                    send_body(&mut writer, id, &config, false, 16, &mut up),
                    receive_body(&mut reader, id, &config, true, 0, &mut down)
                )?;
                verified_at = Some(started.elapsed().as_micros());
                writer.shutdown().await?;
                let mut extra = [0];
                if reader.read(&mut extra).await? != 0 {
                    return Err(io::Error::other("extra downlink bytes"));
                }
                Ok::<(), io::Error>(())
            })
            .await
            .map_err(io::Error::other)??;
            Ok::<(), io::Error>(())
        };
        tokio::pin!(result);
        tokio::select! {biased;()=abort.cancelled()=>Err(io::Error::from(io::ErrorKind::Interrupted)),result=&mut result=>result}
    };
    json!({"id":id,"wave":id>>32,"valid":result.is_ok(),"error":result.err().map(|e|e.to_string()),"socks_local":local.map(|a|a.to_string()),"socks_success_us":success_at,"released_us":release_at,"all_data_verified_us":verified_at,"finished_us":started.elapsed().as_micros(),"up_written":up,"down_read":down})
}
pub fn generator(
    config: &Config,
    events: &EventSink,
    commands: &mpsc::Receiver<Value>,
    abort: &CancellationToken,
) -> io::Result<()> {
    if config.profile == "persistent" {
        return super::persistent_generator::run(config, events, commands, abort);
    }
    let runtime = common::runtime("raw-generator-io")?;
    let waves: Waves = Arc::new(Mutex::new(BTreeMap::new()));
    let mut jobs = BTreeMap::new();
    let mut ready_sent = BTreeSet::new();
    events.emit("READY", json!({"worker_threads":2}));
    let result = (|| -> io::Result<()> {
        loop {
            if abort.is_cancelled() {
                break;
            }
            let finished = jobs
                .iter()
                .filter_map(
                    |(id, job): (&u64, &tokio::task::JoinHandle<io::Result<()>>)| {
                        job.is_finished().then_some(*id)
                    },
                )
                .collect::<Vec<_>>();
            for id in finished {
                let job = jobs.remove(&id).expect("known wave");
                runtime.block_on(job).map_err(io::Error::other)??;
                let wave = find(&waves, id)?;
                wave.save(&config.output.join(format!("generator-wave-{id}.json")))?;
                events.emit("WAVE_COMPLETE", json!({"wave":id,"state":wave.snapshot()}));
            }
            for (id, wave) in waves
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
            {
                let d = wave
                    .data
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if d.ready.len() == d.expected && ready_sent.insert(*id) {
                    events.emit("WAVE_READY", json!({"wave":id,"count":d.expected}));
                }
            }
            let command = match commands.recv_timeout(Duration::from_millis(100)) {
                Ok(v) => v,
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            };
            match common::text(&command, "command")? {
                "RUN" => {
                    if !jobs.is_empty() {
                        return Err(io::Error::other("generator waves must be serial"));
                    }
                    let (id, wave) = new_wave(&waves, &command)?;
                    let count = common::integer(&command, "count")?;
                    let config = config.clone();
                    let abort = abort.clone();
                    let job = runtime.spawn(async move {
                        let mut set = JoinSet::new();
                        for ordinal in 0..count {
                            let session =
                                (id << 32) | u64::try_from(ordinal).map_err(io::Error::other)?;
                            set.spawn(generate_session(
                                session,
                                config.clone(),
                                Arc::clone(&wave),
                                abort.clone(),
                            ));
                        }
                        while let Some(row) = set.join_next().await {
                            wave.finished(row.map_err(io::Error::other)?);
                        }
                        Ok(())
                    });
                    jobs.insert(id, job);
                }
                "RELEASE" => find(
                    &waves,
                    u64::try_from(common::integer(&command, "wave")?).map_err(io::Error::other)?,
                )?
                .release
                .cancel(),
                "STATUS" => events.emit("STATUS", all_stats(&waves)),
                "EXIT" | "ABORT" => break,
                _ => return Err(io::Error::other("unknown generator command")),
            }
        }
        Ok(())
    })();
    abort.cancel();
    for (_, job) in jobs {
        runtime.block_on(job).map_err(io::Error::other)??;
    }
    events.emit("STOPPED", all_stats(&waves));
    result
}

async fn target_session(
    mut socket: TcpStream,
    config: Config,
    waves: Waves,
    abort: CancellationToken,
) -> io::Result<(u64, Value)> {
    let started = Instant::now();
    let mut prefix = [0; 16];
    tokio::select! {biased;()=abort.cancelled()=>return Err(io::ErrorKind::Interrupted.into()),result=tokio::time::timeout(IO,socket.read_exact(&mut prefix))=>{result.map_err(io::Error::other)??;}}
    let id = u64::from_le_bytes(prefix[..8].try_into().expect("fixed header"));
    let wave_id = id >> 32;
    let wave = find(&waves, wave_id)?;
    common::verify(&prefix, 0, id, config.up, config.down, false)?;
    wave.ready(id)?;
    let mut up = 16;
    let mut down = 0;
    let mut target_eof = false;
    let result = {
        let result = async {
            wave.release.cancelled().await;
            tokio::time::timeout(IO, async {
                let (mut reader, mut writer) = socket.split();
                tokio::try_join!(
                    receive_body(&mut reader, id, &config, false, 16, &mut up),
                    send_body(&mut writer, id, &config, true, 0, &mut down)
                )?;
                writer.shutdown().await?;
                let mut extra = [0];
                if reader.read(&mut extra).await? != 0 {
                    return Err(io::Error::other("extra uplink bytes"));
                }
                target_eof = true;
                Ok::<(), io::Error>(())
            })
            .await
            .map_err(io::Error::other)??;
            Ok::<(), io::Error>(())
        };
        tokio::pin!(result);
        tokio::select! {biased;()=abort.cancelled()=>Err(io::Error::from(io::ErrorKind::Interrupted)),result=&mut result=>result}
    };
    let row = json!({"id":id,"wave":wave_id,"valid":result.is_ok(),"error":result.err().map(|e|e.to_string()),"up_read":up,"down_written":down,"target_eof":target_eof,"finished_us":started.elapsed().as_micros()});
    Ok((wave_id, row))
}
async fn accept_targets(
    listener: TcpListener,
    config: Config,
    waves: Waves,
    abort: CancellationToken,
) -> io::Result<()> {
    let mut set = JoinSet::new();
    let mut failure = None;
    loop {
        tokio::select! {
            biased;
            ()=abort.cancelled()=>break,
            joined=set.join_next(),if !set.is_empty()=>{
                if let Some(joined)=joined {
                    match joined {
                        Ok(Ok((id,row)))=>find(&waves,id)?.finished(row),
                        Ok(Err(e))=>{failure=Some(e);break;},
                        Err(e)=>{failure=Some(io::Error::other(e));break;},
                    }
                }
            },
            accepted=listener.accept(),if set.len()<CAPACITY=>{
                let (socket,_)=accepted?;
                set.spawn(target_session(socket,config.clone(),Arc::clone(&waves),abort.clone()));
            }
        }
    }
    abort.cancel();
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok(Ok((id, row))) => find(&waves, id)?.finished(row),
            Ok(Err(e)) => {
                if failure.is_none() {
                    failure = Some(e);
                }
            }
            Err(e) => {
                if failure.is_none() {
                    failure = Some(io::Error::other(e));
                }
            }
        }
    }
    match failure {
        Some(e) => Err(e),
        None => Ok(()),
    }
}
pub fn target(
    config: &Config,
    events: &EventSink,
    commands: &mpsc::Receiver<Value>,
    abort: &CancellationToken,
) -> io::Result<()> {
    if config.profile == "persistent" {
        return super::persistent_target::run(config, events, commands, abort);
    }
    let runtime = common::runtime("raw-target-io")?;
    let waves: Waves = Arc::new(Mutex::new(BTreeMap::new()));
    let listener = runtime.block_on(TcpListener::bind(config.target))?;
    let job = runtime.spawn(accept_targets(
        listener,
        config.clone(),
        Arc::clone(&waves),
        abort.clone(),
    ));
    let tls = if config.security == "reality" {
        let listener = runtime.block_on(TcpListener::bind(config.observation))?;
        Some(runtime.spawn(super::tls_observation::serve(listener, abort.clone())))
    } else {
        None
    };
    events.emit("READY",json!({"target":config.target.to_string(),"observation":config.observation.to_string(),"worker_threads":2}));
    let mut ready_sent = BTreeSet::new();
    let result = (|| -> io::Result<()> {
        loop {
            if abort.is_cancelled() || job.is_finished() {
                break;
            }
            for (id, wave) in waves
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
            {
                let d = wave
                    .data
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if d.ready.len() == d.expected && ready_sent.insert(*id) {
                    events.emit("WAVE_READY", json!({"wave":id,"count":d.expected}));
                }
            }
            let command = match commands.recv_timeout(Duration::from_millis(100)) {
                Ok(v) => v,
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            };
            match common::text(&command, "command")? {
                "DEFINE" => {
                    let (id, _) = new_wave(&waves, &command)?;
                    events.emit("DEFINED", json!({"wave":id}));
                }
                "RELEASE" => find(
                    &waves,
                    u64::try_from(common::integer(&command, "wave")?).map_err(io::Error::other)?,
                )?
                .release
                .cancel(),
                "STATUS" => events.emit("STATUS", all_stats(&waves)),
                "SAVE" => {
                    let id = u64::try_from(common::integer(&command, "wave")?)
                        .map_err(io::Error::other)?;
                    let wave = find(&waves, id)?;
                    wave.save(&config.output.join(format!("target-wave-{id}.json")))?;
                    events.emit("SAVED", json!({"wave":id,"state":wave.snapshot()}));
                }
                "EXIT" | "ABORT" => break,
                _ => return Err(io::Error::other("unknown target command")),
            }
        }
        Ok(())
    })();
    abort.cancel();
    let joined = runtime.block_on(job).map_err(io::Error::other)?;
    if let Some(tls) = tls {
        let result = runtime.block_on(tls).map_err(io::Error::other)??;
        events.emit("TLS_OBSERVATION_STOPPED", result);
    }
    for (id, wave) in waves
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
    {
        wave.save_terminal(
            &config
                .output
                .join(format!("target-terminal-wave-{id}.json")),
        )?;
    }
    events.emit("STOPPED", all_stats(&waves));
    result.and(joined)
}
