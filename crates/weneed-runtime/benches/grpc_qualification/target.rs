// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::time::{Duration, Instant};

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

use super::common::{self, CAPACITY, Config, Events};
use super::protocol;

async fn session(mut socket: TcpStream, events: Events) -> io::Result<()> {
    socket.set_nodelay(true)?;
    let (mut reader, mut writer) = socket.split();
    let mut previous = None;
    loop {
        let request = common::bounded(protocol::request(&mut reader)).await?;
        let Some(request) = request else {
            common::bounded(async {
                let mut suffix = [0];
                if reader.read(&mut suffix).await? != 0 {
                    return Err(common::fail("data after application END"));
                }
                writer.write_all(protocol::END_ACK).await?;
                writer.shutdown().await
            })
            .await?;
            events.emit("UPLOAD_EOF_BEFORE_REPLY",json!({"session":previous.map(|(session,_)|session),"request_end_stream_forwarded_to_real_target":true}));
            break;
        };
        if previous.is_some_and(|(session, round)| {
            session != request.session || round + 1 != request.round
        }) {
            return Err(common::fail(
                "target observed repeated or disordered application round",
            ));
        }
        previous = Some((request.session, request.round));
        let (up, down) = common::bounded(async {
            tokio::try_join!(
                protocol::receive(&mut reader, request, 0),
                protocol::send(&mut writer, request, 1)
            )
        })
        .await?;
        common::bounded(async {
            writer.write_all(&up).await?;
            writer.write_all(&down).await?;
            writer.flush().await
        })
        .await?;
        events.emit("ROUND", protocol::receipt(request, &up, &down));
    }
    Ok(())
}

pub fn run(config: &Config, events: &Events) -> io::Result<()> {
    let runtime = common::runtime("grpc-target-apparatus")?;
    runtime.block_on(async{
        let started=Instant::now();let listener=TcpListener::bind(config.target).await?;
        let observation_listener=TcpListener::bind(config.observation).await?;
        let observation_config=super::profiles::observation_config(config)?;
        let ready=json!({"listener":config.target,"apparatus_workers":2,"capacity":CAPACITY});
        config.ready(&ready)?;events.emit("READY",ready);
        let mut tasks=JoinSet::new();let mut observations=JoinSet::new();let mut observed=0_usize;let mut observed_joined=0_usize;let mut accepted=0_usize;let mut joined=0_usize;let mut failed=0_usize;let mut peak=0_usize;
        while !config.stopped(started) {
            tokio::select!{
                accepted_socket=listener.accept(),if tasks.len()<CAPACITY=>{
                    let (socket,_)=accepted_socket?;accepted+=1;
                    tasks.spawn(session(socket,events.clone()));peak=peak.max(tasks.len());
                }
                result=tasks.join_next(),if !tasks.is_empty()=>{
                    joined+=1;
                    match result.unwrap(){Ok(Ok(()))=>{},other=>{failed+=1;events.emit("SESSION_ERROR",json!({"detail":format!("{other:?}")}));}}
                }
                observed_socket=observation_listener.accept(),if tasks.len()+observations.len()<CAPACITY=>{
                    let (socket,_)=observed_socket?;observed+=1;
                    observations.spawn(observe(socket,std::sync::Arc::clone(&observation_config)));
                }
                result=observations.join_next(),if !observations.is_empty()=>{
                    observed_joined+=1;
                    if !matches!(result,Some(Ok(Ok(())))){failed+=1;events.emit("OBSERVATION_ERROR",json!({"detail":format!("{result:?}")}));}
                }
                ()=tokio::time::sleep(Duration::from_millis(100))=>{}
            }
        }
        drop(listener);drop(observation_listener);
        let drained=tokio::time::timeout(common::IO_TIMEOUT,async{
            while let Some(result)=tasks.join_next().await {
                joined+=1;
                if !matches!(result,Ok(Ok(()))){failed+=1;events.emit("SESSION_ERROR",json!({"detail":format!("{result:?}")}));}
            }
            while let Some(result)=observations.join_next().await{
                observed_joined+=1;if !matches!(result,Ok(Ok(()))){failed+=1;}
            }
        }).await.is_ok();
        if !drained {tasks.abort_all();observations.abort_all();while tasks.join_next().await.is_some(){joined+=1;failed+=1;}while observations.join_next().await.is_some(){observed_joined+=1;failed+=1;}}
        let valid=drained && failed==0 && accepted==joined && observed==observed_joined && config.stop_file.exists();
        let result=json!({"valid":valid,"accepted":accepted,"joined":joined,"observations":observed,"observations_joined":observed_joined,"failed":failed,"tasks":tasks.len(),"task_peak":peak,"drained":drained,"ttl_expired":!config.stop_file.exists()});
        common::write_new(&config.output.join("target.final.json"),&result)?;events.emit("STOPPED",result);
        if valid{Ok(())}else{Err(common::fail("target task/data/TTL qualification failed"))}
    })
}

async fn observe(
    socket: TcpStream,
    config: std::sync::Arc<rustls::ServerConfig>,
) -> io::Result<()> {
    let mut socket = socket.into_std()?;
    socket.set_nonblocking(false)?;
    socket.set_read_timeout(Some(common::IO_TIMEOUT))?;
    socket.set_write_timeout(Some(common::IO_TIMEOUT))?;
    tokio::task::spawn_blocking(move || {
        use std::io::{Read as _, Write as _};
        let mut server = rustls::ServerConnection::new(config).map_err(io::Error::other)?;
        while !server.wants_write() {
            match server.read_tls(&mut socket) {
                Ok(0) | Err(_) => return Ok(()),
                Ok(_) => {
                    if server.process_new_packets().is_err() {
                        return Ok(());
                    }
                }
            }
        }
        while server.wants_write() {
            if server.write_tls(&mut socket).is_err() {
                return Ok(());
            }
        }
        socket.flush()?;
        let mut scratch = [0; 1024];
        while matches!(socket.read(&mut scratch),Ok(count) if count>0) {}
        Ok(())
    })
    .await
    .map_err(io::Error::other)?
}
