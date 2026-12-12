// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::time::{Duration, Instant};

use serde_json::json;
use tokio::io::AsyncWriteExt;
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
                writer.write_all(protocol::END_ACK).await?;
                writer.shutdown().await
            })
            .await?;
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
    let runtime = common::runtime("ws-target-apparatus")?;
    runtime.block_on(async{
        let started=Instant::now();let listener=TcpListener::bind(config.target).await?;
        let ready=json!({"listener":config.target,"apparatus_workers":2,"capacity":CAPACITY});
        config.ready(&ready)?;events.emit("READY",ready);
        let mut tasks=JoinSet::new();let mut accepted=0_usize;let mut joined=0_usize;let mut failed=0_usize;let mut peak=0_usize;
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
                ()=tokio::time::sleep(Duration::from_millis(100))=>{}
            }
        }
        drop(listener);
        let drained=tokio::time::timeout(common::IO_TIMEOUT,async{
            while let Some(result)=tasks.join_next().await {
                joined+=1;
                if !matches!(result,Ok(Ok(()))){failed+=1;events.emit("SESSION_ERROR",json!({"detail":format!("{result:?}")}));}
            }
        }).await.is_ok();
        if !drained {tasks.abort_all();while tasks.join_next().await.is_some(){joined+=1;failed+=1;}}
        let valid=drained && failed==0 && accepted==joined && config.stop_file.exists();
        let result=json!({"valid":valid,"accepted":accepted,"joined":joined,"failed":failed,"tasks":tasks.len(),"task_peak":peak,"drained":drained,"ttl_expired":!config.stop_file.exists()});
        common::write_new(&config.output.join("target.final.json"),&result)?;events.emit("STOPPED",result);
        if valid{Ok(())}else{Err(common::fail("target task/data/TTL qualification failed"))}
    })
}
