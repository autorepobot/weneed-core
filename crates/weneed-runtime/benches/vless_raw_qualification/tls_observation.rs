// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded asynchronous observation TLS flights, entirely a target apparatus role.
use weneed_reality_server_flight::CancellationToken;
use serde_json::{Value, json};
use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
fn config() -> io::Result<Arc<rustls::ServerConfig>> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(io::Error::other)?
    .with_no_client_auth()
    .with_single_cert(
        vec![CertificateDer::from(
            include_bytes!("../../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf.der")
                .as_slice(),
        )],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            include_bytes!(
                "../../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf-key.pkcs8.der"
            )
            .to_vec(),
        )),
    )
    .map_err(io::Error::other)?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}
async fn flight(
    mut socket: TcpStream,
    config: Arc<rustls::ServerConfig>,
    abort: CancellationToken,
) -> io::Result<bool> {
    let sent = {
        let work = async {
            let mut connection = rustls::ServerConnection::new(config).map_err(io::Error::other)?;
            let mut total = 0;
            let mut buffer = vec![0; 16384];
            while !connection.wants_write() {
                let n = socket.read(&mut buffer).await?;
                if n == 0 {
                    return Ok(false);
                }
                total += n;
                if total > 65536 {
                    return Err(io::Error::other("observation ClientHello bound"));
                }
                connection.read_tls(&mut &buffer[..n])?;
                connection.process_new_packets().map_err(io::Error::other)?;
            }
            let mut first_flight = Vec::new();
            while connection.wants_write() {
                connection.write_tls(&mut first_flight)?;
            }
            // Preserve the registered fixed-Go observation fixture exactly. These
            // three observation records already exist in h2_native_go_interop;
            // they do not change the product ClientHello/authenticator or peer.
            for total in [768_usize, 256, 128] {
                let payload = total - 5;
                first_flight.extend_from_slice(&[
                    23,
                    3,
                    3,
                    u8::try_from(payload >> 8).map_err(io::Error::other)?,
                    u8::try_from(payload & 0xff).map_err(io::Error::other)?,
                ]);
                first_flight.resize(first_flight.len() + payload, 0);
            }
            socket.write_all(&first_flight).await?;
            socket.flush().await?;
            Ok::<bool, io::Error>(true)
        };
        tokio::select! {biased;()=abort.cancelled()=>Ok(false),result=tokio::time::timeout(Duration::from_secs(30),work)=>result.map_err(io::Error::other)?}
    }?;
    if !sent {
        return Ok(false);
    }
    // The registered peer can retain observation connections after a complete
    // flight. The role's bounded owner lifetime controls this idle wait.
    let mut remainder = [0; 4096];
    loop {
        tokio::select! {biased;()=abort.cancelled()=>return Ok(true),result=socket.read(&mut remainder)=>match result{
            Ok(0)=>return Ok(true),Ok(_)=>{},Err(e)if matches!(e.kind(),io::ErrorKind::ConnectionReset|io::ErrorKind::ConnectionAborted)=>return Ok(true),Err(e)=>return Err(e),
        }}
    }
}
pub fn counters(
    accepted: usize,
    joined: usize,
    flights: usize,
    failed: usize,
    peak: usize,
) -> Value {
    json!({"accepted":accepted,"joined":joined,"flights":flights,"failed":failed,"task_peak":peak})
}
pub async fn serve(listener: TcpListener, abort: CancellationToken) -> io::Result<Value> {
    let config = config()?;
    let mut tasks = JoinSet::new();
    let mut errors = Vec::new();
    let (mut accepted, mut joined, mut flights, mut failed, mut peak) = (0, 0, 0, 0, 0);
    loop {
        tokio::select! {biased;()=abort.cancelled()=>break,
            result=tasks.join_next(),if !tasks.is_empty()=>{if let Some(result)=result{joined+=1;match result{Ok(Ok(true))=>flights+=1,Ok(Ok(false))=>{},other=>{failed+=1;if errors.len()<16{errors.push(format!("{other:?}"));}}}}},
            result=listener.accept(),if tasks.len()<2048=>{let(socket,_)=result?;accepted+=1;tasks.spawn(flight(socket,Arc::clone(&config),abort.clone()));peak=peak.max(tasks.len());}
        }
    }
    while let Some(result) = tasks.join_next().await {
        joined += 1;
        match result {
            Ok(Ok(true)) => flights += 1,
            Ok(Ok(false)) => {}
            other => {
                failed += 1;
                if errors.len() < 16 {
                    errors.push(format!("{other:?}"));
                }
            }
        }
    }
    let mut result = counters(accepted, joined, flights, failed, peak);
    result["errors"] = json!(errors);
    Ok(result)
}
