// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Distinct answers identify the selected upstream. Count actual connections
//! independently of query count to exercise reuse across selector changes.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::Ordering;
use std::time::Duration;

use weneed_platform_net::test_support::SocketWorker;

#[derive(Clone, Copy)]
pub(super) enum Transport {
    Tcp,
    H2,
}

fn dns_answer(query: &[u8], address: Ipv4Addr) -> Vec<u8> {
    let mut cursor = 12;
    while let Some(&length) = query.get(cursor) {
        if length == 0 {
            break;
        }
        assert!(length <= 63, "invalid DNS label in the loopback query");
        cursor += 1 + usize::from(length);
    }
    let mut response = query
        .get(..cursor + 5)
        .expect("DNS question with type and class")
        .to_vec();
    response[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
    response[6..8].copy_from_slice(&1_u16.to_be_bytes());
    response[8..12].fill(0);
    response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 10, 0, 4]);
    response.extend_from_slice(&address.octets());
    response
}

fn answer(stream: &mut TcpStream, address: Ipv4Addr) -> io::Result<bool> {
    let mut size = [0; 2];
    if stream.read(&mut size[..1])? == 0 {
        return Ok(false);
    }
    stream.read_exact(&mut size[1..])?;
    let mut query = vec![0; usize::from(u16::from_be_bytes(size))];
    stream.read_exact(&mut query)?;
    let response = dns_answer(&query, address);
    stream.write_all(
        &u16::try_from(response.len())
            .expect("DNS frame size")
            .to_be_bytes(),
    )?;
    stream.write_all(&response)?;
    Ok(true)
}

async fn serve_h2(stream: TcpStream, address: Ipv4Addr) -> io::Result<usize> {
    stream.set_nonblocking(true)?;
    let stream = tokio::net::TcpStream::from_std(stream)?;
    let mut server = h2::server::handshake(stream)
        .await
        .map_err(io::Error::other)?;
    let mut tasks = tokio::task::JoinSet::new();
    while let Some(pair) = server.accept().await {
        let (request, mut reply) = pair.map_err(io::Error::other)?;
        tasks.spawn(async move {
            assert_eq!(request.method(), http::Method::POST);
            let mut body = request.into_body();
            let mut query = Vec::new();
            while let Some(data) = body.data().await {
                let data = data?;
                body.flow_control().release_capacity(data.len())?;
                query.extend_from_slice(&data);
            }
            let response = http::Response::builder()
                .status(200)
                .header("content-type", "application/dns-message")
                .body(())
                .expect("response headers");
            reply
                .send_response(response, false)?
                .send_data(dns_answer(&query, address).into(), true)
        });
    }
    let mut count = 0;
    while let Some(result) = tasks.join_next().await {
        result
            .map_err(io::Error::other)?
            .map_err(io::Error::other)?;
        count += 1;
    }
    Ok(count)
}

fn serve(
    mut stream: TcpStream,
    address: Ipv4Addr,
    target: Option<&str>,
    transport: Transport,
) -> io::Result<usize> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
    if let Some(target) = target {
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            assert!(header.len() < 4096, "oversized CONNECT request");
            let mut byte = [0];
            stream.read_exact(&mut byte)?;
            header.push(byte[0]);
        }
        assert!(
            header.starts_with(format!("CONNECT {target} ").as_bytes()),
            "wrong CONNECT target"
        );
        stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
    }
    if matches!(transport, Transport::H2) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        return rt.block_on(async move {
            tokio::time::timeout(Duration::from_secs(45), serve_h2(stream, address))
                .await
                .map_err(io::Error::other)?
        });
    }
    let mut count = 0;
    while answer(&mut stream, address)? {
        count += 1;
    }
    Ok(count)
}

pub(super) type Observations = SocketWorker<io::Result<(usize, usize)>>;

pub(super) fn responder(
    address: Ipv4Addr,
    target: Option<String>,
    transport: Transport,
) -> (SocketAddr, Observations) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("proxy listener");
    let addr = listener.local_addr().expect("proxy address");
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");
    let worker = SocketWorker::spawn("detour-dns-proxy", move |stop| {
        let mut connections = 0;
        let mut count = 0;
        while !stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((stream, _)) => {
                    connections += 1;
                    count += serve(stream, address, target.as_deref(), transport)?;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::park_timeout(Duration::from_millis(5));
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        Ok((connections, count))
    });
    (addr, worker)
}
