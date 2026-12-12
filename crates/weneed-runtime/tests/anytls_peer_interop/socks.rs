// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use crate::util::{err, socket_timeouts};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::thread;
use std::time::Duration;

#[derive(Clone, Copy)]
pub(crate) enum SocksTarget<'a> {
    Address(SocketAddr),
    Domain(&'a str, u16),
}

pub(crate) fn exchange(
    socks_address: SocketAddr,
    target: SocksTarget<'_>,
    payload_length: usize,
    seed: u64,
    timeout: Duration,
) -> Result<(), String> {
    let payload = deterministic_payload(payload_length, seed);
    let mut socket = connect(socks_address, target, timeout)?;
    let mut writer = socket.try_clone().map_err(err)?;
    socket_timeouts(&writer, timeout)?;
    let writer_payload = payload.clone();
    let write_thread = thread::Builder::new()
        .name("anytls-socks-writer".to_owned())
        .spawn(move || writer.write_all(&writer_payload).map_err(err))
        .map_err(err)?;

    let mut received = vec![0_u8; payload.len()];
    let read_result = socket.read_exact(&mut received).map_err(err);
    let write_result = write_thread
        .join()
        .map_err(|_| "SOCKS payload writer panicked".to_owned())?;
    write_result?;
    read_result?;
    if received != payload {
        let mismatch = received
            .iter()
            .zip(&payload)
            .position(|(actual, expected)| actual != expected)
            .unwrap_or(0);
        return Err(format!(
            "echo payload mismatch at byte {mismatch}: expected {}, received {}",
            payload[mismatch], received[mismatch]
        ));
    }
    // AnyTLS FIN closes the whole logical stream rather than providing a TCP
    // half-close. Drop the SOCKS connection after the exact echo instead of
    // requiring a post-FIN response or a trailing EOF.
    Ok(())
}

pub(crate) fn connect(
    socks_address: SocketAddr,
    target: SocksTarget<'_>,
    timeout: Duration,
) -> Result<TcpStream, String> {
    let mut socket = TcpStream::connect_timeout(&socks_address, timeout).map_err(err)?;
    socket_timeouts(&socket, timeout)?;
    socket.write_all(&[5, 1, 0]).map_err(err)?;
    let mut method = [0_u8; 2];
    socket.read_exact(&mut method).map_err(err)?;
    if method != [5, 0] {
        return Err(format!("SOCKS NoAuth negotiation failed: {method:?}"));
    }

    let mut request = vec![5, 1, 0];
    match target {
        SocksTarget::Address(address) => {
            encode_address(&mut request, address.ip());
            request.extend_from_slice(&address.port().to_be_bytes());
        }
        SocksTarget::Domain(domain, port) => {
            let length = u8::try_from(domain.len())
                .map_err(|_| "SOCKS target domain exceeds 255 bytes".to_owned())?;
            if domain.is_empty() || !domain.is_ascii() {
                return Err("SOCKS target domain must be non-empty ASCII".to_owned());
            }
            request.extend_from_slice(&[3, length]);
            request.extend_from_slice(domain.as_bytes());
            request.extend_from_slice(&port.to_be_bytes());
        }
    }
    socket.write_all(&request).map_err(err)?;

    let mut head = [0_u8; 4];
    socket.read_exact(&mut head).map_err(err)?;
    if head[0] != 5 {
        return Err(format!("invalid SOCKS reply version: {head:?}"));
    }
    let bound = read_bound_address(&mut socket, head[3])?;
    let mut port = [0_u8; 2];
    socket.read_exact(&mut port).map_err(err)?;
    if head[1] != 0 {
        return Err(format!(
            "SOCKS CONNECT failed with reply {} bound {bound}:{}",
            head[1],
            u16::from_be_bytes(port)
        ));
    }
    if head[2] != 0 {
        return Err(format!("invalid SOCKS reserved byte: {head:?}"));
    }
    Ok(socket)
}

fn encode_address(request: &mut Vec<u8>, address: IpAddr) {
    match address {
        IpAddr::V4(address) => {
            request.push(1);
            request.extend_from_slice(&address.octets());
        }
        IpAddr::V6(address) => {
            request.push(4);
            request.extend_from_slice(&address.octets());
        }
    }
}

fn read_bound_address(socket: &mut TcpStream, address_type: u8) -> Result<String, String> {
    match address_type {
        1 => {
            let mut address = [0_u8; 4];
            socket.read_exact(&mut address).map_err(err)?;
            Ok(std::net::Ipv4Addr::from(address).to_string())
        }
        3 => {
            let mut length = [0_u8; 1];
            socket.read_exact(&mut length).map_err(err)?;
            let mut domain = vec![0_u8; usize::from(length[0])];
            socket.read_exact(&mut domain).map_err(err)?;
            Ok(String::from_utf8_lossy(&domain).into_owned())
        }
        4 => {
            let mut address = [0_u8; 16];
            socket.read_exact(&mut address).map_err(err)?;
            Ok(std::net::Ipv6Addr::from(address).to_string())
        }
        other => Err(format!("unknown SOCKS BOUND ATYP {other}")),
    }
}

fn deterministic_payload(length: usize, seed: u64) -> Vec<u8> {
    (0..length)
        .map(|index| {
            let index = index as u64;
            (index
                .wrapping_mul(31)
                .wrapping_add(index / 251)
                .wrapping_add(seed)
                & 0xff) as u8
        })
        .collect()
}
