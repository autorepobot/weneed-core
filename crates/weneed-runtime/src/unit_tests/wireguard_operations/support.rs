// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Synthetic fixture shared by native HTTP and management RPC tests.
use super::super::{CoreInstance, key_pair, start_core, wireguard_account_id};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use std::time::Duration;

pub(super) const SECRET: &str = "operation-contract-local-only";
pub(super) const BOUND: Duration = Duration::from_secs(45);
pub(super) const TAG: &str = "peer-contract";

pub(super) struct Service {
    pub core: CoreInstance,
    pub port: u16,
    pub path: String,
}

impl Service {
    pub(super) fn start() -> Self {
        Self::with_limits(&json!({}))
    }

    pub(super) fn with_limits(limits: &Value) -> Self {
        let (local, _, _) = key_pair(62);
        let (_, remote, key) = key_pair(82);
        let account = wireguard_account_id(&key);
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("reserve API endpoint");
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("reserve device endpoint");
        let configured = json!({
            "general": {
                "schema": {"major":1,"minor":0},
                "limits": limits,
                "api": {
                    "enabled":true, "secret":SECRET, "protocols":["weneedHttp","grpc"],
                    "listen":{"address":"127.0.0.1","port":tcp.local_addr().expect("API port").port()}
                }
            },
            "outbound":[{"tag":"direct","protocol":"direct"}],
            "endpoints":[{"tag":TAG,"type":"wireguard","settings":{
                "privateKey":local,"address":["10.89.0.1/24"],"acceptInbound":true,
                "listen":{"address":"127.0.0.1","port":udp.local_addr().expect("device port").port()},
                "peers":[{"publicKey":remote,"name":"original","allowedIps":["10.89.0.2/32"]}]
            }}],
            "route":{"final":"direct"}
        });
        drop((tcp, udp));
        let core = start_core(&configured.to_string());
        let port = core.api_listener_addrs()[0].port();
        Self {
            core,
            port,
            path: format!("/api/v1/endpoints/{TAG}/peers/{account}"),
        }
    }

    pub(super) fn version(&self) -> u64 {
        self.core
            .control()
            .api_bridge()
            .expect("management")
            .config_gen()
    }

    pub(super) fn close(self) {
        assert!(self.core.shutdown().expect("joined runtime").is_clean());
    }

    pub(super) fn patch(&self, id: &str, body: &str) -> Reply {
        let headers = format!("Weneed-Operation-Id: {id}\r\n");
        request(self.port, "PATCH", &self.path, &headers, body)
    }

    pub(super) fn get(&self) -> Reply {
        request(self.port, "GET", &self.path, "", "")
    }
}

#[derive(Debug)]
pub(super) struct Reply {
    pub status: u16,
    pub headers: String,
    pub body: String,
}

impl Reply {
    pub(super) fn header(&self, name: &str) -> Option<&str> {
        let mut found = self.headers.lines().filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name).then_some(value.trim())
        });
        let value = found.next();
        assert!(found.next().is_none(), "duplicate response header {name}");
        value
    }

    pub(super) fn id(&self) -> Option<&str> {
        self.header("Weneed-Operation-Id")
    }

    pub(super) fn json(&self) -> Value {
        serde_json::from_str(&self.body).expect("management response")
    }
}

pub(super) fn request(port: u16, method: &str, path: &str, headers: &str, body: &str) -> Reply {
    with_secret(port, SECRET, method, path, headers, body)
}

pub(super) fn with_secret(
    port: u16,
    secret: &str,
    method: &str,
    path: &str,
    headers: &str,
    body: &str,
) -> Reply {
    let mut conn = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect management");
    conn.set_read_timeout(Some(BOUND)).expect("response bound");
    conn.set_write_timeout(Some(BOUND)).expect("request bound");
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {secret}\r\n\
         Connection: close\r\nX-Weneed-Api: 1\r\n{headers}Content-Type: application/json\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    conn.write_all(request.as_bytes())
        .expect("send complete request");
    let mut response = String::new();
    conn.read_to_string(&mut response)
        .expect("read complete response");
    let (head, payload) = response.split_once("\r\n\r\n").expect("HTTP response");
    let status = head
        .split_whitespace()
        .nth(1)
        .expect("HTTP status")
        .parse()
        .expect("status code");
    Reply {
        status,
        headers: head.to_owned(),
        body: payload.to_owned(),
    }
}
