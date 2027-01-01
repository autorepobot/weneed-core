// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! An actual loopback HTTP/2 connection, independent of the server codecs.
use super::{Fields, Message, SECRET};
use bytes::Bytes;
use h2::client::{SendRequest, handshake};
use h2::{RecvStream, SendStream};
use http::{HeaderMap, Request, Response};
use tokio::{net::TcpStream, task::JoinHandle};

pub(super) struct Client {
    port: u16,
    sender: SendRequest<Bytes>,
    driver: JoinHandle<Result<(), h2::Error>>,
    pub secret: &'static str,
}

#[derive(Debug)]
pub(super) struct Reply {
    pub code: u16,
    pub id: Option<String>,
    pub fields: Fields,
    pub error_code: Option<String>,
    pub accepted: Option<bool>,
    pub retry_hint: Option<String>,
}

fn field<'a>(headers: &'a HeaderMap, key: &str) -> Option<&'a str> {
    let mut values = headers.get_all(key).iter();
    let first = values.next()?;
    assert!(values.next().is_none(), "duplicate {key}");
    Some(first.to_str().expect("response metadata"))
}

impl Client {
    pub(super) async fn connect(port: u16) -> Self {
        let socket = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
            .await
            .expect("loopback RPC port");
        socket
            .set_nodelay(true)
            .expect("set loopback RPC client nodelay");
        let (sender, connection) = handshake(socket).await.expect("HTTP/2 client handshake");
        Self {
            port,
            sender,
            driver: tokio::spawn(connection),
            secret: SECRET,
        }
    }

    async fn open(
        &mut self,
        method: &str,
        ids: &[&str],
        wait: &[&str],
        message: Message,
    ) -> (Response<RecvStream>, SendStream<Bytes>) {
        let url = format!(
            "http://127.0.0.1:{}/weneed.api.v1.ManagementService/{method}",
            self.port
        );
        let mut request = Request::post(url)
            .header("content-type", "application/grpc+proto")
            .header("te", "trailers")
            .header("authorization", format!("Bearer {}", self.secret));
        for id in ids {
            request = request.header("weneed-operation-id", *id);
        }
        for value in wait {
            request = request.header("weneed-operation-wait", *value);
        }
        let mut active = self.sender.clone().ready().await.expect("HTTP/2 admission");
        let (response, mut request) = active
            .send_request(request.body(()).expect("RPC head"), false)
            .expect("send RPC");
        request
            .send_data(Bytes::from(message.frame()), true)
            .expect("complete message");
        let response = response.await.expect("gRPC response");
        assert_eq!(response.status(), 200);
        (response, request)
    }

    pub(super) async fn call(&mut self, method: &str, ids: &[&str], message: Message) -> Reply {
        self.with_wait(method, ids, &[], message).await
    }

    pub(super) async fn with_wait(
        &mut self,
        method: &str,
        ids: &[&str],
        wait: &[&str],
        message: Message,
    ) -> Reply {
        let (response, upload) = self.open(method, ids, wait, message).await;
        let error_code = field(response.headers(), "weneed-error-code").map(str::to_owned);
        let accepted = field(response.headers(), "weneed-accepted")
            .map(|text| text.parse::<bool>().expect("boolean acceptance metadata"));
        let retry_hint = field(response.headers(), "weneed-retry-hint").map(str::to_owned);
        let id = field(response.headers(), "weneed-operation-id").map(str::to_owned);
        let initial = field(response.headers(), "grpc-status").map(str::to_owned);
        let mut stream = response.into_body();
        let mut wire = Vec::new();
        while let Some(frame) = stream.data().await {
            let frame = frame.expect("gRPC response DATA");
            stream
                .flow_control()
                .release_capacity(frame.len())
                .expect("credit");
            wire.extend_from_slice(&frame);
        }
        let trailers = stream.trailers().await.expect("gRPC trailers");
        let tail = trailers.as_ref().and_then(|t| field(t, "grpc-status"));
        assert_ne!(
            initial.is_some(),
            tail.is_some(),
            "one authoritative RPC status"
        );
        let code = initial
            .as_deref()
            .or(tail)
            .expect("grpc-status")
            .parse()
            .expect("numeric status");
        let fields = if code == 0 {
            assert_eq!(tail, Some("0"));
            assert_eq!(wire.first(), Some(&0));
            let length = u32::from_be_bytes(wire[1..5].try_into().expect("length prefix"));
            assert_eq!(
                wire.len(),
                5 + usize::try_from(length).expect("bounded frame")
            );
            Fields::parse(&wire[5..])
        } else {
            assert_eq!(wire, [] as [u8; 0]);
            Fields::default()
        };
        drop(upload);
        Reply {
            code,
            id,
            fields,
            error_code,
            accepted,
            retry_hint,
        }
    }

    pub(super) async fn lookup(&mut self, id: &str) -> Reply {
        self.call("GetOperation", &[], Message::default().text(1, id))
            .await
    }

    pub(super) async fn events(&mut self, request: Message) -> Events {
        let (response, sender) = self.open("StreamEvents", &[], &[], request).await;
        assert!(field(response.headers(), "grpc-status").is_none());
        Events {
            sender,
            stream: response.into_body(),
            buffer: Vec::new(),
        }
    }

    pub(super) async fn close(self) {
        drop(self.sender);
        self.driver
            .await
            .expect("joined RPC driver")
            .expect("clean RPC connection");
    }
}

pub(super) struct Events {
    sender: SendStream<Bytes>,
    stream: RecvStream,
    buffer: Vec<u8>,
}

impl Events {
    pub(super) async fn next(&mut self) -> serde_json::Value {
        loop {
            if self.buffer.len() >= 5 {
                assert_eq!(self.buffer[0], 0);
                let length =
                    u32::from_be_bytes(self.buffer[1..5].try_into().expect("event header"));
                let end = 5 + usize::try_from(length).expect("event size");
                if end <= self.buffer.len() {
                    let fields = Fields::parse(&self.buffer[5..end]);
                    self.buffer.drain(..end);
                    return serde_json::from_str(fields.text(1).expect("event body"))
                        .expect("event JSON");
                }
            }
            let bytes = self
                .stream
                .data()
                .await
                .expect("event not truncated")
                .expect("event DATA");
            self.stream
                .flow_control()
                .release_capacity(bytes.len())
                .expect("event credit");
            self.buffer.extend_from_slice(&bytes);
            assert!(self.buffer.len() < 4 * 1024 * 1024);
        }
    }

    pub(super) fn close(mut self) {
        self.sender.send_reset(h2::Reason::CANCEL);
    }
}
