// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One real H2 parent carries an existing healthy encrypted RPC, one
//! deliberately damaged AEAD record, and a new healthy encrypted RPC.
//! The controlled client uses production crypto and gRPC adapters; the
//! configuration-driven server is a formal Core. No crypto hook is added.
use super::*;
use std::io;
use std::pin::Pin;
use std::sync::atomic::AtomicUsize;
use std::task::{Context, Poll};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use weneed_config_adapter::{OutboundProtocolPlan, parse_native_config_json};
use weneed_vless_encryption::{
    AEAD_TAG_LEN, CLIENT_ONE_RTT_SERVER_PREFIX_LEN, ClientHandshakeStart, RECORD_HEADER_LEN,
};

use crate::encryption_server_async_buffer::EncryptionServerBufferState;
use crate::grpc_transport::{GrpcIoError, GrpcStream, StreamLease};
use crate::grpc_wire::{GrpcMode, ResponseCompletion, ResponseError, StatusPolicy};
use crate::vless_encryption_handshake::ClientEncryptionRuntime;
use crate::vless_encryption_server_async::{EncryptedServerHalves, split_encrypted_session};
use crate::vless_raw_body::FacadeQueue;
use crate::vless_raw_codec::PreparedResponse;

fn require(value: bool, message: impl Into<String>) -> io::Result<()> {
    if value {
        Ok(())
    } else {
        Err(io::Error::new(io::ErrorKind::InvalidData, message.into()))
    }
}

#[derive(Default)]
struct OwnedCounters {
    streams: AtomicUsize,
    streams_peak: AtomicUsize,
    buffered: AtomicUsize,
    buffered_peak: AtomicUsize,
}

struct Lease {
    counters: Arc<OwnedCounters>,
    buffered: AtomicUsize,
}

impl Lease {
    fn new(counters: &Arc<OwnedCounters>) -> Self {
        let active = counters.streams.fetch_add(1, Ordering::AcqRel) + 1;
        counters.streams_peak.fetch_max(active, Ordering::AcqRel);
        Self {
            counters: Arc::clone(counters),
            buffered: AtomicUsize::new(0),
        }
    }
}

impl StreamLease for Lease {
    fn observe_buffer(&self, bytes: usize) {
        let old = self.buffered.swap(bytes, Ordering::AcqRel);
        if bytes >= old {
            let live = self
                .counters
                .buffered
                .fetch_add(bytes - old, Ordering::AcqRel)
                + bytes
                - old;
            self.counters
                .buffered_peak
                .fetch_max(live, Ordering::AcqRel);
        } else {
            self.counters
                .buffered
                .fetch_sub(old - bytes, Ordering::AcqRel);
        }
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let old = self.buffered.swap(0, Ordering::AcqRel);
        self.counters.buffered.fetch_sub(old, Ordering::AcqRel);
        self.counters.streams.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Default)]
struct RpcFacts {
    stream_id: u32,
    completion: Mutex<Option<ResponseCompletion>>,
    failure: Mutex<Option<TypedFailure>>,
    request_end: AtomicBool,
}

#[derive(Clone, Copy, Debug)]
struct TypedFailure {
    kind: GrpcFailureKind,
    source_type: &'static str,
    source_depth: usize,
}

fn h2_failure(error: &h2::Error) -> GrpcFailureKind {
    if error.is_reset() {
        GrpcFailureKind::Reset(error.reason().map_or(0, u32::from))
    } else if error.is_go_away() {
        GrpcFailureKind::GoAway(error.reason().map_or(0, u32::from))
    } else {
        GrpcFailureKind::Connection
    }
}

fn typed_failure(error: &io::Error) -> Option<TypedFailure> {
    let mut source: &(dyn std::error::Error + 'static) = error;
    for source_depth in 0..16 {
        let recognized = if let Some(error) = source.downcast_ref::<GrpcIoError>() {
            Some((error.category(), "GrpcIoError"))
        } else if let Some(error) = source.downcast_ref::<Arc<GrpcIoError>>() {
            Some((error.category(), "Arc<GrpcIoError>"))
        } else if let Some(error) = source.downcast_ref::<h2::Error>() {
            Some((h2_failure(error), "h2::Error"))
        } else if let Some(error) = source.downcast_ref::<Arc<h2::Error>>() {
            Some((h2_failure(error), "Arc<h2::Error>"))
        } else if let Some(error) = source.downcast_ref::<ResponseError>() {
            match error {
                ResponseError::GrpcStatus { code, .. } => Some((
                    GrpcFailureKind::GrpcStatus(*code),
                    "ResponseError::GrpcStatus",
                )),
                ResponseError::H2Reset(reason) => {
                    Some((GrpcFailureKind::Reset(*reason), "ResponseError::H2Reset"))
                }
                _ => None,
            }
        } else {
            None
        };
        if let Some((kind, source_type)) = recognized {
            return Some(TypedFailure {
                kind,
                source_type,
                source_depth,
            });
        }
        // The immediate io::Error wrapper retains Arc<GrpcIoError> from
        // GrpcStream::remember; Error::source may delegate through Arc and
        // skip it. Both paths stay typed, bounded and free of string tests.
        source = if let Some(error) = source.downcast_ref::<io::Error>() {
            error
                .get_ref()
                .map(|inner| inner as &(dyn std::error::Error + 'static))
                .or_else(|| source.source())?
        } else {
            source.source()?
        };
    }
    None
}

struct ObservedRpc {
    stream: GrpcStream,
    facts: Arc<RpcFacts>,
}

impl ObservedRpc {
    fn observe<T>(&self, result: &Poll<io::Result<T>>) {
        if let Some(completion) = self.stream.completion() {
            *self.facts.completion.lock().unwrap() = Some(completion);
        }
        if let Poll::Ready(Err(error)) = result
            && let Some(source) = typed_failure(error)
        {
            let mut first = self.facts.failure.lock().unwrap();
            if first.is_none() {
                *first = Some(source);
            }
        }
    }
}

impl AsyncRead for ObservedRpc {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.stream).poll_read(cx, buffer);
        this.observe(&result);
        result
    }
}

impl AsyncWrite for ObservedRpc {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.stream).poll_write(cx, bytes);
        this.observe(&result);
        result
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.stream).poll_flush(cx);
        this.observe(&result);
        result
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.stream).poll_shutdown(cx);
        if matches!(&result, Poll::Ready(Ok(()))) {
            this.facts.request_end.store(true, Ordering::Release);
        }
        this.observe(&result);
        result
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SocketTuple {
    local: SocketAddr,
    peer: SocketAddr,
}

struct Parent {
    sender: Option<h2::client::SendRequest<Bytes>>,
    driver: Option<tokio::task::JoinHandle<Result<(), h2::Error>>>,
    original: Option<TcpStream>,
    tuple: SocketTuple,
}

#[derive(Debug)]
struct DriverReceipt {
    naturally_finished: bool,
    joined: bool,
    outcome: String,
}

impl Parent {
    async fn connect(address: SocketAddr) -> io::Result<Self> {
        let socket = tokio::net::TcpStream::connect(address).await?;
        let tuple = SocketTuple {
            local: socket.local_addr()?,
            peer: socket.peer_addr()?,
        };
        let socket = socket.into_std()?;
        // This original handle only observes the real OS tuple; it never
        // performs reads, writes, shutdown or a second physical connection.
        let original = socket.try_clone()?;
        let socket = tokio::net::TcpStream::from_std(socket)?;
        let (sender, driver) = h2::client::handshake(socket)
            .await
            .map_err(io::Error::other)?;
        Ok(Self {
            sender: Some(sender),
            driver: Some(tokio::spawn(driver)),
            original: Some(original),
            tuple,
        })
    }

    fn tuple(&self) -> io::Result<SocketTuple> {
        let original = self.original.as_ref().ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotConnected, "parent observation owner gone")
        })?;
        let actual = SocketTuple {
            local: original.local_addr()?,
            peer: original.peer_addr()?,
        };
        require(actual == self.tuple, "actual parent TCP tuple changed")?;
        Ok(actual)
    }

    async fn close(mut self) -> DriverReceipt {
        drop(self.sender.take());
        drop(self.original.take());
        let mut driver = self.driver.take().unwrap();
        match tokio::time::timeout(BOUND, &mut driver).await {
            Ok(outcome) => DriverReceipt {
                naturally_finished: matches!(&outcome, Ok(Ok(()))),
                joined: true,
                outcome: format!("{outcome:?}"),
            },
            Err(error) => {
                driver.abort();
                let joined = driver.await;
                DriverReceipt {
                    naturally_finished: false,
                    joined: true,
                    outcome: format!(
                        "observation timeout={error}; explicit cleanup join={joined:?}"
                    ),
                }
            }
        }
    }
}

impl Drop for Parent {
    fn drop(&mut self) {
        if let Some(driver) = self.driver.take() {
            driver.abort();
        }
    }
}

struct EncryptedRpc {
    halves: EncryptedServerHalves<ObservedRpc>,
    header: Vec<u8>,
    response: PreparedResponse,
    facts: Arc<RpcFacts>,
    outbound_prefix_len: usize,
}

impl EncryptedRpc {
    async fn open(
        sender: &h2::client::SendRequest<Bytes>,
        crypto: &ClientEncryptionRuntime,
        account: &VlessOutboundRuntime,
        target: SocketAddr,
        counters: &Arc<OwnedCounters>,
        buffers: &Arc<EncryptionServerBufferState>,
    ) -> io::Result<Self> {
        let mut ready = sender.clone().ready().await.map_err(io::Error::other)?;
        let request = http::Request::builder()
            .method("POST")
            .uri("http://authority.grpc-core.invalid/GrpcCore/Upload")
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(())
            .map_err(io::Error::other)?;
        let (response, send) = ready
            .send_request(request, false)
            .map_err(io::Error::other)?;
        let facts = Arc::new(RpcFacts {
            stream_id: send.stream_id().as_u32(),
            ..RpcFacts::default()
        });
        let stream = GrpcStream::client(
            response,
            send,
            GrpcMode::Tun,
            StatusPolicy::Strict,
            None,
            Box::new(Lease::new(counters)),
        );
        let mut transport = ObservedRpc {
            stream,
            facts: Arc::clone(&facts),
        };
        let ClientHandshakeStart::OneRtt { flight, pending } =
            crypto.start().map_err(io::Error::other)?
        else {
            return Err(io::Error::other(
                "selected native/1rtt policy resumed a ticket",
            ));
        };
        transport.write_all(flight.bytes()).await?;
        transport.flush().await?;
        let mut prefix = [0; CLIENT_ONE_RTT_SERVER_PREFIX_LEN];
        transport.read_exact(&mut prefix).await?;
        let established = crypto
            .finish_one_rtt(pending, &prefix)
            .map_err(io::Error::other)?;
        let outbound_prefix_len = established.outbound_prefix().len();
        let halves =
            split_encrypted_session(transport, established, buffers).map_err(io::Error::other)?;
        let (header, response) = crate::vless_raw_codec::request_prepared(
            account,
            weneed_vless_wire::Destination {
                address: weneed_vless_wire::Address::Domain(TARGET_DOMAIN.into()),
                port: target.port(),
            },
        )
        .map_err(io::Error::other)?;
        Ok(Self {
            halves,
            header,
            response,
            facts,
            outbound_prefix_len,
        })
    }

    async fn validate_response(&mut self) -> io::Result<()> {
        while !self.response.validated() {
            let mut byte = [0];
            self.halves.reader.read_exact(&mut byte).await?;
            self.response.push(byte[0]).map_err(io::Error::other)?;
        }
        Ok(())
    }

    fn successful(&self) -> io::Result<()> {
        require(
            *self.facts.completion.lock().unwrap() == Some(ResponseCompletion::GrpcOk),
            "healthy encrypted RPC lacks actual strict final status zero",
        )?;
        require(
            self.facts.request_end.load(Ordering::Acquire),
            "healthy encrypted RPC did not finish request END_STREAM",
        )?;
        require(
            self.facts.failure.lock().unwrap().is_none(),
            "healthy encrypted RPC observed a typed gRPC error",
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct BusinessReceipt {
    label: &'static str,
    upload_len: usize,
    upload_sha256: String,
    download_len: usize,
    download_sha256: String,
}

fn business(label: &'static str, upload: &[u8], download: &[u8]) -> BusinessReceipt {
    BusinessReceipt {
        label,
        upload_len: upload.len(),
        upload_sha256: sha256(upload),
        download_len: download.len(),
        download_sha256: sha256(download),
    }
}

fn target(
    held: bool,
    accepted: &Arc<AtomicUsize>,
    receipts: &Arc<Mutex<Vec<BusinessReceipt>>>,
) -> Target {
    let accepted = Arc::clone(accepted);
    let receipts = Arc::clone(receipts);
    Target::script(move |mut socket| {
        accepted.fetch_add(1, Ordering::AcqRel);
        let mut received = Vec::new();
        let mut written = Vec::new();
        if held {
            for (length, salt, reply_len) in [(4096, 251, 3072), (8191, 253, 6143)] {
                let mut round = vec![0; length];
                socket.read_exact(&mut round).unwrap();
                assert_eq!(round, payload(length, salt));
                received.extend_from_slice(&round);
                let reply = payload(reply_len, salt + 1);
                socket.write_all(&reply).unwrap();
                written.extend_from_slice(&reply);
            }
        }
        let (length, salt, reply_len) = if held {
            (19_331, 255, 23_347)
        } else {
            (70_003, 257, 79_111)
        };
        let mut last = Vec::new();
        (&mut socket)
            .take(u64::try_from(length + 1).unwrap())
            .read_to_end(&mut last)
            .unwrap();
        assert_eq!(
            last,
            payload(length, salt),
            "target requires upload EOF before final reply"
        );
        received.extend_from_slice(&last);
        let reply = payload(reply_len, salt + 1);
        socket.write_all(&reply).unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
        written.extend_from_slice(&reply);
        let receipt = business(if held { "existing" } else { "new" }, &received, &written);
        eprintln!("GRPC_CIPHER_SCOPE_TARGET {receipt:?} upload_eof_before_final_reply=true");
        receipts.lock().unwrap().push(receipt);
    })
}

#[derive(Debug)]
struct MutationReceipt {
    wire_len: usize,
    outbound_prefix_len: usize,
    plaintext_len: usize,
    changed_bytes: usize,
    changed_offset: usize,
    original_sha256: String,
    mutated_sha256: String,
}

fn damage_one_record(rpc: &mut EncryptedRpc) -> io::Result<MutationReceipt> {
    let mut plaintext = rpc.header.clone();
    plaintext.extend_from_slice(b"corrupt-record-must-not-reach-target");
    io::Write::write_all(rpc.halves.writer.codec_mut(), &plaintext)?;
    let original = rpc.halves.writer.codec_mut().get_ref().front().to_vec();
    require(
        original.len()
            == rpc.outbound_prefix_len + RECORD_HEADER_LEN + plaintext.len() + AEAD_TAG_LEN,
        "injection must contain exactly the original prefix and one complete AEAD record",
    )?;
    let mut damaged = original.clone();
    let changed_offset = damaged
        .len()
        .checked_sub(1)
        .ok_or_else(|| io::Error::other("production ciphertext record is empty"))?;
    damaged[changed_offset] ^= 1;
    let changed_bytes = original
        .iter()
        .zip(&damaged)
        .filter(|(before, after)| before != after)
        .count();
    require(
        changed_bytes == 1,
        "injection changed more than one AEAD tag byte",
    )?;
    let facade = rpc.halves.writer.codec_mut().get_mut();
    require(
        facade.queued_len() == original.len(),
        "unexpected second pending record",
    )?;
    facade.consume(original.len());
    io::Write::write_all(facade, &damaged)?;
    Ok(MutationReceipt {
        wire_len: original.len(),
        outbound_prefix_len: rpc.outbound_prefix_len,
        plaintext_len: plaintext.len(),
        changed_bytes,
        changed_offset,
        original_sha256: sha256(&original),
        mutated_sha256: sha256(&damaged),
    })
}

async fn wait_server_rpc_reclaim(
    control: &CoreControl,
    active: usize,
    completed: usize,
) -> io::Result<RawServerAsyncSnapshot> {
    let until = Instant::now() + BOUND;
    loop {
        let state = control
            .native_vless_server_snapshot()
            .ok_or_else(|| io::Error::other("formal server snapshot unavailable"))?;
        // The final RPC can retire while the H2 driver is processing a
        // frame. Count a parked carrier read only after it is polled again.
        // raw_io measures pending operations, not physical connections.
        let idle_read = state.raw_io == 1
            && state.raw_reads_pending == 1
            && state.raw_writes_pending == 0
            && state.raw_shutdowns_pending == 0;
        if state.handshake_failures == 1
            && state.active == active
            && state.handshakes == 0
            && state.session_tasks == active
            && state.sessions_completed == completed
            && state.reserved_active == 0
            && state.reserved_handshakes == 0
            && (active != 0 || idle_read)
        {
            return Ok(state);
        }
        if Instant::now() >= until {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("RPC owners or idle parent read failed to converge: {state:?}"),
            ));
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

async fn read_exact_business(
    rpc: &mut EncryptedRpc,
    expected: &[u8],
    collected: &mut Vec<u8>,
) -> io::Result<()> {
    let mut actual = vec![0; expected.len()];
    rpc.halves.reader.read_exact(&mut actual).await?;
    require(
        actual == expected,
        "healthy encrypted response bytes changed",
    )?;
    collected.extend_from_slice(&actual);
    Ok(())
}

async fn finish_response(rpc: &mut EncryptedRpc) -> io::Result<()> {
    let mut suffix = [0];
    require(
        rpc.halves.reader.read(&mut suffix).await? == 0,
        "unexpected business suffix after target reply",
    )?;
    rpc.successful()
}

struct Inputs<'a> {
    control: &'a CoreControl,
    account: &'a VlessOutboundRuntime,
    crypto: &'a ClientEncryptionRuntime,
    held_target: SocketAddr,
    new_target: SocketAddr,
    trap: &'a TcpListener,
    counters: &'a Arc<OwnedCounters>,
    buffers: &'a Arc<EncryptionServerBufferState>,
}

#[derive(Debug)]
struct ScopeReceipt {
    tuple_before: SocketTuple,
    tuple_after_bad: SocketTuple,
    tuple_after_new: SocketTuple,
    stream_ids: [u32; 3],
    rejection: GrpcFailureKind,
    bad_io_kind: io::ErrorKind,
    mutation: MutationReceipt,
    business: [BusinessReceipt; 2],
    bad_reclaimed_while_old_active: RawServerAsyncSnapshot,
    idle_parent: RawServerAsyncSnapshot,
}

#[allow(
    clippy::too_many_lines,
    clippy::large_futures,
    reason = "Keep the real old RPC, one-record injection, typed refusal, new RPC and causal resource observations in order"
)]
async fn scenario(parent: &Parent, input: Inputs<'_>) -> io::Result<ScopeReceipt> {
    let sender = parent
        .sender
        .as_ref()
        .ok_or_else(|| io::Error::other("sender owner missing"))?;
    let tuple_before = parent.tuple()?;
    let mut existing = EncryptedRpc::open(
        sender,
        input.crypto,
        input.account,
        input.held_target,
        input.counters,
        input.buffers,
    )
    .await?;
    let first = payload(4096, 251);
    existing.halves.writer.write_all(&existing.header).await?;
    existing.halves.writer.write_all(&first).await?;
    existing.halves.writer.flush().await?;
    existing.validate_response().await?;
    let mut received = Vec::new();
    read_exact_business(&mut existing, &payload(3072, 252), &mut received).await?;
    eprintln!(
        "GRPC_CIPHER_SCOPE_PHASE phase=existing_round_before_bad tuple={tuple_before:?} stream_id={}",
        existing.facts.stream_id
    );

    let mut rejected = EncryptedRpc::open(
        sender,
        input.crypto,
        input.account,
        input.trap.local_addr()?,
        input.counters,
        input.buffers,
    )
    .await?;
    let mutation = damage_one_record(&mut rejected)?;
    let failed = async {
        rejected.halves.writer.flush().await?;
        let mut byte = [0];
        rejected.halves.reader.read(&mut byte).await
    }
    .await;
    let bad_io_kind = match failed {
        Err(error) => error.kind(),
        Ok(count) => {
            return Err(io::Error::other(format!(
                "bad record produced ordinary EOF/plaintext instead of typed refusal: {count}"
            )));
        }
    };
    let failure = rejected
        .facts
        .failure
        .lock()
        .unwrap()
        .ok_or_else(|| io::Error::other("bad record lost its actual typed gRPC refusal"))?;
    let rejection = failure.kind;
    require(
        matches!(rejection, GrpcFailureKind::Reset(_))
            || matches!(rejection, GrpcFailureKind::GrpcStatus(code) if code != 0),
        format!("bad record must be scoped typed Reset/nonzero status, actual={rejection:?}"),
    )?;
    require(
        rejected.facts.completion.lock().unwrap().is_none() && !rejected.response.validated(),
        "bad record was accepted as a successful/legacy RPC or VLESS response",
    )?;
    let rejected_id = rejected.facts.stream_id;
    drop(rejected);
    require(
        matches!(input.trap.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock),
        "bad authenticated ciphertext reached a real business target",
    )?;
    let bad_reclaimed_while_old_active = wait_server_rpc_reclaim(input.control, 1, 0).await?;
    require(
        input.counters.streams.load(Ordering::Acquire) == 1,
        "bad RPC retained a local stream owner",
    )?;
    let tuple_after_bad = parent.tuple()?;
    eprintln!(
        "GRPC_CIPHER_SCOPE_PHASE phase=bad_rejected tuple={tuple_after_bad:?} stream_id={rejected_id} typed={rejection:?} source_type={} source_depth={} io_kind={bad_io_kind:?} mutation={mutation:?} server={bad_reclaimed_while_old_active:?}",
        failure.source_type, failure.source_depth,
    );

    let later = payload(8191, 253);
    existing.halves.writer.write_all(&later).await?;
    existing.halves.writer.flush().await?;
    read_exact_business(&mut existing, &payload(6143, 254), &mut received).await?;
    let mut fresh = EncryptedRpc::open(
        sender,
        input.crypto,
        input.account,
        input.new_target,
        input.counters,
        input.buffers,
    )
    .await?;
    let upload = payload(70_003, 257);
    fresh.halves.writer.write_all(&fresh.header).await?;
    fresh.halves.writer.write_all(&upload).await?;
    fresh.halves.writer.shutdown().await?;
    fresh.validate_response().await?;
    let mut downloaded = Vec::new();
    read_exact_business(&mut fresh, &payload(79_111, 258), &mut downloaded).await?;
    finish_response(&mut fresh).await?;
    let new_business = business("new", &upload, &downloaded);
    let fresh_id = fresh.facts.stream_id;
    drop(fresh);
    let tuple_after_new = parent.tuple()?;
    eprintln!(
        "GRPC_CIPHER_SCOPE_PHASE phase=new_rpc_completed_while_existing_open tuple={tuple_after_new:?} stream_id={fresh_id} status=GrpcOk request_end=true"
    );

    let last = payload(19_331, 255);
    existing.halves.writer.write_all(&last).await?;
    existing.halves.writer.shutdown().await?;
    read_exact_business(&mut existing, &payload(23_347, 256), &mut received).await?;
    finish_response(&mut existing).await?;
    let stream_ids = [existing.facts.stream_id, rejected_id, fresh_id];
    let mut uploaded = first;
    uploaded.extend_from_slice(&later);
    uploaded.extend_from_slice(&last);
    let old_business = business("existing", &uploaded, &received);
    drop(existing);
    let idle_parent = wait_server_rpc_reclaim(input.control, 0, 2).await?;
    require(
        idle_parent.raw_io == 1 && idle_parent.raw_reads_pending == 1,
        "expected a pending read on the retained idle H2 carrier",
    )?;
    require(
        stream_ids[0] != stream_ids[1]
            && stream_ids[0] != stream_ids[2]
            && stream_ids[1] != stream_ids[2],
        "H2 did not allocate three distinct actual stream IDs",
    )?;
    Ok(ScopeReceipt {
        tuple_before,
        tuple_after_bad,
        tuple_after_new,
        stream_ids,
        rejection,
        bad_io_kind,
        mutation,
        business: [old_business, new_business],
        bad_reclaimed_while_old_active,
        idle_parent,
    })
}

fn assert_buffers_zero(state: &EncryptionServerBufferSnapshot) {
    assert_eq!(
        [
            state.handshake_capacity,
            state.header_capacity,
            state.fill_capacity,
            state.facade_bytes,
            state.facade_capacity,
            state.codec_capacity
        ],
        [0; 6],
        "{state:?}",
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    clippy::large_futures,
    reason = "Keep independent target receipts and cleanup before propagating the single real same-parent cipher-fault observation"
)]
fn grpc_core_bad_encrypted_record_is_scoped_to_one_rpc_on_shared_parent() {
    let cell = Cell {
        outer: Outer::None,
        appearance: Some("native"),
        rtt: "1rtt",
        key: Key::X25519,
        vision: false,
    };
    let listener = reservation();
    let address = listener.local_addr().unwrap();
    let mut value = server_value(address);
    value["inbound"][0]["settings"]["decryption"] = cell.encryption(true).unwrap();
    let server = start_server(&value, listener);
    let control = server.control();
    let config = parse_native_config_json(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "local",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 1},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "client",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": address.port()},
                "settings": {"uuid": UUID, "encryption": cell.encryption(false).unwrap()},
                "transport": {"type": "tcp"}
            }],
            "route": {"final": "client"}
        })
        .to_string(),
    )
    .unwrap();
    let OutboundProtocolPlan::Vless(plan) = config.outbounds()[0].protocol() else {
        panic!("expected VLESS outbound");
    };
    let account = VlessOutboundRuntime::from_plan(plan).unwrap();
    let crypto = ClientEncryptionRuntime::from_plan(plan.user().encryption())
        .unwrap()
        .unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let target_receipts = Arc::new(Mutex::new(Vec::new()));
    let held = target(true, &accepted, &target_receipts);
    let fresh = target(false, &accepted, &target_receipts);
    let trap = reservation();
    trap.set_nonblocking(true).unwrap();
    let counters = Arc::new(OwnedCounters::default());
    let buffers = EncryptionServerBufferState::new();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let observed = runtime.block_on(async {
        let parent = Parent::connect(address).await?;
        let result = tokio::time::timeout(
            BOUND,
            scenario(
                &parent,
                Inputs {
                    control: &control,
                    account: &account,
                    crypto: &crypto,
                    held_target: held.address,
                    new_target: fresh.address,
                    trap: &trap,
                    counters: &counters,
                    buffers: &buffers,
                },
            ),
        )
        .await
        .map_err(|error| {
            let state = control.native_vless_server_snapshot();
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("shared H2 scenario timed out: {error}, server={state:?}"),
            )
        })
        .and_then(std::convert::identity);
        let driver = parent.close().await;
        Ok::<_, io::Error>((result, driver))
    });
    // All physical/test/Core owners are cleaned up before any business or
    // fault assertion is propagated to the harness.
    let report = server.shutdown().unwrap();
    let success = matches!(&observed, Ok((Ok(_), _)));
    if success {
        held.join();
        fresh.join();
    } else {
        drop(held);
        drop(fresh);
    }
    let snapshot = control.native_vless_server_snapshot().unwrap();
    eprintln!(
        "GRPC_CIPHER_SCOPE_TERMINAL observed={observed:?} server={:?} snapshot={snapshot:?} client_crypto={:?} local_stream_owners={} local_buffered={} local_buffered_peak={}",
        report.native_vless_server(),
        buffers.snapshot(),
        counters.streams.load(Ordering::Acquire),
        counters.buffered.load(Ordering::Acquire),
        counters.buffered_peak.load(Ordering::Acquire)
    );
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    assert!(!report.shutdown_bound_exceeded(), "{report:?}");
    assert_eq!(
        [
            snapshot.active,
            snapshot.handshakes,
            snapshot.reserved_active,
            snapshot.reserved_handshakes,
            snapshot.session_tasks,
            snapshot.raw_io,
            snapshot.raw_reads_pending,
            snapshot.raw_writes_pending,
            snapshot.raw_shutdowns_pending,
            snapshot.target_reads_pending,
            snapshot.target_writes_pending,
            snapshot.worker_threads,
            snapshot.bridge_queued,
            snapshot.bridge_inflight,
            snapshot.bridge_active,
            snapshot.bridge_worker_alive,
            snapshot.task_panics,
            snapshot.tasks_aborted
        ],
        [0; 18],
        "{snapshot:?}"
    );
    assert!(!snapshot.listener_alive && !snapshot.owner_alive && !snapshot.runtime_alive);
    assert_eq!(snapshot.tasks_started, snapshot.tasks_joined);
    assert_eq!(snapshot.tasks_finished, snapshot.tasks_joined);
    assert_buffers_zero(&snapshot.encryption_buffers);
    assert_buffers_zero(&buffers.snapshot());
    assert_eq!(counters.streams.load(Ordering::Acquire), 0);
    assert_eq!(counters.buffered.load(Ordering::Acquire), 0);
    assert!(TcpListener::bind(address).is_ok(), "Core listener retained");
    let (scope, driver) = observed.expect("real parent setup failed");
    assert!(driver.joined && driver.naturally_finished, "{driver:?}");
    assert!(!driver.outcome.is_empty(), "{driver:?}");
    let scope = scope.expect("one record fault must remain inside its RPC");
    assert_eq!(scope.tuple_before, scope.tuple_after_bad);
    assert_eq!(scope.tuple_before, scope.tuple_after_new);
    assert_eq!(scope.bad_reclaimed_while_old_active.active, 1);
    assert_eq!(scope.idle_parent.active, 0);
    assert_eq!(
        accepted.load(Ordering::Acquire),
        2,
        "only the two real healthy targets may connect"
    );
    assert!(matches!(trap.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock));
    let trap_address = trap.local_addr().unwrap();
    drop(trap);
    assert!(TcpListener::bind(trap_address).is_ok());
    assert!(counters.streams_peak.load(Ordering::Acquire) >= 2);
    assert!(buffers.snapshot().fill_capacity_peak > 0);
    assert_eq!(scope.mutation.changed_bytes, 1);
    assert_eq!(scope.mutation.changed_offset + 1, scope.mutation.wire_len);
    assert_eq!(
        scope.mutation.wire_len,
        scope.mutation.outbound_prefix_len
            + RECORD_HEADER_LEN
            + scope.mutation.plaintext_len
            + AEAD_TAG_LEN
    );
    assert_ne!(
        scope.mutation.original_sha256,
        scope.mutation.mutated_sha256
    );
    assert!(matches!(
        scope.bad_io_kind,
        io::ErrorKind::ConnectionReset | io::ErrorKind::InvalidData | io::ErrorKind::BrokenPipe
    ));
    let Some(VlessServerCoreReport::Grpc(grpc)) = report.native_vless_server() else {
        panic!("actual gRPC report absent");
    };
    assert_eq!(
        (
            grpc.parents_accepted,
            grpc.parents_active,
            grpc.parent_handshakes_active,
            grpc.requests_received,
            grpc.queued_rpcs,
            grpc.parent_task_panics
        ),
        (1, 0, 0, 3, 0, 0)
    );
    assert_eq!(grpc.parent_tasks_started, grpc.parent_tasks_finished);
    assert_eq!(grpc.parent_tasks_started, grpc.parent_tasks_joined);
    assert_eq!(grpc.request_end_streams_received, 2);
    let nonzero_status = matches!(scope.rejection, GrpcFailureKind::GrpcStatus(code) if code != 0);
    assert_eq!(
        grpc.response_trailers_queued,
        2 + usize::from(nonzero_status)
    );
    assert_eq!(grpc.first_rpc_identities.len(), 3);
    let generation = grpc.first_rpc_identities[0].0;
    let expected = scope.stream_ids.map(|stream| (generation, stream));
    assert_eq!(grpc.first_rpc_identities.as_ref(), expected.as_slice());
    assert_eq!(
        (
            snapshot.encryption_one_rtt_handshakes,
            snapshot.encryption_zero_rtt_handshakes,
            snapshot.handshake_failures,
            snapshot.sessions_started,
            snapshot.sessions_completed
        ),
        (3, 0, 1, 2, 2)
    );
    let receipts = target_receipts.lock().unwrap();
    assert_eq!(receipts.len(), 2);
    for client in &scope.business {
        let target = receipts
            .iter()
            .find(|target| target.label == client.label)
            .unwrap();
        assert_eq!(
            client, target,
            "independent business length/SHA256 receipts differ"
        );
    }
    eprintln!(
        "GRPC_CIPHER_SCOPE_OK tuple={:?} parent_generation={generation} stream_ids={:?} actual_typed_refusal={:?} target_connections=2 trap_connections=0 healthy_actual_status_zero=2 healthy_request_end=2 no_parent_reconnect=true client={:?} target={receipts:?}",
        scope.tuple_before, scope.stream_ids, scope.rejection, scope.business
    );
}
