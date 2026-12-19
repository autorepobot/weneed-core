// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Application boundary controls with real rustls ciphertext. Authentication
//! is exercised separately by the real Reality/Core integration cases here.
#![allow(clippy::large_futures, reason = "These controls poll the actual production directions with their bounded 16 KiB buffers")]
use std::net::{IpAddr, TcpStream};
use std::io::Write as _;
use std::sync::{Arc, Mutex};

use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::{
    DialError, Dialer, DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver,
};
use weneed_vision_core::{FrameEncoder, VisionCommand};
use weneed_vless_wire::{Address, Command, Destination, HeaderAddons, RequestHeader, encode_request};

use super::*;
use crate::VlessBodyMode;
use crate::plain_vless_tcp::VlessTcpService;
use crate::raw_server_async_establish::read_and_accept;

const USER: [u8; 16] = [0, 17, 34, 51, 68, 85, 102, 119, 136, 153, 170, 187, 204, 221, 238, 255];
const BODY: &[u8] = b"decoded-application-content-once";

struct NeverResolver;
impl Resolver for NeverResolver {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        panic!("header/prefix acceptance must not resolve a target")
    }
}

struct NeverDialer;
impl Dialer for NeverDialer {
    type Connection = TcpStream;
    fn dial(&self, _: &weneed_routing_core::Destination) -> Result<TcpStream, DialError> {
        panic!("header/prefix acceptance must not dial a target")
    }
}

fn capture(client: &mut rustls::ClientConnection, wire: &mut Vec<u8>) {
    while client.wants_write() { assert!(client.write_tls(wire).unwrap() > 0); }
}

fn run_prefix(first_frame_bytes: usize) {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let plan = parse_native_config_json(r#"{
            "general":{"schema":{"major":1,"minor":0}},
            "inbound":[{
                "tag":"vless-vision",
                "protocol":"vless",
                "listen":{"address":"127.0.0.1","port":443},
                "settings":{"users":[{"uuid":"00112233-4455-6677-8899-aabbccddeeff","flow":"vision"}]},
                "transport":{"type":"tcp"},
                "security":{
                    "type":"reality",
                    "settings":{
                        "dest":"127.0.0.1:9",
                        "serverNames":["www.microsoft.com"],
                        "privateKey":"EDJUdpi63P4BI0VniavN7_7cuph2VDIQDx4tPEtaaXg",
                        "shortIds":["1020304050607080"]
                    }
                }
            }],
            "outbound":[{"tag":"direct","protocol":"direct"}],
            "route":{"final":"direct"}
        }"#).unwrap();
        let service = VlessTcpService::from_plans(
            &plan.inbounds()[0], plan.outbounds(), plan.routing(), NeverResolver, NeverDialer, FirstAddress,
        ).unwrap();
        let request = RequestHeader {
            user_id: USER, command: Command::Tcp,
            destination: Some(Destination { port: 443, address: Address::Ipv4(std::net::Ipv4Addr::LOCALHOST) }),
            addons: HeaderAddons { flow: "xtls-rprx-vision".into(), seed: Vec::new() },
        };
        let mut header = Vec::new();
        encode_request(&mut header, &request).unwrap();
        let mut encoder = FrameEncoder::new(USER);
        let frame = encoder.prepare(BODY, 11, VisionCommand::Continue).unwrap();
        let frame = frame.into_bytes();
        let prefix_length = first_frame_bytes.min(frame.len());
        let mut first_plaintext = header;
        first_plaintext.extend_from_slice(&frame[..prefix_length]);
        let (mut client, server) = weneed_stream_transport::reality_async::direct_tests::established_tls_pair();
        let mut ciphertext = Vec::new();
        client.writer().write_all(&first_plaintext).unwrap();
        capture(&mut client, &mut ciphertext);
        if prefix_length < frame.len() {
            client.writer().write_all(&frame[prefix_length..]).unwrap();
            capture(&mut client, &mut ciphertext);
        }
        client.send_close_notify();
        capture(&mut client, &mut ciphertext);
        let (mut ingress, owner) = tokio::io::duplex(4096);
        ingress.write_all(&ciphertext).await.unwrap();
        ingress.shutdown().await.unwrap();
        let owner = RustlsAsyncStream::new(owner, server);
        let cancellation = CancellationToken::new();
        let accepted = read_and_accept(owner, &service, None, &cancellation).await.unwrap();
        assert_eq!(accepted.accepted.body_mode(), VlessBodyMode::Vision { user_id: USER });
        assert_eq!(accepted.uplink_prefix, frame[..prefix_length]);
        let mut response = Vec::new();
        let established = accepted.accepted.send_response_to(&mut response).unwrap();
        assert_eq!(response, [0, 0]);
        let mut owner = established.into_inner().into_inner().ok().unwrap();
        assert!(owner.is_at_tls_record_boundary());
        let (mut output, mut target) = tokio::io::duplex(4096);
        let (mut transform, _) = vision_direction_transforms(USER);
        let control = RealityDirectControl::default();
        let observer = RawServerAsyncObserver::new(1, 1);
        // This generic IO control has the real adapter's record boundary;
        // the shared TCP boundary observer belongs to the Core network cases.
        // Valid close_notify is confirmed, with no UnexpectedEof rewrap here.
        relay_uplink(
            &mut owner,
            &mut output,
            &mut transform,
            Some(&control),
            None,
            accepted.uplink_prefix,
            &observer,
        )
        .await
        .unwrap();
        let mut decoded = Vec::new();
        target.read_to_end(&mut decoded).await.unwrap();
        assert_eq!(decoded, BODY);
        let snapshot = observer.snapshot();
        assert_eq!(snapshot.application_bytes_read, BODY.len() as u64);
        assert_eq!(snapshot.close_notify_received, 1);
        assert!(!control.read_requested());
    });
}

#[test]
fn authenticated_user_header_and_whole_first_frame_share_one_tls_plaintext_batch() {
    run_prefix(usize::MAX);
}

#[test]
fn authenticated_user_header_retains_partial_vision_prefix_for_next_real_tls_record() {
    run_prefix(12);
}

#[derive(Clone, Copy)]
enum Script { Continue, WriteZero, HardError, Hold }

struct ScriptWriter {
    script: Script,
    wire: Vec<u8>,
    pending: bool,
    flush_pending: bool,
    shutdown: bool,
}

impl ScriptWriter {
    fn new(script: Script) -> Self {
        Self { script, wire: Vec::new(), pending: false, flush_pending: false, shutdown: false }
    }
}

impl AsyncWrite for ScriptWriter {
    fn poll_write(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, bytes: &[u8])
        -> std::task::Poll<io::Result<usize>>
    {
        use std::task::Poll;
        let count = if self.wire.is_empty() { 28.min(bytes.len()) } else {
            match self.script {
                Script::WriteZero => return Poll::Ready(Ok(0)),
                Script::HardError => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
                Script::Hold => return Poll::Pending,
                Script::Continue if !self.pending => {
                    self.pending = true;
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                Script::Continue => { self.pending = false; 7.min(bytes.len()) }
            }
        };
        self.wire.extend_from_slice(&bytes[..count]);
        Poll::Ready(Ok(count))
    }
    fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>)
        -> std::task::Poll<io::Result<()>>
    {
        if self.flush_pending { std::task::Poll::Ready(Ok(())) } else {
            self.flush_pending = true;
            cx.waker().wake_by_ref();
            std::task::Poll::Pending
        }
    }
    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>)
        -> std::task::Poll<io::Result<()>>
    {
        self.shutdown = true;
        std::task::Poll::Ready(Ok(()))
    }
}

#[test]
fn actual_server_downlink_partial_pending_and_flush_count_decoded_content_once() {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let mut reader = BODY;
        let mut writer = ScriptWriter::new(Script::Continue);
        let (_, mut transform) = vision_direction_transforms(USER);
        let control = RealityDirectControl::default();
        let observer = RawServerAsyncObserver::new(1, 1);
        relay_downlink(
            &mut reader,
            &mut writer,
            &mut transform,
            Some(&control),
            &observer,
        )
        .await
        .unwrap();
        let mut decoder = weneed_vision_core::VisionFrameDecoder::new(USER);
        assert_eq!(decoder.push(&writer.wire).unwrap().content, BODY);
        assert_eq!(observer.snapshot().application_bytes_accepted, BODY.len() as u64);
        assert!(writer.flush_pending && writer.shutdown);
        assert!(!control.write_requested());
    });
}

#[test]
fn actual_server_downlink_writezero_and_hard_error_keep_partial_content_count() {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        for script in [Script::WriteZero, Script::HardError] {
            let mut reader = BODY;
            let mut writer = ScriptWriter::new(script);
            let (_, mut transform) = vision_direction_transforms(USER);
            let control = RealityDirectControl::default();
            let observer = RawServerAsyncObserver::new(1, 1);
            let error = relay_downlink(
                &mut reader,
                &mut writer,
                &mut transform,
                Some(&control),
                &observer,
            )
            .await
            .unwrap_err();
            assert_eq!(
                error.kind(),
                match script {
                    Script::WriteZero => io::ErrorKind::WriteZero,
                    _ => io::ErrorKind::BrokenPipe,
                }
            );
            assert_eq!(writer.wire.len(), 28);
            assert_eq!(observer.snapshot().application_bytes_accepted, 7);
            assert!(!control.write_requested());
            assert!(!writer.shutdown);
        }
    });
}

#[test]
fn actual_server_cancel_drops_pending_frame_without_losing_partial_content_count() {
    use std::future::Future;
    use std::task::{Context, Poll, Waker};
    let mut reader = BODY;
    let mut writer = ScriptWriter::new(Script::Hold);
    let (_, mut transform) = vision_direction_transforms(USER);
    let control = RealityDirectControl::default();
    let observer = RawServerAsyncObserver::new(1, 1);
    let cancellation = CancellationToken::new();
    let mut context = Context::from_waker(Waker::noop());
    {
        let directions = async {
            relay_downlink(
                &mut reader,
                &mut writer,
                &mut transform,
                Some(&control),
                &observer,
            )
            .await?;
            Ok(AuthenticatedRelayTermination::EndOfStream)
        };
        let mut owner = std::pin::pin!(with_cancellation(directions, &cancellation));
        assert!(owner.as_mut().poll(&mut context).is_pending());
        assert_eq!(observer.snapshot().application_bytes_accepted, 7);
        cancellation.cancel();
        assert!(matches!(owner.as_mut().poll(&mut context), Poll::Ready(Ok(AuthenticatedRelayTermination::Cancelled))));
    }
    assert_eq!(writer.wire.len(), 28);
    assert_eq!(observer.snapshot().application_bytes_accepted, 7);
    assert!(!control.write_requested());
    assert!(!writer.shutdown);
}

#[derive(Clone, Copy)]
enum FairRole { ClientRead, ClientWrite, TargetRead, TargetWrite }

#[derive(Default)]
struct FairState {
    reads_this_poll: usize,
    uplink_ready_reads: usize,
    uplink_read_bytes: usize,
    uplink_accepted_bytes: usize,
    uplink_shutdown: bool,
    reverse_wire: Vec<u8>,
    reverse_flush_pending: usize,
    reverse_flush_completed: usize,
    reverse_fin_pending: usize,
    reverse_fin_completed: usize,
    flush_allowed: bool,
    fin_allowed: bool,
    flush_waker: Option<std::task::Waker>,
    fin_waker: Option<std::task::Waker>,
    gate_wakes: usize,
    owners_dropped: usize,
}

struct FairIo {
    role: FairRole,
    state: Arc<Mutex<FairState>>,
    target_read: bool,
    end_after_fin: bool,
}

impl FairIo {
    fn new(role: FairRole, state: &Arc<Mutex<FairState>>, end_after_fin: bool) -> Self {
        Self { role, state: Arc::clone(state), target_read: false, end_after_fin }
    }
}

impl AsyncRead for FairIo {
    fn poll_read(mut self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>) -> std::task::Poll<io::Result<()>>
    {
        use std::task::Poll;
        match self.role {
            FairRole::ClientRead => {
                let mut state = self.state.lock().unwrap();
                if self.end_after_fin && state.reverse_fin_completed != 0 {
                    return Poll::Ready(Ok(()));
                }
                // Every successful input poll is Ready. A high hard ceiling
                // fails deterministically if a removed quota causes a busy
                // loop; it never supplies an artificial Pending to rescue it.
                state.reads_this_poll += 1;
                if state.reads_this_poll > 128 {
                    return Poll::Ready(Err(io::Error::other("continuous Ready uplink exceeded the owner poll safety ceiling")));
                }
                let count = buffer.remaining().min(RELAY_BYTES);
                buffer.initialize_unfilled_to(count).fill(0x53);
                buffer.advance(count);
                state.uplink_ready_reads += 1;
                state.uplink_read_bytes += count;
                Poll::Ready(Ok(()))
            }
            FairRole::TargetRead => {
                if !self.target_read {
                    buffer.put_slice(BODY);
                    self.target_read = true;
                }
                Poll::Ready(Ok(()))
            }
            _ => panic!("incorrect read owner in fairness control"),
        }
    }
}

impl AsyncWrite for FairIo {
    fn poll_write(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>, bytes: &[u8])
        -> std::task::Poll<io::Result<usize>>
    {
        let mut state = self.state.lock().unwrap();
        match self.role {
            FairRole::TargetWrite => {
                assert!(bytes.iter().all(|byte| *byte == 0x53));
                state.uplink_accepted_bytes += bytes.len();
            }
            FairRole::ClientWrite => state.reverse_wire.extend_from_slice(bytes),
            _ => panic!("incorrect write owner in fairness control"),
        }
        std::task::Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>)
        -> std::task::Poll<io::Result<()>>
    {
        let mut state = self.state.lock().unwrap();
        assert!(matches!(self.role, FairRole::ClientWrite));
        if state.flush_allowed {
            state.reverse_flush_completed += 1;
            std::task::Poll::Ready(Ok(()))
        } else {
            state.reverse_flush_pending += 1;
            state.flush_waker = Some(cx.waker().clone());
            std::task::Poll::Pending
        }
    }

    fn poll_shutdown(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>)
        -> std::task::Poll<io::Result<()>>
    {
        let mut state = self.state.lock().unwrap();
        match self.role {
            FairRole::TargetWrite => {
                state.uplink_shutdown = true;
                std::task::Poll::Ready(Ok(()))
            }
            FairRole::ClientWrite => {
                assert_eq!(state.reverse_flush_completed, 1, "FIN followed the successful flush");
                if state.fin_allowed {
                    state.reverse_fin_completed += 1;
                    std::task::Poll::Ready(Ok(()))
                } else {
                    state.reverse_fin_pending += 1;
                    state.fin_waker = Some(cx.waker().clone());
                    std::task::Poll::Pending
                }
            }
            _ => panic!("incorrect shutdown owner in fairness control"),
        }
    }
}

impl Drop for FairIo {
    fn drop(&mut self) { self.state.lock().unwrap().owners_dropped += 1; }
}

fn run_actual_two_direction_fairness(end_after_fin: bool) {
    use std::future::{Future, poll_fn};
    use std::task::Poll;

    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let state = Arc::new(Mutex::new(FairState::default()));
        let cancellation = CancellationToken::new();
        let observer = RawServerAsyncObserver::new(1, 1);
        let control = RealityDirectControl::default();
        // A valid End frame makes subsequent uplink input transparent. These
        // are scheduler/byte-count controls, with real Direct qualification
        // supplied by the duplex backpressure test and the TLS/Core integration cases.
        let mut encoder = FrameEncoder::new(USER);
        let prefix = encoder.prepare(&[0x53], 0, VisionCommand::End).unwrap().into_bytes();
        {
            let mut client_reader = FairIo::new(FairRole::ClientRead, &state, end_after_fin);
            let mut client_writer = FairIo::new(FairRole::ClientWrite, &state, end_after_fin);
            let mut target_reader = FairIo::new(FairRole::TargetRead, &state, end_after_fin);
            let mut target_writer = FairIo::new(FairRole::TargetWrite, &state, end_after_fin);
            let (mut uplink, mut downlink) = vision_direction_transforms(USER);
            let mut owner = Box::pin(relay_directions(
                &mut client_reader, &mut client_writer, &mut target_reader, &mut target_writer,
                &mut uplink, &mut downlink, Some(&control), None, prefix, &cancellation, &observer,
            ));
            let mut phase = 0;
            let mut previous_uplink = 0;
            let outcome = tokio::time::timeout(std::time::Duration::from_secs(2), poll_fn(|cx| {
                state.lock().unwrap().reads_this_poll = 0;
                if let Poll::Ready(result) = owner.as_mut().poll(cx) { return Poll::Ready(result); }
                let wake = {
                    let mut state = state.lock().unwrap();
                    match phase {
                        0 => {
                            assert!(state.uplink_accepted_bytes > 1);
                            assert!(state.reverse_flush_pending > 0);
                            assert_eq!(state.reverse_flush_completed, 0);
                            previous_uplink = state.uplink_accepted_bytes;
                            phase = 1;
                            None
                        }
                        1 => {
                            assert!(state.uplink_accepted_bytes > previous_uplink,
                                "continuous Ready uplink progressed while reverse flush was Pending");
                            assert!(state.reverse_flush_pending >= 2);
                            state.flush_allowed = true;
                            state.gate_wakes += 1;
                            phase = 2;
                            Some(state.flush_waker.take().expect("actual Pending flush installed a waker"))
                        }
                        2 => {
                            assert_eq!(state.reverse_flush_completed, 1);
                            assert!(state.reverse_fin_pending > 0);
                            previous_uplink = state.uplink_accepted_bytes;
                            phase = 3;
                            None
                        }
                        3 => {
                            assert!(state.uplink_accepted_bytes > previous_uplink,
                                "continuous Ready uplink progressed while reverse FIN was Pending");
                            assert!(state.reverse_fin_pending >= 2);
                            state.fin_allowed = true;
                            state.gate_wakes += 1;
                            phase = 4;
                            Some(state.fin_waker.take().expect("actual Pending FIN installed a waker"))
                        }
                        4 if !end_after_fin => {
                            assert_eq!(state.reverse_fin_completed, 1,
                                "reverse FIN completed while the uplink remained Ready");
                            cancellation.cancel();
                            phase = 5;
                            None
                        }
                        _ => None,
                    }
                };
                if let Some(wake) = wake { wake.wake(); }
                Poll::Pending
            })).await.expect("actual two-direction owner did not reschedule after Pending").unwrap();
            assert_eq!(outcome, if end_after_fin {
                AuthenticatedRelayTermination::EndOfStream
            } else { AuthenticatedRelayTermination::Cancelled });
            assert!(phase >= 4);
        }
        let state = state.lock().unwrap();
        assert!(state.uplink_ready_reads >= 4);
        assert!(state.uplink_accepted_bytes > 1);
        assert_eq!(state.reverse_flush_completed, 1);
        assert_eq!(state.reverse_fin_completed, 1);
        assert_eq!(state.gate_wakes, 2);
        assert_eq!(state.owners_dropped, 4);
        assert_eq!(state.uplink_shutdown, end_after_fin);
        if end_after_fin { assert_eq!(state.uplink_accepted_bytes, 1 + state.uplink_read_bytes); }
        let mut decoder = weneed_vision_core::VisionFrameDecoder::new(USER);
        assert_eq!(decoder.push(&state.reverse_wire).unwrap().content, BODY);
        assert_eq!(observer.snapshot().application_bytes_accepted, BODY.len() as u64);
        assert_eq!(observer.snapshot().application_bytes_read, (1 + state.uplink_read_bytes) as u64);
        assert!(!control.read_requested() && !control.write_requested());
    });
}

#[test]
fn actual_server_two_direction_owner_reverse_flush_and_fin_progress_with_continuously_ready_uplink() {
    run_actual_two_direction_fairness(true);
}

#[test]
fn actual_server_two_direction_owner_cancels_continuously_ready_uplink_after_reverse_fin() {
    run_actual_two_direction_fairness(false);
}
