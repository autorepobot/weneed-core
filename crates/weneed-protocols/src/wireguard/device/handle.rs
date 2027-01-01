// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use super::super::allowed_ips::WgCidr;
use super::super::crypto::{WgSecretKey, fill_random, sample_u64_inclusive};
use super::super::protocol::{AmneziaWireConfig, InMemoryWgEndpointIo, InclusiveRange};
use super::super::stack::{
    WgStackAcceptedReceivers, WgStackConfig, WgVirtualStack, WgVirtualStackHandle,
};
use super::crypto_actor::{WgSocketMeta, run_device_actor, spawn_crypto_worker_pool};
use super::endpoint_failover::canonicalize_socket_addr;
use super::engine::DeviceEngine;

pub(super) const MAX_STAGED_PACKETS_PER_PEER: usize = 64;

/// Single UDP noise packet generator entry for `dial.udpNoise`.
#[derive(Clone, Debug)]
pub struct WgUdpNoisePacket {
    pub static_payload: Option<Box<[u8]>>,
    pub len_range: InclusiveRange,
    pub byte_range: (u8, u8),
    pub delay_ms: InclusiveRange,
    pub apply_to: u8, // 0 = both, 1 = ipv4, 2 = ipv6
}

/// Runtime UDP noise configuration for `dial.udpNoise`.
#[derive(Clone, Debug)]
pub struct WgUdpNoiseConfig {
    pub reset_secs: InclusiveRange,
    pub packets: Box<[WgUdpNoisePacket]>,
}

impl WgUdpNoiseConfig {
    #[must_use]
    pub fn from_dial_plan(
        dial: &weneed_config_adapter::NativeWireguardDialPlan,
    ) -> Option<Self> {
        if !dial.udp_noise_enabled() {
            return None;
        }
        let (rmin, rmax) = dial.udp_noise_reset_secs_range();
        let specs = dial.udp_noise_packet_specs();
        if specs.is_empty() {
            return None;
        }
        let packets = specs
            .into_iter()
            .map(
                |(static_payload, (lmin, lmax), byte_range, (dmin, dmax), apply_to)| {
                    WgUdpNoisePacket {
                        static_payload: static_payload.map(|b| b.to_vec().into_boxed_slice()),
                        len_range: InclusiveRange::range(lmin, lmax),
                        byte_range,
                        delay_ms: InclusiveRange::range(dmin, dmax),
                        apply_to,
                    }
                },
            )
            .collect();
        Some(Self {
            reset_secs: InclusiveRange::range(rmin, rmax),
            packets,
        })
    }

    pub(super) fn sample_burst(&self, is_ipv6: bool) -> Vec<(Vec<u8>, u64)> {
        let mut out = Vec::with_capacity(self.packets.len());
        for spec in &self.packets {
            let matches_family = match spec.apply_to {
                1 => !is_ipv6,
                2 => is_ipv6,
                _ => true,
            };
            if !matches_family {
                continue;
            }
            let payload = if let Some(static_bytes) = &spec.static_payload {
                static_bytes.to_vec()
            } else {
                let len = usize::try_from(spec.len_range.sample().max(1)).unwrap_or(1);
                let mut buf = vec![0u8; len];
                if spec.byte_range == (0, 255) {
                    let _ = fill_random(&mut buf);
                } else {
                    let lo = u64::from(spec.byte_range.0);
                    let hi = u64::from(spec.byte_range.1);
                    for byte in &mut buf {
                        *byte = u8::try_from(sample_u64_inclusive(lo, hi).unwrap_or(lo)).unwrap_or(0);
                    }
                }
                buf
            };
            let delay_ms = spec.delay_ms.sample();
            out.push((payload, delay_ms));
        }
        out
    }
}

/// Outer packet transport attached to a [`WgDevice`].
pub enum WgOuterTransport {
    UdpSockets(Vec<Arc<UdpSocket>>),
    /// Outer UDP sockets with explicit per-socket `dual_stack` capability flags.
    UdpSocketsWithMeta(Vec<(Arc<UdpSocket>, bool)>),
    InMemory(InMemoryWgEndpointIo),
    Channel {
        outbound_tx: mpsc::Sender<(usize, SocketAddr, Vec<u8>)>,
        inbound_rx: mpsc::Receiver<(usize, SocketAddr, Vec<u8>)>,
        socket_local_addrs: Vec<Option<SocketAddr>>,
    },
}

/// Configured WireGuard peer descriptor.
#[derive(Clone)]
pub struct WgPeerSpec {
    pub remote_public: [u8; 32],
    pub preshared_key: [u8; 32],
    pub endpoint: Option<SocketAddr>,
    pub allowed_ips: Vec<WgCidr>,
    pub persistent_keepalive: InclusiveRange,
    pub reserved: [u8; 3],
    pub name: Box<str>,
    pub account_id: Box<str>,
    pub enabled: bool,
    pub not_before_unix_ms: Option<i64>,
    pub expires_at_unix_ms: Option<i64>,
}

/// Callback invoked for pre-handshake source-IP filtering (`listen[].accessControl`).
pub type PreHandshakeIpFilter = Arc<dyn Fn(usize, IpAddr) -> bool + Send + Sync>;

/// Endpoint device configuration.
pub struct WgEndpointDeviceConfig {
    pub tag: Box<str>,
    pub private_key: WgSecretKey,
    pub stack: WgStackConfig,
    pub amnezia: AmneziaWireConfig,
    pub peers: Vec<WgPeerSpec>,
    pub pre_handshake_filter: Option<PreHandshakeIpFilter>,
    pub ntp_clock: Option<Arc<weneed_platform_net::ntp_clock::NtpClock>>,
}

/// Snapshot telemetry for tests and stats surfaces.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WgDeviceCounters {
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub handshakes_completed: u64,
    pub cookie_challenges_sent: u64,
    pub cookie_replies_consumed: u64,
    pub spoof_drops: u64,
    pub access_control_drops: u64,
    pub inactive_peer_drops: u64,
    pub unsolicited_inbound_drops: u64,
}

#[derive(Clone, Debug)]
pub struct WgPeerSnapshot {
    pub peer_id: u32,
    pub account_id: Box<str>,
    pub name: Box<str>,
    pub enabled: bool,
    pub endpoint: Option<SocketAddr>,
    pub endpoint_candidates: Vec<SocketAddr>,
    pub allowed_ips: Vec<WgCidr>,
    pub has_active_session: bool,
}

pub(super) enum DeviceCmd {
    #[cfg(all(feature = "test-support", feature = "experimental-vless-raw-async"))]
    HoldForTest { ready: oneshot::Sender<()>, resume: oneshot::Receiver<()> },
    #[cfg(feature = "experimental-vless-raw-async")]
    ManagePeer(super::command_queue::PeerDelivery),
    InitiateAllHandshakes {
        only_keepalive: bool,
        reply: oneshot::Sender<()>,
    },
    SetForceUnderLoad(bool),
    AddPeer {
        spec: WgPeerSpec,
        reply: oneshot::Sender<Result<u32, String>>,
    },
    UpdatePeerEndpoint {
        public_key: [u8; 32],
        endpoint: SocketAddr,
    },
    UpdatePeerEndpointCandidates {
        public_key: [u8; 32],
        candidates: Vec<SocketAddr>,
        lookup_owner: Option<std::sync::Weak<()>>,
    },
    OuterSendUnreachable {
        endpoint: SocketAddr,
    },
    SetPeerEnabled {
        account_id: Box<str>,
        enabled: bool,
        reply: oneshot::Sender<Result<bool, String>>,
    },
    RemovePeer {
        account_id: Box<str>,
        reply: oneshot::Sender<Result<bool, String>>,
    },
    KickAccount {
        account_id: Box<str>,
        reply: oneshot::Sender<bool>,
    },
    ListPeers {
        reply: oneshot::Sender<Vec<WgPeerSnapshot>>,
    },
    PeerById {
        peer_id: u32,
        reply: oneshot::Sender<Option<WgPeerSnapshot>>,
    },
    UpdatePeerSpec {
        spec: WgPeerSpec,
        revoke: bool,
    },
}

/// Clonable handle to a running [`WgDevice`] + its user-space [`WgVirtualStackHandle`].
#[derive(Clone)]
pub struct WgDeviceHandle {
    pub tag: Box<str>,
    pub stack: WgVirtualStackHandle,
    pub(super) cmd_tx: mpsc::Sender<DeviceCmd>,
    #[cfg(feature = "experimental-vless-raw-async")]
    pub(super) peer_sender: super::command_queue::PeerSender,
    pub(super) shared_counters: Arc<SharedCounters>,
}

#[derive(Default)]
pub(super) struct SharedCounters {
    pub(super) tx_packets: AtomicU64,
    pub(super) rx_packets: AtomicU64,
    pub(super) handshakes_completed: AtomicU64,
    pub(super) cookie_challenges_sent: AtomicU64,
    pub(super) cookie_replies_consumed: AtomicU64,
    pub(super) spoof_drops: AtomicU64,
    pub(super) access_control_drops: AtomicU64,
    pub(super) inactive_peer_drops: AtomicU64,
    pub(super) unsolicited_inbound_drops: AtomicU64,
    pub(super) force_under_load: AtomicBool,
    pub(super) noise_packets_sent: AtomicU64,
    pub(super) crypto_worker_jobs: AtomicU64,
    pub(super) worker_count: AtomicU64,
}

impl SharedCounters {
    pub(super) fn snapshot(&self) -> WgDeviceCounters {
        WgDeviceCounters {
            tx_packets: self.tx_packets.load(Ordering::Relaxed),
            rx_packets: self.rx_packets.load(Ordering::Relaxed),
            handshakes_completed: self.handshakes_completed.load(Ordering::Relaxed),
            cookie_challenges_sent: self.cookie_challenges_sent.load(Ordering::Relaxed),
            cookie_replies_consumed: self.cookie_replies_consumed.load(Ordering::Relaxed),
            spoof_drops: self.spoof_drops.load(Ordering::Relaxed),
            access_control_drops: self.access_control_drops.load(Ordering::Relaxed),
            inactive_peer_drops: self.inactive_peer_drops.load(Ordering::Relaxed),
            unsolicited_inbound_drops: self.unsolicited_inbound_drops.load(Ordering::Relaxed),
        }
    }
}

/// Owned running WireGuard device; calling [`WgDevice::stop`] cleanly shuts down all tasks & sockets.
pub struct WgDevice {
    pub handle: WgDeviceHandle,
    pub(super) stop_tx: watch::Sender<bool>,
    pub(super) task: Option<JoinHandle<()>>,
    pub(super) udp_rx_tasks: Vec<JoinHandle<()>>,
    pub(super) stack: Option<WgVirtualStack>,
}

impl WgDevice {
    /// Starts a WireGuard device and its pure user-space `smoltcp` virtual stack.
    ///
    /// # Errors
    /// Returns an error if the local key is invalid or `allowedIps` collides across peers.
    pub fn spawn(
        config: WgEndpointDeviceConfig,
        outer: WgOuterTransport,
    ) -> Result<(Self, WgStackAcceptedReceivers), String> {
        Self::spawn_with_options(config, outer, 1, None)
    }

    /// Starts a WireGuard device with explicit AEAD crypto `workers` pool and `udpNoise` config.
    ///
    /// # Errors
    /// Returns an error if the local key is invalid or `allowedIps` collides across peers.
    pub fn spawn_with_options(
        config: WgEndpointDeviceConfig,
        outer: WgOuterTransport,
        workers: usize,
        udp_noise: Option<WgUdpNoiseConfig>,
    ) -> Result<(Self, WgStackAcceptedReceivers), String> {
        Self::spawn_with_runtime_options(config, outer, workers, udp_noise, None)
    }

    /// Starts a WireGuard device with runtime `endpoint_refresh_notify` hook for handshake timeouts.
    ///
    /// # Errors
    /// Returns an error if the local key is invalid or `allowedIps` collides across peers.
    pub(crate) fn spawn_with_runtime_options(
        config: WgEndpointDeviceConfig,
        outer: WgOuterTransport,
        workers: usize,
        udp_noise: Option<WgUdpNoiseConfig>,
        endpoint_refresh_notify: Option<Arc<tokio::sync::Notify>>,
    ) -> Result<(Self, WgStackAcceptedReceivers), String> {
        let workers = workers.clamp(1, 64);
        let local_public = config
            .private_key
            .public_key()
            .map_err(|e| format!("invalid WireGuard local key: {e}"))?;

        let (tunnel_egress_tx, tunnel_egress_rx) = mpsc::channel(2048);
        let (stack, accepted) = WgVirtualStack::spawn(config.stack.clone(), tunnel_egress_tx)
            .map_err(|e| format!("WireGuard virtual stack start failed: {e}"))?;
        let stack_handle = stack.handle.clone();

        let (cmd_tx, cmd_rx) = super::command_queue::CommandQueue::channel(256);
        let (stop_tx, stop_rx) = watch::channel(false);
        let shared_counters = Arc::new(SharedCounters::default());
        shared_counters.worker_count.store(workers as u64, Ordering::Relaxed);

        let mut engine = DeviceEngine::new(
            config.private_key,
            local_public,
            config.amnezia,
            config.stack.accept_inbound,
            stack_handle.clone(),
            config.pre_handshake_filter,
            config.ntp_clock,
            Arc::clone(&shared_counters),
            udp_noise,
            endpoint_refresh_notify,
        );
        for peer in config.peers {
            engine.add_peer_inner(peer)?;
        }

        let mut udp_rx_tasks = Vec::new();
        let crypto_pool = (workers > 1).then(|| {
            spawn_crypto_worker_pool(workers, &stop_rx, &mut udp_rx_tasks, &shared_counters)
        });
        let (outer_out, outer_in_rx, socket_meta) = match outer {
            WgOuterTransport::UdpSockets(sockets) => {
                let with_meta: Vec<(Arc<UdpSocket>, bool)> = sockets
                    .into_iter()
                    .map(|sock| {
                        let is_dual = sock.local_addr().is_ok_and(|la| {
                            la.is_ipv6()
                                && la.ip().is_unspecified()
                                && !socket2::SockRef::from(sock.as_ref())
                                    .only_v6()
                                    .unwrap_or(true)
                        });
                        (sock, is_dual)
                    })
                    .collect();
                spawn_udp_socket_io_tasks(with_meta, &stop_rx, &mut udp_rx_tasks, cmd_tx.clone())
            }
            WgOuterTransport::UdpSocketsWithMeta(sockets) => {
                spawn_udp_socket_io_tasks(sockets, &stop_rx, &mut udp_rx_tasks, cmd_tx.clone())
            }
            WgOuterTransport::InMemory(mut io_ch) => {
                let local_addr = io_ch.local_addr;
                let (in_tx, in_rx) = mpsc::channel(2048);
                let (out_tx, mut out_rx) = mpsc::channel::<(usize, SocketAddr, Vec<u8>)>(2048);
                let mut s_stop_out = stop_rx.clone();
                udp_rx_tasks.push(tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            biased;
                            _ = s_stop_out.changed() => {
                                if *s_stop_out.borrow() {
                                    break;
                                }
                            }
                            msg = out_rx.recv() => {
                                let Some((_, _, pkt)) = msg else { break; };
                                if io_ch.send_to(pkt).await.is_err() {
                                    break;
                                }
                            }
                            pkt = io_ch.recv() => {
                                match pkt {
                                    Some(d) => {
                                        if in_tx.send((0, d.from, d.payload)).await.is_err() {
                                            break;
                                        }
                                    }
                                    None => break,
                                }
                            }
                        }
                    }
                }));
                (
                    out_tx,
                    in_rx,
                    vec![WgSocketMeta {
                        local_addr: Some(local_addr),
                        dual_stack: local_addr.is_ipv6() && local_addr.ip().is_unspecified(),
                    }],
                )
            }
            WgOuterTransport::Channel {
                outbound_tx,
                inbound_rx,
                socket_local_addrs,
            } => {
                let meta = socket_local_addrs
                    .into_iter()
                    .map(|local_addr| WgSocketMeta {
                        dual_stack: local_addr
                            .is_some_and(|la| la.is_ipv6() && la.ip().is_unspecified()),
                        local_addr,
                    })
                    .collect();
                (outbound_tx, inbound_rx, meta)
            }
        };

        engine.socket_local_addrs = socket_meta;
        #[cfg(feature = "experimental-vless-raw-async")]
        let peer_sender = cmd_rx.peer_sender();
        let task = tokio::spawn(run_device_actor(
            engine,
            cmd_rx,
            tunnel_egress_rx,
            outer_out,
            outer_in_rx,
            stop_rx,
            crypto_pool,
        ));

        let handle = WgDeviceHandle {
            tag: config.tag,
            stack: stack_handle,
            cmd_tx,
            #[cfg(feature = "experimental-vless-raw-async")]
            peer_sender,
            shared_counters,
        };
        Ok((
            Self {
                handle,
                stop_tx,
                task: Some(task),
                udp_rx_tasks,
                stack: Some(stack),
            },
            accepted,
        ))
    }

    pub async fn stop(mut self) {
        let mut shutdown = super::super::shutdown::Shutdown::new(std::time::Duration::MAX);
        self.drain(&mut shutdown).await;
        if !shutdown.clean() {
            eprintln!("WireGuard device worker failed during stop");
        }
    }

    pub(in crate::wireguard) async fn drain(&mut self, shutdown: &mut super::super::shutdown::Shutdown) {
        self.stop_tx.send_replace(true);
        shutdown.join(&mut self.task).await;
        shutdown.stop_helpers(&mut self.udp_rx_tasks).await;
        if let Some(stack) = &mut self.stack {
            stack.drain(shutdown).await;
        }
    }
}

impl Drop for WgDevice {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
        for t in &self.udp_rx_tasks {
            t.abort();
        }
    }
}

impl WgDeviceHandle {
    #[cfg(all(feature = "test-support", feature = "experimental-vless-raw-async"))]
    pub(in crate::wireguard) async fn hold_for_test(&self) -> Option<oneshot::Sender<()>> {
        let (ready, entered) = oneshot::channel();
        let (release, resume) = oneshot::channel();
        self.cmd_tx.send(DeviceCmd::HoldForTest { ready, resume }).await.ok()?;
        entered.await.ok()?;
        Some(release)
    }

    #[must_use]
    pub fn counters(&self) -> WgDeviceCounters {
        self.shared_counters.snapshot()
    }

    #[must_use]
    pub fn worker_count(&self) -> u64 {
        self.shared_counters.worker_count.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn crypto_worker_jobs(&self) -> u64 {
        self.shared_counters
            .crypto_worker_jobs
            .load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn noise_packets_sent(&self) -> u64 {
        self.shared_counters
            .noise_packets_sent
            .load(Ordering::Relaxed)
    }

    pub async fn initiate_handshakes(&self) {
        let (tx, rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(DeviceCmd::InitiateAllHandshakes {
                only_keepalive: false,
                reply: tx,
            })
            .await
            .is_ok()
        {
            let _ = rx.await;
        }
    }

    /// Initiates handshakes on startup only for enabled peers with non-zero `persistentKeepalive`.
    pub async fn initiate_keepalive_handshakes(&self) {
        let (tx, rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(DeviceCmd::InitiateAllHandshakes {
                only_keepalive: true,
                reply: tx,
            })
            .await
            .is_ok()
        {
            let _ = rx.await;
        }
    }

    pub async fn set_force_under_load(&self, under_load: bool) {
        let _ = self.cmd_tx.send(DeviceCmd::SetForceUnderLoad(under_load)).await;
    }

    pub async fn add_peer(&self, spec: WgPeerSpec) -> Result<u32, String> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(DeviceCmd::AddPeer { spec, reply })
            .await
            .map_err(|_| "WireGuard device stopped".to_owned())?;
        rx.await
            .map_err(|_| "WireGuard device stopped".to_owned())?
    }

    pub async fn update_peer_endpoint(&self, public_key: [u8; 32], endpoint: SocketAddr) {
        if self
            .cmd_tx
            .send(DeviceCmd::UpdatePeerEndpoint {
                public_key,
                endpoint,
            })
            .await
            .is_err()
        {
            // Device actor already stopped.
        }
    }

    pub async fn update_peer_endpoint_candidates(
        &self,
        public_key: [u8; 32],
        candidates: Vec<SocketAddr>,
    ) {
        self.queue_peer_endpoint_candidates(public_key, candidates, None).await;
    }

    pub(in crate::wireguard) async fn queue_peer_endpoint_candidates(
        &self,
        public_key: [u8; 32],
        candidates: Vec<SocketAddr>,
        lookup_owner: Option<std::sync::Weak<()>>,
    ) {
        if self
            .cmd_tx
            .send(DeviceCmd::UpdatePeerEndpointCandidates {
                public_key,
                candidates,
                lookup_owner,
            })
            .await
            .is_err()
        {
            // Device actor already stopped.
        }
    }

    /// Reports a local route or address-family unreachability failure from an outer transport
    /// without blocking the caller.
    pub fn try_report_outer_send_unreachable(&self, endpoint: SocketAddr) {
        if self
            .cmd_tx
            .try_send(DeviceCmd::OuterSendUnreachable { endpoint })
            .is_err()
        {
            // Command channel full or actor stopped; handshake timer handles subsequent retry.
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub async fn report_outer_send_unreachable(&self, endpoint: SocketAddr) {
        if self
            .cmd_tx
            .send(DeviceCmd::OuterSendUnreachable { endpoint })
            .await
            .is_err()
        {
            // Device actor already stopped.
        }
    }

    pub async fn set_peer_enabled(&self, account_id: &str, enabled: bool) -> Result<bool, String> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(DeviceCmd::SetPeerEnabled {
                account_id: account_id.into(),
                enabled,
                reply,
            })
            .await
            .map_err(|_| "WireGuard device stopped".to_owned())?;
        rx.await
            .map_err(|_| "WireGuard device stopped".to_owned())?
    }

    pub async fn remove_peer(&self, account_id: &str) -> Result<bool, String> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(DeviceCmd::RemovePeer {
                account_id: account_id.into(),
                reply,
            })
            .await
            .map_err(|_| "WireGuard device stopped".to_owned())?;
        rx.await
            .map_err(|_| "WireGuard device stopped".to_owned())?
    }

    pub async fn kick_account(&self, account_id: &str) -> bool {
        let (reply, rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(DeviceCmd::KickAccount {
                account_id: account_id.into(),
                reply,
            })
            .await
            .is_err()
        {
            return false;
        }
        rx.await.unwrap_or(false)
    }

    pub async fn list_peers(&self) -> Vec<WgPeerSnapshot> {
        let (reply, rx) = oneshot::channel();
        if self.cmd_tx.send(DeviceCmd::ListPeers { reply }).await.is_err() {
            return Vec::new();
        }
        rx.await.unwrap_or_default()
    }

    pub async fn get_peer_snapshot(&self, peer_id: u32) -> Option<WgPeerSnapshot> {
        let (reply, rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(DeviceCmd::PeerById { peer_id, reply })
            .await
            .is_err()
        {
            return None;
        }
        rx.await.unwrap_or(None)
    }

    pub(super) fn dispatch_cmd(&self, cmd: DeviceCmd) {
        if let Err(mpsc::error::TrySendError::Full(cmd)) = self.cmd_tx.try_send(cmd)
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            let tx = self.cmd_tx.clone();
            handle.spawn(async move {
                let _ = tx.send(cmd).await;
            });
        }
    }

    pub fn try_add_peer(&self, spec: WgPeerSpec) {
        let (reply, _rx) = oneshot::channel();
        self.dispatch_cmd(DeviceCmd::AddPeer { spec, reply });
    }

    pub fn try_update_peer(&self, spec: WgPeerSpec, revoke: bool) {
        self.dispatch_cmd(DeviceCmd::UpdatePeerSpec { spec, revoke });
    }

    pub fn try_remove_peer(&self, account_id: &str) {
        let (reply, _rx) = oneshot::channel();
        self.dispatch_cmd(DeviceCmd::RemovePeer {
            account_id: account_id.into(),
            reply,
        });
    }

    pub fn try_kick_account(&self, account_id: &str) {
        let (reply, _rx) = oneshot::channel();
        self.dispatch_cmd(DeviceCmd::KickAccount {
            account_id: account_id.into(),
            reply,
        });
    }
}

#[allow(
    clippy::type_complexity,
    reason = "internal helper returns outer UDP tx/rx channels alongside per-socket dual-stack metadata"
)]
fn spawn_udp_socket_io_tasks(
    sockets: Vec<(Arc<UdpSocket>, bool)>,
    stop_rx: &watch::Receiver<bool>,
    udp_rx_tasks: &mut Vec<JoinHandle<()>>,
    cmd_tx: mpsc::Sender<DeviceCmd>,
) -> (
    mpsc::Sender<(usize, SocketAddr, Vec<u8>)>,
    mpsc::Receiver<(usize, SocketAddr, Vec<u8>)>,
    Vec<WgSocketMeta>,
) {
    let (in_tx, in_rx) = mpsc::channel::<(usize, SocketAddr, Vec<u8>)>(2048);
    let mut socket_meta = Vec::with_capacity(sockets.len());
    let mut send_sockets = Vec::with_capacity(sockets.len());
    for (sock_idx, (sock, dual_stack)) in sockets.into_iter().enumerate() {
        let local_addr = sock.local_addr().ok();
        let is_v6 = local_addr.is_some_and(|la| la.is_ipv6());
        let is_dual_stack_v6 = is_v6
            && dual_stack
            && local_addr.is_some_and(|la| la.ip().is_unspecified());
        socket_meta.push(WgSocketMeta {
            local_addr,
            dual_stack: is_dual_stack_v6,
        });
        send_sockets.push((Arc::clone(&sock), is_v6, is_dual_stack_v6));
        let tx_clone = in_tx.clone();
        let mut s_stop = stop_rx.clone();
        udp_rx_tasks.push(tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                tokio::select! {
                    biased;
                    _ = s_stop.changed() => {
                        if *s_stop.borrow() {
                            break;
                        }
                    }
                    res = sock.recv_from(&mut buf) => {
                        match res {
                            Ok((n, src)) => {
                                let canon_src = canonicalize_socket_addr(src);
                                if let Some(pkt) = buf.get(..n)
                                    && tx_clone.send((sock_idx, canon_src, pkt.to_vec())).await.is_err()
                                {
                                    break;
                                }
                            }
                            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted | io::ErrorKind::ConnectionReset) => {}
                            Err(_) => break,
                        }
                    }
                }
            }
        }));
    }
    let (out_tx, mut out_rx) = mpsc::channel::<(usize, SocketAddr, Vec<u8>)>(2048);
    let mut s_stop = stop_rx.clone();
    udp_rx_tasks.push(tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = s_stop.changed() => {
                    if *s_stop.borrow() {
                        break;
                    }
                }
                msg = out_rx.recv() => {
                    let Some((sock_idx, dst, data)) = msg else { break; };
                    if let Some((sock, is_v6, is_dual_stack_v6)) =
                        send_sockets.get(sock_idx).or_else(|| send_sockets.first())
                    {
                        let canon_dst = canonicalize_socket_addr(dst);
                        let wire_dst = match (canon_dst, *is_v6, *is_dual_stack_v6) {
                            (SocketAddr::V4(v4), true, true) => Some(SocketAddr::V6(
                                std::net::SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0),
                            )),
                            (SocketAddr::V4(_), true, false) | (SocketAddr::V6(_), false, _) => None,
                            _ => Some(canon_dst),
                        };
                        let Some(wire_dst) = wire_dst else {
                            if cmd_tx
                                .try_send(DeviceCmd::OuterSendUnreachable { endpoint: canon_dst })
                                .is_err()
                            {
                                // Command channel full or actor stopped; timer fallback handles retry.
                            }
                            continue;
                        };
                        if let Err(err) = sock.send_to(&data, wire_dst).await
                            && crate::dial_failover::is_local_unreachable_io_error(&err)
                            && cmd_tx
                                .try_send(DeviceCmd::OuterSendUnreachable { endpoint: canon_dst })
                                .is_err()
                        {
                            // Command channel full or actor stopped; timer fallback handles retry.
                        }
                    }
                }
            }
        }
    }));
    (out_tx, in_rx, socket_meta)
}

