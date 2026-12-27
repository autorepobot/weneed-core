// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::super::empty_flow_vision_xudp_tests::mux_context;
use super::super::*;
use crate::connection_budget::{CoreResourceBudgets, StreamBudget};
use crate::vless_reverse::{MUX_OPT_ERROR, MuxAddr};
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;
use weneed_protocols::native_socks_transport::NativeFuture;
use weneed_protocols::udp_hooks::{
    BoundServerDirectUdpSocket, ServerDirectUdpBindRequest, ServerUdpOutboundKind,
    ServerUdpRoutePlan, ServerUdpRouteRequest, UdpDestinationOpenRequest, UdpDispatchError,
    UdpOpen, UdpRouteBucket,
};

pub(super) const LIMIT: Duration = Duration::from_secs(30);
pub(super) const GLOBAL: [u8; 8] = [0x83; 8];

#[derive(Clone)]
struct Direct {
    peer: SocketAddr,
    entered: CancellationToken,
    release: CancellationToken,
}

impl UdpDispatcher for Direct {
    fn plan_server_udp_route<'a>(
        &'a self,
        request: ServerUdpRouteRequest,
        _: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<Option<ServerUdpRoutePlan>, UdpDispatchError>> {
        Box::pin(async move {
            self.entered.cancel();
            self.release.cancelled().await;
            Ok(Some(ServerUdpRoutePlan {
                bucket: UdpRouteBucket {
                    outbound_index: 0,
                    mapping: request.base_mapping,
                    filtering: request.base_filtering,
                },
                effective_target: request.logical,
                outbound_kind: ServerUdpOutboundKind::Direct {
                    real_remote: self.peer,
                    resolved_bind_opt: None,
                    route_network_selection: None,
                    route_udp_noise: None,
                    udp_connect: false,
                },
                resolver_scope: request.scope,
                udp_timeout_secs_override: None,
                udp_disable_domain_unmapping: false,
            }))
        })
    }

    fn bind_server_direct_udp_socket<'a>(
        &'a self,
        _: ServerDirectUdpBindRequest,
        _: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<BoundServerDirectUdpSocket, UdpDispatchError>> {
        Box::pin(async {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            Ok(BoundServerDirectUdpSocket {
                socket: Arc::new(socket),
                lease: None,
                permit: None,
                authority: None,
                egress_filter: None,
                udp_noise: None,
            })
        })
    }

    fn open_destination<'a>(
        &'a self,
        _: UdpDestinationOpenRequest<'a>,
        _: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<UdpOpen, UdpDispatchError>> {
        Box::pin(async { Err(UdpDispatchError::Unsupported) })
    }
}

pub(super) struct Fixture {
    pub ctx: InboundMuxDispatchContext,
    pub owner: migration::MigrationOwner,
    peer: UdpSocket,
    route: Direct,
}

impl Fixture {
    pub async fn new() -> Self {
        let mut ctx = mux_context(false, false);
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind UDP peer");
        let route = Direct {
            peer: peer.local_addr().expect("peer address"),
            entered: CancellationToken::new(),
            release: CancellationToken::new(),
        };
        ctx.udp_dispatcher = Some(Arc::new(route.clone()));
        ctx.streams = StreamBudget::bounded(1);
        ctx.udp_nat.max_sessions = Some(1);
        ctx.resource_budgets = Some(CoreResourceBudgets::from_limits(
            weneed_config_adapter::GeneralLimits::default(),
        ));
        ctx.establishment_timeout = Duration::from_secs(120);
        let owner = migration::MigrationOwner::default();
        ctx.xudp_global = owner.handle();
        Self {
            ctx,
            owner,
            peer,
            route,
        }
    }

    pub fn permits(&self) -> (u32, u32) {
        let budgets = self
            .ctx
            .resource_budgets
            .as_ref()
            .expect("bounded resources");
        (
            self.ctx.streams.occupied(),
            budgets.inbound_udp_session_occupied("test-mux"),
        )
    }

    pub async fn request_started(&self) {
        self.route.entered.cancelled().await;
    }
    pub fn release(&self) {
        self.route.release.cancel();
    }
    pub async fn receive(&self, expected: &[u8]) -> SocketAddr {
        let mut buf = [0; 64];
        let (count, source) = self
            .peer
            .recv_from(&mut buf)
            .await
            .expect("receive direct UDP");
        assert_eq!(&buf[..count], expected);
        source
    }
}

pub(super) struct Carrier {
    id: u16,
    pub ends: EndQueue,
    pub writer: mpsc::Sender<MuxWireMsg>,
    pub data: mpsc::Receiver<MuxWireMsg>,
    pub stop: CancellationToken,
    pub subs: BTreeMap<u16, InboundSubEntry>,
    tasks: JoinSet<()>,
}

impl Carrier {
    pub fn new(id: u16) -> Self {
        let (writer, data) = mpsc::channel(1);
        Self {
            id,
            ends: EndQueue::default(),
            writer,
            data,
            stop: CancellationToken::new(),
            subs: BTreeMap::new(),
            tasks: JoinSet::new(),
        }
    }

    fn frame(&self, fixture: &Fixture, status: MuxStatus, data: &[u8]) -> MuxFrame {
        MuxFrame {
            session_id: self.id,
            status,
            opt: MUX_OPT_DATA,
            target: Some(MuxTarget {
                net: MuxNet::Udp,
                port: fixture.route.peer.port(),
                addr: MuxAddr::Ipv4(Ipv4Addr::LOCALHOST.octets()),
            }),
            endpoints: None,
            payload: Some(data.to_vec()),
        }
    }

    pub async fn open(&mut self, fixture: &Fixture, global: bool, data: &[u8]) {
        let frame = self.frame(fixture, MuxStatus::New, data);
        let mut state = MuxCoolLoopState {
            ctx: &fixture.ctx,
            per_conn_limit: 1,
            writer_tx: &self.writer,
            ends: &self.ends,
            cancellation: &self.stop,
            subs: &mut self.subs,
            sub_tasks: &mut self.tasks,
        };
        assert!(matches!(
            handle_mux_cool_new_frame(&mut state, frame, global.then_some(GLOBAL)).await,
            NewFrameAction::Continue
        ));
        assert!(self.subs.contains_key(&self.id), "admitted SID {}", self.id);
    }

    pub async fn keep(&self, fixture: &Fixture, data: &[u8]) {
        handle_mux_cool_keep_frame(
            &fixture.ctx,
            &self.subs,
            self.frame(fixture, MuxStatus::Keep, data),
        )
        .await;
    }

    pub async fn reject_reuse(&mut self, fixture: &Fixture) {
        let frame = self.frame(fixture, MuxStatus::New, b"ambiguous");
        let mut state = MuxCoolLoopState {
            ctx: &fixture.ctx,
            per_conn_limit: 1,
            writer_tx: &self.writer,
            ends: &self.ends,
            cancellation: &self.stop,
            subs: &mut self.subs,
            sub_tasks: &mut self.tasks,
        };
        assert!(matches!(
            handle_mux_cool_new_frame(&mut state, frame, None).await,
            NewFrameAction::ProtocolError
        ));
    }

    pub fn finish(&mut self, fixture: &Fixture, data: Option<&[u8]>) {
        finish_substream(
            &fixture.ctx,
            &self.writer,
            &mut self.subs,
            self.id,
            data.map(<[u8]>::to_vec),
        )
        .expect("signal END");
    }

    pub async fn complete(&mut self, fixture: &mut Fixture, failed: bool) {
        let terminal = self.ends.next().await.expect("observe END");
        assert_eq!(terminal, self.id);
        let opt = self
            .ends
            .message(terminal)
            .expect("terminal status")
            .frame
            .opt;
        assert_eq!(opt, if failed { MUX_OPT_ERROR } else { 0 });
        assert_eq!(fixture.permits(), (0, 0), "release precedes terminal");
        self.ends.flushed(terminal).expect("flush");
        while let Some(join) = self.tasks.join_next().await {
            join.expect("local worker");
        }
        assert!(fixture.owner.shutdown(LIMIT).await);
        assert!(self.ends.empty());
    }
}
