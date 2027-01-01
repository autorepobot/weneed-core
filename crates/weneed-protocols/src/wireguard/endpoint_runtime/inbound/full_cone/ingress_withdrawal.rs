// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Observe full-cone owner selection after the worker has consumed a refused upload.
use super::*;
use crate::udp_hooks::{
    UdpDestinationOpenRequest, UdpDispatcher, UdpFullConeOpenRequest, UdpIngressPath,
    UdpIngressRoute, UdpOpen, UdpRouteBucket, destinations::Destinations, slots::AssociationSlots,
};
use crate::wireguard::endpoint_runtime::{
    admission::FlowCapacity, inbound::associations::Associations,
};
use std::time::Instant;
use weneed_config_adapter::{
    GeneralLimits, NativeRateLimitPlan, NativeTunUdpNatPolicy, UdpAssociationMode,
};
use weneed_platform_net::connection_budget::{CoreResourceBudgets, UdpDestKey};
use weneed_routing_core::{
    Destination, Host, InboundIdentity, InboundPrincipal, InboundProtocol, Network, RouteOptions,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Disposal {
    NotOffered,
    OverBurst,
    MappedOverBurst,
    Withdrawn,
    Sent,
}

struct Plan {
    disposal: Disposal,
    opens: Arc<AtomicUsize>,
    closes: Arc<AtomicUsize>,
}

fn logical(remote: SocketAddr) -> Destination {
    Destination::new(Network::Udp, Host::Ip(remote.ip()), remote.port())
}

impl UdpDispatcher for Plan {
    fn open_destination<'a>(
        &'a self,
        _: UdpDestinationOpenRequest<'a>,
        _: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<UdpOpen, Error>> {
        Box::pin(std::future::ready(Err(Error::Unsupported)))
    }

    fn prepare_udp_route<'a>(
        &'a self,
        req: &'a UdpFullConeOpenRequest<'a>,
        _: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<Option<UdpIngressRoute>, Error>> {
        let raw = req.raw_target.expect("explicit UDP destination");
        let wire = if SocketAddr::new(raw.ip().to_canonical(), raw.port()) == target(3) {
            target(2)
        } else {
            raw
        };
        let route = UdpIngressRoute {
            bucket: UdpRouteBucket {
                outbound_index: 0,
                mapping: req.mapping,
                filtering: req.filtering,
            },
            target: logical(wire),
            path: UdpIngressPath::Proxy {
                mode: UdpAssociationMode::Auto,
                multiple: true,
            },
            options: RouteOptions::default(),
            scope: None,
            group: None,
            alias: None,
        };
        Box::pin(std::future::ready(Ok(Some(route))))
    }

    fn open_routed_udp<'a>(
        &'a self,
        _: Arc<dyn UdpDispatcher>,
        _: UdpFullConeOpenRequest<'a>,
        _: Option<Arc<UdpIngressRoute>>,
        _: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<UdpFullConeOpen, Error>> {
        self.opens.fetch_add(1, Ordering::AcqRel);
        let (replies, packets) = mpsc::unbounded_channel();
        let other = if self.disposal == Disposal::Withdrawn {
            selected(Error::MappingWithdrawn)
        } else {
            // A limiter refusal must happen before the writer sees host 3.
            Error::Io(io::ErrorKind::BrokenPipe)
        };
        let writer = Writer {
            replies,
            paths: [CancellationToken::new(), CancellationToken::new()],
            other,
            closes: Arc::clone(&self.closes),
        };
        let open = UdpFullConeOpen {
            outbound_index: 0,
            writer: UdpFullConeWriter::new(Box::new(writer)),
            reader: UdpFullConeReader::new(Box::new(Reader {
                packets,
                individual: true,
            })),
            lease: None,
            stream: None,
            udp_timeout_secs_override: None,
        };
        Box::pin(std::future::ready(Ok(open)))
    }
}

struct Harness {
    owners: Associations,
    slots: Arc<AssociationSlots<FlowCapacity>>,
    dispatcher: Arc<dyn UdpDispatcher>,
    stop: CancellationToken,
    replies: mpsc::UnboundedSender<UdpFullConePacket>,
    received: mpsc::UnboundedReceiver<UdpFullConePacket>,
    refused: Arc<AtomicUsize>,
}

#[path = "alias_replies.rs"]
mod alias_replies;
#[path = "pending_claims.rs"]
mod pending_claims;

fn request(remote: SocketAddr) -> UdpFullConeOpenRequest<'static> {
    UdpFullConeOpenRequest {
        logical: logical(remote),
        raw_target: Some(remote),
        mapping: NativeTunUdpNatPolicy::EndpointIndependent,
        filtering: NativeTunUdpNatPolicy::EndpointIndependent,
        deadline: Instant::now()
            .checked_add(LIMIT)
            .expect("local test deadline"),
        scope: None,
        source: Some(target(9)),
        inbound: Some(Arc::new(InboundIdentity::new(
            "test",
            InboundProtocol::Wireguard,
        ))),
        principal: InboundPrincipal::default(),
        dns: None,
        initial_payload: None,
        dscp: None,
    }
}

impl Harness {
    async fn offer(&mut self, number: u8, data: Vec<u8>) -> Result<(), Error> {
        self.offer_to(target(number), data).await
    }

    async fn offer_to(&mut self, remote: SocketAddr, data: Vec<u8>) -> Result<(), Error> {
        let req = request(remote);
        let reserve = || {
            self.slots
                .acquire(|_| {
                    self.refused.fetch_add(1, Ordering::AcqRel);
                    Err(())
                })
                .ok()
        };
        let stop = self.stop.clone();
        let replies = self.replies.clone();
        let run = |mut open: UdpFullConeOpen, mut rx: mpsc::Receiver<Upload>| async move {
            let (fallback, mut inbox) = mpsc::channel(1);
            let rate = PolicyRateLimiter::new(NativeRateLimitPlan {
                upload_bytes_per_sec: 2_000,
                download_bytes_per_sec: 4_000,
                upload_burst_bytes: 1_200,
                download_burst_bytes: 0,
            });
            let totals = transfer(
                &mut open,
                &mut rx,
                &fallback,
                &stop,
                None,
                Some(&rate),
                |reply| {
                    std::future::ready(
                        replies
                            .send(reply)
                            .map_err(|_| io::ErrorKind::BrokenPipe.into()),
                    )
                },
            )
            .await;
            assert!(matches!(
                inbox.try_recv(),
                Err(mpsc::error::TryRecvError::Empty)
            ));
            open.writer.close().await.expect("in-memory close");
            assert_eq!(totals.0, totals.1);
            totals.2
        };
        let fallback = self
            .owners
            .offer(&self.dispatcher, req, data, &self.stop, reserve, run)
            .await?;
        assert!(fallback.is_none());
        Ok(())
    }

    async fn exchange(&mut self, number: u8, byte: u8) {
        self.offer(number, vec![byte]).await.expect("live path");
        self.reply(number, byte).await;
    }

    async fn reply(&mut self, number: u8, byte: u8) {
        let packet = self.received.recv().await.expect("worker delivered");
        assert_eq!(
            (packet.source, packet.payload),
            (target(number), vec![byte])
        );
    }
}

async fn verify(disposal: Disposal, opening: bool) {
    let opens = Arc::new(AtomicUsize::new(0));
    let closes = Arc::new(AtomicUsize::new(0));
    let dispatcher = Arc::new(Plan {
        disposal,
        opens: Arc::clone(&opens),
        closes: Arc::clone(&closes),
    });
    let limits = CoreResourceBudgets::from_limits(GeneralLimits {
        max_udp_destinations_per_session: 2,
        ..Default::default()
    });
    let destinations = Destinations::new(Some(limits));
    let (replies, received) = mpsc::unbounded_channel();
    let mut h = Harness {
        owners: Associations::new(destinations.clone()),
        slots: AssociationSlots::new(),
        dispatcher,
        stop: CancellationToken::new(),
        replies,
        received,
        refused: Arc::new(AtomicUsize::new(0)),
    };
    if !opening {
        h.exchange(1, 10).await;
    }
    match disposal {
        Disposal::NotOffered => {}
        Disposal::OverBurst => h
            .offer(3, vec![0; 1300])
            .await
            .expect("queue before rate check"),
        Disposal::MappedOverBurst => {
            let mapped = std::net::Ipv4Addr::new(192, 0, 2, 3).to_ipv6_mapped();
            h.offer_to(
                SocketAddr::new(mapped.into(), target(3).port()),
                vec![0; 1300],
            )
            .await
            .expect("queue a mapped address before the rate check");
        }
        Disposal::Withdrawn => h.offer(3, vec![0]).await.expect("queue before withdrawal"),
        Disposal::Sent => h.exchange(2, 20).await,
    }
    // FIFO evidence that all earlier uploads have a final disposition.
    h.exchange(1, 11).await;
    let refunded = destinations
        .begin(UdpDestKey::from_ip(target(4).ip(), target(4).port()))
        .is_some();
    let next = if disposal == Disposal::Sent { 3 } else { 2 };
    let result = h.offer(next, vec![30]).await;
    if result.is_ok() {
        h.reply(next, 30).await;
    }
    h.exchange(1, 12).await;
    let extra = h.refused.load(Ordering::Acquire);
    h.stop.cancel();
    assert_eq!(h.owners.completed().await, Some(false));
    h.owners.stop().await;
    assert_eq!(opens.load(Ordering::Acquire), 1);
    assert_eq!(closes.load(Ordering::Acquire), 1);
    println!(
        "OBS wg_first={disposal:?} refunded={refunded} next={result:?} extra_slots_requested={extra} original_alive=true opens=1 closes=1 opening={opening}"
    );
    assert_eq!(refunded, disposal != Disposal::Sent);
    if disposal == Disposal::Sent {
        assert_eq!(result, Err(Error::MappingCapacity));
        assert_eq!(extra, 1);
    } else {
        assert_eq!(
            result,
            Ok(()),
            "a never-sent target still occupies the reverse tuple after the FIFO barrier"
        );
        assert_eq!(extra, 0);
    }
}

macro_rules! verify_outcome {
    ($name:ident, $variant:ident) => {
        #[tokio::test]
        async fn $name() {
            tokio::time::timeout(LIMIT, verify(Disposal::$variant, false))
                .await
                .expect("in-memory association deadline");
        }
    };
}
verify_outcome!(baseline_uses_one_slot, NotOffered);
verify_outcome!(a_confirmed_conflict_requires_a_sibling, Sent);
verify_outcome!(a_burst_refusal_does_not_own_the_tuple, OverBurst);
verify_outcome!(an_explicit_withdrawal_does_not_own_the_tuple, Withdrawn);
verify_outcome!(
    withdrawal_uses_the_same_canonical_address_as_the_index,
    MappedOverBurst
);

#[tokio::test]
async fn the_opener_obeys_the_same_ownership_rules_as_a_later_target() {
    for attempted in [
        Disposal::OverBurst,
        Disposal::MappedOverBurst,
        Disposal::Withdrawn,
        Disposal::Sent,
    ] {
        tokio::time::timeout(LIMIT, verify(attempted, true))
            .await
            .unwrap_or_else(|_| panic!("opening packet did not settle: {attempted:?}"));
    }
}
