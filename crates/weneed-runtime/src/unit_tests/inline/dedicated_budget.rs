// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A prepared `WireGuard` endpoint with a memory writer and an observable first receive poll.
use super::*;
use serde_json::json;
use std::sync::Mutex;
use tokio::sync::mpsc;
use weneed_protocols::native_socks_transport::NativeFuture;
use weneed_protocols::udp_hooks::{
    ProtocolUdpReader, ProtocolUdpWriter, ServerUdpRoutePlan, ServerUdpRouteRequest, UdpConnection,
    UdpDestinationOpenRequest, UdpDispatchError, UdpDispatcher, UdpFullConeOpen,
    UdpFullConeOpenRequest, UdpIngressRoute, UdpOpen, UdpOutboundOpenRequest,
};

#[path = "udp_target_translation/fallback_rate.rs"]
mod fallback_rate;

#[derive(Default, Debug)]
struct Events {
    declined: Vec<(SocketAddr, usize)>,
    plans: Vec<u16>,
    opened: Vec<u16>,
    writes: Vec<(u16, usize)>,
    released: Vec<u16>,
}

struct ReceiverPoll {
    first: Option<mpsc::UnboundedSender<u16>>,
    port: u16,
    replies: mpsc::UnboundedReceiver<Vec<u8>>,
}

impl ProtocolUdpReader for ReceiverPoll {
    fn recv(&mut self) -> NativeFuture<'_, Result<Vec<u8>, UdpDispatchError>> {
        Box::pin(async move {
            if let Some(ready) = self.first.take() {
                ready
                    .send(self.port)
                    .expect("reader entered after first packet decision");
            }
            self.replies
                .recv()
                .await
                .ok_or(UdpDispatchError::Io(std::io::ErrorKind::UnexpectedEof))
        })
    }
}

struct Writer {
    events: Arc<Mutex<Events>>,
    port: u16,
    replies: mpsc::UnboundedSender<Vec<u8>>,
}

impl Drop for Writer {
    fn drop(&mut self) {
        self.events
            .lock()
            .expect("recorder")
            .released
            .push(self.port);
    }
}

impl ProtocolUdpWriter for Writer {
    fn send<'a>(&'a mut self, payload: &'a [u8]) -> NativeFuture<'a, Result<(), UdpDispatchError>> {
        Box::pin(async move {
            self.events
                .lock()
                .expect("recorder")
                .writes
                .push((self.port, payload.len()));
            self.replies.send(payload.to_vec()).expect("memory writer");
            Ok(())
        })
    }

    fn close(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        Box::pin(std::future::ready(Ok(())))
    }

    fn finish(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        self.close()
    }
}

struct TracedDispatcher {
    inner: Arc<dyn UdpDispatcher>,
    events: Arc<Mutex<Events>>,
    observed: mpsc::UnboundedSender<u16>,
}

impl UdpDispatcher for TracedDispatcher {
    fn open_routed_udp<'a>(
        &'a self,
        _: Arc<dyn UdpDispatcher>,
        _: UdpFullConeOpenRequest<'a>,
        _: Option<Arc<UdpIngressRoute>>,
        _: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<UdpFullConeOpen, UdpDispatchError>> {
        Box::pin(std::future::ready(Ok(fallback_rate::declining_writer(
            Arc::clone(&self.events),
        ))))
    }

    fn plan_server_udp_route<'a>(
        &'a self,
        req: ServerUdpRouteRequest,
        stop: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<Option<ServerUdpRoutePlan>, UdpDispatchError>> {
        self.events
            .lock()
            .expect("recorder")
            .plans
            .push(req.logical.port());
        self.inner.plan_server_udp_route(req, stop)
    }

    fn open_destination<'a>(
        &'a self,
        _: UdpDestinationOpenRequest<'a>,
        _: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<UdpOpen, UdpDispatchError>> {
        panic!("the native planner must return the dedicated route")
    }

    fn open_outbound_index<'a>(
        &'a self,
        req: UdpOutboundOpenRequest,
        _: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<UdpOpen, UdpDispatchError>> {
        let port = req.logical.port();
        self.events.lock().expect("recorder").opened.push(port);
        let (tx, rx) = mpsc::unbounded_channel();
        let reader = ReceiverPoll {
            first: Some(self.observed.clone()),
            port,
            replies: rx,
        };
        let writer = Writer {
            events: Arc::clone(&self.events),
            port,
            replies: tx,
        };
        let connection = UdpConnection::from_parts(
            Box::new(reader),
            Box::new(writer),
            None,
            #[cfg(feature = "transport-mkcp")]
            None,
        );
        Box::pin(std::future::ready(Ok(UdpOpen {
            outbound_index: req.outbound_index,
            connection: Some(connection),
            stream: None,
            udp_timeout_secs_override: Some(0),
        })))
    }
}

async fn trial(first_over_burst: bool, destination_limit: u32) {
    let peer = Receiver::new().await;
    let mut cfg = wireguard::configured(&peer, Translation::Original, 2);
    cfg["general"]["limits"] =
        json!({"maxUdpSessions":2,"maxUdpDestinationsPerSession":destination_limit});
    cfg["general"]["connectionPolicy"] =
        json!({"rateLimit":{"uploadBytesPerSec":2000,"uploadBurstBytes":1200}});
    cfg["endpoints"][0]["settings"]["udpNat"]["mapping"] = "addressAndPortDependent".into();
    let prepared = prepare(&cfg);
    let budgets = &prepared.bundle.resource_budgets;
    let events = Arc::new(Mutex::new(Events::default()));
    let (tx, mut entered) = mpsc::unbounded_channel();
    let dispatcher = Arc::new(TracedDispatcher {
        inner: prepared.bundle.udp.clone().expect("native UDP planner"),
        events: Arc::clone(&events),
        observed: tx,
    });
    let source = SocketAddr::from(([10, 11, 12, 2], 40777));
    let ([a, b], _) = Translation::Original.endpoints();
    let mut app = wireguard::start_with(&prepared, source, a, dispatcher);
    app.submit(a, vec![1; if first_over_burst { 1300 } else { 1 }])
        .await;
    assert_eq!(entered.recv().await, Some(a.port()));
    if !first_over_burst {
        assert_eq!(app.reply().await, (a, source, vec![1]));
    }
    let earlier = events.lock().expect("recorder").writes.len();
    assert_eq!(earlier, usize::from(!first_over_burst));
    assert_eq!(budgets.udp_sessions.occupied(), 1);
    assert_eq!(app.refusals(), 0);
    app.submit(b, vec![2]).await;
    let second = tokio::select! {
        ready = entered.recv() => {
            assert_eq!(ready, Some(b.port()));
            true
        }
        () = async {while app.refusals() == 0 {tokio::task::yield_now().await;}} => false,
    };
    if second {
        assert_eq!(app.reply().await, (b, source, vec![2]));
    }
    let refused = app.refusals();
    if !second || destination_limit > 1 {
        app.submit(a, vec![3]).await;
        assert_eq!(app.reply().await, (a, source, vec![3]));
    } else {
        // The first channel is still open but a different target has now
        // submitted the only permitted destination. Direct reuse must not
        // bypass a fresh check, spend upload tokens, or retire its sibling.
        app.submit(a, vec![3]).await;
        while app.refusals() == 0 {
            let writes = events.lock().expect("recorder").writes.clone();
            assert_eq!(writes, [(b.port(), 1)], "an uncharged retry wrote");
            tokio::task::yield_now().await;
        }
        assert_eq!(app.refusals(), 1);
        app.submit(b, vec![4]).await;
        assert_eq!(app.reply().await, (b, source, vec![4]));
        assert_eq!(events.lock().expect("recorder").writes, [(b.port(), 1); 2]);
    }
    let before_close = budgets.udp_sessions.occupied();
    app.finish().await;
    assert_eq!(budgets.udp_sessions.occupied(), 0);
    let seen = events.lock().expect("recorder");
    assert!(seen.declined.is_empty(), "dedicated traffic used full cone");
    assert_eq!(seen.plans, [a.port(), b.port()]);
    assert_eq!(seen.opened.len(), 1 + usize::from(second));
    assert_eq!(seen.opened.len(), seen.released.len());
    println!(
        "OBS dedicated over_burst={first_over_burst} destinations={destination_limit} first_writes={earlier} next_sent={second} refused={refused} sessions={before_close} closed=0 events={seen:?}"
    );
    assert_eq!(refused, u32::from(!second));
    assert_eq!(
        second,
        first_over_burst || destination_limit > 1,
        "a first upload dropped before writer entry still holds an exclusive effective destination"
    );
}

macro_rules! check {
    ($name:ident, $burst:expr, $limit:expr) => {
        #[tokio::test]
        async fn $name() {
            tokio::time::timeout(Duration::from_secs(60), trial($burst, $limit))
                .await
                .expect("dedicated channel observation");
        }
    };
}
check!(over_burst_before_first_send_releases_the_target, true, 1);
check!(one_real_upload_keeps_the_target, false, 1);
check!(two_destinations_allow_both_workers, true, 2);
