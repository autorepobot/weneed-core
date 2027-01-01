// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A full-cone writer can decline after the shared upload limiter admitted
//! the packet. The dedicated writer must not consume the same bytes twice.
use super::*;
use weneed_protocols::udp_hooks::{
    ProtocolFullConeReader, ProtocolFullConeWriter, UdpFullConePacket, UdpFullConeReader,
    UdpFullConeWriter,
};

struct Pending;

impl ProtocolFullConeReader for Pending {
    fn recv_from(&mut self) -> NativeFuture<'_, Result<UdpFullConePacket, UdpDispatchError>> {
        Box::pin(std::future::pending())
    }
}

struct Decline(Arc<Mutex<Events>>);

impl ProtocolFullConeWriter for Decline {
    fn send_to<'a>(
        &'a mut self,
        payload: &'a [u8],
        dst: SocketAddr,
    ) -> NativeFuture<'a, Result<(), UdpDispatchError>> {
        self.0
            .lock()
            .expect("recorder")
            .declined
            .push((dst, payload.len()));
        Box::pin(std::future::ready(Err(UdpDispatchError::Unsupported)))
    }

    fn close(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        Box::pin(std::future::ready(Ok(())))
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

pub(super) fn declining_writer(events: Arc<Mutex<Events>>) -> UdpFullConeOpen {
    UdpFullConeOpen {
        outbound_index: 0,
        writer: UdpFullConeWriter::new(Box::new(Decline(events))),
        reader: UdpFullConeReader::new(Box::new(Pending)),
        lease: None,
        stream: None,
        udp_timeout_secs_override: Some(0),
    }
}

async fn transfer() {
    let peer = Receiver::new().await;
    let mut cfg = wireguard::configured(&peer, Translation::Original, 2);
    cfg["general"]["limits"] = json!({"maxUdpSessions":2, "maxUdpDestinationsPerSession":1});
    cfg["general"]["connectionPolicy"] =
        json!({"rateLimit":{"uploadBytesPerSec":1, "uploadBurstBytes":1200}});
    let prepared = prepare(&cfg);
    let events = Arc::new(Mutex::new(Events::default()));
    let (observed, mut entered) = mpsc::unbounded_channel();
    let dispatcher = Arc::new(TracedDispatcher {
        inner: prepared.bundle.udp.clone().expect("native UDP planner"),
        events: Arc::clone(&events),
        observed,
    });
    let source = SocketAddr::from(([10, 11, 12, 2], 40778));
    let ([target, _], _) = Translation::Original.endpoints();
    let mut app = wireguard::start_with(&prepared, source, target, dispatcher);
    let payload = vec![42; 1200];
    app.submit(target, payload.clone()).await;
    assert_eq!(entered.recv().await, Some(target.port()));
    let submitted = {
        let seen = events.lock().expect("recorder");
        assert_eq!(seen.declined, [(target, payload.len())]);
        assert_eq!(seen.opened, [target.port()]);
        seen.writes.clone()
    };
    if !submitted.is_empty() {
        assert_eq!(app.reply().await, (target, source, payload.clone()));
    }
    assert_eq!(app.refusals(), 0);
    app.finish().await;
    assert_eq!(prepared.bundle.resource_budgets.udp_sessions.occupied(), 0);
    let seen = events.lock().expect("recorder");
    assert_eq!(seen.released, [target.port()]);
    assert_eq!(
        submitted,
        [(target.port(), payload.len())],
        "one datagram, one burst: {seen:?}"
    );
}

#[tokio::test]
async fn an_unsupported_upload_keeps_its_single_burst_on_fallback() {
    tokio::time::timeout(Duration::from_secs(60), transfer())
        .await
        .expect("fallback endpoint did not finish");
}
