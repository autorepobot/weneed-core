// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Exercise request admission across connection setup and a pending first write.
use super::*;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Clone, Copy, Debug)]
enum Change {
    CorrectTime,
    Retire,
    Cancel,
    StayDue,
}

struct DelayedStream {
    inner: Box<dyn CertAsyncStream>,
    ready: CancellationToken,
    wait: Pin<Box<dyn Future<Output = ()> + Send>>,
    open: bool,
}

impl AsyncRead for DelayedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, dst)
    }
}

impl AsyncWrite for DelayedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if !self.open {
            self.ready.cancel();
            std::task::ready!(self.wait.as_mut().poll(cx));
            self.open = true;
            // The positive control must deliver the complete request even
            // when admission starts with a short successful write.
            return Pin::new(&mut self.inner).poll_write(cx, &data[..data.len().min(17)]);
        }
        Pin::new(&mut self.inner).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct DelayedOrigin {
    transport: Arc<InMemoryOrigin>,
    ready: CancellationToken,
    release: CancellationToken,
    at_write: bool,
}

impl CertUrlTransport for DelayedOrigin {
    fn dial_url<'a>(
        &'a self,
        url: &'a str,
        resolver: Option<DnsResolverId>,
        detour: Option<usize>,
        deadline: Instant,
        stop: &'a CancellationToken,
    ) -> CertStreamFuture<'a> {
        self.transport
            .dial_url(url, resolver, detour, deadline, stop)
    }
    fn wrap_client_tls<'a>(
        &'a self,
        stream: Box<dyn CertAsyncStream>,
        config: Arc<ClientConfig>,
        name: ServerName<'static>,
        deadline: Instant,
        stop: &'a CancellationToken,
    ) -> CertStreamFuture<'a> {
        Box::pin(async move {
            let inner = self
                .transport
                .wrap_client_tls(stream, config, name, deadline, stop)
                .await?;
            if self.at_write {
                let release = self.release.clone();
                let delayed = DelayedStream {
                    inner,
                    ready: self.ready.clone(),
                    wait: Box::pin(async move {
                        release.cancelled().await;
                    }),
                    open: false,
                };
                return Ok(Box::new(delayed) as Box<dyn CertAsyncStream>);
            }
            self.ready.cancel();
            self.release.cancelled().await;
            Ok(inner)
        })
    }
}

async fn dispatch(at_write: bool, change: Change) -> bool {
    let dir = TestDirectory::new("origin-before-dispatch");
    let live = registry();
    let stop = CancellationToken::new();
    let plan = origin_plan(&dir);
    let mut active = short_identity();
    active.meta.provider_kind = "cloudflareOriginCa".to_owned();
    active.meta.domains_fingerprint = fingerprint_cf(&plan);
    let renew =
        cloudflare_origin_ca_renew_at(active.meta.issued_at_unix, active.meta.expires_at_unix);
    let now = renew + 3600;
    private_clock(&live, now);
    let store = Store::cloudflare(&plan, &active.meta.domains_fingerprint).for_registry(&live);
    let lease = store.acquire(now, &stop).expect("seed");
    lease
        .commit(&active.cert, &active.key, &active.meta, now, &stop)
        .expect("active generation");
    drop(lease);
    let expected = store.active_marker().0;
    let provider = prepare_cf_provider("origin", &plan, &live.ntp_clock()).expect("prepared");
    let slot = Arc::clone(&provider.slot);
    let (transport, mut http, mut peer) = in_memory_http(&live);
    let gate = Arc::new(DelayedOrigin {
        transport,
        ready: CancellationToken::new(),
        release: CancellationToken::new(),
        at_write,
    });
    http.transport = Some(gate.clone());
    let worker = Box::pin(run_cloudflare_origin_ca_worker(
        provider,
        http,
        live.clone(),
        None,
        stop.clone(),
    ));
    let monitor = async {
        gate.ready.cancelled().await;
        match change {
            Change::CorrectTime => private_clock(&live, renew - 7200),
            Change::Retire => live.retire_certificate_publication(),
            Change::Cancel => stop.cancel(),
            Change::StayDue => {}
        }
        gate.release.cancel();
        let sent = if matches!(change, Change::StayDue) {
            !read_request(&mut peer).await.is_empty()
        } else {
            let mut byte = [0];
            peer.read(&mut byte).await.expect("request or clean EOF") != 0
        };
        stop.cancel();
        sent
    };
    let (sent, ()) = tokio::time::timeout(Duration::from_secs(45), async {
        tokio::join!(biased; monitor,worker)
    })
    .await
    .expect("bounded origin send control");
    assert_eq!(gate.transport.calls.load(Ordering::SeqCst), 1);
    assert_eq!(store.active_marker().0, expected);
    assert!(
        slot.current()
            .is_some_and(|key| key.cert == active.certified.cert)
    );
    println!("origin_dispatch pending_write={at_write} change={change:?} sent={sent}");
    sent
}

async fn verify_dispatch(at_write: bool) {
    let mut seen = Vec::new();
    for change in [
        Change::StayDue,
        Change::Cancel,
        Change::Retire,
        Change::CorrectTime,
    ] {
        seen.push(Box::pin(dispatch(at_write, change)).await);
    }
    assert_eq!(seen, [true, false, false, false]);
}

#[tokio::test]
async fn origin_rechecks_renewal_and_permission_after_connection_setup() {
    verify_dispatch(false).await;
}

#[tokio::test]
async fn origin_rechecks_renewal_and_permission_when_the_first_write_is_pending() {
    verify_dispatch(true).await;
}
