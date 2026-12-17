// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Once a replacement is published, stop accepting requests under the old
//! credentials. The remaining HTTP/2 frames are driven by the portal executor
//! until the last authenticated reverse worker on this connection has finished.

use std::io;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;
use weneed_reality_server_flight::CancellationToken;

use crate::vless_reverse::{PortalRegistry, ReverseIoRuntime};

pub(super) struct Parent {
    owner: Option<Owner>,
}

struct Owner {
    replaced: CancellationToken,
    executor: Arc<ReverseIoRuntime>,
    sessions: watch::Sender<()>,
}

impl Parent {
    pub(super) fn new(registry: &PortalRegistry, tag: &str) -> Self {
        let owner = registry
            .parent_owner(tag)
            .map(|(replaced, executor)| Owner {
                replaced,
                executor,
                sessions: watch::channel(()).0,
            });
        Self { owner }
    }

    pub(super) async fn replaced(&self) {
        match &self.owner {
            Some(owner) => owner.replaced.cancelled().await,
            None => std::future::pending().await,
        }
    }

    pub(super) fn lease_source(&self) -> Option<watch::Sender<()>> {
        self.owner.as_ref().map(|owner| owner.sessions.clone())
    }

    pub(super) fn active(&self) -> bool {
        self.owner
            .as_ref()
            .is_some_and(|owner| owner.sessions.receiver_count() != 0)
    }

    pub(super) fn transfer_after_deadline<IO>(
        self,
        connection: h2::server::Connection<IO, bytes::Bytes>,
        ordinary: &CancellationToken,
        reverse: &CancellationToken,
    ) -> io::Result<()>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        ordinary.cancel();
        self.transfer(connection, reverse)
    }

    pub(super) fn transfer<IO>(
        self,
        mut connection: h2::server::Connection<IO, bytes::Bytes>,
        cancel: &CancellationToken,
    ) -> io::Result<()>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let Some(owner) = self.owner else {
            cancel.cancel();
            return Err(io::Error::other("missing reverse parent owner"));
        };
        let sessions = owner.sessions;
        let worker_cancel = cancel.clone();
        let result = owner.executor.retain_parent(async move {
            tokio::select! {
                biased;
                result = std::future::poll_fn(|cx|connection.poll_closed(cx)) => {
                    if let Err(error) = result && !error.is_io() && !error.is_go_away() {
                        weneed_platform_net::log_runtime::emit_global_runtime_warn(
                            "vlessReverse", "HTTP/2 carrier failed while retiring",
                        );
                    }
                }
                () = sessions.closed() => {}
            }
            worker_cancel.cancel();
        });
        if result.is_err() {
            cancel.cancel();
        }
        result
    }
}

#[cfg(feature = "transport-grpc")]
pub(super) struct RpcCompletion {
    pub control: crate::grpc_server_session::GrpcRpcControl,
    pub observer: crate::grpc_server::GrpcServerObserver,
}

#[cfg(feature = "transport-grpc")]
impl Drop for RpcCompletion {
    fn drop(&mut self) {
        self.observer.completed(&self.control);
    }
}

#[cfg(feature = "transport-grpc")]
pub(super) struct Rpc {
    pub parent: CancellationToken,
    pub local: CancellationToken,
    pub completion: RpcCompletion,
    pub deadline: Option<std::time::Instant>,
    pub lease: Option<watch::Receiver<()>>,
}

#[cfg(feature = "transport-grpc")]
impl Rpc {
    pub(super) async fn supervise(
        self,
        mut work: std::pin::Pin<Box<dyn Future<Output = ()> + Send>>,
    ) {
        let _lease = self.lease;
        let cancelled = tokio::select! {
            biased;
            () = &mut work => false,
            _ = std::future::poll_fn(|cx| self.completion.control.poll_reset(cx)) => true,
            () = crate::raw_server_async_session::wait_optional_deadline(self.deadline) => true,
            () = self.parent.cancelled() => true,
        };
        if cancelled {
            self.local.cancel();
            self.completion.control.cancel();
            work.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use std::time::Duration;

    #[test]
    fn retired_h2_parent_drives_a_worker_while_ordinary_streams_end() {
        let executor = ReverseIoRuntime::new("reverse-h2-cutover-test").expect("reverse executor");
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all()
            .build().expect("test runtime");
        runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(15), async {
                let (client_io, server_io) = tokio::io::duplex(8192);
                let (sender, client_driver) = h2::client::handshake(client_io)
                    .await.expect("client handshake");
                let driver = tokio::spawn(client_driver);
                let mut connection = h2::server::handshake(server_io).await.expect("server handshake");
                let request = |path: &str| {
                    http::Request::post(format!("http://test.invalid{path}"))
                        .body(())
                        .expect("build fixture request")
                };
                let mut sender = sender.ready().await.expect("ordinary capacity");
                let (ordinary_response, _ordinary_upload) =
                    sender.send_request(request("/ordinary"), false).expect("ordinary stream");
                let (ordinary_request, mut ordinary_send) = connection.accept().await
                    .expect("ordinary request received").expect("ordinary stream admitted");
                let mut sender = sender.ready().await.expect("reverse capacity");
                let (reverse_response, _reverse_upload) =
                    sender.send_request(request("/reverse"), false).expect("reverse stream");
                let (reverse_request, mut reverse_send) = connection.accept().await
                    .expect("reverse request received").expect("reverse stream admitted");
                assert_eq!(ordinary_request.uri().path(), "/ordinary");
                assert_eq!(reverse_request.uri().path(), "/reverse");
                let mut worker = reverse_send.send_response(http::Response::new(()), false)
                    .expect("reverse worker response");
                let parent = Parent { owner: Some(Owner {
                    replaced: CancellationToken::new(),
                    executor: Arc::clone(&executor),
                    sessions: watch::channel(()).0,
                }) };
                let lease_source = parent.lease_source().expect("parent lease source");
                assert!(!parent.active(), "a lease source is not an attached worker");
                let lease = lease_source.subscribe();
                assert!(parent.active(), "a subscribed worker keeps the parent alive");
                let ordinary_cancel = CancellationToken::new();
                let reverse_cancel = CancellationToken::new();
                let pending = ordinary_cancel.clone();
                let ordinary_job = tokio::spawn(async move {
                    let _request = ordinary_request;
                    pending.cancelled().await;
                    ordinary_send.send_reset(h2::Reason::CANCEL);
                });
                let _reverse_request = reverse_request;
                assert!(parent.active());
                parent.owner.as_ref().expect("parent is owned").replaced.cancel();
                parent.replaced().await;
                connection.graceful_shutdown();
                parent.transfer_after_deadline(connection, &ordinary_cancel, &reverse_cancel)
                    .expect("transfer the existing parent");
                ordinary_job.await.expect("ordinary worker joined");
                assert!(ordinary_response.await.is_err());
                assert!(!reverse_cancel.is_cancelled(), "ordinary cancellation reached the retained worker");
                worker.send_data(Bytes::from_static(b"retained"), false).expect("write via original carrier");
                let mut body = reverse_response.await.expect("reverse reply on original carrier").into_body();
                let frame = body.data().await.expect("payload").expect("reverse frame");
                assert_eq!(frame.as_ref(), b"retained");
                drop(lease);
                reverse_cancel.cancelled().await;
                drop(sender);
                driver.abort();
                let _ = driver.await;
            }).await.expect("cutover and release are bounded");
        });
    }
}
