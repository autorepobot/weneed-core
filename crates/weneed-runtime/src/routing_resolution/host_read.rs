// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Async routes bound only their own subscription to the native observation.
use std::sync::Arc;
use std::time::Instant;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{HostNetworkRead, HostNetworkSnapshot};

use super::{TcpDispatchError, check_dispatch_lifetime};

pub(crate) async fn resolve_host_read(
    read: Option<HostNetworkRead>,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<Option<Arc<HostNetworkSnapshot>>, TcpDispatchError> {
    match read {
        None => Ok(None),
        Some(HostNetworkRead::Ready(snapshot)) => Ok(Some(snapshot)),
        Some(HostNetworkRead::Pending(wait)) => {
            check_dispatch_lifetime(deadline, cancel)?;
            let observed = tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(TcpDispatchError::Cancelled),
                () = tokio::time::sleep_until(deadline.into()) => return Err(TcpDispatchError::DeadlineExceeded),
                value = wait => value,
            };
            check_dispatch_lifetime(deadline, cancel)?;
            Ok(Some(observed))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn pending() -> HostNetworkRead {
        HostNetworkRead::Pending(Box::pin(std::future::pending()))
    }

    #[tokio::test(start_paused = true)]
    async fn each_wait_has_its_own_deadline_and_cancellation() {
        let cancel = CancellationToken::new();
        let limit = Instant::now() + Duration::from_secs(40);
        let mut first = std::pin::pin!(resolve_host_read(Some(pending()), limit, &cancel));
        std::future::poll_fn(|cx| {
            assert!(first.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        cancel.cancel();
        assert_eq!(first.await, Err(TcpDispatchError::Cancelled));
        let live = CancellationToken::new();
        assert_eq!(
            resolve_host_read(Some(pending()), limit, &live).await,
            Err(TcpDispatchError::DeadlineExceeded)
        );
        let value = Arc::new(HostNetworkSnapshot::default());
        let read = Some(HostNetworkRead::Ready(value.clone()));
        let sampled = resolve_host_read(read, limit, &live)
            .await
            .expect("warm")
            .expect("host input needed");
        assert!(Arc::ptr_eq(&sampled, &value));
    }
}
