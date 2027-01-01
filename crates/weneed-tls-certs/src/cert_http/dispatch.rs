// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Admission for a POST whose eligibility can change while connecting.
use std::future::poll_fn;
use std::pin::Pin;
use std::task::Poll;
use std::time::{Duration, Instant};

use tokio::io::AsyncWrite;
use weneed_reality_server_flight::CancellationToken;

use super::{CertHttpClient, CertHttpResponse, ParsedCertUrl, write_all_deadline};

impl CertHttpClient {
    /// A denied POST has sent no request bytes. Revalidate before connecting
    /// and on each poll until the carrier accepts the first bytes. A synchronous
    /// permit is never held across a pending write or a network wait.
    pub(crate) async fn post_if<P>(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        body: &[u8],
        timeout: Duration,
        cancel: &CancellationToken,
        permit: impl Fn() -> Option<P>,
    ) -> Result<Option<CertHttpResponse>, String> {
        if permit().is_none() {
            return Ok(None);
        }
        let parsed = ParsedCertUrl::parse(url)?;
        let deadline = Instant::now() + timeout;
        let mut carrier = self.open_carrier(url, &parsed, deadline, cancel).await?;
        let encoded = self.encode_http_request("POST", &parsed, headers, Some(body));
        let start = poll_fn(|cx| {
            let Some(_permission) = permit() else {
                return Poll::Ready(Ok(None));
            };
            Pin::new(&mut carrier)
                .poll_write(cx, &encoded)
                .map(|result| result.map(Some))
        });
        let accepted = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err("cancelled writing HTTP request".to_owned()),
            () = tokio::time::sleep_until(deadline.into()) => return Err("HTTP write timed out".to_owned()),
            result = start => result.map_err(|e| format!("HTTP write failed: {e}"))?,
        };
        let Some(written) = accepted else {
            return Ok(None);
        };
        if written == 0 {
            return Err("HTTP stream closed before request dispatch".to_owned());
        }
        // An accepted request may have external effects. A clock update
        // cannot turn it back into an order that was never attempted.
        let tail = encoded
            .get(written..)
            .ok_or_else(|| "invalid HTTP request write count".to_owned())?;
        if !tail.is_empty() {
            write_all_deadline(&mut carrier, tail, deadline, cancel).await?;
        }
        Self::finish_request("POST", carrier, deadline, cancel)
            .await
            .map(Some)
    }
}
