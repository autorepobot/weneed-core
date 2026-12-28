// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! ACME order transitions. A certificate is usable only after this
//! session has submitted its CSR and observed a valid order (RFC 8555 section 7.4).
use super::{
    AcmeOrderContext, AcmeSession, CertHttpResponse, now_unix_secs, parse_retry_after_secs,
};
use std::time::Duration;
use weneed_config_adapter::{
    AcmeAuthorizationWire, AcmeOrderWire, parse_acme_authorization_json, parse_acme_order_json,
    parse_acme_problem_json,
};
use weneed_reality_server_flight::CancellationToken;

const ORDER_INTERVAL: Duration = Duration::from_millis(250);
const READY_POLLS: usize = 30;
const ISSUANCE_POLLS: usize = 40;

pub(super) fn is_problem(response: &CertHttpResponse, kind: &str) -> bool {
    response
        .body_str()
        .ok()
        .and_then(parse_acme_problem_json)
        .and_then(|p| p.problem_type)
        .as_deref()
        == Some(kind)
}

pub(super) fn poll_delay(
    session: &AcmeSession<'_>,
    response: &CertHttpResponse,
    default: Duration,
) -> Result<Duration, String> {
    let Some(raw) = response.header_first("retry-after") else {
        return Ok(default);
    };
    let now = session
        .http
        .live_reload
        .as_ref()
        .map_or_else(now_unix_secs, |live| live.ntp_clock().now_unix_secs());
    match parse_retry_after_secs(raw, now) {
        Some(seconds) => Ok(Duration::from_secs(seconds).max(default)),
        None if !raw.trim().is_empty() && raw.trim().bytes().all(|b| b.is_ascii_digit()) => {
            Err("ACME Retry-After exceeds the supported seconds range".to_owned())
        }
        None => Ok(default),
    }
}

pub(super) async fn wait_to_poll(delay: Duration, stop: &CancellationToken) -> Result<(), String> {
    let deadline = tokio::time::Instant::now()
        .checked_add(delay)
        .ok_or_else(|| "ACME Retry-After exceeds the monotonic clock range".to_owned())?;
    #[cfg(test)]
    super::acme_order_tests::observe_wait(delay);
    tokio::select! {
        biased;
        () = stop.cancelled() => Err("cancelled polling ACME resource".to_owned()),
        () = tokio::time::sleep_until(deadline) => Ok(()),
    }
}

fn checked_body<'a>(response: &'a CertHttpResponse, operation: &str) -> Result<&'a str, String> {
    if !(200..300).contains(&response.status) {
        return Err(format!(
            "ACME {operation} returned HTTP {}",
            response.status
        ));
    }
    response.body_str()
}

pub(super) fn authorization(response: &CertHttpResponse) -> Result<AcmeAuthorizationWire, String> {
    parse_acme_authorization_json(checked_body(response, "authorization")?)
}

fn parse(response: &CertHttpResponse, operation: &str) -> Result<AcmeOrderWire, String> {
    let order = parse_acme_order_json(checked_body(response, operation)?)?;
    if order.status == "invalid" {
        let detail = order
            .error
            .and_then(|e| e.detail)
            .unwrap_or_else(|| "order became invalid".to_owned());
        return Err(format!("ACME order invalid: {detail}"));
    }
    Ok(order)
}

pub(super) fn new_order(response: &CertHttpResponse) -> Result<(String, AcmeOrderWire), String> {
    let order = parse(response, "newOrder")?;
    if !matches!(order.status.as_str(), "pending" | "ready") {
        return Err(format!(
            "unexpected ACME newOrder status '{}' before CSR submission",
            order.status
        ));
    }
    let url = response
        .header_first("location")
        .filter(|url| !url.is_empty())
        .ok_or_else(|| "ACME newOrder response missing Location header".to_owned())?;
    Ok((url.to_owned(), order))
}

pub(super) async fn wait_for_ready(
    session: &mut AcmeSession<'_>,
    url: &str,
    mut order: AcmeOrderWire,
) -> Result<String, String> {
    let mut remaining = READY_POLLS;
    loop {
        match order.status.as_str() {
            "ready" => {
                return order
                    .finalize
                    .filter(|url| !url.is_empty())
                    .ok_or_else(|| "ACME ready order missing finalize URL".to_owned());
            }
            "pending" if remaining != 0 => remaining -= 1,
            "pending" => return Err("timed out waiting for ACME order to become ready".to_owned()),
            other => {
                return Err(format!(
                    "unexpected ACME order status '{other}' before CSR submission"
                ));
            }
        }
        wait_to_poll(ORDER_INTERVAL, session.stop).await?;
        let polled = session.post_signed(url, true, None).await?;
        order = parse(&polled, "order poll")?;
    }
}

pub(super) async fn finalize(
    ctx: &AcmeOrderContext<'_>,
    session: &mut AcmeSession<'_>,
    order_url: &str,
    finalize_url: &str,
    csr: &str,
) -> Result<String, String> {
    let mut response = session.post_signed(finalize_url, true, Some(csr)).await?;
    let mut submitted = true;
    let mut pending = false;
    let mut remaining = ISSUANCE_POLLS;
    loop {
        // Only this precise problem permits recovery from a failed finalize.
        // Poll the original order before deciding whether to submit again.
        let not_ready = submitted
            && response.status == 403
            && is_problem(&response, "urn:ietf:params:acme:error:orderNotReady");
        let mut delay = ORDER_INTERVAL;
        let mut resubmit = None;
        if !not_ready {
            let order = parse(&response, if submitted { "finalize" } else { "order poll" })?;
            match order.status.as_str() {
                "valid" => {
                    return order
                        .certificate
                        .filter(|url| !url.is_empty())
                        .ok_or_else(|| "ACME valid order missing certificate URL".to_owned());
                }
                "ready" => {
                    resubmit = Some(
                        order
                            .finalize
                            .filter(|url| !url.is_empty())
                            .unwrap_or_else(|| finalize_url.to_owned()),
                    );
                }
                "pending" if !pending && remaining > 0 => {
                    super::authorization::solve_pending(ctx, session, &order.authorizations)
                        .await?;
                }
                "pending" => {}
                "processing" => {
                    delay = poll_delay(session, &response, ORDER_INTERVAL)?;
                }
                other => return Err(format!("unexpected ACME issuance status '{other}'")),
            }
            pending = order.status == "pending";
        }
        if remaining == 0 {
            return Err("timed out waiting for the ACME certificate".to_owned());
        }
        remaining -= 1;
        wait_to_poll(delay, session.stop).await?;
        submitted = resubmit.is_some();
        response = if let Some(endpoint) = resubmit {
            session.post_signed(&endpoint, true, Some(csr)).await?
        } else {
            session.post_signed(order_url, true, None).await?
        };
    }
}
