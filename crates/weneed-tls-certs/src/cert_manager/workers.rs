// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::CertificateDer;
use rustls::sign::CertifiedKey;
use weneed_config_adapter::{
    CloudflareAuthPlan, NativeCloudflareOriginCaPlan, NativeLogLevel, PersistedCertMetadataWire,
    parse_cloudflare_origin_ca_json,
};
use weneed_platform_net::log_runtime::{LogRuntime, push_json_str};
use weneed_reality_server_flight::CancellationToken;

use crate::cert_crypto::{
    ManagedSigningKey, SanEntry, build_csr, build_ocsp_request, cert_validity_unix,
    extract_ocsp_responder_url, find_issuer_in_chain, now_unix_secs_with_clock, pem_encode,
    san_from_domain_pattern, verify_ocsp_response,
};
use crate::cert_http::CertHttpClient;
use crate::live_reload::{LiveReloadRegistry, LiveServerCertResolver};
use crate::raw_tls_config::certificates;

use super::store::{
    CERT_HTTP_TIMEOUT, DynamicCertSlot, OCSP_DEFAULT_REFRESH_SECS, fingerprint_cf,
    persist_issued_cert,
};
use super::{PreparedCfMeta, emit_cert_log};

// ---------- Cloudflare Origin CA Worker ----------

/// Computes the Unix timestamp at which a Cloudflare Origin CA certificate should be renewed:
/// renew once remaining validity is below `min(30 days, lifetime / 3)`, i.e. at
/// `max(issued_at + lifetime * 2 / 3, expires_at - 30 days)`, clamped to at least 60s after issuance.
pub(crate) fn cloudflare_origin_ca_renew_at(issued_at_unix: u64, expires_at_unix: u64) -> u64 {
    let life = expires_at_unix.saturating_sub(issued_at_unix);
    let two_thirds = issued_at_unix.saturating_add(life.saturating_mul(2) / 3);
    let before_30d = expires_at_unix.saturating_sub(30 * 86_400);
    two_thirds
        .max(before_30d)
        .max(issued_at_unix.saturating_add(60))
}

pub(super) async fn run_cloudflare_origin_ca_worker(
    cf: PreparedCfMeta,
    http: CertHttpClient,
    live_reload: Arc<LiveReloadRegistry>,
    log: Option<Arc<LogRuntime>>,
    stop: CancellationToken,
) {
    let fp = fingerprint_cf(&cf.plan);
    let mut backoff = Duration::from_secs(2);
    loop {
        if stop.is_cancelled() {
            break;
        }
        let now = live_reload.ntp_clock().now_unix_secs();
        let renew_at_opt = cf
            .slot
            .meta
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|m| cloudflare_origin_ca_renew_at(m.issued_at_unix, m.expires_at_unix));

        if let Some(renew_at) = renew_at_opt
            && now < renew_at
        {
            let wait_secs = (renew_at - now).min(3600);
            tokio::select! {
                biased;
                () = stop.cancelled() => break,
                () = tokio::time::sleep(Duration::from_secs(wait_secs)) => continue,
            }
        }

        match issue_cloudflare_origin_ca(&cf.plan, &http, &fp, &stop).await {
            Ok((ck, meta)) => {
                backoff = Duration::from_secs(2);
                cf.slot.set_certified_key(ck, meta, &live_reload);
                emit_cert_log(
                    log.as_ref(),
                    NativeLogLevel::Info,
                    &format!("issued Cloudflare Origin CA certificate for provider '{}'", cf.tag),
                );
            }
            Err(err) => {
                emit_cert_log(
                    log.as_ref(),
                    NativeLogLevel::Warn,
                    &format!("Cloudflare Origin CA '{}' error: {err}", cf.tag),
                );
                tokio::select! {
                    biased;
                    () = stop.cancelled() => break,
                    () = tokio::time::sleep(backoff) => {}
                }
                backoff = (backoff * 2).min(Duration::from_secs(3600));
            }
        }
    }
}

async fn issue_cloudflare_origin_ca(
    plan: &NativeCloudflareOriginCaPlan,
    http: &CertHttpClient,
    fp: &str,
    stop: &CancellationToken,
) -> Result<(CertifiedKey, PersistedCertMetadataWire), String> {
    let key = ManagedSigningKey::generate(plan.key_type)?;
    let sans: Vec<SanEntry> = plan
        .domains
        .iter()
        .map(san_from_domain_pattern)
        .collect();
    let csr_der = build_csr(&key, &sans)?;
    let csr_pem = pem_encode("CERTIFICATE REQUEST", &csr_der);

    let req_type = plan
        .key_type
        .cf_origin_request_type()
        .ok_or_else(|| "unsupported keyType for Cloudflare Origin CA".to_owned())?;
    let mut body = String::from(r#"{"hostnames":["#);
    for (idx, d) in plan.domains.iter().enumerate() {
        if idx > 0 {
            body.push(',');
        }
        push_json_str(&mut body, &d.as_pattern_string());
    }
    let _ = write!(
        body,
        r#"],"requested_validity":{},"request_type":"#,
        plan.validity_days
    );
    push_json_str(&mut body, req_type);
    body.push_str(r#","csr":"#);
    push_json_str(&mut body, &csr_pem);
    body.push('}');

    let mut headers: Vec<(&str, String)> = vec![
        ("Content-Type", "application/json".to_owned()),
        ("Accept", "application/json".to_owned()),
    ];
    match &plan.auth {
        CloudflareAuthPlan::ApiToken(tok) => {
            headers.push(("Authorization", format!("Bearer {}", tok.as_str())));
        }
        CloudflareAuthPlan::OriginCaKey(k) => {
            headers.push(("X-Auth-User-Service-Key", k.as_str().to_owned()));
        }
    }
    let header_refs: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let resp = http
        .request(
            "POST",
            "https://api.cloudflare.com/client/v4/certificates",
            &header_refs,
            Some(body.as_bytes()),
            CERT_HTTP_TIMEOUT,
            stop,
        )
        .await?;
    let text = resp.body_str()?;
    let parsed = parse_cloudflare_origin_ca_json(text)?;
    if !(200..300).contains(&resp.status) || !parsed.success {
        let msg = parsed
            .errors
            .first()
            .and_then(|e| e.message.clone())
            .unwrap_or_else(|| format!("HTTP {}", resp.status));
        return Err(format!("Cloudflare Origin CA API rejected request: {msg}"));
    }
    let result = parsed
        .result
        .ok_or_else(|| "Cloudflare Origin CA response missing result".to_owned())?;
    let chain = certificates(result.certificate.as_bytes(), 16)
        .map_err(|err| format!("invalid PEM in Cloudflare Origin CA response: {err}"))?;
    let leaf = chain
        .first()
        .ok_or_else(|| "Cloudflare Origin CA response returned empty certificate chain".to_owned())?;
    let (nb, na) = cert_validity_unix(leaf.as_ref())
        .ok_or_else(|| "failed reading issued certificate validity".to_owned())?;
    let signing_key = key.to_rustls_signing_key()?;
    let ck = CertifiedKey::new(chain, signing_key);
    ck.keys_match()
        .map_err(|_| "Cloudflare Origin CA certificate public key does not match generated CSR key".to_owned())?;

    let meta = PersistedCertMetadataWire {
        provider_kind: "cloudflareOriginCa".to_owned(),
        issued_at_unix: nb,
        expires_at_unix: na,
        domains_fingerprint: fp.to_owned(),
        ari_cert_id: None,
        ari_next_check_unix: None,
        ari_window_start_unix: None,
        ari_window_end_unix: None,
        ari_selected_renew_unix: None,
        ari_last_replaced_cert_id: None,
    };
    persist_issued_cert(&plan.data_dir, &result.certificate, key.pem_str(), &meta)?;
    Ok((ck, meta))
}

// ---------- OCSP Stapling Workers ----------

struct VerifiedOcspRefresh {
    der: Vec<u8>,
    refresh_secs: u64,
    next_update_unix: Option<u64>,
}

fn compute_ocsp_refresh_secs(now: u64, next_update_unix: Option<u64>) -> u64 {
    match next_update_unix {
        Some(nu) if nu > now + 10 => ((nu - now) / 2).clamp(10, OCSP_DEFAULT_REFRESH_SECS),
        Some(nu) if nu > now => (nu - now).max(1),
        Some(_) => 1,
        None => OCSP_DEFAULT_REFRESH_SECS,
    }
}

fn clamp_retry_before_expiry(backoff: Duration, now: u64, next_update_unix: Option<u64>) -> Duration {
    match next_update_unix {
        Some(nu) if nu > now => backoff.min(Duration::from_secs((nu - now).max(1))),
        _ => backoff,
    }
}

async fn fetch_and_verify_ocsp(
    chain: &[CertificateDer<'static>],
    http: &CertHttpClient,
    stop: &CancellationToken,
) -> Result<VerifiedOcspRefresh, String> {
    let leaf = chain
        .first()
        .ok_or_else(|| "empty cert chain for OCSP".to_owned())?;
    let ocsp_url = extract_ocsp_responder_url(leaf.as_ref())
        .ok_or_else(|| "no AIA OCSP URL on leaf certificate".to_owned())?;
    let issuer = find_issuer_in_chain(leaf.as_ref(), chain)
        .ok_or_else(|| "issuer certificate not found in chain for OCSP".to_owned())?;
    let req_der = build_ocsp_request(leaf.as_ref(), issuer.as_ref())?;
    let resp = http
        .request(
            "POST",
            &ocsp_url,
            &[
                ("Content-Type", "application/ocsp-request"),
                ("Accept", "application/ocsp-response"),
            ],
            Some(&req_der),
            CERT_HTTP_TIMEOUT,
            stop,
        )
        .await?;
    if !(200..300).contains(&resp.status) {
        return Err(format!("OCSP responder returned HTTP {}", resp.status));
    }
    let now = now_unix_secs_with_clock(http.live_reload.as_ref().map(|r| r.ntp_clock()).as_ref());
    let verified = verify_ocsp_response(&resp.body, leaf.as_ref(), issuer.as_ref(), now)?;
    let refresh_secs = compute_ocsp_refresh_secs(now, verified.next_update_unix);
    Ok(VerifiedOcspRefresh {
        der: verified.der,
        refresh_secs,
        next_update_unix: verified.next_update_unix,
    })
}

pub(super) async fn run_static_ocsp_worker(
    resolver: Arc<LiveServerCertResolver>,
    http: CertHttpClient,
    live_reload: Arc<LiveReloadRegistry>,
    log: Option<Arc<LogRuntime>>,
    stop: CancellationToken,
) {
    let reload_notify = resolver.cert_reload_notify();
    let mut backoff = Duration::from_secs(10);
    let mut active_next_update: Option<u64> = None;
    let mut last_cert_gen = resolver.cert_reload_generation();
    loop {
        if stop.is_cancelled() {
            break;
        }
        let cert_gen = resolver.cert_reload_generation();
        if cert_gen != last_cert_gen {
            last_cert_gen = cert_gen;
            backoff = Duration::from_secs(10);
            active_next_update = None;
        }
        let chain = resolver.current_chain();
        let next_wait = if let Some(leaf) = chain.first()
            && extract_ocsp_responder_url(leaf.as_ref()).is_some()
        {
            match fetch_and_verify_ocsp(&chain, &http, &stop).await {
                Ok(fetched) => {
                    if resolver.cert_reload_generation() != cert_gen {
                        continue;
                    }
                    backoff = Duration::from_secs(10);
                    active_next_update = fetched.next_update_unix;
                    resolver.bump_ocsp(Some(&live_reload), Some(fetched.der));
                    Duration::from_secs(fetched.refresh_secs)
                }
                Err(err) => {
                    let now = live_reload.ntp_clock().now_unix_secs();
                    if active_next_update.is_some_and(|nu| now >= nu) {
                        resolver.bump_ocsp(Some(&live_reload), None);
                        active_next_update = None;
                        emit_cert_log(
                            log.as_ref(),
                            NativeLogLevel::Warn,
                            &format!(
                                "OCSP stapling refresh failed past nextUpdate; cleared expired staple: {err}"
                            ),
                        );
                    } else {
                        emit_cert_log(
                            log.as_ref(),
                            NativeLogLevel::Warn,
                            &format!("OCSP stapling refresh failed: {err}"),
                        );
                    }
                    let w = clamp_retry_before_expiry(backoff, now, active_next_update);
                    backoff = (backoff * 2).min(Duration::from_mins(30));
                    w
                }
            }
        } else {
            if active_next_update.take().is_some() || resolver.current_certified_key().ocsp.is_some()
            {
                resolver.bump_ocsp(Some(&live_reload), None);
            }
            Duration::from_secs(60)
        };

        let reload_fut = reload_notify.notified();
        tokio::pin!(reload_fut);
        let _ = reload_fut.as_mut().enable();
        if resolver.cert_reload_generation() != cert_gen {
            continue;
        }
        tokio::select! {
            biased;
            () = stop.cancelled() => break,
            () = &mut reload_fut => {
                backoff = Duration::from_secs(10);
                active_next_update = None;
            }
            () = tokio::time::sleep(next_wait) => {}
        }
    }
}

pub(super) async fn run_dynamic_ocsp_worker(
    slot: Arc<DynamicCertSlot>,
    http: CertHttpClient,
    live_reload: Arc<LiveReloadRegistry>,
    log: Option<Arc<LogRuntime>>,
    stop: CancellationToken,
) {
    let mut backoff = Duration::from_secs(10);
    let mut active_next_update: Option<u64> = None;
    loop {
        if stop.is_cancelled() {
            break;
        }
        let cur = slot.current();
        let next_wait = if let Some(ck) = cur.as_ref()
            && let Some(leaf) = ck.cert.first()
            && extract_ocsp_responder_url(leaf.as_ref()).is_some()
        {
            match fetch_and_verify_ocsp(&ck.cert, &http, &stop).await {
                Ok(fetched) => {
                    let still_same_cert = slot
                        .current()
                        .is_some_and(|latest| latest.cert == ck.cert);
                    if !still_same_cert {
                        backoff = Duration::from_secs(10);
                        active_next_update = None;
                        continue;
                    }
                    backoff = Duration::from_secs(10);
                    active_next_update = fetched.next_update_unix;
                    slot.set_ocsp(Some(fetched.der), &live_reload);
                    Duration::from_secs(fetched.refresh_secs)
                }
                Err(err) => {
                    let now = live_reload.ntp_clock().now_unix_secs();
                    if active_next_update.is_some_and(|nu| now >= nu) {
                        slot.set_ocsp(None, &live_reload);
                        active_next_update = None;
                        emit_cert_log(
                            log.as_ref(),
                            NativeLogLevel::Warn,
                            &format!(
                                "OCSP stapling refresh failed for '{}' past nextUpdate; cleared expired staple: {err}",
                                slot.tag
                            ),
                        );
                    } else {
                        emit_cert_log(
                            log.as_ref(),
                            NativeLogLevel::Warn,
                            &format!("OCSP stapling refresh failed for '{}': {err}", slot.tag),
                        );
                    }
                    let w = clamp_retry_before_expiry(backoff, now, active_next_update);
                    backoff = (backoff * 2).min(Duration::from_mins(30));
                    w
                }
            }
        } else {
            if active_next_update.take().is_some()
                || slot
                    .current()
                    .is_some_and(|latest| latest.ocsp.is_some())
            {
                slot.set_ocsp(None, &live_reload);
            }
            Duration::from_secs(60)
        };

        let update_fut = slot.notify_update.notified();
        tokio::pin!(update_fut);
        let _ = update_fut.as_mut().enable();
        let cert_changed = match (cur.as_ref(), slot.current().as_ref()) {
            (Some(prev), Some(latest)) => prev.cert != latest.cert,
            (None, None) => false,
            _ => true,
        };
        if cert_changed {
            backoff = Duration::from_secs(10);
            active_next_update = None;
            continue;
        }
        tokio::select! {
            biased;
            () = stop.cancelled() => break,
            () = &mut update_fut => {
                backoff = Duration::from_secs(10);
                active_next_update = None;
            }
            () = tokio::time::sleep(next_wait) => {}
        }
    }
}
