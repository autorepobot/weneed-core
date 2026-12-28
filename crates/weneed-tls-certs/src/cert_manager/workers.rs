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
    run_ocsp_worker(OcspTarget::Static(resolver), http, live_reload, log, stop).await;
}

pub(super) async fn run_dynamic_ocsp_worker(
    slot: Arc<DynamicCertSlot>,
    http: CertHttpClient,
    live_reload: Arc<LiveReloadRegistry>,
    log: Option<Arc<LogRuntime>>,
    stop: CancellationToken,
) {
    run_ocsp_worker(OcspTarget::Dynamic(slot), http, live_reload, log, stop).await;
}

enum OcspTarget {
    Static(Arc<LiveServerCertResolver>),
    Dynamic(Arc<DynamicCertSlot>),
}

impl OcspTarget {
    fn notifier(&self) -> Arc<tokio::sync::Notify> {
        match self {
            Self::Static(resolver) => resolver.cert_reload_notify(),
            Self::Dynamic(slot) => Arc::clone(&slot.notify_update),
        }
    }

    fn current(&self) -> Option<Arc<CertifiedKey>> {
        match self {
            Self::Static(resolver) => Some(resolver.current_certified_key()),
            Self::Dynamic(slot) => slot.current(),
        }
    }

    fn publish(
        &self,
        expected: &Arc<CertifiedKey>,
        der: Option<Vec<u8>>,
        live: &LiveReloadRegistry,
    ) -> bool {
        match self {
            Self::Static(resolver) => resolver.set_ocsp_if_current(expected, Some(live), der),
            Self::Dynamic(slot) => slot.set_ocsp_if_current(expected, der, live),
        }
    }
}

struct RefreshSchedule {
    backoff: Duration,
    expires: Option<u64>,
}

impl RefreshSchedule {
    const INITIAL: Self = Self {
        backoff: Duration::from_secs(10),
        expires: None,
    };

    async fn refresh(
        &mut self,
        target: &OcspTarget,
        http: &CertHttpClient,
        live: &LiveReloadRegistry,
        log: Option<&Arc<LogRuntime>>,
        stop: &CancellationToken,
    ) -> Option<Duration> {
        let Some(key) = target.current() else {
            return Some(Duration::from_secs(60));
        };
        if key
            .cert
            .first()
            .and_then(|leaf| extract_ocsp_responder_url(leaf.as_ref()))
            .is_none()
        {
            self.expires = None;
            return target
                .publish(&key, None, live)
                .then_some(Duration::from_secs(60));
        }
        match fetch_and_verify_ocsp(&key.cert, http, stop).await {
            Ok(fetched) => {
                if !target.publish(&key, Some(fetched.der), live) {
                    return None;
                }
                self.backoff = Self::INITIAL.backoff;
                self.expires = fetched.next_update_unix;
                Some(Duration::from_secs(fetched.refresh_secs))
            }
            Err(error) => {
                let now = live.ntp_clock().now_unix_secs();
                let expired = self.expires.is_some_and(|expiry| now >= expiry);
                if expired {
                    if !target.publish(&key, None, live) {
                        return None;
                    }
                    self.expires = None;
                }
                let label = match target {
                    OcspTarget::Static(_) => "static certificate",
                    OcspTarget::Dynamic(slot) => slot.tag.as_ref(),
                };
                let detail = if expired {
                    " past nextUpdate; cleared expired staple"
                } else {
                    ""
                };
                emit_cert_log(
                    log,
                    NativeLogLevel::Warn,
                    &format!("OCSP stapling refresh failed for '{label}'{detail}: {error}"),
                );
                let wait = clamp_retry_before_expiry(self.backoff, now, self.expires);
                self.backoff = (self.backoff * 2).min(Duration::from_mins(30));
                Some(wait)
            }
        }
    }
}

async fn run_ocsp_worker(
    target: OcspTarget,
    http: CertHttpClient,
    live: Arc<LiveReloadRegistry>,
    log: Option<Arc<LogRuntime>>,
    stop: CancellationToken,
) {
    let notifier = target.notifier();
    'generation: while !stop.is_cancelled() {
        // Arm before taking any snapshot and stay registered across both
        // HTTP requests and retries. A new identity starts its own schedule.
        let changed = notifier.notified();
        tokio::pin!(changed);
        if changed.as_mut().enable() {
            continue;
        }
        let mut schedule = RefreshSchedule::INITIAL;
        loop {
            let wait = tokio::select! {
                biased;
                () = stop.cancelled() => return,
                () = &mut changed => continue 'generation,
                wait = schedule.refresh(&target, &http, &live, log.as_ref(), &stop) => wait,
            };
            let Some(wait) = wait else {
                continue 'generation;
            };
            tokio::select! {
                biased;
                () = stop.cancelled() => return,
                () = &mut changed => continue 'generation,
                () = tokio::time::sleep(wait) => {}
            }
        }
    }
}
