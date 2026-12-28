// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::{digest, rand::SecureRandom};
use base64ct::{Base64UrlUnpadded, Encoding};
use rustls::sign::CertifiedKey;
use weneed_config_adapter::{
    AcmeCaPlan, AcmeChallengePlan, AcmeEabPlan, AcmeIdentifierPlan, CertKeyType, NativeAcmePlan,
    NativeLogLevel, PersistedAcmeAccountWire, PersistedCertMetadataWire,
    parse_acme_account_json, parse_acme_directory_json,
    parse_acme_renewal_info_json,
    parse_persisted_acme_account_json, parse_zerossl_eab_json,
    serialize_persisted_acme_account_json, serialize_persisted_cert_metadata_json,
};
use weneed_platform_net::log_runtime::{LogRuntime, push_json_str};
use weneed_reality_server_flight::CancellationToken;

use crate::cert_crypto::{
    ManagedSigningKey, SanEntry, alidns_percent_encode, build_csr,
    cert_validity_unix, compute_ari_cert_id, now_unix_secs,
    parse_retry_after_secs, parse_rfc3339_secs,
};
use crate::cert_http::{CertHttpClient, CertHttpResponse};
use crate::live_reload::LiveReloadRegistry;
use crate::raw_tls_config::certificates;

use super::challenges::CertificateProviderRegistry;
use super::store::{
    ARI_DEFAULT_POLL_SECS, CERT_HTTP_TIMEOUT, atomic_write_bytes, atomic_write_private_key,
    fingerprint_acme, load_warm_cert, persist_issued_cert,
};
use super::{PreparedAcmeMeta, emit_cert_log};

mod authorization;
mod order;

// ---------- ACME + ARI Worker ----------

// RFC 8555 section 6.5.1 defines a single, nonempty base64url value.
// Validate the encoding but retain the exact field value for the next request.
fn replay_nonce(response: &CertHttpResponse) -> Option<&str> {
    let [value] = response.headers.get("replay-nonce")?.as_slice() else {
        return None;
    };
    (!value.is_empty() && Base64UrlUnpadded::decode_vec(value).is_ok()).then_some(value.as_str())
}

struct AcmeSession<'a> {
    http: &'a CertHttpClient,
    dir: weneed_config_adapter::AcmeDirectoryWire,
    account_key: ManagedSigningKey,
    kid: Option<String>,
    nonce: Option<String>,
    stop: &'a CancellationToken,
}

impl AcmeSession<'_> {
    async fn refresh_nonce(&mut self) -> Result<String, String> {
        let resp = self
            .http
            .request(
                "HEAD",
                &self.dir.new_nonce,
                &[],
                None,
                CERT_HTTP_TIMEOUT,
                self.stop,
            )
            .await?;
        if !(200..300).contains(&resp.status) {
            return Err(format!("ACME newNonce returned HTTP {}", resp.status));
        }
        replay_nonce(&resp)
            .map(str::to_owned)
            .ok_or_else(|| "ACME newNonce response missing a valid Replay-Nonce header".to_owned())
    }

    async fn get_nonce(&mut self) -> Result<String, String> {
        if let Some(n) = self.nonce.take() {
            return Ok(n);
        }
        self.refresh_nonce().await
    }

    async fn post_signed(
        &mut self,
        url: &str,
        use_kid: bool,
        payload_json: Option<&str>,
    ) -> Result<CertHttpResponse, String> {
        self.post_accepting(url, use_kid, payload_json, "application/json")
            .await
    }

    async fn post_accepting(
        &mut self,
        url: &str,
        use_kid: bool,
        payload_json: Option<&str>,
        accept: &str,
    ) -> Result<CertHttpResponse, String> {
        for attempt in 0..3 {
            let nonce = self.get_nonce().await?;
            let kid_ref = if use_kid {
                Some(
                    self.kid
                        .as_deref()
                        .ok_or_else(|| "missing ACME account kid URL".to_owned())?,
                )
            } else {
                None
            };
            let jws = self
                .account_key
                .build_acme_jws(url, &nonce, kid_ref, payload_json)?;
            let resp = self
                .http
                .request(
                    "POST",
                    url,
                    &[
                        ("Content-Type", "application/jose+json"),
                        ("Accept", accept),
                    ],
                    Some(jws.as_bytes()),
                    CERT_HTTP_TIMEOUT,
                    self.stop,
                )
                .await?;
            self.nonce = replay_nonce(&resp).map(str::to_owned);
            if resp.status == 400
                && attempt < 2
                && order::is_problem(&resp, "urn:ietf:params:acme:error:badNonce")
            {
                continue;
            }
            return Ok(resp);
        }
        Err("ACME request exceeded badNonce retries".to_owned())
    }
}

pub(super) fn unreplaced_ari_cert_id(m: &PersistedCertMetadataWire) -> Option<String> {
    m.ari_cert_id
        .as_ref()
        .filter(|cid| m.ari_last_replaced_cert_id.as_ref() != Some(*cid))
        .cloned()
}

pub(super) fn ordered_acme_domains(plan: &NativeAcmePlan) -> Vec<AcmeIdentifierPlan> {
    let mut out = Vec::with_capacity(plan.domains.len());
    let default_sn = plan.default_server_name.as_ref();
    if let Some(pos) = plan
        .domains
        .iter()
        .position(|d| d.as_display_string() == default_sn)
        && let Some(primary) = plan.domains.get(pos)
    {
        out.push(primary.clone());
        for (idx, item) in plan.domains.iter().enumerate() {
            if idx != pos {
                out.push(item.clone());
            }
        }
    } else {
        out.extend(plan.domains.iter().cloned());
    }
    out
}

#[allow(
    clippy::too_many_lines,
    reason = "ACME provider supervisor loop coordinates ARI polling, issuance, 409 alreadyReplaced recovery, and exponential backoff in one linear state machine"
)]
pub(super) async fn run_acme_provider_worker(
    acme: PreparedAcmeMeta,
    http: CertHttpClient,
    ext_http: CertHttpClient,
    registry: Arc<CertificateProviderRegistry>,
    live_reload: Arc<LiveReloadRegistry>,
    log: Option<Arc<LogRuntime>>,
    stop: CancellationToken,
) {
    let fp = fingerprint_acme(&acme.plan);
    let mut backoff = Duration::from_secs(2);
    let mut ari_backoff_secs = 60u64;
    let mut cached_dir: Option<weneed_config_adapter::AcmeDirectoryWire> = None;
    let mut cached_session_key: Option<(ManagedSigningKey, String)> = None;

    loop {
        if stop.is_cancelled() {
            break;
        }
        let now = live_reload.ntp_clock().now_unix_secs();
        let meta_snapshot = acme
            .slot
            .meta
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();

        let (need_issue, replaces_id_opt) = match &meta_snapshot {
            None => (true, None),
            Some(m) => {
                let life = m.expires_at_unix.saturating_sub(m.issued_at_unix);
                let two_thirds = m.issued_at_unix.saturating_add(life * 2 / 3);
                let rep = cached_dir
                    .as_ref()
                    .is_none_or(|d| d.renewal_info.is_some())
                    .then(|| unreplaced_ari_cert_id(m))
                    .flatten();
                if let Some(ari_renew) = m.ari_selected_renew_unix {
                    if now >= ari_renew || now >= two_thirds {
                        (true, rep)
                    } else {
                        (false, None)
                    }
                } else if now >= two_thirds {
                    (true, rep)
                } else {
                    (false, None)
                }
            }
        };

        if !need_issue {
            // Check RFC 9773 ARI only for non-expired, non-replaced certificates
            if let Some(mut m) = meta_snapshot {
                let next_ari = m.ari_next_check_unix.unwrap_or(0);
                if now < m.expires_at_unix
                    && now >= next_ari
                    && let Some(cid) = unreplaced_ari_cert_id(&m)
                {
                    if cached_dir.is_none()
                        && let Ok(d) =
                            fetch_acme_directory(&http, acme.plan.ca.directory_url(), &stop).await
                    {
                        cached_dir = Some(d);
                    }
                    let mut ari_poll_succeeded = false;
                    if let Some(ari_base) =
                        cached_dir.as_ref().and_then(|d| d.renewal_info.as_ref())
                    {
                        let ari_url = format!("{}/{}", ari_base.trim_end_matches('/'), cid);
                        if let Ok(resp) = http
                            .request(
                                "GET",
                                &ari_url,
                                &[("Accept", "application/json")],
                                None,
                                CERT_HTTP_TIMEOUT,
                                &stop,
                            )
                            .await
                            && resp.status == 200
                            && let Ok(body_str) = resp.body_str()
                            && let Ok(ari) = parse_acme_renewal_info_json(body_str)
                            && let (Ok(ws), Ok(we)) = (
                                parse_rfc3339_secs(&ari.suggested_window.start),
                                parse_rfc3339_secs(&ari.suggested_window.end),
                            )
                        {
                            let chosen = pick_uniform_window(ws, we);
                            let retry_secs = resp
                                .header_first("retry-after")
                                .and_then(|v| parse_retry_after_secs(v, now))
                                .unwrap_or(ARI_DEFAULT_POLL_SECS)
                                .clamp(5, 86_400);
                            ari_backoff_secs = 60;
                            ari_poll_succeeded = true;
                            m.ari_window_start_unix = Some(ws);
                            m.ari_window_end_unix = Some(we);
                            m.ari_selected_renew_unix = Some(chosen);
                            m.ari_next_check_unix = Some(now.saturating_add(retry_secs));
                            save_renewal_state(&acme.plan.data_dir, &m, log.as_ref());
                            *acme
                                .slot
                                .meta
                                .write()
                                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(m.clone());
                            if now >= chosen {
                                continue;
                            }
                        }
                    }
                    // Apply bounded backoff on any non-progress path (directory fetch failed, ARI poll
                    // failed, or directory omits renewalInfo) so an overdue next check never loops at 1s.
                    if !ari_poll_succeeded {
                        // Preserve any existing valid ARI schedule (`ari_selected_renew_unix`)
                        m.ari_next_check_unix = Some(now.saturating_add(ari_backoff_secs));
                        ari_backoff_secs = (ari_backoff_secs * 2).min(3600);
                        save_renewal_state(&acme.plan.data_dir, &m, log.as_ref());
                        *acme
                            .slot
                            .meta
                            .write()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(m);
                        #[cfg(test)]
                        acme_renewal_backoff_tests::observe_backoff(now, cached_dir.as_ref());
                    }
                }
            }

            let wake_in = acme
                .slot
                .meta
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
                .map_or(60, |m| {
                    let life = m.expires_at_unix.saturating_sub(m.issued_at_unix);
                    let two_thirds = m.issued_at_unix.saturating_add(life * 2 / 3);
                    let mut earliest = two_thirds.saturating_sub(now).max(1);
                    if let Some(ari_renew) = m.ari_selected_renew_unix {
                        earliest = earliest.min(ari_renew.saturating_sub(now).max(1));
                    }
                    if now < m.expires_at_unix
                        && unreplaced_ari_cert_id(m).is_some()
                        && let Some(ari_check) = m.ari_next_check_unix
                    {
                        earliest = earliest.min(ari_check.saturating_sub(now).max(1));
                    }
                    earliest.min(60)
                });
            tokio::select! {
                biased;
                () = stop.cancelled() => break,
                () = tokio::time::sleep(Duration::from_secs(wake_in)) => continue,
            }
        }

        // Perform ACME order/issuance
        let order_ctx = AcmeOrderContext {
            acme: &acme,
            http: &http,
            ext_http: &ext_http,
            registry: &registry,
            fp: &fp,
            replaces_cert_id: replaces_id_opt.as_deref(),
            log: log.as_ref(),
            stop: &stop,
        };
        match run_single_acme_order(&order_ctx, &mut cached_dir, &mut cached_session_key).await {
            Ok(AcmeOrderOutcome::Issued(issued)) => {
                let (ck, meta) = *issued;
                backoff = Duration::from_secs(2);
                ari_backoff_secs = 60;
                acme.slot.set_certified_key(ck, meta, &live_reload);
                emit_cert_log(
                    log.as_ref(),
                    NativeLogLevel::Info,
                    &format!("issued ACME certificate for provider '{}'", acme.tag),
                );
            }
            Ok(AcmeOrderOutcome::AlreadyReplaced(replaced_cid)) => {
                // First inspect local/shared storage to see if an updated cert already landed
                if let Some((disk_ck, disk_meta)) =
                    load_warm_cert(&acme.plan.data_dir, &fp, Some(&live_reload.ntp_clock()))
                    && disk_meta.ari_cert_id.as_deref() != Some(replaced_cid.as_str())
                {
                    emit_cert_log(
                        log.as_ref(),
                        NativeLogLevel::Info,
                        &format!(
                            "ACME server returned 409 alreadyReplaced for provider '{}'; adopted newer certificate from shared dataDir",
                            acme.tag
                        ),
                    );
                    backoff = Duration::from_secs(2);
                    ari_backoff_secs = 60;
                    acme.slot.set_certified_key(disk_ck, disk_meta, &live_reload);
                    continue;
                }
                emit_cert_log(
                    log.as_ref(),
                    NativeLogLevel::Warn,
                    &format!(
                        "ACME server returned 409 alreadyReplaced for provider '{}', certId='{}'; clearing replaces and backing off before retry",
                        acme.tag, replaced_cid
                    ),
                );
                {
                    let mut mguard = acme
                        .slot
                        .meta
                        .write()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if let Some(ref mut m) = *mguard {
                        m.ari_last_replaced_cert_id = Some(replaced_cid);
                        let updated = m.clone();
                        drop(mguard);
                        save_renewal_state(&acme.plan.data_dir, &updated, log.as_ref());
                    }
                }
                tokio::select! {
                    biased;
                    () = stop.cancelled() => break,
                    () = tokio::time::sleep(backoff) => {}
                }
                backoff = (backoff * 2).min(Duration::from_secs(300));
            }
            Err(err) => {
                emit_cert_log(
                    log.as_ref(),
                    NativeLogLevel::Warn,
                    &format!("ACME issuance failed for provider '{}': {err}", acme.tag),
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

enum AcmeOrderOutcome {
    Issued(Box<(CertifiedKey, PersistedCertMetadataWire)>),
    AlreadyReplaced(String),
}

async fn fetch_acme_directory(
    http: &CertHttpClient,
    url: &str,
    stop: &CancellationToken,
) -> Result<weneed_config_adapter::AcmeDirectoryWire, String> {
    let resp = http
        .request(
            "GET",
            url,
            &[("Accept", "application/json")],
            None,
            CERT_HTTP_TIMEOUT,
            stop,
        )
        .await?;
    if !(200..300).contains(&resp.status) {
        return Err(format!("ACME directory returned HTTP {}", resp.status));
    }
    parse_acme_directory_json(resp.body_str()?)
}

fn pick_uniform_window(start: u64, end: u64) -> u64 {
    if end <= start {
        return start;
    }
    let span = end - start;
    let mut bytes = [0u8; 8];
    if aws_lc_rs::rand::SystemRandom::new()
        .fill(&mut bytes)
        .is_ok()
    {
        let r = u64::from_le_bytes(bytes);
        start + (r % span)
    } else {
        start + span / 2
    }
}

struct AcmeOrderContext<'a> {
    acme: &'a PreparedAcmeMeta,
    http: &'a CertHttpClient,
    ext_http: &'a CertHttpClient,
    registry: &'a Arc<CertificateProviderRegistry>,
    fp: &'a str,
    replaces_cert_id: Option<&'a str>,
    log: Option<&'a Arc<LogRuntime>>,
    stop: &'a CancellationToken,
}

async fn run_single_acme_order(
    ctx: &AcmeOrderContext<'_>,
    cached_dir: &mut Option<weneed_config_adapter::AcmeDirectoryWire>,
    cached_acc: &mut Option<(ManagedSigningKey, String)>,
) -> Result<AcmeOrderOutcome, String> {
    let AcmeOrderContext {
        acme,
        http,
        ext_http,
        fp,
        replaces_cert_id,
        stop,
        ..
    } = *ctx;
    let dir = if let Some(d) = cached_dir {
        d.clone()
    } else {
        let d = fetch_acme_directory(http, acme.plan.ca.directory_url(), stop).await?;
        *cached_dir = Some(d.clone());
        d
    };

    let (account_key, kid) = if let Some((k, u)) = cached_acc {
        (k.clone(), u.clone())
    } else {
        let (k, u) = ensure_acme_account(acme, http, ext_http, &dir, ctx.log, stop).await?;
        *cached_acc = Some((k.clone(), u.clone()));
        (k, u)
    };

    let mut session = AcmeSession {
        http,
        dir: dir.clone(),
        account_key,
        kid: Some(kid),
        nonce: None,
        stop,
    };

    let ordered_domains = ordered_acme_domains(&acme.plan);

    let effective_replaces = dir
        .renewal_info
        .is_some()
        .then_some(replaces_cert_id)
        .flatten();
    let order_req = build_acme_new_order_payload(
        &ordered_domains,
        &acme.plan.profile,
        &dir,
        effective_replaces,
    );

    let response = session
        .post_signed(&dir.new_order, true, Some(&order_req))
        .await?;
    if response.status == 409
        && order::is_problem(&response, "urn:ietf:params:acme:error:alreadyReplaced")
        && let Some(replaces) = effective_replaces
    {
        return Ok(AcmeOrderOutcome::AlreadyReplaced(replaces.to_owned()));
    }
    let (order_url, order) = order::new_order(&response)?;

    if order.status == "pending" {
        authorization::solve_pending(ctx, &mut session, &order.authorizations).await?;
    }
    let finalize_url = order::wait_for_ready(&mut session, &order_url, order).await?;

    let cert_key = ManagedSigningKey::generate(acme.plan.key_type)?;
    let sans: Vec<SanEntry> = ordered_domains
        .iter()
        .map(|ident| match ident {
            AcmeIdentifierPlan::DnsExact(d) => SanEntry::Dns(d.clone()),
            AcmeIdentifierPlan::DnsWildcard(s) => SanEntry::Dns(format!("*.{s}")),
            AcmeIdentifierPlan::Ip(ip) => SanEntry::Ip(ip.to_canonical()),
        })
        .collect();
    let csr_der = build_csr(&cert_key, &sans)?;
    let csr_b64 = Base64UrlUnpadded::encode_string(&csr_der);

    let finalize_body = format!(r#"{{"csr":"{csr_b64}"}}"#);
    let cert_url =
        order::finalize(ctx, &mut session, &order_url, &finalize_url, &finalize_body).await?;
    let certificate = session
        .post_accepting(&cert_url, true, None, "application/pem-certificate-chain")
        .await?;
    if !(200..300).contains(&certificate.status) {
        return Err(format!(
            "ACME certificate download HTTP {}",
            certificate.status
        ));
    }
    let chain_pem = certificate.body_str()?;

    let chain = certificates(chain_pem.as_bytes(), 16)
        .map_err(|err| format!("invalid ACME certificate PEM chain: {err}"))?;
    let leaf = chain
        .first()
        .ok_or_else(|| "ACME returned empty certificate chain".to_owned())?;
    let (nb, na) = cert_validity_unix(leaf.as_ref())
        .ok_or_else(|| "failed extracting ACME certificate validity".to_owned())?;
    let ari_cert_id = dir
        .renewal_info
        .is_some()
        .then(|| compute_ari_cert_id(leaf.as_ref()))
        .flatten();
    let signing_key = cert_key.to_rustls_signing_key()?;
    let ck = CertifiedKey::new(chain, signing_key);
    ck.keys_match()
        .map_err(|_| "ACME certificate public key does not match CSR key".to_owned())?;

    let meta = PersistedCertMetadataWire {
        provider_kind: "acme".to_owned(),
        issued_at_unix: nb,
        expires_at_unix: na,
        domains_fingerprint: fp.to_owned(),
        ari_cert_id,
        ari_next_check_unix: dir.renewal_info.is_some().then(|| {
            http.live_reload
                .as_ref()
                .map_or_else(now_unix_secs, |reg| reg.ntp_clock().now_unix_secs())
        }),
        ari_window_start_unix: None,
        ari_window_end_unix: None,
        ari_selected_renew_unix: None,
        ari_last_replaced_cert_id: None,
    };
    persist_issued_cert(&acme.plan.data_dir, chain_pem, cert_key.pem_str(), &meta)?;
    Ok(AcmeOrderOutcome::Issued(Box::new((ck, meta))))
}

/// Builds an RFC 8555 / RFC 9773 `newOrder` JSON payload.
///
/// Only includes `"replaces"` when the ACME directory advertises a `renewalInfo`
/// endpoint (`dir.renewal_info.is_some()`) so strict non-ARI CAs never receive an
/// unrecognized field.
pub(super) fn build_acme_new_order_payload(
    ordered_domains: &[AcmeIdentifierPlan],
    profile: &str,
    dir: &weneed_config_adapter::AcmeDirectoryWire,
    replaces_cert_id: Option<&str>,
) -> String {
    let mut order_req = String::from(r#"{"identifiers":["#);
    for (idx, ident) in ordered_domains.iter().enumerate() {
        if idx > 0 {
            order_req.push(',');
        }
        match ident {
            AcmeIdentifierPlan::DnsExact(d) => {
                order_req.push_str(r#"{"type":"dns","value":"#);
                push_json_str(&mut order_req, d);
                order_req.push('}');
            }
            AcmeIdentifierPlan::DnsWildcard(suffix) => {
                order_req.push_str(r#"{"type":"dns","value":"#);
                push_json_str(&mut order_req, &format!("*.{suffix}"));
                order_req.push('}');
            }
            AcmeIdentifierPlan::Ip(ip) => {
                order_req.push_str(r#"{"type":"ip","value":"#);
                push_json_str(&mut order_req, &ip.to_canonical().to_string());
                order_req.push('}');
            }
        }
    }
    order_req.push(']');
    if !profile.is_empty() {
        order_req.push_str(r#","profile":"#);
        push_json_str(&mut order_req, profile);
    }
    if dir.renewal_info.is_some()
        && let Some(replaces) = replaces_cert_id
    {
        order_req.push_str(r#","replaces":"#);
        push_json_str(&mut order_req, replaces);
    }
    order_req.push('}');
    order_req
}

async fn resolve_acme_eab_credentials(
    acme: &PreparedAcmeMeta,
    ext_http: &CertHttpClient,
    dir: &weneed_config_adapter::AcmeDirectoryWire,
    stop: &CancellationToken,
) -> Result<Option<AcmeEabPlan>, String> {
    let mut eab_opt = acme.plan.external_account.clone();
    if eab_opt.is_none()
        && matches!(acme.plan.ca, AcmeCaPlan::ZeroSsl)
        && let Some(ref email) = acme.plan.email
    {
        let form = format!("email={}", alidns_percent_encode(email));
        let resp = ext_http
            .request(
                "POST",
                "https://api.zerossl.com/acme/eab-credentials-email",
                &[("Content-Type", "application/x-www-form-urlencoded")],
                Some(form.as_bytes()),
                CERT_HTTP_TIMEOUT,
                stop,
            )
            .await?;
        let z = parse_zerossl_eab_json(resp.body_str()?)?;
        if let (Some(kid), Some(hmac_key)) = (z.eab_kid, z.eab_hmac_key) {
            eab_opt = Some(AcmeEabPlan {
                key_id: kid.into_boxed_str(),
                mac_key: weneed_config_adapter::RedactedSecret::new(hmac_key),
            });
        } else {
            return Err("ZeroSSL EAB endpoint returned no credentials".to_owned());
        }
    }
    if dir
        .meta
        .as_ref()
        .and_then(|m| m.external_account_required)
        == Some(true)
        && eab_opt.is_none()
        && acme.initial_account_key.is_none()
    {
        return Err(format!(
            "ACME directory '{}' reports meta.externalAccountRequired=true, but neither externalAccount nor an existing accountKey/accountKeyFile was configured",
            acme.plan.ca.directory_url()
        ));
    }
    Ok(eab_opt)
}

fn save_renewal_state(
    dir: &std::path::Path,
    meta: &PersistedCertMetadataWire,
    log: Option<&Arc<LogRuntime>>,
) {
    if serialize_persisted_cert_metadata_json(meta)
        .and_then(|json| atomic_write_bytes(&dir.join("cert.meta.json"), json.as_bytes()))
        .is_err()
    {
        emit_cert_log(
            log,
            NativeLogLevel::Warn,
            "ACME renewal metadata could not be saved; keeping the in-memory schedule",
        );
    }
}

fn read_account_key(path: &std::path::Path) -> Result<Option<ManagedSigningKey>, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => ManagedSigningKey::from_pem_str(&zeroize::Zeroizing::new(text))
            .map(Some)
            .map_err(|_| "invalid stored ACME account key".to_owned()),
        // A dangling link is still an existing entry. Never replace one
        // just because opening its target returned NotFound.
        Err(e)
            if e.kind() == std::io::ErrorKind::NotFound
                && matches!(std::fs::symlink_metadata(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound) =>
        {
            Ok(None)
        }
        Err(_) => Err("cannot read stored ACME account key".to_owned()),
    }
}

fn automatic_account_key(path: &std::path::Path) -> Result<ManagedSigningKey, String> {
    if let Some(key) = read_account_key(path)? {
        return Ok(key);
    }
    publish_account_key(path, ManagedSigningKey::generate(CertKeyType::P256)?)
}

fn publish_account_key(
    path: &std::path::Path,
    generated: ManagedSigningKey,
) -> Result<ManagedSigningKey, String> {
    // First issuance may overlap a configuration reload in this process.
    // Recheck after generation and serialize just the initial publication.
    static PUBLISH: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let guard = PUBLISH
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(key) = read_account_key(path)? {
        return Ok(key);
    }
    atomic_write_private_key(path, generated.pem_str().as_bytes())
        .map_err(|_| "cannot save generated ACME account key".to_owned())?;
    drop(guard);
    Ok(generated)
}

pub(super) async fn ensure_acme_account(
    acme: &PreparedAcmeMeta,
    http: &CertHttpClient,
    ext_http: &CertHttpClient,
    dir: &weneed_config_adapter::AcmeDirectoryWire,
    log: Option<&Arc<LogRuntime>>,
    stop: &CancellationToken,
) -> Result<(ManagedSigningKey, String), String> {
    let acc_key_path = acme.plan.data_dir.join("account.key");
    let acc_meta_path = acme.plan.data_dir.join("account.json");

    let key = if let Some(explicit) = &acme.initial_account_key {
        explicit.clone()
    } else {
        automatic_account_key(&acc_key_path)?
    };

    let key_thumbprint = key.jwk_thumbprint_b64url();
    if let Ok(raw_acc) = std::fs::read_to_string(&acc_meta_path)
        && let Ok(parsed) = parse_persisted_acme_account_json(&raw_acc)
        && can_reuse_persisted_acme_account(&parsed, &dir.new_account, &key_thumbprint)
    {
        return Ok((key, parsed.account_url));
    }

    let eab_opt = resolve_acme_eab_credentials(acme, ext_http, dir, stop).await?;

    let mut payload = String::from(r#"{"termsOfServiceAgreed":true"#);
    if let Some(ref email) = acme.plan.email {
        payload.push_str(r#","contact":["#);
        push_json_str(&mut payload, &format!("mailto:{email}"));
        payload.push(']');
    }
    if let Some(ref eab) = eab_opt {
        let eab_jws = key.build_eab_jws_json(
            &dir.new_account,
            &eab.key_id,
            eab.mac_key.as_str(),
        )?;
        payload.push_str(r#","externalAccountBinding":"#);
        payload.push_str(&eab_jws);
    }
    payload.push('}');

    let mut session = AcmeSession {
        http,
        dir: dir.clone(),
        account_key: key.clone(),
        kid: None,
        nonce: None,
        stop,
    };
    let response = session
        .post_signed(&dir.new_account, false, Some(&payload))
        .await?;
    let st = response.status;
    let loc = response.header_first("location").map(str::to_owned);
    let body = response.body;
    let text = String::from_utf8(body).map_err(|_| "ACME newAccount not UTF-8".to_owned())?;
    if !(200..300).contains(&st) {
        return Err(format!("ACME newAccount failed HTTP {st}: {text}"));
    }
    let acc_obj = parse_acme_account_json(&text)?;
    if acc_obj.status != "valid" {
        return Err(format!("ACME account status '{}' != valid", acc_obj.status));
    }
    let account_url = loc.ok_or_else(|| "ACME newAccount missing Location header".to_owned())?;
    let meta = PersistedAcmeAccountWire {
        account_url: account_url.clone(),
        directory_url: dir.new_account.clone(),
        key_type: format!("{:?}", key.key_type()),
        key_thumbprint: Some(key_thumbprint),
    };
    if serialize_persisted_acme_account_json(&meta)
        .and_then(|json| atomic_write_bytes(&acc_meta_path, json.as_bytes()))
        .is_err()
    {
        emit_cert_log(
            log,
            NativeLogLevel::Warn,
            "ACME account metadata could not be saved; continuing with the registered account",
        );
    }
    Ok((key, account_url))
}

pub(super) fn can_reuse_persisted_acme_account(
    parsed: &PersistedAcmeAccountWire,
    new_account_url: &str,
    active_key_thumbprint: &str,
) -> bool {
    parsed.directory_url == new_account_url
        && parsed.key_thumbprint.as_deref() == Some(active_key_thumbprint)
}

#[cfg(test)]
#[path = "../unit_tests/acme_renewal_backoff_tests.rs"]
mod acme_renewal_backoff_tests;

#[cfg(test)]
#[path = "../unit_tests/acme_order_tests.rs"]
mod acme_order_tests;
