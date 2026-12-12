// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::digest::{self, SHA256};
use aws_lc_rs::rand::SecureRandom;
use base64ct::{Base64UrlUnpadded, Encoding};
use rustls::ServerConfig;
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use weneed_config_adapter::{
    AcmeCaPlan, AcmeChallengePlan, AcmeEabPlan, AcmeIdentifierPlan, CertKeyType, NativeAcmePlan,
    NativeLogLevel, PersistedAcmeAccountWire, PersistedCertMetadataWire, ip_to_acme_arpa,
    parse_acme_account_json, parse_acme_authorization_json, parse_acme_directory_json,
    parse_acme_order_json, parse_acme_problem_json, parse_acme_renewal_info_json,
    parse_persisted_acme_account_json, parse_zerossl_eab_json,
    serialize_persisted_acme_account_json, serialize_persisted_cert_metadata_json,
};
use weneed_platform_net::log_runtime::{LogRuntime, push_json_str};
use weneed_reality_server_flight::CancellationToken;

use crate::cert_crypto::{
    ManagedSigningKey, SanEntry, alidns_percent_encode, build_csr,
    build_tls_alpn01_challenge_cert_at, cert_validity_unix, compute_ari_cert_id, now_unix_secs,
    parse_retry_after_secs, parse_rfc3339_secs,
};
use crate::cert_http::CertHttpClient;
use crate::live_reload::LiveReloadRegistry;
use crate::raw_tls_config::certificates;

use super::challenges::{
    ActiveAlpn01Challenge, CertificateProviderRegistry, normalize_http01_host,
};
use super::dns01::{cleanup_dns01_txt, provision_dns01_txt, wait_dns01_propagation};
use super::store::{
    ARI_DEFAULT_POLL_SECS, CERT_HTTP_TIMEOUT, atomic_write_bytes, atomic_write_private_key,
    fingerprint_acme, load_warm_cert, persist_issued_cert,
};
use super::{PreparedAcmeMeta, emit_cert_log};

// ---------- ACME + ARI Worker ----------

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
        let nonce = resp
            .header_first("replay-nonce")
            .ok_or_else(|| "ACME newNonce response missing Replay-Nonce header".to_owned())?
            .to_owned();
        self.nonce = Some(nonce.clone());
        Ok(nonce)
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
    ) -> Result<(u16, Option<String>, Vec<u8>), String> {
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
                        ("Accept", "application/json"),
                    ],
                    Some(jws.as_bytes()),
                    CERT_HTTP_TIMEOUT,
                    self.stop,
                )
                .await?;
            if let Some(next_nonce) = resp.header_first("replay-nonce") {
                self.nonce = Some(next_nonce.to_owned());
            }
            if resp.status == 400
                && attempt < 2
                && let Ok(text) = std::str::from_utf8(&resp.body)
                && let Some(prob) = parse_acme_problem_json(text)
                && prob
                    .problem_type
                    .as_deref()
                    .is_some_and(|t| t.ends_with(":badNonce"))
            {
                continue;
            }
            let location = resp.header_first("location").map(str::to_owned);
            return Ok((resp.status, location, resp.body));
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
                    let mut ari_poll_attempted = false;
                    let mut ari_poll_succeeded = false;
                    if let Some(ref dir) = cached_dir {
                        if let Some(ref ari_base) = dir.renewal_info {
                            ari_poll_attempted = true;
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
                                if let Ok(txt) = serialize_persisted_cert_metadata_json(&m) {
                                    let _ = atomic_write_bytes(
                                        &acme.plan.data_dir.join("cert.meta.json"),
                                        txt.as_bytes(),
                                    );
                                }
                                *acme
                                    .slot
                                    .meta
                                    .write()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                                    Some(m.clone());
                                if now >= chosen {
                                    continue;
                                }
                            }
                        }
                    } else {
                        // Directory fetch failed; apply bounded backoff before retrying ARI
                        ari_poll_attempted = true;
                    }
                    if ari_poll_attempted && !ari_poll_succeeded {
                        // Preserve any existing valid ARI schedule (`ari_selected_renew_unix`)
                        m.ari_next_check_unix = Some(now.saturating_add(ari_backoff_secs));
                        ari_backoff_secs = (ari_backoff_secs * 2).min(3600);
                        if let Ok(txt) = serialize_persisted_cert_metadata_json(&m) {
                            let _ = atomic_write_bytes(
                                &acme.plan.data_dir.join("cert.meta.json"),
                                txt.as_bytes(),
                            );
                        }
                        *acme
                            .slot
                            .meta
                            .write()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(m);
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
                // L06-06: First inspect local/shared storage to see if an updated cert already landed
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
                        if let Ok(txt) = serialize_persisted_cert_metadata_json(m) {
                            let _ = atomic_write_bytes(
                                &acme.plan.data_dir.join("cert.meta.json"),
                                txt.as_bytes(),
                            );
                        }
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

#[allow(
    clippy::too_many_lines,
    reason = "RFC 8555 single ACME order flow keeps account setup, newOrder, challenge solving, CSR finalization, and certificate download contiguous"
)]
async fn run_single_acme_order(
    ctx: &AcmeOrderContext<'_>,
    cached_dir: &mut Option<weneed_config_adapter::AcmeDirectoryWire>,
    cached_acc: &mut Option<(ManagedSigningKey, String)>,
) -> Result<AcmeOrderOutcome, String> {
    let AcmeOrderContext {
        acme,
        http,
        ext_http,
        registry,
        fp,
        replaces_cert_id,
        log,
        stop,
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
        let (k, u) = ensure_acme_account(acme, http, ext_http, &dir, stop).await?;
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
    let order_req =
        build_acme_new_order_payload(&ordered_domains, &acme.plan.profile, &dir, effective_replaces);

    let (status, order_url_opt, body) = session
        .post_signed(&dir.new_order, true, Some(&order_req))
        .await?;
    let body_text = String::from_utf8(body).map_err(|_| "ACME order response not UTF-8".to_owned())?;
    if (status == 409
        || parse_acme_problem_json(&body_text)
            .and_then(|p| p.problem_type)
            .is_some_and(|t| t.ends_with(":alreadyReplaced")))
        && let Some(replaces) = effective_replaces
    {
        return Ok(AcmeOrderOutcome::AlreadyReplaced(replaces.to_owned()));
    }
    if !(200..300).contains(&status) {
        return Err(format!("ACME newOrder returned HTTP {status}: {body_text}"));
    }
    let mut order = parse_acme_order_json(&body_text)?;
    let order_url = order_url_opt
        .ok_or_else(|| "ACME newOrder response missing Location header".to_owned())?;

    // Process each authorization
    let expected_type = match &acme.plan.challenge {
        AcmeChallengePlan::Http01 { .. } => "http-01",
        AcmeChallengePlan::TlsAlpn01 { .. } => "tls-alpn-01",
        AcmeChallengePlan::Dns01(_) => "dns-01",
    };

    for authz_url in &order.authorizations {
        let (st, _, abody) = session.post_signed(authz_url, true, None).await?;
        let atext =
            String::from_utf8(abody).map_err(|_| "ACME authz response not UTF-8".to_owned())?;
        if !(200..300).contains(&st) {
            return Err(format!("ACME authz fetch HTTP {st}: {atext}"));
        }
        let authz = parse_acme_authorization_json(&atext)?;
        if authz.status == "valid" {
            continue;
        }
        if authz.status != "pending" {
            return Err(format!(
                "ACME authorization for '{}' in status '{}'",
                authz.identifier.value, authz.status
            ));
        }
        let chal = authz
            .challenges
            .iter()
            .find(|c| c.challenge_type == expected_type)
            .ok_or_else(|| {
                format!(
                    "ACME authorization '{}' offered no '{expected_type}' challenge",
                    authz.identifier.value
                )
            })?
            .clone();
        let token = chal
            .token
            .clone()
            .ok_or_else(|| "ACME challenge missing token".to_owned())?;
        let key_auth = format!("{}.{}", token, session.account_key.jwk_thumbprint_b64url());

        match &acme.plan.challenge {
            AcmeChallengePlan::Http01 { .. } => {
                let expected_host = if authz.identifier.identifier_type == "ip" {
                    authz.identifier.value.parse::<IpAddr>().map_or_else(
                        |_| authz.identifier.value.trim().to_ascii_lowercase(),
                        |ip| ip.to_canonical().to_string(),
                    )
                } else {
                    normalize_http01_host(&authz.identifier.value).unwrap_or_else(|| {
                        authz
                            .identifier
                            .value
                            .trim()
                            .trim_end_matches('.')
                            .to_ascii_lowercase()
                    })
                };
                registry
                    .http01
                    .insert(token.clone(), expected_host.clone(), key_auth);
                let res = trigger_and_poll_authz(&mut session, &chal.url, authz_url, stop).await;
                registry.http01.remove(&token, &expected_host);
                res?;
            }
            AcmeChallengePlan::TlsAlpn01 { listen } => {
                let (san, challenge_sni, ip_ident) = if authz.identifier.identifier_type == "ip" {
                    let ip: IpAddr = authz
                        .identifier
                        .value
                        .parse()
                        .map_err(|_| "invalid IP identifier in ACME authz".to_owned())?;
                    let canon = ip.to_canonical();
                    (SanEntry::Ip(canon), ip_to_acme_arpa(canon), Some(canon))
                } else {
                    let dns = authz.identifier.value.trim_end_matches('.').to_ascii_lowercase();
                    (SanEntry::Dns(dns.clone()), dns, None)
                };
                let listener_keys: Vec<String> = if listen.is_empty() {
                    vec!["inplace".to_owned()]
                } else {
                    let uniq: BTreeSet<String> = listen.iter().map(ToString::to_string).collect();
                    uniq.into_iter().collect()
                };
                let mut l06_guards = Vec::with_capacity(listener_keys.len());
                for listener_key in &listener_keys {
                    let l06_lock = registry.alpn01.mutex_for(listener_key, &challenge_sni);
                    l06_guards.push(l06_lock.lock_owned().await);
                }

                let chal_now = http
                    .live_reload
                    .as_ref()
                    .map_or_else(now_unix_secs, |reg| reg.ntp_clock().now_unix_secs());
                let (chal_cert, chal_key) =
                    build_tls_alpn01_challenge_cert_at(&san, &key_auth, chal_now)?;
                let mut chal_srv = ServerConfig::builder_with_provider(Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_safe_default_protocol_versions()
                .map_err(|e| format!("challenge TLS config error: {e}"))?
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(SingleCertAndKey::from(CertifiedKey::new(
                    vec![chal_cert],
                    chal_key.to_rustls_signing_key()?,
                ))));
                chal_srv.alpn_protocols = vec![b"acme-tls/1".to_vec()];
                registry.alpn01.install(ActiveAlpn01Challenge {
                    provider_tag: acme.tag.clone(),
                    challenge_sni_lower: challenge_sni.clone(),
                    ip_identifier: ip_ident,
                    server_config: Arc::new(chal_srv),
                });
                let res = trigger_and_poll_authz(&mut session, &chal.url, authz_url, stop).await;
                registry.alpn01.remove(&acme.tag, &challenge_sni);
                drop(l06_guards);
                res?;
            }
            AcmeChallengePlan::Dns01(dns01) => {
                let txt_value =
                    Base64UrlUnpadded::encode_string(digest::digest(&SHA256, key_auth.as_bytes()).as_ref());
                let fqdn = match &dns01.override_domain {
                    Some(ov) => ov.as_ref().trim_end_matches('.').to_owned(),
                    None => format!(
                        "_acme-challenge.{}",
                        authz.identifier.value.trim_end_matches('.').to_ascii_lowercase()
                    ),
                };
                let cleanup_token =
                    provision_dns01_txt(dns01, ext_http, &fqdn, &txt_value, stop).await?;
                let precheck_res =
                    wait_dns01_propagation(dns01, ext_http, &fqdn, &txt_value, log, stop).await;
                let challenge_res = match precheck_res {
                    Ok(()) => trigger_and_poll_authz(&mut session, &chal.url, authz_url, stop).await,
                    Err(e) => Err(e),
                };
                cleanup_dns01_txt(dns01, ext_http, cleanup_token, log).await;
                challenge_res?;
            }
        }
    }

    // Wait for order ready (some CAs transition to ready async right after last authz)
    for _ in 0..30 {
        if order.status == "ready" || order.status == "valid" {
            break;
        }
        if order.status == "invalid" {
            let err_detail = order
                .error
                .and_then(|e| e.detail)
                .unwrap_or_else(|| "order became invalid".to_owned());
            return Err(format!("ACME order invalid: {err_detail}"));
        }
        tokio::select! {
            biased;
            () = stop.cancelled() => return Err("cancelled polling ACME order".to_owned()),
            () = tokio::time::sleep(Duration::from_millis(250)) => {}
        }
        let (st, _, obody) = session.post_signed(&order_url, true, None).await?;
        let otext = String::from_utf8(obody).map_err(|_| "ACME order poll not UTF-8".to_owned())?;
        if !(200..300).contains(&st) {
            return Err(format!("ACME order poll HTTP {st}: {otext}"));
        }
        order = parse_acme_order_json(&otext)?;
    }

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

    if order.status == "ready" {
        let finalize_url = order
            .finalize
            .as_deref()
            .ok_or_else(|| "ACME ready order missing finalize URL".to_owned())?;
        let finalize_body = format!(r#"{{"csr":"{csr_b64}"}}"#);
        let (fst, _, fbody) = session
            .post_signed(finalize_url, true, Some(&finalize_body))
            .await?;
        let ftext =
            String::from_utf8(fbody).map_err(|_| "ACME finalize response not UTF-8".to_owned())?;
        if !(200..300).contains(&fst) {
            return Err(format!("ACME finalize HTTP {fst}: {ftext}"));
        }
        order = parse_acme_order_json(&ftext)?;
    }

    for _ in 0..40 {
        if order.status == "valid" && order.certificate.is_some() {
            break;
        }
        if order.status == "invalid" {
            return Err("ACME order became invalid during finalization".to_owned());
        }
        tokio::select! {
            biased;
            () = stop.cancelled() => return Err("cancelled waiting for ACME certificate".to_owned()),
            () = tokio::time::sleep(Duration::from_millis(250)) => {}
        }
        let (st, _, obody) = session.post_signed(&order_url, true, None).await?;
        let otext = String::from_utf8(obody).map_err(|_| "ACME order poll not UTF-8".to_owned())?;
        if !(200..300).contains(&st) {
            return Err(format!("ACME order poll HTTP {st}: {otext}"));
        }
        order = parse_acme_order_json(&otext)?;
    }

    let cert_url = order
        .certificate
        .ok_or_else(|| "ACME valid order missing certificate URL".to_owned())?;
    let (cst, _, cbody) = session.post_signed(&cert_url, true, None).await?;
    let chain_pem =
        String::from_utf8(cbody).map_err(|_| "ACME certificate PEM not UTF-8".to_owned())?;
    if !(200..300).contains(&cst) {
        return Err(format!("ACME certificate download HTTP {cst}: {chain_pem}"));
    }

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
    persist_issued_cert(&acme.plan.data_dir, &chain_pem, cert_key.pem_str(), &meta)?;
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

pub(super) async fn ensure_acme_account(
    acme: &PreparedAcmeMeta,
    http: &CertHttpClient,
    ext_http: &CertHttpClient,
    dir: &weneed_config_adapter::AcmeDirectoryWire,
    stop: &CancellationToken,
) -> Result<(ManagedSigningKey, String), String> {
    let acc_key_path = acme.plan.data_dir.join("account.key");
    let acc_meta_path = acme.plan.data_dir.join("account.json");

    let key = if let Some(explicit) = &acme.initial_account_key {
        explicit.clone()
    } else if let Ok(existing_pem) = std::fs::read_to_string(&acc_key_path) {
        ManagedSigningKey::from_pem_str(&existing_pem)?
    } else {
        let generated = ManagedSigningKey::generate(CertKeyType::P256)?;
        atomic_write_private_key(&acc_key_path, generated.pem_str().as_bytes())?;
        generated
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
    let (st, loc, body) = session
        .post_signed(&dir.new_account, false, Some(&payload))
        .await?;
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
    if let Ok(json) = serialize_persisted_acme_account_json(&meta) {
        let _ = atomic_write_bytes(&acc_meta_path, json.as_bytes());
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

async fn trigger_and_poll_authz(
    session: &mut AcmeSession<'_>,
    challenge_url: &str,
    authz_url: &str,
    stop: &CancellationToken,
) -> Result<(), String> {
    let (st, _, body) = session
        .post_signed(challenge_url, true, Some("{}"))
        .await?;
    if !(200..300).contains(&st) {
        let text = String::from_utf8_lossy(&body);
        return Err(format!("ACME challenge trigger HTTP {st}: {text}"));
    }
    for _ in 0..60 {
        tokio::select! {
            biased;
            () = stop.cancelled() => return Err("cancelled polling ACME authorization".to_owned()),
            () = tokio::time::sleep(Duration::from_millis(150)) => {}
        }
        let (ast, _, abody) = session.post_signed(authz_url, true, None).await?;
        let atext = String::from_utf8(abody)
            .map_err(|_| "ACME authz poll not UTF-8".to_owned())?;
        if !(200..300).contains(&ast) {
            return Err(format!("ACME authz poll HTTP {ast}: {atext}"));
        }
        let authz = parse_acme_authorization_json(&atext)?;
        match authz.status.as_str() {
            "valid" => return Ok(()),
            "pending" | "processing" => {}
            other => {
                return Err(format!(
                    "ACME authorization failed with status '{other}'"
                ));
            }
        }
    }
    Err("timed out polling ACME authorization validity".to_owned())
}
