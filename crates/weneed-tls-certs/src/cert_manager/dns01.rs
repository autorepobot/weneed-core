// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aws_lc_rs::rand::SecureRandom;
use base64ct::{Base64UrlUnpadded, Encoding};
use weneed_config_adapter::{
    AcmeDns01Plan, AcmeDns01ProviderPlan, NativeLogLevel, parse_acme_dns_update_json,
    parse_alidns_describe_domain_records_json, parse_alidns_record_mutation_json,
    parse_cloudflare_dns_record_create_json, parse_cloudflare_generic_json,
    parse_cloudflare_zones_json,
};
use weneed_platform_net::log_runtime::{LogRuntime, push_json_str};
use weneed_reality_server_flight::CancellationToken;

use crate::cert_crypto::{
    alidns_percent_encode, alidns_sign_query, format_rfc3339_secs, now_unix_secs_with_clock,
};
use crate::cert_http::{CertHttpClient, default_dns01_resolvers, query_dns_txt_records_with_client};

use super::emit_cert_log;
use super::store::CERT_HTTP_TIMEOUT;

// ---------- DNS-01 Providers & Propagation Precheck ----------

pub(super) enum Dns01CleanupToken {
    Cloudflare { zone_id: String, record_id: String },
    AliDns { record_id: String },
    None,
}

pub(super) async fn provision_dns01_txt(
    dns01: &AcmeDns01Plan,
    http: &CertHttpClient,
    fqdn: &str,
    txt_value: &str,
    stop: &CancellationToken,
) -> Result<Dns01CleanupToken, String> {
    match &dns01.provider {
        AcmeDns01ProviderPlan::Cloudflare {
            api_token,
            zone_token,
        } => {
            provision_cloudflare_txt(
                api_token.as_str(),
                zone_token
                    .as_ref()
                    .map(weneed_config_adapter::RedactedSecret::as_str),
                dns01.ttl_secs,
                http,
                fqdn,
                txt_value,
                stop,
            )
            .await
        }
        AcmeDns01ProviderPlan::AliDns {
            access_key_id,
            access_key_secret,
            region_id,
            security_token,
        } => {
            let creds = AliDnsCredentials {
                access_key_id,
                access_key_secret: access_key_secret.as_str(),
                region_id: region_id.as_deref(),
                security_token: security_token
                    .as_ref()
                    .map(weneed_config_adapter::RedactedSecret::as_str),
            };
            let record = Dns01TxtRecord {
                fqdn,
                txt_value,
                ttl_secs: dns01.ttl_secs,
            };
            provision_alidns_txt(&creds, &record, http, stop).await
        }
        AcmeDns01ProviderPlan::AcmeDns {
            username,
            password,
            subdomain,
            server_url,
            ..
        } => {
            provision_acme_dns_txt(
                username.as_ref(),
                password.as_str(),
                subdomain,
                server_url,
                http,
                txt_value,
                stop,
            )
            .await
        }
    }
}

async fn provision_cloudflare_txt(
    api_token: &str,
    zone_token: Option<&str>,
    ttl_secs: u64,
    http: &CertHttpClient,
    fqdn: &str,
    txt_value: &str,
    stop: &CancellationToken,
) -> Result<Dns01CleanupToken, String> {
    let zone_bearer = format!("Bearer {}", zone_token.unwrap_or(api_token));
    let mut found_zone: Option<String> = None;
    let labels: Vec<&str> = fqdn.split('.').collect();
    for start in 0..labels.len().saturating_sub(1) {
        let Some(tail) = labels.get(start..) else {
            break;
        };
        let candidate = tail.join(".");
        let url = format!(
            "https://api.cloudflare.com/client/v4/zones?name={}&status=active",
            alidns_percent_encode(&candidate)
        );
        let resp = http
            .request(
                "GET",
                &url,
                &[
                    ("Authorization", &zone_bearer),
                    ("Accept", "application/json"),
                ],
                None,
                CERT_HTTP_TIMEOUT,
                stop,
            )
            .await?;
        if (200..300).contains(&resp.status)
            && let Ok(parsed) = parse_cloudflare_zones_json(resp.body_str()?)
            && parsed.success
            && let Some(zone) = parsed.result.first()
        {
            found_zone = Some(zone.id.clone());
            break;
        }
    }
    let zone_id =
        found_zone.ok_or_else(|| format!("Cloudflare zone lookup failed for '{fqdn}'"))?;
    let mut payload = String::from(r#"{"type":"TXT","name":"#);
    push_json_str(&mut payload, fqdn);
    payload.push_str(r#","content":"#);
    push_json_str(&mut payload, txt_value);
    let _ = write!(payload, r#","ttl":{ttl_secs}}}"#);
    let record_bearer = format!("Bearer {api_token}");
    let create_url = format!("https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records");
    let resp = http
        .request(
            "POST",
            &create_url,
            &[
                ("Authorization", &record_bearer),
                ("Content-Type", "application/json"),
                ("Accept", "application/json"),
            ],
            Some(payload.as_bytes()),
            CERT_HTTP_TIMEOUT,
            stop,
        )
        .await?;
    let parsed = parse_cloudflare_dns_record_create_json(resp.body_str()?)?;
    if !(200..300).contains(&resp.status) || !parsed.success {
        return Err(format!(
            "Cloudflare DNS TXT creation failed HTTP {}",
            resp.status
        ));
    }
    let rec_id = parsed
        .result
        .map(|r| r.id)
        .ok_or_else(|| "Cloudflare DNS create missing record id".to_owned())?;
    Ok(Dns01CleanupToken::Cloudflare {
        zone_id,
        record_id: rec_id,
    })
}

struct AliDnsCredentials<'a> {
    access_key_id: &'a str,
    access_key_secret: &'a str,
    region_id: Option<&'a str>,
    security_token: Option<&'a str>,
}

struct Dns01TxtRecord<'a> {
    fqdn: &'a str,
    txt_value: &'a str,
    ttl_secs: u64,
}

async fn provision_alidns_txt(
    creds: &AliDnsCredentials<'_>,
    record: &Dns01TxtRecord<'_>,
    http: &CertHttpClient,
    stop: &CancellationToken,
) -> Result<Dns01CleanupToken, String> {
    let AliDnsCredentials {
        access_key_id,
        access_key_secret,
        region_id,
        security_token,
    } = *creds;
    let Dns01TxtRecord {
        fqdn,
        txt_value,
        ttl_secs,
    } = *record;
    let labels: Vec<&str> = fqdn.split('.').collect();
    let mut matched_domain_and_rr: Option<(String, String)> = None;
    for split_idx in 1..labels.len() {
        let Some((rr_slice, dom_slice)) = labels.split_at_checked(split_idx) else {
            break;
        };
        let domain_candidate = dom_slice.join(".");
        let rr_candidate = rr_slice.join(".");
        let query = build_alidns_signed_query(
            access_key_id,
            access_key_secret,
            region_id,
            security_token,
            http.live_reload.as_ref().map(|r| r.ntp_clock()).as_ref(),
            &[
                ("Action", "DescribeDomainRecords"),
                ("DomainName", &domain_candidate),
                ("PageSize", "1"),
            ],
        )?;
        let url = format!("https://alidns.aliyuncs.com/?{query}");
        let resp = http
            .request("GET", &url, &[], None, CERT_HTTP_TIMEOUT, stop)
            .await?;
        if let Ok(parsed) = parse_alidns_describe_domain_records_json(resp.body_str()?)
            && parsed.code.is_none()
        {
            matched_domain_and_rr = Some((domain_candidate, rr_candidate));
            break;
        }
    }
    let (domain_name, rr) = matched_domain_and_rr.unwrap_or_else(|| {
        if let Some(split_at) = labels.len().checked_sub(2)
            && let Some((rr_slice, dom_slice)) = labels.split_at_checked(split_at)
        {
            (dom_slice.join("."), rr_slice.join("."))
        } else {
            (fqdn.to_owned(), "@".to_owned())
        }
    });
    let ttl_str = ttl_secs.max(600).to_string();
    let query = build_alidns_signed_query(
        access_key_id,
        access_key_secret,
        region_id,
        security_token,
        http.live_reload.as_ref().map(|r| r.ntp_clock()).as_ref(),
        &[
            ("Action", "AddDomainRecord"),
            ("DomainName", &domain_name),
            ("RR", &rr),
            ("Type", "TXT"),
            ("Value", txt_value),
            ("TTL", &ttl_str),
        ],
    )?;
    let url = format!("https://alidns.aliyuncs.com/?{query}");
    let resp = http
        .request("GET", &url, &[], None, CERT_HTTP_TIMEOUT, stop)
        .await?;
    let parsed = parse_alidns_record_mutation_json(resp.body_str()?)?;
    if !(200..300).contains(&resp.status) || parsed.code.is_some() {
        return Err(format!(
            "Alidns AddDomainRecord failed: {:?}",
            parsed.message
        ));
    }
    let record_id = parsed
        .record_id
        .ok_or_else(|| "Alidns AddDomainRecord missing RecordId".to_owned())?;
    Ok(Dns01CleanupToken::AliDns { record_id })
}

async fn provision_acme_dns_txt(
    username: &str,
    password: &str,
    subdomain: &str,
    server_url: &str,
    http: &CertHttpClient,
    txt_value: &str,
    stop: &CancellationToken,
) -> Result<Dns01CleanupToken, String> {
    let url = format!("{}/update", server_url.trim_end_matches('/'));
    let mut body = String::from(r#"{"subdomain":"#);
    push_json_str(&mut body, subdomain);
    body.push_str(r#","txt":"#);
    push_json_str(&mut body, txt_value);
    body.push('}');
    let resp = http
        .request(
            "POST",
            &url,
            &[
                ("X-Api-User", username),
                ("X-Api-Key", password),
                ("Content-Type", "application/json"),
            ],
            Some(body.as_bytes()),
            CERT_HTTP_TIMEOUT,
            stop,
        )
        .await?;
    let parsed = parse_acme_dns_update_json(resp.body_str()?)?;
    if !(200..300).contains(&resp.status) || parsed.error.is_some() {
        return Err(format!("acme-dns update failed: {:?}", parsed.error));
    }
    Ok(Dns01CleanupToken::None)
}

pub(super) async fn cleanup_dns01_txt(
    dns01: &AcmeDns01Plan,
    http: &CertHttpClient,
    token: Dns01CleanupToken,
    log: Option<&Arc<LogRuntime>>,
) {
    let cancel = CancellationToken::new();
    match (token, &dns01.provider) {
        (
            Dns01CleanupToken::Cloudflare { zone_id, record_id },
            AcmeDns01ProviderPlan::Cloudflare { api_token, .. },
        ) => {
            let bearer = format!("Bearer {}", api_token.as_str());
            let url = format!(
                "https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records/{record_id}"
            );
            match http
                .request(
                    "DELETE",
                    &url,
                    &[("Authorization", &bearer)],
                    None,
                    CERT_HTTP_TIMEOUT,
                    &cancel,
                )
                .await
            {
                Ok(r) if parse_cloudflare_generic_json(&String::from_utf8_lossy(&r.body))
                    .is_ok_and(|g| g.success) => {}
                other => emit_cert_log(
                    log,
                    NativeLogLevel::Warn,
                    &format!("Cloudflare DNS-01 cleanup warning: {other:?}"),
                ),
            }
        }
        (
            Dns01CleanupToken::AliDns { record_id },
            AcmeDns01ProviderPlan::AliDns {
                access_key_id,
                access_key_secret,
                region_id,
                security_token,
            },
        ) => {
            if let Ok(query) = build_alidns_signed_query(
                access_key_id,
                access_key_secret.as_str(),
                region_id.as_deref(),
                security_token
                    .as_ref()
                    .map(weneed_config_adapter::RedactedSecret::as_str),
                http.live_reload.as_ref().map(|r| r.ntp_clock()).as_ref(),
                &[("Action", "DeleteDomainRecord"), ("RecordId", &record_id)],
            ) {
                let url = format!("https://alidns.aliyuncs.com/?{query}");
                let _ = http
                    .request("GET", &url, &[], None, CERT_HTTP_TIMEOUT, &cancel)
                    .await;
            }
        }
        _ => {}
    }
}

pub(super) fn build_alidns_signed_query(
    access_key_id: &str,
    access_key_secret: &str,
    region_id: Option<&str>,
    security_token: Option<&str>,
    ntp_clock: Option<&Arc<weneed_platform_net::NtpClock>>,
    action_params: &[(&str, &str)],
) -> Result<String, String> {
    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SystemRandom::new()
        .fill(&mut rnd)
        .map_err(|_| "failed generating Alidns SignatureNonce".to_owned())?;
    let nonce_str = Base64UrlUnpadded::encode_string(&rnd);
    let ts_str = format_rfc3339_secs(now_unix_secs_with_clock(ntp_clock));

    let mut pairs: Vec<(&str, &str)> = vec![
        ("Format", "JSON"),
        ("Version", "2015-01-09"),
        ("AccessKeyId", access_key_id),
        ("SignatureMethod", "HMAC-SHA1"),
        ("Timestamp", &ts_str),
        ("SignatureVersion", "1.0"),
        ("SignatureNonce", &nonce_str),
    ];
    if let Some(rid) = region_id.filter(|s| !s.is_empty()) {
        pairs.push(("RegionId", rid));
    }
    if let Some(st) = security_token {
        pairs.push(("SecurityToken", st));
    }
    pairs.extend_from_slice(action_params);
    let sig = alidns_sign_query(access_key_secret, &pairs);
    pairs.push(("Signature", &sig));
    Ok(pairs
        .iter()
        .map(|(k, v)| format!("{}={}", alidns_percent_encode(k), alidns_percent_encode(v)))
        .collect::<Vec<_>>()
        .join("&"))
}

/// Waits until `expected_txt` is visible for `fqdn` across configured DNS-01 resolvers.
///
/// # Errors
///
/// Returns an error string if cancelled or if the propagation timeout elapses
/// before all resolvers observe `expected_txt`.
pub async fn wait_dns01_propagation(
    dns01: &AcmeDns01Plan,
    http: &CertHttpClient,
    fqdn: &str,
    expected_txt: &str,
    log: Option<&Arc<LogRuntime>>,
    stop: &CancellationToken,
) -> Result<(), String> {
    if dns01.propagation_delay_secs > 0 {
        let delay_deadline = dns01_deadline(dns01.propagation_delay_secs, "propagationDelaySecs")?;
        tokio::select! {
            biased;
            () = stop.cancelled() => return Err("cancelled waiting DNS-01 propagationDelay".to_owned()),
            () = tokio::time::sleep_until(delay_deadline.into()) => {}
        }
    }
    if dns01.propagation_timeout_secs == 0 {
        return Ok(());
    }
    let resolvers: Vec<SocketAddr> = if dns01.resolvers.is_empty() {
        default_dns01_resolvers(http.detour_index.is_none())
    } else {
        dns01.resolvers.to_vec()
    };
    let deadline = dns01_deadline(dns01.propagation_timeout_secs, "propagationTimeoutSecs")?;
    loop {
        if stop.is_cancelled() {
            return Err("cancelled during DNS-01 propagation precheck".to_owned());
        }
        let mut all_seen = true;
        for &server in &resolvers {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                all_seen = false;
                break;
            }
            let q_timeout = rem.min(Duration::from_secs(3));
            match query_dns_txt_records_with_client(http, server, fqdn, q_timeout, stop).await {
                Ok(records) if records.iter().any(|r| r == expected_txt) => {}
                Ok(_) => {
                    all_seen = false;
                    break;
                }
                Err(err) => {
                    emit_cert_log(
                        log,
                        NativeLogLevel::Debug,
                        &format!("DNS-01 TXT precheck query to {server} for '{fqdn}': {err}"),
                    );
                    all_seen = false;
                    break;
                }
            }
        }
        if all_seen {
            return Ok(());
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(format!(
                "DNS-01 TXT record '{fqdn}' not observed at configured resolvers before propagationTimeout"
            ));
        }
        let pause = rem.min(Duration::from_millis(500));
        tokio::select! {
            biased;
            () = stop.cancelled() => return Err("cancelled waiting DNS-01 TXT propagation".to_owned()),
            () = tokio::time::sleep(pause) => {}
        }
    }
}

fn dns01_deadline(seconds: u64, field: &str) -> Result<Instant, String> {
    Instant::now()
        .checked_add(Duration::from_secs(seconds))
        .ok_or_else(|| format!("dns01.{field} exceeds the platform deadline range"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns01_deadlines_reject_unrepresentable_delays_and_timeouts() {
        for field in ["propagationDelaySecs", "propagationTimeoutSecs"] {
            assert!(dns01_deadline(u64::MAX, field).is_err());
            assert!(dns01_deadline(1, field).is_ok());
        }
    }
}
