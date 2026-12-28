// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Authorization solving and challenge lifetime for a single ACME order.
use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use base64ct::{Base64UrlUnpadded, Encoding};
use rustls::ServerConfig;
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use weneed_config_adapter::{AcmeAuthorizationWire, ip_to_acme_arpa};

use super::{AcmeChallengePlan, AcmeOrderContext, AcmeSession, digest, order};
use crate::cert_crypto::{SanEntry, build_tls_alpn01_challenge_cert_at, now_unix_secs};
use crate::cert_manager::challenges::{ActiveAlpn01Challenge, normalize_http01_host};
use crate::cert_manager::dns01::{cleanup_dns01_txt, provision_dns01_txt, wait_dns01_propagation};

pub(super) async fn solve_pending(
    ctx: &AcmeOrderContext<'_>,
    session: &mut AcmeSession<'_>,
    authorizations: &[String],
) -> Result<(), String> {
    let AcmeOrderContext {
        acme,
        registry,
        ext_http,
        log,
        stop,
        ..
    } = *ctx;
    // Process each authorization
    let expected_type = match &acme.plan.challenge {
        AcmeChallengePlan::Http01 { .. } => "http-01",
        AcmeChallengePlan::TlsAlpn01 { .. } => "tls-alpn-01",
        AcmeChallengePlan::Dns01(_) => "dns-01",
    };

    for authz_url in authorizations {
        let auth_response = session.post_signed(authz_url, true, None).await?;
        let authz = order::authorization(&auth_response)?;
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
                let res = trigger_and_poll_authz(session, &chal.url, authz_url).await;
                registry.http01.remove(&token, &expected_host);
                res?;
            }
            AcmeChallengePlan::TlsAlpn01 { listen } => {
                solve_alpn(
                    ctx, session, authz_url, &chal.url, &authz, &key_auth, listen,
                )
                .await?;
            }
            AcmeChallengePlan::Dns01(dns01) => {
                let txt_value = Base64UrlUnpadded::encode_string(
                    digest::digest(&digest::SHA256, key_auth.as_bytes()).as_ref(),
                );
                let fqdn = match &dns01.override_domain {
                    Some(ov) => ov.as_ref().trim_end_matches('.').to_owned(),
                    None => format!(
                        "_acme-challenge.{}",
                        authz
                            .identifier
                            .value
                            .trim_end_matches('.')
                            .to_ascii_lowercase()
                    ),
                };
                let cleanup_token =
                    provision_dns01_txt(dns01, ext_http, &fqdn, &txt_value, stop).await?;
                let precheck_res =
                    wait_dns01_propagation(dns01, ext_http, &fqdn, &txt_value, log, stop).await;
                let challenge_res = match precheck_res {
                    Ok(()) => trigger_and_poll_authz(session, &chal.url, authz_url).await,
                    Err(e) => Err(e),
                };
                cleanup_dns01_txt(dns01, ext_http, cleanup_token, log).await;
                challenge_res?;
            }
        }
    }

    Ok(())
}

async fn solve_alpn(
    ctx: &AcmeOrderContext<'_>,
    session: &mut AcmeSession<'_>,
    authz_url: &str,
    challenge_url: &str,
    authz: &AcmeAuthorizationWire,
    key_auth: &str,
    listen: &[SocketAddr],
) -> Result<(), String> {
    let AcmeOrderContext {
        acme,
        registry,
        http,
        ..
    } = *ctx;
    let (san, challenge_sni, ip_ident) = if authz.identifier.identifier_type == "ip" {
        let ip: IpAddr = authz
            .identifier
            .value
            .parse()
            .map_err(|_| "invalid IP identifier in ACME authz".to_owned())?;
        let canon = ip.to_canonical();
        (SanEntry::Ip(canon), ip_to_acme_arpa(canon), Some(canon))
    } else {
        let dns = authz
            .identifier
            .value
            .trim_end_matches('.')
            .to_ascii_lowercase();
        (SanEntry::Dns(dns.clone()), dns, None)
    };
    let listener_keys: Vec<String> = if listen.is_empty() {
        vec!["inplace".to_owned()]
    } else {
        let uniq: BTreeSet<String> = listen.iter().map(ToString::to_string).collect();
        uniq.into_iter().collect()
    };
    let mut guards = Vec::with_capacity(listener_keys.len());
    for listener_key in &listener_keys {
        let lock = registry.alpn01.mutex_for(listener_key, &challenge_sni);
        let guard = tokio::select! {
            biased;
            () = ctx.stop.cancelled() => return Err("cancelled waiting for ACME listener".to_owned()),
            guard = lock.lock_owned() => guard,
        };
        guards.push(guard);
    }

    let chal_now = http
        .live_reload
        .as_ref()
        .map_or_else(now_unix_secs, |reg| reg.ntp_clock().now_unix_secs());
    let (chal_cert, chal_key) = build_tls_alpn01_challenge_cert_at(&san, key_auth, chal_now)?;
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
    let res = trigger_and_poll_authz(session, challenge_url, authz_url).await;
    registry.alpn01.remove(&acme.tag, &challenge_sni);
    drop(guards);
    res
}

async fn trigger_and_poll_authz(
    session: &mut AcmeSession<'_>,
    challenge_url: &str,
    authz_url: &str,
) -> Result<(), String> {
    let response = session.post_signed(challenge_url, true, Some("{}")).await?;
    if !(200..300).contains(&response.status) {
        return Err(format!("ACME challenge trigger HTTP {}", response.status));
    }
    for _ in 0..60 {
        order::wait_to_poll(Duration::from_millis(150), session.stop).await?;
        let response = session.post_signed(authz_url, true, None).await?;
        let authz = order::authorization(&response)?;
        match authz.status.as_str() {
            "valid" => return Ok(()),
            "pending" | "processing" => {}
            other => {
                return Err(format!("ACME authorization failed with status '{other}'"));
            }
        }
    }
    Err("timed out polling ACME authorization validity".to_owned())
}
