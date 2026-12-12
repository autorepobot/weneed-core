// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use weneed_runtime::{
    CoreVlessClientConfig, RealityClientDeadlinePolicy,
};

use super::common::{self, Config, Events, TARGET_DOMAIN, TLS_NAME, UUID};

fn write(path: &std::path::Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write as _;
    std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)?
        .write_all(bytes)
}
fn base64(bytes: &[u8], url: bool) -> String {
    let alphabet = if url {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    };
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let a = chunk[0];
        let b = chunk.get(1).copied().unwrap_or(0);
        let c = chunk.get(2).copied().unwrap_or(0);
        out.push(char::from(alphabet[usize::from(a >> 2)]));
        out.push(char::from(alphabet[usize::from((a & 3) << 4 | b >> 4)]));
        if chunk.len() > 1 {
            out.push(char::from(alphabet[usize::from((b & 15) << 2 | c >> 6)]));
        } else if !url {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(alphabet[usize::from(c & 63)]));
        } else if !url {
            out.push('=');
        }
    }
    out
}
fn pem(label: &str, bytes: &[u8]) -> Vec<u8> {
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        base64(bytes, false)
    )
    .into_bytes()
}

pub fn materials(config: &Config, events: &Events) -> io::Result<()> {
    let generated =
        rcgen::generate_simple_self_signed(vec![TLS_NAME.to_owned()]).map_err(io::Error::other)?;
    write(
        &config.certificate_file,
        &pem("CERTIFICATE", generated.cert.der()),
    )?;
    write(
        &config.key_file,
        &pem("PRIVATE KEY", &generated.signing_key.serialize_der()),
    )?;
    write(&config.output.join("certificate.der"), generated.cert.der())?;
    write(
        &config.output.join("key.pkcs8.der"),
        &generated.signing_key.serialize_der(),
    )?;
    let encryption_secret = [0x5a; 32];
    let reality_secret = [0x41; 32];
    common::write_new(
        &config.material_file,
        &json!({
            "scope":"task-generated TLS and fixed public synthetic seeds; never production credentials",
            "client_encryption":format!("mlkem768x25519plus.random.0rtt.100-35-35.{}",base64(&weneed_vless_encryption::x25519_public_key(&encryption_secret).map_err(io::Error::other)?,true)),
            "server_decryption":format!("mlkem768x25519plus.random.60s.100-35-35.{}",base64(&encryption_secret,true)),
            "reality_private_key":base64(&reality_secret,true),"reality_public_key":base64(&weneed_vless_encryption::x25519_public_key(&reality_secret).map_err(io::Error::other)?,true)
        }),
    )?;
    events.emit("MATERIALS",json!({"certificate_file":config.certificate_file,"material_file":config.material_file,"test_material":true}));
    Ok(())
}

pub fn observation_config(config: &Config) -> io::Result<Arc<rustls::ServerConfig>> {
    use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(io::Error::other)?
    .with_no_client_auth()
    .with_single_cert(
        vec![CertificateDer::from(std::fs::read(
            config.output.join("certificate.der"),
        )?)],
        PrivatePkcs8KeyDer::from(std::fs::read(config.output.join("key.pkcs8.der"))?).into(),
    )
    .map_err(io::Error::other)?;
    tls.alpn_protocols = vec![b"h2".to_vec()];
    Ok(Arc::new(tls))
}

pub fn client_dependencies(config: &Config) -> io::Result<CoreVlessClientConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(std::fs::read(
            config.output.join("certificate.der"),
        )?))
        .map_err(io::Error::other)?;
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::clone(&provider),
    )
    .build()
    .map_err(io::Error::other)?;
    let reality = RealityClientDeadlinePolicy::new(
        Duration::from_secs(8),
        Duration::from_secs(3),
        Duration::from_secs(3),
        Duration::from_millis(10),
    )
    .map_err(io::Error::other)?;
    Ok(CoreVlessClientConfig::new(
        reality,
        [26, 6, 27],
        provider,
        verifier,
    ))
}

fn native_vless_crypto(spec: &str, server: bool) -> Value {
    let parts: Vec<&str> = spec.split('.').collect();
    if parts.len() == 5 && parts[0] == "mlkem768x25519plus" && parts[3] == "100-35-35" {
        let mode = parts[1];
        let key = parts[4];
        if server {
            if let Some(secs) = parts[2]
                .strip_suffix('s')
                .and_then(|value| value.parse::<u64>().ok())
            {
                return json!({
                    "scheme": "mlkem768x25519plus",
                    "mode": mode,
                    "ticketSecs": {"min": secs, "max": secs},
                    "privateKeys": [key],
                    "padding": [{"probability": 100, "minBytes": 35, "maxBytes": 35}]
                });
            }
        } else if matches!(parts[2], "0rtt" | "1rtt") {
            return json!({
                "scheme": "mlkem768x25519plus",
                "mode": mode,
                "rtt": parts[2],
                "publicKeys": [key],
                "padding": [{"probability": 100, "minBytes": 35, "maxBytes": 35}]
            });
        }
    }
    json!(spec)
}

fn transport_and_security(
    config: &Config,
    server: bool,
    material: &Value,
) -> io::Result<(Value, Option<Value>)> {
    let multi = config.profile == "grpc-tls-vision-multi";
    let transport = if server {
        json!({"type":"grpc","settings":{"serviceName":"resource"}})
    } else {
        json!({
            "type":"grpc",
            "settings":{
                "serviceName":"resource",
                "multiMode":multi,
                "authority":"authority.grpc-resource.invalid",
                "userAgent":"grpc-resource-qualification"
            }
        })
    };
    let security = if multi {
        Some(if server {
            json!({
                "type":"tls",
                "settings":{
                    "minVersion":"1.3","maxVersion":"1.3","alpn":["h2"],
                    "certificates":[{"certFile":config.certificate_file,"keyFile":config.key_file}]
                }
            })
        } else {
            json!({
                "type":"tls",
                "settings":{
                    "serverName":TLS_NAME,"minVersion":"1.3","maxVersion":"1.3","alpn":["h2"],
                    "trust":{"caCertFiles":[config.certificate_file]}
                }
            })
        })
    } else if config.profile == "grpc-reality" {
        Some(if server {
            json!({
                "type":"reality",
                "settings":{
                    "dest":config.observation.to_string(),
                    "serverNames":[TLS_NAME],
                    "privateKey":common::text(material,"reality_private_key")?,
                    "shortIds":["1020304050607080"]
                }
            })
        } else {
            json!({
                "type":"reality",
                "settings":{
                    "fingerprint":"chrome",
                    "serverName":TLS_NAME,
                    "publicKey":common::text(material,"reality_public_key")?,
                    "shortId":"1020304050607080"
                }
            })
        })
    } else {
        None
    };
    Ok((transport, security))
}

pub fn core_config(config: &Config) -> io::Result<Value> {
    let server = config.role == "server";
    let encrypted = config.profile == "grpc-tls-vision-multi";
    let material: Value =
        serde_json::from_slice(&std::fs::read(&config.material_file)?).map_err(io::Error::other)?;
    let (transport, security) = transport_and_security(config, server, &material)?;
    if server {
        let mut user = json!({"uuid":UUID});
        let mut settings = json!({"users":[]});
        if encrypted {
            user["flow"] = json!("vision");
            settings["decryption"] =
                native_vless_crypto(common::text(&material, "server_decryption")?, true);
        }
        settings["users"] = json!([user]);
        let mut inbound = json!({
            "tag":"grpc-server",
            "protocol":"vless",
            "listen":{"address":"127.0.0.1","port":config.server.port()},
            "settings":settings,
            "transport":transport
        });
        if let Some(security) = security {
            inbound["security"] = security;
        }
        Ok(json!({
            "general":{"schema":{"major":1,"minor":0},"lifecycle":{"shutdownDrainSecs":0}},
            "inbound":[inbound],
            "dns":{
                "resolvers":[{
                    "tag":"hosts",
                    "type":"hosts",
                    "settings":{"entries":{TARGET_DOMAIN:"127.0.0.1"}}
                }],
                "final":"hosts"
            },
            "outbound":[{
                "tag":"direct",
                "protocol":"direct",
                "dial":{"domainResolver":"hosts"}
            }],
            "route":{
                "rules":[
                    {"when":{"domain":[TARGET_DOMAIN]},"action":{"type":"route","outbound":"direct"}},
                    {"action":{"type":"reject"}}
                ]
            }
        }))
    } else {
        let mut settings = json!({"uuid":UUID});
        if encrypted {
            settings["flow"] = json!("vision");
            settings["encryption"] =
                native_vless_crypto(common::text(&material, "client_encryption")?, false);
        }
        let mut outbound = json!({
            "tag":"grpc",
            "protocol":"vless",
            "server":{"address":config.server.ip().to_string(),"port":config.server.port()},
            "settings":settings,
            "transport":transport
        });
        if let Some(security) = security {
            outbound["security"] = security;
        }
        Ok(json!({
            "general":{"schema":{"major":1,"minor":0},"lifecycle":{"shutdownDrainSecs":0}},
            "inbound":[{
                "tag":"grpc-socks",
                "protocol":"socks",
                "listen":{"address":"127.0.0.1","port":config.socks.port()},
                "settings":{"versions":["5"],"udpRelay":false}
            }],
            "outbound":[outbound],
            "route":{
                "rules":[
                    {"when":{"domain":[TARGET_DOMAIN]},"action":{"type":"route","outbound":"grpc"}},
                    {"action":{"type":"reject"}}
                ]
            }
        }))
    }
}
