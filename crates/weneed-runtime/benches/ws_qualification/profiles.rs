// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;

use serde_json::{Value, json};

use super::common::{self, Config, Events, HTTP_HOST, TARGET_DOMAIN, TLS_NAME, UUID};

pub fn materials(config: &Config, events: &Events) -> io::Result<()> {
    let generated =
        rcgen::generate_simple_self_signed(vec![TLS_NAME.to_owned(), "127.0.0.1".to_owned()])
            .map_err(io::Error::other)?;
    let certificate = pem("CERTIFICATE", generated.cert.der());
    let key = pem("PRIVATE KEY", &generated.signing_key.serialize_der());
    write_material(&config.certificate_file, &certificate)?;
    write_material(&config.key_file, &key)?;
    let seed = [0x6b; 64];
    let public =
        weneed_vless_encryption::mlkem768_public_key_from_seed(&seed).map_err(io::Error::other)?;
    common::write_new(
        &config.material_file,
        &json!({
            "scope":"fresh qualification certificate and public static test seed",
            "client_encryption":format!("mlkem768x25519plus.native.0rtt.100-35-35.{}",base64(public.as_ref(),true)),
            "server_decryption":format!("mlkem768x25519plus.native.60s.100-35-35.{}",base64(&seed,true)),
            "tls_name":TLS_NAME
        }),
    )?;
    events.emit("MATERIALS",json!({"certificate_file":config.certificate_file,"key_file":config.key_file,"material_file":config.material_file,"test_material":true}));
    Ok(())
}

fn write_material(path: &std::path::Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write as _;
    std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)?
        .write_all(bytes)
}

fn pem(label: &str, bytes: &[u8]) -> Vec<u8> {
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        base64(bytes, false)
    )
    .into_bytes()
}

fn base64(bytes: &[u8], url: bool) -> String {
    let alphabet = if url {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    };
    let mut output = String::new();
    for chunk in bytes.chunks(3) {
        let a = chunk[0];
        let b = chunk.get(1).copied().unwrap_or(0);
        let c = chunk.get(2).copied().unwrap_or(0);
        output.push(char::from(alphabet[usize::from(a >> 2)]));
        output.push(char::from(alphabet[usize::from((a & 3) << 4 | b >> 4)]));
        if chunk.len() > 1 {
            output.push(char::from(alphabet[usize::from((b & 15) << 2 | c >> 6)]));
        } else if !url {
            output.push('=');
        }
        if chunk.len() > 2 {
            output.push(char::from(alphabet[usize::from(c & 63)]));
        } else if !url {
            output.push('=');
        }
    }
    output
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

fn transport_and_security(config: &Config, server: bool) -> (Value, Option<Value>) {
    let mut settings = json!({
        "path":"/ws-resource?token=resource",
        "host":HTTP_HOST,
        "heartbeatIntervalSecs":1,
        "maxEarlyDataBytes":4096
    });
    if !server {
        settings["headers"] = json!({"User-Agent":"ws-resource-qualification"});
    }
    let transport = json!({"type":"ws","settings":settings});
    let security = (config.profile == "wss-vision").then(|| {
        if server {
            json!({
                "type":"tls",
                "settings":{
                    "minVersion":"1.3","maxVersion":"1.3","alpn":["http/1.1"],
                    "certificates":[{"certFile":config.certificate_file,"keyFile":config.key_file}]
                }
            })
        } else {
            json!({
                "type":"tls",
                "settings":{
                    "serverName":TLS_NAME,"minVersion":"1.3","maxVersion":"1.3","alpn":["http/1.1"],
                    "trust":{"caCertFiles":[config.certificate_file]}
                }
            })
        }
    });
    (transport, security)
}

pub fn core_config(config: &Config) -> io::Result<Value> {
    let server = config.role == "server";
    let complex = config.profile == "wss-vision";
    let material: Value =
        serde_json::from_slice(&std::fs::read(&config.material_file)?).map_err(io::Error::other)?;
    let (transport, security) = transport_and_security(config, server);
    if server {
        let mut user = json!({"uuid":UUID});
        let mut settings = json!({"users":[]});
        if complex {
            user["flow"] = json!("vision");
            settings["decryption"] =
                native_vless_crypto(common::text(&material, "server_decryption")?, true);
        }
        settings["users"] = json!([user]);
        let mut inbound = json!({
            "tag":"ws-server",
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
        if complex {
            settings["flow"] = json!("vision");
            settings["encryption"] =
                native_vless_crypto(common::text(&material, "client_encryption")?, false);
        }
        let mut outbound = json!({
            "tag":"ws",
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
                "tag":"ws-socks",
                "protocol":"socks",
                "listen":{"address":"127.0.0.1","port":config.socks.port()},
                "settings":{"versions":["5"],"udpRelay":false}
            }],
            "outbound":[outbound],
            "route":{
                "rules":[
                    {"when":{"domain":[TARGET_DOMAIN]},"action":{"type":"route","outbound":"ws"}},
                    {"action":{"type":"reject"}}
                ]
            }
        }))
    }
}
