// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Exercise the real dispatch loop and DNS owner using local hosts and byte streams.

use std::io;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex, split};
use tokio::sync::watch;

use super::connection::read_dbus_message;
use super::message::{
    DbusMessage, MSG_ERROR, MSG_METHOD_RETURN, encode_method_call, encode_method_return,
};
use super::methods::{decode_hostname_result, decode_record_result};
use super::service_loop::serve;
use super::wire::WireWriter;
use super::{MANAGER, RESOLVED_NAME, RESOLVED_PATH};
use crate::config_driven_dns::{
    ConfiguredNetworkParts, prepare_dns_plan_with_remote_and_quic,
    spawn_configured_network_with_platform,
};

fn hosts_owner() -> ConfiguredNetworkParts {
    let document = serde_json::json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"local","protocol":"socks","listen":{"address":"127.0.0.1","port":10860},
                    "settings":{"versions":["5"],"udpRelay":false}}],
        "outbound":[{"tag":"direct","protocol":"direct"}],
        "dns":{"resolvers":[{"tag":"hosts","type":"hosts","settings":{
                "ttlSecs":60,"entries":{"unit.example":"192.0.2.42"}}}],"final":"hosts"},
        "route":{"final":"direct"}
    });
    let configured = weneed_config_adapter::parse_native_config_json(&document.to_string())
        .expect("valid local hosts configuration");
    let prepared = prepare_dns_plan_with_remote_and_quic(configured.dns(), configured.quic())
        .expect("prepare hosts only");
    let platform = crate::PlatformNetwork::new(
        std::sync::Arc::new(crate::AllowAllSocketPolicy),
        crate::PlatformNetworkCoverage::all(),
    );
    spawn_configured_network_with_platform(&prepared, platform).expect("start hosts-only owner")
}

fn question(serial: u32, family: Option<i32>) -> io::Result<Vec<u8>> {
    let mut w = WireWriter::new();
    w.write_i32(7);
    w.write_string("unit.example")?;
    let (method, sig) = if let Some(value) = family {
        w.write_i32(value);
        ("ResolveHostname", "isit")
    } else {
        w.write_u16(1);
        w.write_u16(1);
        ("ResolveRecord", "isqqt")
    };
    w.write_u64(0);
    encode_method_call(
        serial,
        RESOLVED_NAME,
        RESOLVED_PATH,
        MANAGER,
        method,
        Some(sig),
        w.finish(),
    )
}

fn control(msg: &DbusMessage, serial: u32) -> io::Result<Vec<u8>> {
    assert_eq!(msg.fields.member.as_deref(), Some("ResetServerFeatures"));
    encode_method_return(serial, msg.serial, None, None, Vec::new())
}

#[tokio::test]
async fn service_orders_control_and_lookup_replies_without_a_system_bus() -> io::Result<()> {
    let parts = hosts_owner();
    let (mut peer, transport) = duplex(256);
    let (reader, writer) = split(transport);
    let (stop, notification) = watch::channel(false);
    let runner = serve(
        reader,
        writer,
        3,
        &parts.resolver.shared,
        notification,
        control,
    );
    let calls = async {
        peer.write_all(&encode_method_call(
            41,
            RESOLVED_NAME,
            RESOLVED_PATH,
            MANAGER,
            "ResetServerFeatures",
            None,
            vec![],
        )?)
        .await?;
        let ok = read_dbus_message(&mut peer).await?;
        assert_eq!(
            (ok.msg_type, ok.serial, ok.fields.reply_serial),
            (MSG_METHOD_RETURN, 3, Some(41))
        );
        peer.write_all(&question(42, Some(2))?).await?;
        let host = read_dbus_message(&mut peer).await?;
        assert_eq!((host.serial, host.fields.reply_serial), (4, Some(42)));
        assert_eq!(host.fields.signature.as_deref(), Some("a(iiay)st"));
        let (ips, name, flags) = decode_hostname_result(host.endian, &host.body)?;
        assert_eq!(ips, [(7, 2, vec![192, 0, 2, 42])]);
        assert_eq!((name.as_str(), flags), ("unit.example", 1));
        peer.write_all(&question(43, None)?).await?;
        let answer = read_dbus_message(&mut peer).await?;
        assert_eq!((answer.serial, answer.fields.reply_serial), (5, Some(43)));
        assert_eq!(answer.fields.signature.as_deref(), Some("a(iqqay)t"));
        let (records, flags) = decode_record_result(answer.endian, &answer.body)?;
        assert_eq!(flags, 1);
        let mut expected = b"\x04unit\x07example\0".to_vec();
        expected.extend([0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 42]);
        assert_eq!(records, [(7, 1, 1, expected)]);
        peer.write_all(&question(44, Some(-1))?).await?;
        let error = read_dbus_message(&mut peer).await?;
        assert_eq!(
            (error.msg_type, error.serial, error.fields.reply_serial),
            (MSG_ERROR, 6, Some(44))
        );
        assert_eq!(
            error.fields.error_name.as_deref(),
            Some("org.freedesktop.DBus.Error.InvalidArgs")
        );
        stop.send(true).expect("cancel running service");
        assert_eq!(peer.read(&mut [0; 1]).await?, 0);
        Ok::<(), io::Error>(())
    };
    let ((), result) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(runner, calls)
    })
    .await
    .expect("control or lookup did not complete");
    parts.owner.finish().expect("join hosts-only owner");
    result
}

#[tokio::test]
async fn cancellation_joins_a_lookup_blocked_by_reply_backpressure() -> io::Result<()> {
    let parts = hosts_owner();
    let (mut peer, transport) = duplex(16);
    let (reader, writer) = split(transport);
    let (stop, notification) = watch::channel(false);
    let runner = serve(
        reader,
        writer,
        3,
        &parts.resolver.shared,
        notification,
        control,
    );
    let calls = async {
        peer.write_all(&question(9, Some(-1))?).await?;
        assert_eq!(peer.read_u8().await?, b'l');
        stop.send(true).expect("service still holds the writer");
        // Do not drain the reply: the service must abort and join this worker.
        Ok::<(), io::Error>(())
    };
    let ((), result) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(runner, calls)
    })
    .await
    .expect("cancellation did not release the blocked writer");
    result?;
    let mut tail = vec![];
    tokio::time::timeout(Duration::from_secs(15), peer.read_to_end(&mut tail))
        .await
        .expect("no writer can remain after service completion")?;
    assert!(tail.len() <= 16);
    parts.owner.finish().expect("join hosts-only owner");
    Ok(())
}
