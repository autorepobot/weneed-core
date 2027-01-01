// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::api_runtime::handlers::DispatchOutcome;
use crate::api_runtime::{ApiReloadFailure, ApiReloadInvoke};
use std::borrow::Cow;

mod capabilities;
mod outbounds;
mod peer_operations;
mod rule_sets;
mod version;

// ---------- gRPC Server Dispatch ----------

pub(super) async fn dispatch_grpc_rpc(
    phys: Arc<ApiPhysicalListener>,
    st: Arc<ApiEndpointState>,
    conn_meta: Arc<ConnSessionMeta>,
    request: &crate::api_runtime::http_wire::ParsedHttpRequest,
    mut respond: SendResponse<Bytes>,
    stop: CancellationToken,
) {
    let path = request.path.as_str();
    let payload = match unwrap_single_grpc_frame(&request.body) {
        Ok(p) => p,
        Err((code, msg)) => {
            send_grpc_error(&mut respond, code, msg);
            return;
        }
    };

    if let Some(operation) = peer_operations::Operation::from_path(path) {
        let mut access = StreamAccess::new(&st, Some(&phys), &conn_meta, &stop);
        operation
            .call(&st, &request.headers, payload, &mut respond, &mut access)
            .await;
        return;
    }

    if path == "/weneed.api.v1.ManagementService/StreamEvents" {
        handle_grpc_stream_events(phys, st, conn_meta, payload, &mut respond, stop).await;
        return;
    }

    if path == "/weneed.api.v1.ManagementService/Reload" {
        let _reply = phys.reload_reply();
        match handle_mgmt_reload(&st, payload).await {
            Ok(out) => send_grpc_unary_ok(&mut respond, &out),
            Err((code, msg)) => send_grpc_error(&mut respond, code, &msg),
        }
        return;
    }

    match dispatch_unary_grpc_rpc(&st, path, payload).await {
        Ok(out) => send_grpc_unary_ok(&mut respond, &out),
        Err((code, msg)) => send_grpc_error(&mut respond, code, msg),
    }
}

async fn dispatch_unary_grpc_rpc(
    st: &ApiEndpointState,
    path: &str,
    payload: &[u8],
) -> Result<Vec<u8>, (&'static str, &'static str)> {
    match path {
        "/xray.app.stats.command.StatsService/GetStats"
        | "/v2ray.core.app.stats.command.StatsService/GetStats" => {
            handle_grpc_get_stats(st, payload)
        }
        "/xray.app.stats.command.StatsService/GetStatsOnline"
        | "/v2ray.core.app.stats.command.StatsService/GetStatsOnline" => {
            handle_grpc_get_stats_online(st, payload)
        }
        "/xray.app.stats.command.StatsService/QueryStats"
        | "/v2ray.core.app.stats.command.StatsService/QueryStats" => {
            handle_grpc_query_stats(st, payload)
        }
        "/xray.app.stats.command.StatsService/GetSysStats"
        | "/v2ray.core.app.stats.command.StatsService/GetSysStats" => {
            Ok(handle_grpc_get_sys_stats(st))
        }
        "/xray.app.stats.command.StatsService/GetStatsOnlineIpList"
        | "/v2ray.core.app.stats.command.StatsService/GetStatsOnlineIpList" => {
            handle_grpc_online_ip_list(st, payload)
        }
        "/xray.app.stats.command.StatsService/GetAllOnlineUsers"
        | "/v2ray.core.app.stats.command.StatsService/GetAllOnlineUsers" => {
            Ok(handle_grpc_all_online_users(st))
        }
        "/xray.app.stats.command.StatsService/GetUsersStats"
        | "/v2ray.core.app.stats.command.StatsService/GetUsersStats" => {
            handle_grpc_users_stats(st, payload)
        }
        "/weneed.api.v1.ManagementService/GetVersion" => version::get(payload),
        "/weneed.api.v1.ManagementService/GetCapabilities" => capabilities::get(st, payload),
        "/weneed.api.v1.ManagementService/GetStatus" => {
            Ok(encode_proto_string_msg(1, &render_weneed_status(st)))
        }
        "/weneed.api.v1.ManagementService/GetStats" => {
            Ok(encode_proto_string_msg(1, &render_weneed_stats(st)))
        }
        "/weneed.api.v1.ManagementService/QueryStats" => handle_mgmt_query_stats(st, payload),
        "/weneed.api.v1.ManagementService/ListConnections" => {
            Ok(encode_proto_string_msg(1, &render_weneed_connections(st)))
        }
        "/weneed.api.v1.ManagementService/CloseConnection" => handle_mgmt_close_conn(st, payload),
        "/weneed.api.v1.ManagementService/CloseAllConnections" => handle_mgmt_close_all(st),
        "/weneed.api.v1.ManagementService/ListRuleSets" => rule_sets::list(st, payload),
        "/weneed.api.v1.ManagementService/RefreshRuleSet" => rule_sets::refresh(st, payload).await,
        "/weneed.api.v1.ManagementService/ListOutbounds" => {
            outbounds::list(&st.bridge.outbound_catalog(), payload)
        }
        "/weneed.api.v1.ManagementService/GetOutbound" => {
            outbounds::get(&st.bridge.outbound_catalog(), payload)
        }
        "/weneed.api.v1.ManagementService/GetGroups" => {
            Ok(encode_proto_string_msg(1, &render_weneed_groups(st)))
        }
        "/weneed.api.v1.ManagementService/SelectGroup" => handle_mgmt_select_group(st, payload).await,
        "/weneed.api.v1.ManagementService/GetMode" => {
            Ok(encode_proto_string_msg(1, &render_weneed_mode(st)))
        }
        "/weneed.api.v1.ManagementService/SetMode" => handle_mgmt_set_mode(st, payload).await,
        _ => Err((GRPC_UNIMPLEMENTED, "unknown gRPC method")),
    }
}

fn unwrap_single_grpc_frame(raw: &[u8]) -> Result<&[u8], (&'static str, &'static str)> {
    if raw.is_empty() {
        return Err((GRPC_INVALID_ARGUMENT, "missing gRPC message frame"));
    }
    let Some((&[compressed, b0, b1, b2, b3], rest)) = raw.split_first_chunk::<5>() else {
        return Err((GRPC_INVALID_ARGUMENT, "truncated gRPC length prefix"));
    };
    if compressed != 0 {
        return Err((GRPC_UNIMPLEMENTED, "compressed gRPC frames are unsupported"));
    }
    let len = usize::try_from(u32::from_be_bytes([b0, b1, b2, b3]))
        .map_err(|_| (GRPC_INVALID_ARGUMENT, "invalid gRPC frame length"))?;
    if len > MAX_GRPC_MESSAGE_BYTES || len != rest.len() {
        return Err((GRPC_INVALID_ARGUMENT, "invalid gRPC frame length"));
    }
    Ok(rest)
}

fn frame_grpc_bytes(payload: &[u8]) -> Bytes {
    let mut buf = BytesMut::with_capacity(5 + payload.len());
    buf.put_u8(0);
    buf.put_u32(u32::try_from(payload.len()).unwrap_or(u32::MAX));
    buf.extend_from_slice(payload);
    buf.freeze()
}

fn send_grpc_unary_ok(respond: &mut SendResponse<Bytes>, msg_bytes: &[u8]) {
    let Ok(resp) = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/grpc+proto")
        .body(())
    else {
        return;
    };
    let Ok(mut send) = respond.send_response(resp, false) else {
        return;
    };
    if send.send_data(frame_grpc_bytes(msg_bytes), false).is_err() {
        return;
    }
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", HeaderValue::from_static(GRPC_OK));
    let _ = send.send_trailers(trailers);
}

pub(super) fn send_grpc_error(respond: &mut SendResponse<Bytes>, grpc_status: &'static str, msg: &str) {
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/grpc+proto")
        .header("grpc-status", grpc_status);
    if !msg.is_empty() {
        let safe_msg = percent_encode_grpc_message(msg);
        if let Ok(hv) = HeaderValue::from_str(&safe_msg) {
            builder = builder.header("grpc-message", hv);
        }
    }
    if let Ok(resp) = builder.body(()) {
        let _ = respond.send_response(resp, true);
    }
}

fn percent_encode_grpc_message(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len());
    for b in msg.bytes() {
        if (0x20..=0x7E).contains(&b) && b != b'%' {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

// ---------- Protobuf Wire Helpers & RPC Handlers ----------

#[derive(Clone, Copy)]
enum ProtoField<'a> {
    Varint(u64),
    Len(&'a [u8]),
    Fixed,
}

fn decode_proto_fields(data: &[u8]) -> Result<Vec<(u32, ProtoField<'_>)>, &'static str> {
    let mut out = Vec::new();
    visit_proto_fields(data, |number, field| out.push((number, field)))?;
    Ok(out)
}

fn visit_proto_fields<'a>(
    mut data: &'a [u8],
    mut visit: impl FnMut(u32, ProtoField<'a>),
) -> Result<(), &'static str> {
    while !data.is_empty() {
        let (key, rest) = read_varint(data)?;
        data = rest;
        let field_no = u32::try_from(key >> 3).map_err(|_| "protobuf field number overflow")?;
        if field_no == 0 || field_no > 0x1fff_ffff {
            return Err("invalid protobuf field number");
        }
        match key & 0x07 {
            0 => {
                let (v, next) = read_varint(data)?;
                data = next;
                visit(field_no, ProtoField::Varint(v));
            }
            1 => {
                data = data.get(8..).ok_or("truncated protobuf fixed64")?;
                visit(field_no, ProtoField::Fixed);
            }
            2 => {
                let (len, next) = read_varint(data)?;
                let len_usize =
                    usize::try_from(len).map_err(|_| "protobuf length overflow")?;
                let (slice, tail) = next
                    .split_at_checked(len_usize)
                    .ok_or("truncated protobuf bytes field")?;
                data = tail;
                visit(field_no, ProtoField::Len(slice));
            }
            5 => {
                data = data.get(4..).ok_or("truncated protobuf fixed32")?;
                visit(field_no, ProtoField::Fixed);
            }
            _ => return Err("unsupported protobuf wire type"),
        }
    }
    Ok(())
}

fn read_varint(data: &[u8]) -> Result<(u64, &[u8]), &'static str> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for (idx, &b) in data.iter().enumerate().take(10) {
        if shift == 63 && b > 1 {
            return Err("protobuf varint overflow");
        }
        val |= u64::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            let rest = data.get(idx + 1..).ok_or("malformed protobuf varint")?;
            return Ok((val, rest));
        }
        shift += 7;
    }
    Err("malformed protobuf varint")
}

fn push_varint(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn push_proto_bytes(out: &mut Vec<u8>, field_no: u32, data: &[u8]) {
    if data.is_empty() {
        return;
    }
    push_varint(out, (u64::from(field_no) << 3) | 2);
    push_varint(out, u64::try_from(data.len()).unwrap_or(u64::MAX));
    out.extend_from_slice(data);
}

fn push_proto_str(out: &mut Vec<u8>, field_no: u32, s: &str) {
    push_proto_bytes(out, field_no, s.as_bytes());
}

fn push_proto_varint(out: &mut Vec<u8>, field_no: u32, v: u64) {
    if v == 0 {
        return;
    }
    push_varint(out, u64::from(field_no) << 3);
    push_varint(out, v);
}

fn push_proto_bool(out: &mut Vec<u8>, field_no: u32, b: bool) {
    if b {
        push_proto_varint(out, field_no, 1);
    }
}

fn encode_proto_string_msg(field_no: u32, s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() + 8);
    push_proto_str(&mut out, field_no, s);
    out
}

fn encode_stat_msg(name: &str, value: i64) -> Vec<u8> {
    let mut stat = Vec::with_capacity(name.len() + 16);
    push_proto_str(&mut stat, 1, name);
    push_proto_varint(&mut stat, 2, value.cast_unsigned());
    stat
}

fn parse_name_and_reset(payload: &[u8]) -> Result<(String, bool), (&'static str, &'static str)> {
    let fields =
        decode_proto_fields(payload).map_err(|e| (GRPC_INVALID_ARGUMENT, e))?;
    let mut name = String::new();
    let mut reset = false;
    for (fno, val) in fields {
        match (fno, val) {
            (1, ProtoField::Len(b)) => {
                std::str::from_utf8(b)
                    .map_err(|_| (GRPC_INVALID_ARGUMENT, "non-UTF8 string field"))?
                    .clone_into(&mut name);
            }
            (2, ProtoField::Varint(v)) => reset = v != 0,
            _ => {}
        }
    }
    Ok((name, reset))
}

fn handle_grpc_get_stats(
    st: &ApiEndpointState,
    payload: &[u8],
) -> Result<Vec<u8>, (&'static str, &'static str)> {
    let (name, reset) = parse_name_and_reset(payload)?;
    if reset && st.read_only {
        return Err((
            GRPC_PERMISSION_DENIED,
            "stats reset forbidden on readOnly endpoint",
        ));
    }
    let handles = st.bridge.handles();
    let Some(val) = handles.stats.grpc_get_stat(&name, reset) else {
        return Err((GRPC_NOT_FOUND, "stat counter not found"));
    };
    let stat_msg = encode_stat_msg(&name, val);
    let mut resp = Vec::with_capacity(stat_msg.len() + 4);
    push_proto_bytes(&mut resp, 1, &stat_msg);
    Ok(resp)
}

fn handle_grpc_get_stats_online(
    st: &ApiEndpointState,
    payload: &[u8],
) -> Result<Vec<u8>, (&'static str, &'static str)> {
    let (name, reset) = parse_name_and_reset(payload)?;
    if reset && st.read_only {
        return Err((
            GRPC_PERMISSION_DENIED,
            "stats reset forbidden on readOnly endpoint",
        ));
    }
    let handles = st.bridge.handles();
    let Some(val) = handles.stats.grpc_get_stat_online(&name) else {
        return Err((GRPC_NOT_FOUND, "online user stat not found"));
    };
    let stat_msg = encode_stat_msg(&name, val);
    let mut resp = Vec::with_capacity(stat_msg.len() + 4);
    push_proto_bytes(&mut resp, 1, &stat_msg);
    Ok(resp)
}

fn handle_grpc_query_stats(
    st: &ApiEndpointState,
    payload: &[u8],
) -> Result<Vec<u8>, (&'static str, &'static str)> {
    let (pattern, reset) = parse_name_and_reset(payload)?;
    if reset && st.read_only {
        return Err((
            GRPC_PERMISSION_DENIED,
            "stats reset forbidden on readOnly endpoint",
        ));
    }
    let handles = st.bridge.handles();
    let stats = handles.stats.grpc_query_stats(&pattern, reset);
    let mut resp = Vec::new();
    for (name, val) in stats {
        let stat_msg = encode_stat_msg(&name, val);
        push_proto_bytes(&mut resp, 1, &stat_msg);
    }
    Ok(resp)
}

fn handle_grpc_get_sys_stats(st: &ApiEndpointState) -> Vec<u8> {
    let handles = st.bridge.handles();
    let rss = weneed_network_source::process_rss_bytes().unwrap_or(0);
    let active = u64::try_from(handles.stats.active_connection_count()).unwrap_or(u64::MAX);
    let uptime = st.bridge.started_at.elapsed().as_secs();
    let mut out = Vec::with_capacity(32);
    push_proto_varint(&mut out, 3, rss);
    push_proto_varint(&mut out, 5, rss);
    push_proto_varint(&mut out, 8, active);
    push_proto_varint(&mut out, 10, uptime);
    out
}

fn handle_grpc_online_ip_list(
    st: &ApiEndpointState,
    payload: &[u8],
) -> Result<Vec<u8>, (&'static str, &'static str)> {
    let (name, reset) = parse_name_and_reset(payload)?;
    if reset && st.read_only {
        return Err((GRPC_PERMISSION_DENIED, "endpoint is readOnly"));
    }
    let handles = st.bridge.handles();
    let Some(ips) = handles.stats.grpc_get_online_ip_list(&name) else {
        return Err((GRPC_NOT_FOUND, "online IP list unavailable for user"));
    };
    let mut out = Vec::new();
    push_proto_str(&mut out, 1, &name);
    for (ip, ts) in ips {
        let mut entry = Vec::with_capacity(ip.len() + 8);
        push_proto_str(&mut entry, 1, &ip);
        push_proto_varint(&mut entry, 2, ts.cast_unsigned());
        push_proto_bytes(&mut out, 2, &entry);
    }
    Ok(out)
}

fn handle_grpc_all_online_users(st: &ApiEndpointState) -> Vec<u8> {
    let handles = st.bridge.handles();
    let users = handles.stats.grpc_get_all_online_users();
    let mut out = Vec::new();
    for u in users {
        push_proto_str(&mut out, 1, &u);
    }
    out
}

fn handle_grpc_users_stats(
    st: &ApiEndpointState,
    payload: &[u8],
) -> Result<Vec<u8>, (&'static str, &'static str)> {
    let fields = decode_proto_fields(payload).map_err(|e| (GRPC_INVALID_ARGUMENT, e))?;
    let mut include_traffic = false;
    let mut reset = false;
    for (fno, val) in fields {
        if let ProtoField::Varint(v) = val {
            match fno {
                1 => include_traffic = v != 0,
                2 => reset = v != 0,
                _ => {}
            }
        }
    }
    if reset && st.read_only {
        return Err((
            GRPC_PERMISSION_DENIED,
            "stats reset forbidden on readOnly endpoint",
        ));
    }
    let handles = st.bridge.handles();
    let users: Vec<UserCounterSnapshot> = handles.stats.grpc_get_users_stats(include_traffic, reset);
    let mut out = Vec::new();
    for u in users {
        let mut umsg = Vec::new();
        let label = format!("{}:{}", u.inbound_tag, u.account_id);
        push_proto_str(&mut umsg, 1, &label);
        for ip in u.online_ips {
            let mut ip_msg = Vec::new();
            push_proto_str(&mut ip_msg, 1, &ip.to_string());
            push_proto_bytes(&mut umsg, 2, &ip_msg);
        }
        if include_traffic {
            let mut tmsg = Vec::new();
            push_proto_varint(&mut tmsg, 1, u.uplink_bytes);
            push_proto_varint(&mut tmsg, 2, u.downlink_bytes);
            push_proto_bytes(&mut umsg, 3, &tmsg);
        }
        push_proto_bytes(&mut out, 1, &umsg);
    }
    Ok(out)
}

fn handle_mgmt_query_stats(
    st: &ApiEndpointState,
    payload: &[u8],
) -> Result<Vec<u8>, (&'static str, &'static str)> {
    let (pattern, reset) = parse_name_and_reset(payload)?;
    if reset && st.read_only {
        return Err((
            GRPC_PERMISSION_DENIED,
            "stats reset forbidden on readOnly endpoint",
        ));
    }
    let handles = st.bridge.handles();
    let stats = handles.stats.grpc_query_stats(&pattern, reset);
    let json = render_weneed_stats(st);
    let mut out = Vec::new();
    for (name, val) in stats {
        push_proto_bytes(&mut out, 1, &encode_stat_msg(&name, val));
    }
    push_proto_str(&mut out, 2, &json);
    Ok(out)
}

fn handle_mgmt_close_conn(
    st: &ApiEndpointState,
    payload: &[u8],
) -> Result<Vec<u8>, (&'static str, &'static str)> {
    if st.read_only {
        return Err((GRPC_PERMISSION_DENIED, "endpoint is readOnly"));
    }
    let fields = decode_proto_fields(payload).map_err(|e| (GRPC_INVALID_ARGUMENT, e))?;
    let id = fields.into_iter().find_map(|(f, v)| match (f, v) {
        (1, ProtoField::Varint(id)) => Some(id),
        _ => None,
    });
    let Some(conn_id) = id else {
        return Err((GRPC_INVALID_ARGUMENT, "missing numeric connection id"));
    };
    let handles = st.bridge.handles();
    match handles.stats.close_connection(conn_id) {
        Ok(true) => {
            let json = format!("{{\"closed\":true,\"id\":{conn_id}}}");
            let mut out = Vec::new();
            push_proto_bool(&mut out, 1, true);
            push_proto_str(&mut out, 2, &json);
            Ok(out)
        }
        Ok(false) => Err((GRPC_NOT_FOUND, "connection id not found")),
        Err(StatsConnectionsDisabledError) => {
            Err((GRPC_FAILED_PRECONDITION, "active connection tracking is disabled"))
        }
    }
}

fn handle_mgmt_close_all(st: &ApiEndpointState) -> Result<Vec<u8>, (&'static str, &'static str)> {
    if st.read_only {
        return Err((GRPC_PERMISSION_DENIED, "endpoint is readOnly"));
    }
    let handles = st.bridge.handles();
    match handles.stats.close_all_connections() {
        Ok(closed) => {
            let json = format!("{{\"closed\":{closed}}}");
            let mut out = Vec::new();
            push_proto_varint(&mut out, 1, u64::try_from(closed).unwrap_or(u64::MAX));
            push_proto_str(&mut out, 2, &json);
            Ok(out)
        }
        Err(StatsConnectionsDisabledError) => {
            Err((GRPC_FAILED_PRECONDITION, "active connection tracking is disabled"))
        }
    }
}

async fn handle_mgmt_select_group(
    st: &ApiEndpointState,
    payload: &[u8],
) -> Result<Vec<u8>, (&'static str, &'static str)> {
    use crate::api_runtime::selection::GroupSelection;
    let Some(operation) = GroupSelection::admit(st) else {
        return Err((GRPC_PERMISSION_DENIED, "endpoint is readOnly"));
    };
    let fields = decode_proto_fields(payload).map_err(|e| (GRPC_INVALID_ARGUMENT, e))?;
    let mut group = String::new();
    let mut selected = String::new();
    for (number, value) in fields {
        let target = match number {
            1 => &mut group,
            2 => &mut selected,
            _ => continue,
        };
        let ProtoField::Len(bytes) = value else {
            return Err((GRPC_INVALID_ARGUMENT, "invalid group/member string"));
        };
        std::str::from_utf8(bytes)
            .map_err(|_| (GRPC_INVALID_ARGUMENT, "non-UTF8 group/member string"))?
            .clone_into(target);
    }
    if group.is_empty() || selected.is_empty() {
        return Err((GRPC_INVALID_ARGUMENT, "group and selected are required"));
    }
    let choice = operation.commit(group, selected).await.map_err(|error| selection_failure(&error))?;
    Ok(encode_proto_string_msg(1, &choice.json()))
}

fn selection_failure(
    failure: &crate::api_runtime::selection::SelectionFailure,
) -> (&'static str, &'static str) {
    use crate::OutboundGroupSelectError as Error;
    use crate::api_runtime::bridge::SelectionJobError;
    use crate::api_runtime::selection::SelectionFailure::{Admission, Selection};
    match failure {
        Admission(SelectionJobError::Revoked) => (GRPC_UNAUTHENTICATED, "unauthenticated"),
        Admission(SelectionJobError::WorkerUnavailable) | Selection(Error::PersistenceFailed) => {
            (GRPC_INTERNAL, "internal error")
        }
        Selection(Error::GroupNotFound | Error::MemberNotFound) => (GRPC_NOT_FOUND, "resource not found"),
        Selection(Error::NotSelectable) => (GRPC_INVALID_ARGUMENT, "invalid request argument"),
        Selection(Error::GenerationInactive) => (GRPC_ABORTED, "generation conflict"),
    }
}

async fn handle_mgmt_set_mode(
    st: &ApiEndpointState,
    payload: &[u8],
) -> Result<Vec<u8>, (&'static str, &'static str)> {
    if st.read_only {
        return Err((GRPC_PERMISSION_DENIED, "endpoint is readOnly"));
    }
    let fields = decode_proto_fields(payload).map_err(|e| (GRPC_INVALID_ARGUMENT, e))?;
    let mut mode = String::new();
    for (fno, val) in fields {
        if let (1, ProtoField::Len(b)) = (fno, val) {
            std::str::from_utf8(b)
                .map_err(|_| (GRPC_INVALID_ARGUMENT, "non-UTF8 mode string"))?
                .clone_into(&mut mode);
        }
    }
    if mode.is_empty() {
        return Err((GRPC_INVALID_ARGUMENT, "mode is required"));
    }
    map_dispatch_to_grpc_json(handle_mode_select(st, &mode, true, Vec::new()).await)
}

async fn handle_mgmt_reload(
    st: &ApiEndpointState,
    payload: &[u8],
) -> Result<Vec<u8>, (&'static str, Cow<'static, str>)> {
    if st.read_only {
        return Err((GRPC_PERMISSION_DENIED, Cow::Borrowed("endpoint is readOnly")));
    }
    let fields = decode_proto_fields(payload)
        .map_err(|msg| (GRPC_INVALID_ARGUMENT, Cow::Borrowed(msg)))?;
    let invoke = decode_reload_fields(fields).map_err(|msg| (GRPC_INVALID_ARGUMENT, Cow::Borrowed(msg)))?;
    let outcome = execute_reload_op(st, invoke).await.map_err(map_reload_failure)?;
    Ok(encode_proto_string_msg(1, &render_reload_outcome(&outcome)))
}

fn map_reload_failure(error: ReloadDispatchError) -> (&'static str, Cow<'static, str>) {
    match error {
        ReloadDispatchError::MissingCallback => (
            GRPC_UNIMPLEMENTED, Cow::Borrowed("hot reload callback is not attached in this host"),
        ),
        ReloadDispatchError::Host(error) => match error {
            ApiReloadFailure::Conflict { .. } => (GRPC_ABORTED, Cow::Borrowed("generation conflict")),
            ApiReloadFailure::Blocked(reason) => (GRPC_FAILED_PRECONDITION, Cow::Owned(reason)),
            ApiReloadFailure::InvalidConfig(_) => (GRPC_INVALID_ARGUMENT, Cow::Borrowed("invalid configuration")),
            ApiReloadFailure::Prepare(_) => (GRPC_FAILED_PRECONDITION, Cow::Borrowed("candidate preparation failed")),
            ApiReloadFailure::Start(_) => (GRPC_INTERNAL, Cow::Borrowed("candidate startup failed")),
            ApiReloadFailure::Cutover(receipt) => (GRPC_INTERNAL, Cow::Owned(receipt.to_string())),
            ApiReloadFailure::Unavailable => (GRPC_UNAVAILABLE, Cow::Borrowed("service unavailable")),
        },
    }
}

fn decode_reload_fields(
    fields: Vec<(u32, ProtoField<'_>)>,
) -> Result<ApiReloadInvoke, &'static str> {
    let mut inline_config_json = None;
    let mut expected_val = None;
    let mut has_expected = false;
    let mut discard = false;
    let mut allow_interruption = false;
    let mut allow_without_recovery = false;
    for (fno, val) in fields {
        match (fno, val) {
            (1, ProtoField::Len(b)) => {
                let s = std::str::from_utf8(b).map_err(|_| "non-UTF8 inline_config_json")?;
                if !s.is_empty() {
                    inline_config_json = Some(s.to_owned());
                }
            }
            (2, ProtoField::Varint(v)) => expected_val = Some(v),
            (3, ProtoField::Varint(v @ 0..=1)) => has_expected = v == 1,
            (4, ProtoField::Varint(v @ 0..=1)) => discard = v == 1,
            (5, ProtoField::Varint(v @ 0..=1)) => allow_interruption = v == 1,
            (6, ProtoField::Varint(v @ 0..=1)) => allow_without_recovery = v == 1,
            (1..=6, _) => return Err("invalid reload field"),
            _ => {}
        }
    }
    // Proto3 producers omit a zero-valued scalar. A separate presence flag
    // must still preserve an explicit zero precondition in that representation.
    Ok(ApiReloadInvoke {
        expected_config_gen: expected_val.or(has_expected.then_some(0)),
        discard_runtime_mutations: discard,
        allow_interruption,
        allow_without_recovery,
        inline_config_json,
    })
}

#[test]
fn reload_generation_presence_is_independent_of_wire_order() {
    assert_eq!(decode_reload_fields(vec![]).expect("no precondition").expected_config_gen, None);
    assert_eq!(
        decode_reload_fields(vec![(3, ProtoField::Varint(1))])
            .expect("proto3 default value with presence").expected_config_gen,
        Some(0)
    );
    for fields in [
        vec![(2, ProtoField::Varint(0)), (3, ProtoField::Varint(0))],
        vec![(3, ProtoField::Varint(0)), (2, ProtoField::Varint(0))],
    ] {
        assert_eq!(
            decode_reload_fields(fields).expect("explicit generation").expected_config_gen,
            Some(0)
        );
    }
}

#[test]
fn reload_permission_fields_are_independent_and_typed() {
    use ProtoField::{Len, Varint};

    for (fields, interrupt, extra) in [
        (vec![], false, false),
        (vec![(5, Varint(1))], true, false),
        (vec![(6, Varint(1))], false, true),
        (vec![(6, Varint(1)), (5, Varint(1))], true, true),
        (vec![(5, Varint(1)), (6, Varint(0))], true, false),
        (vec![(7, Varint(1))], false, false),
    ] {
        let request = decode_reload_fields(fields).expect("valid permissions");
        assert_eq!(request.allow_interruption, interrupt);
        assert_eq!(request.allow_without_recovery, extra);
        assert!(!request.discard_runtime_mutations);
    }
    for number in [5, 6] {
        for value in [Varint(2), Len(&[1])] {
            assert!(decode_reload_fields(vec![(number, value)]).is_err());
        }
    }
}

#[test]
fn cutover_receipts_do_not_expose_the_underlying_error() {
    use crate::api_runtime::{ApiCutoverFailure as Phase, ApiReloadRecovery as ResultState};
    for (receipt, expected) in [
        (Phase::StatePublication(Some(ResultState::Rebuilt)), "candidate state publication failed (recovery=rebuilt)"),
        (Phase::Startup(Some(ResultState::UncleanRollback)), "candidate startup failed (recovery=uncleanRollback)"),
        (Phase::Startup(None), "candidate startup failed (recovery=unknown)"),
        (
            Phase::UnrecoveredStatePublication {
                reason: ResultState::PreparationFailed,
                outcome: ResultState::UncleanRollback,
                listeners_only: false,
            },
            "candidate state publication failed (recovery=uncleanRollback), service unavailable (no recovery plan: preparationFailed)",
        ),
    ] {
        let error = ReloadDispatchError::Host(ApiReloadFailure::Cutover(receipt));
        assert_eq!(map_reload_failure(error), (GRPC_INTERNAL, Cow::Borrowed(expected)));
    }
    let raw = ApiReloadFailure::Start("private detail (recovery=fake)".into());
    assert_eq!(
        map_reload_failure(ReloadDispatchError::Host(raw)),
        (GRPC_INTERNAL, Cow::Borrowed("candidate startup failed")),
    );
}

#[test]
fn reload_policy_rejection_is_distinct_from_generation_conflict() {
    let error = ApiReloadFailure::Blocked("another generation is draining".to_owned());
    assert_eq!(
        map_reload_failure(ReloadDispatchError::Host(error)),
        (GRPC_FAILED_PRECONDITION, Cow::Borrowed("another generation is draining"))
    );
    let error = ApiReloadFailure::Conflict { config_gen: 1, has_runtime_mutations: false };
    assert_eq!(
        map_reload_failure(ReloadDispatchError::Host(error)),
        (GRPC_ABORTED, Cow::Borrowed("generation conflict"))
    );
}

#[test]
fn selection_errors_keep_distinct_grpc_statuses() {
    use crate::OutboundGroupSelectError as Error;
    use crate::api_runtime::bridge::SelectionJobError;
    use crate::api_runtime::selection::SelectionFailure::{Admission, Selection};
    for (error, expected) in [
        (Admission(SelectionJobError::Revoked), GRPC_UNAUTHENTICATED),
        (Selection(Error::GenerationInactive), GRPC_ABORTED),
        (Selection(Error::MemberNotFound), GRPC_NOT_FOUND),
        (Selection(Error::PersistenceFailed), GRPC_INTERNAL),
    ] {
        assert_eq!(selection_failure(&error).0, expected);
    }
}

fn map_dispatch_to_grpc_json(
    outcome: DispatchOutcome,
) -> Result<Vec<u8>, (&'static str, &'static str)> {
    match outcome {
        DispatchOutcome::Immediate(resp) => {
            if resp.status.is_success() {
                let text = String::from_utf8(resp.body).unwrap_or_default();
                Ok(encode_proto_string_msg(1, &text))
            } else {
                let grpc_code = match resp.status {
                    StatusCode::BAD_REQUEST => GRPC_INVALID_ARGUMENT,
                    StatusCode::UNAUTHORIZED => GRPC_UNAUTHENTICATED,
                    StatusCode::FORBIDDEN => GRPC_PERMISSION_DENIED,
                    StatusCode::NOT_FOUND => GRPC_NOT_FOUND,
                    StatusCode::CONFLICT => GRPC_ABORTED,
                    StatusCode::UNPROCESSABLE_ENTITY => GRPC_FAILED_PRECONDITION,
                    StatusCode::NOT_IMPLEMENTED => GRPC_UNIMPLEMENTED,
                    StatusCode::SERVICE_UNAVAILABLE => GRPC_UNAVAILABLE,
                    _ => GRPC_INTERNAL,
                };
                let leaked_static: &'static str = match grpc_code {
                    GRPC_ABORTED => "generation conflict",
                    GRPC_UNAUTHENTICATED => "unauthenticated",
                    GRPC_INVALID_ARGUMENT => "invalid request argument",
                    GRPC_NOT_FOUND => "resource not found",
                    GRPC_PERMISSION_DENIED => "permission denied",
                    GRPC_FAILED_PRECONDITION => "precondition failed",
                    GRPC_UNIMPLEMENTED => "unimplemented operation",
                    GRPC_UNAVAILABLE => "service unavailable",
                    _ => "internal error",
                };
                Err((grpc_code, leaked_static))
            }
        }
        DispatchOutcome::Stream(_, _) => Err((GRPC_INTERNAL, "unexpected streaming outcome")),
    }
}

#[test]
fn unary_body_requires_one_complete_frame() {
    let frame = frame_grpc_bytes(b"abc");
    assert_eq!(unwrap_single_grpc_frame(&frame), Ok(&b"abc"[..]));
    let mut trailing = frame.to_vec();
    trailing.extend_from_slice(&[0; 5]);
    for body in [&frame[..4], &frame[..7], &trailing] {
        assert_eq!(
            unwrap_single_grpc_frame(body).expect_err("reject truncated or extra frame").0,
            GRPC_INVALID_ARGUMENT,
        );
    }
    assert!(read_varint(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2]).is_err());
}

fn event_resume(payload: &[u8]) -> Result<Option<crate::api_runtime::events::Resume>, &'static str> {
    let fields = decode_proto_fields(payload)?;
    let mut boot_id: Option<String> = None;
    let mut since_seq = 0u64;
    let mut has_since_seq = false;
    for (fno, val) in fields {
        match (fno, val) {
            (1, ProtoField::Len(b)) => {
                let s = std::str::from_utf8(b).map_err(|_| "non-UTF8 bootId")?;
                if !s.is_empty() {
                    boot_id = Some(s.to_owned());
                }
            }
            (2, ProtoField::Varint(v)) => {
                since_seq = v;
                has_since_seq = true;
            }
            (3, ProtoField::Varint(v)) => {
                has_since_seq = v != 0;
            }
            (1..=3, _) => return Err("invalid event cursor wire type"),
            _ => {}
        }
    }
    Ok((has_since_seq || boot_id.is_some()).then_some((boot_id, since_seq)))
}

async fn handle_grpc_stream_events(
    phys: Arc<ApiPhysicalListener>,
    st: Arc<ApiEndpointState>,
    conn_meta: Arc<ConnSessionMeta>,
    payload: &[u8],
    respond: &mut SendResponse<Bytes>,
    stop: CancellationToken,
) {
    let resume = match event_resume(payload) {
        Ok(resume) => resume,
        Err(msg) => {
            send_grpc_error(respond, GRPC_INVALID_ARGUMENT, msg);
            return;
        }
    };
    let mut feed = EventFeed::new(
        StreamAccess::new(&st, Some(&phys), &conn_meta, &stop),
        resume.as_ref(),
    );
    let Ok(resp) = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/grpc+proto")
        .body(())
    else {
        return;
    };
    let Ok(mut send) = respond.send_response(resp, false) else {
        return;
    };

    let encode = |event: &EventDelivery| {
        let json = st.bridge.event_bus.format_delivery_json(event);
        frame_grpc_bytes(&encode_proto_string_msg(1, &json))
    };
    let Some(end) = event_output::pump(&mut send, &mut feed, encode).await else {
        return;
    };
    let status = match end {
        StreamEnd::Stopped => GRPC_OK,
        StreamEnd::Revoked => {
            if send.send_data(encode(&feed.changed_gap()), false).is_err() {
                return;
            }
            GRPC_UNAUTHENTICATED
        }
        StreamEnd::Unauthorized => GRPC_UNAUTHENTICATED,
        StreamEnd::Forbidden => GRPC_PERMISSION_DENIED,
    };
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", HeaderValue::from_static(status));
    if send.send_trailers(trailers).is_err() {
        send.send_reset(h2::Reason::CANCEL);
    }
}

#[cfg(test)]
mod grpc_unary_unframed_body_tests {
    use super::{GRPC_INVALID_ARGUMENT, GRPC_UNIMPLEMENTED, unwrap_single_grpc_frame};

    fn make_frame(flag_byte: u8, payload: &[u8]) -> Vec<u8> {
        let length = u32::try_from(payload.len()).unwrap_or(u32::MAX);
        let mut out = Vec::with_capacity(5 + payload.len());
        out.push(flag_byte);
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn empty_body_without_length_prefix_is_rejected() {
        let short_input = [0u8; 4];
        for cut in 0..5 {
            let rejected = matches!(
                unwrap_single_grpc_frame(&short_input[..cut]),
                Err(err) if err.0 == GRPC_INVALID_ARGUMENT
            );
            assert!(rejected, "grpc_unary_unframed_body_shared_marker");
        }
        let framed_empty = make_frame(0, b"");
        assert_eq!(framed_empty.len(), 5);
        assert!(
            matches!(unwrap_single_grpc_frame(&framed_empty), Ok(payload) if payload.is_empty()),
            "grpc_unary_unframed_body_shared_marker"
        );
    }

    #[test]
    fn framed_messages_and_malformed_bodies_keep_contract() {
        let greeting = make_frame(0, b"hello");
        assert_eq!(unwrap_single_grpc_frame(&greeting), Ok(&b"hello"[..]));

        let mut joined = make_frame(0, b"one");
        joined.extend_from_slice(&make_frame(0, b"two"));
        for bad in [&greeting[..4], &greeting[..7], joined.as_slice()] {
            assert!(matches!(
                unwrap_single_grpc_frame(bad),
                Err(err) if err.0 == GRPC_INVALID_ARGUMENT
            ));
        }

        let compressed = make_frame(1, b"abc");
        assert!(matches!(
            unwrap_single_grpc_frame(&compressed),
            Err(err) if err.0 == GRPC_UNIMPLEMENTED
        ));
    }
}
