// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

pub(super) fn serve_static_ui(
    ui: &NativeApiUiPlan,
    ui_bundle: Option<&crate::api_runtime::UiBundleManager>,
    req_path: &str,
    cors_headers: Vec<(String, String)>,
) -> DispatchOutcome {
    let rel = req_path
        .strip_prefix("/ui/")
        .unwrap_or("index.html");
    let rel = if rel.is_empty() { "index.html" } else { rel };
    let Ok(decoded_rel) = percent_decode(rel) else {
        return DispatchOutcome::json_err(StatusCode::BAD_REQUEST, "invalid UI path", cors_headers);
    };
    let rel_path = Path::new(&decoded_rel);
    if rel_path.is_absolute()
        || decoded_rel.contains('\0')
        || rel_path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::Prefix(_) | Component::RootDir))
    {
        return DispatchOutcome::json_err(StatusCode::FORBIDDEN, "invalid UI asset path", cors_headers);
    }

    let ui_lease = ui_bundle.map(crate::api_runtime::UiBundleManager::acquire_root);
    let root = ui_lease.as_ref().map_or_else(
        || resolve_ui_active_root(&ui.dir),
        |lease| lease.root.clone(),
    );
    let Ok(canon_root) = fs::canonicalize(&root) else {
        return DispatchOutcome::json_err(StatusCode::NOT_FOUND, "UI directory missing", cors_headers);
    };
    let candidate = canon_root.join(rel_path);
    let Ok(meta) = fs::symlink_metadata(&candidate) else {
        return DispatchOutcome::json_err(StatusCode::NOT_FOUND, "UI asset not found", cors_headers);
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return DispatchOutcome::json_err(StatusCode::FORBIDDEN, "UI asset must be regular file", cors_headers);
    }
    let Ok(canon_asset) = fs::canonicalize(&candidate) else {
        return DispatchOutcome::json_err(StatusCode::NOT_FOUND, "UI asset not found", cors_headers);
    };
    if !canon_asset.starts_with(&canon_root) {
        return DispatchOutcome::json_err(StatusCode::FORBIDDEN, "UI path traversal rejected", cors_headers);
    }
    if meta.len() > ui.max_size_bytes {
        return DispatchOutcome::json_err(StatusCode::PAYLOAD_TOO_LARGE, "UI asset exceeds maxSizeBytes", cors_headers);
    }
    let Ok(mut file) = File::open(&canon_asset) else {
        return DispatchOutcome::json_err(StatusCode::NOT_FOUND, "UI asset unreadable", cors_headers);
    };
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    if file.by_ref().take(ui.max_size_bytes + 1).read_to_end(&mut buf).is_err()
        || u64::try_from(buf.len()).unwrap_or(u64::MAX) > ui.max_size_bytes
    {
        return DispatchOutcome::json_err(StatusCode::PAYLOAD_TOO_LARGE, "UI asset read failed", cors_headers);
    }
    let ct = match canon_asset.extension().and_then(|e| e.to_str()) {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "application/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        _ => "application/octet-stream",
    };
    DispatchOutcome::Immediate(ImmediateResponse {
        status: StatusCode::OK,
        content_type: Some(ct),
        extra_headers: cors_headers,
        body: buf,
    })
}

/// Follows L04-11 immutable release pointer `.current` when present inside `ui.dir`.
fn resolve_ui_active_root(base_dir: &Path) -> PathBuf {
    let ptr = base_dir.join(".current");
    let Ok(meta) = fs::symlink_metadata(&ptr) else {
        return base_dir.to_path_buf();
    };
    if !meta.is_file() || meta.len() > 512 {
        return base_dir.to_path_buf();
    }
    let Ok(text) = fs::read_to_string(&ptr) else {
        return base_dir.to_path_buf();
    };
    let rel = text.trim();
    if rel.is_empty() || Path::new(rel).is_absolute() || rel.contains("..") {
        return base_dir.to_path_buf();
    }
    let resolved = base_dir.join(rel);
    if resolved.is_dir() {
        resolved
    } else {
        base_dir.to_path_buf()
    }
}

pub(super) fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    push_json_str(&mut out, s);
    out
}

pub(in crate::api_runtime) fn render_weneed_status(state: &ApiEndpointState) -> String {
    let handles = state.bridge.handles();
    let bus = &state.bridge.event_bus;
    let config_gen = state.bridge.config_gen();
    let has_mut = state.bridge.has_runtime_mutations();
    let uptime = state.bridge.started_at.elapsed().as_secs();
    let mode_snap = handles
        .route_mode
        .as_ref()
        .map_or_else(Default::default, |m| m.snapshot());
    let ntp = handles
        .ntp_clock
        .as_ref()
        .map_or_else(Default::default, |c| c.snapshot());
    let reload = handles
        .live_reload
        .as_ref()
        .map_or_else(Default::default, |r| r.snapshot());

    let mut s = String::with_capacity(512);
    s.push_str("{\"status\":\"running\",\"bootId\":");
    push_json_str(&mut s, bus.boot_id());
    let _ = write!(
        s,
        ",\"seq\":{},\"minReplaySeq\":{},\"configGen\":{config_gen},\"hasRuntimeMutations\":{has_mut},\"uptimeSecs\":{uptime},\"readOnly\":{},\"statsEnabled\":{},\"connectionsTrackingEnabled\":{}",
        bus.current_seq(),
        bus.min_replay_seq(),
        state.read_only,
        handles.stats.is_enabled(),
        handles.stats.connections_tracking_enabled(),
    );
    if let Some(active) = mode_snap.active_mode.as_deref() {
        s.push_str(",\"routeMode\":");
        push_json_str(&mut s, active);
    }
    let _ = write!(
        s,
        ",\"ntp\":{{\"enabled\":{},\"synced\":{},\"offsetMs\":{}}},\"resourceReload\":{{\"tlsAuthGen\":{},\"serverClientAuthGen\":{},\"serverCertGen\":{},\"hostsGen\":{}}}}}",
        ntp.enabled,
        ntp.synced,
        ntp.offset_ms,
        reload.tls_auth_gen,
        reload.server_client_auth_gen,
        reload.server_cert_gen,
        reload.hosts_gen,
    );
    s
}

pub(in crate::api_runtime) fn render_weneed_stats(state: &ApiEndpointState) -> String {
    let handles = state.bridge.handles();
    let snap = handles.stats.snapshot();
    let config_gen = state.bridge.config_gen();

    let mut s = String::with_capacity(512);
    let _ = write!(
        s,
        "{{\"statsEnabled\":{},\"inboundEnabled\":{},\"outboundEnabled\":{},\"usersEnabled\":{},\"connectionsTrackingEnabled\":{},\"configGen\":{config_gen},\"inbound\":{{",
        handles.stats.is_enabled(),
        handles.stats.inbound_enabled(),
        handles.stats.outbound_enabled(),
        handles.stats.users_enabled(),
        handles.stats.connections_tracking_enabled(),
    );
    for (idx, (tag, c)) in snap.inbound.iter().enumerate() {
        if idx > 0 {
            s.push(',');
        }
        push_json_str(&mut s, tag);
        let _ = write!(
            s,
            ":{{\"connections\":{},\"uplinkBytes\":{},\"downlinkBytes\":{}}}",
            c.connections, c.uplink_bytes, c.downlink_bytes
        );
    }
    s.push_str("},\"outbound\":{");
    for (idx, (tag, c)) in snap.outbound.iter().enumerate() {
        if idx > 0 {
            s.push(',');
        }
        push_json_str(&mut s, tag);
        let _ = write!(
            s,
            ":{{\"connections\":{},\"uplinkBytes\":{},\"downlinkBytes\":{}}}",
            c.connections, c.uplink_bytes, c.downlink_bytes
        );
    }
    s.push_str("},\"users\":{");
    for (idx, (key, u)) in snap.users.iter().enumerate() {
        if idx > 0 {
            s.push(',');
        }
        push_json_str(&mut s, key);
        s.push_str(":{\"inboundTag\":");
        push_json_str(&mut s, &u.inbound_tag);
        s.push_str(",\"accountId\":");
        push_json_str(&mut s, &u.account_id);
        s.push_str(",\"accountName\":");
        match u.account_name.as_deref() {
            Some(n) => push_json_str(&mut s, n),
            None => s.push_str("null"),
        }
        let _ = write!(
            s,
            ",\"connections\":{},\"uplinkBytes\":{},\"downlinkBytes\":{},\"onlineIps\":{}}}",
            u.connections,
            u.uplink_bytes,
            u.downlink_bytes,
            u.online_ips.len()
        );
    }
    s.push_str("}}");
    s
}

pub(in crate::api_runtime) fn render_weneed_connections(state: &ApiEndpointState) -> String {
    let handles = state.bridge.handles();
    let snap = handles.stats.snapshot();
    let mut s = String::with_capacity(512);
    let _ = write!(
        s,
        "{{\"connectionsTrackingEnabled\":{},\"connectionNotesBytes\":{},\"connectionNotesDropped\":{},\"connections\":[",
        handles.stats.connections_tracking_enabled(),
        snap.connection_notes_bytes,
        snap.connection_notes_dropped,
    );
    for (idx, c) in snap.active_connections.iter().enumerate() {
        if idx > 0 {
            s.push(',');
        }
        let _ = write!(s, "{{\"id\":{},\"inbound\":", c.id);
        match c.inbound_tag.as_deref() {
            Some(v) => push_json_str(&mut s, v),
            None => s.push_str("null"),
        }
        s.push_str(",\"outbound\":");
        match c.outbound_tag.as_deref() {
            Some(v) => push_json_str(&mut s, v),
            None => s.push_str("null"),
        }
        s.push_str(",\"network\":");
        push_json_str(&mut s, c.network);
        s.push_str(",\"source\":");
        match c.source {
            Some(addr) => push_json_str(&mut s, &addr.to_string()),
            None => s.push_str("null"),
        }
        s.push_str(",\"target\":");
        push_json_str(&mut s, &c.target);
        s.push_str(",\"accountId\":");
        match c.account_id.as_deref() {
            Some(v) => push_json_str(&mut s, v),
            None => s.push_str("null"),
        }
        s.push_str(",\"accountName\":");
        match c.account_name.as_deref() {
            Some(v) => push_json_str(&mut s, v),
            None => s.push_str("null"),
        }
        s.push_str(",\"matchedAsn\":");
        match c.matched_asn.as_deref() {
            Some(v) => push_json_str(&mut s, v),
            None => s.push_str("null"),
        }
        let _ = write!(
            s,
            ",\"uplinkBytes\":{},\"downlinkBytes\":{},\"notes\":[",
            c.uplink_bytes, c.downlink_bytes
        );
        for (ni, note) in c.notes.iter().enumerate() {
            if ni > 0 {
                s.push(',');
            }
            push_json_str(&mut s, note);
        }
        s.push_str("]}");
    }
    s.push_str("]}");
    s
}

pub(in crate::api_runtime) fn render_weneed_groups(state: &ApiEndpointState) -> String {
    let handles = state.bridge.handles();
    let groups = handles
        .outbound_groups
        .as_ref()
        .map_or_else(Vec::new, |g| g.snapshots());
    let mut s = String::from("{\"groups\":[");
    for (gi, g) in groups.iter().enumerate() {
        if gi > 0 {
            s.push(',');
        }
        s.push_str("{\"tag\":");
        push_json_str(&mut s, &g.tag);
        s.push_str(",\"kind\":");
        push_json_str(&mut s, g.kind.as_str());
        s.push_str(",\"selected\":");
        push_json_str(&mut s, &g.selected);
        let _ = write!(
            s,
            ",\"supportsTcp\":{},\"supportsUdp\":{},\"ui\":{{\"hidden\":{},\"icon\":",
            g.supports_tcp, g.supports_udp, g.ui_hidden
        );
        match g.ui_icon.as_deref() {
            Some(icon) => push_json_str(&mut s, icon),
            None => s.push_str("null"),
        }
        s.push_str("},\"members\":[");
        for (mi, m) in g.members.iter().enumerate() {
            if mi > 0 {
                s.push(',');
            }
            s.push_str("{\"tag\":");
            push_json_str(&mut s, &m.tag);
            let _ = write!(
                s,
                ",\"healthy\":{},\"failures\":{},\"rttMs\":",
                m.healthy, m.consecutive_failures
            );
            match m.last_rtt_ms {
                Some(r) => {
                    let _ = write!(s, "{r}");
                }
                None => s.push_str("null"),
            }
            s.push('}');
        }
        s.push_str("]}");
    }
    s.push_str("]}");
    s
}

pub(in crate::api_runtime) fn render_weneed_mode(state: &ApiEndpointState) -> String {
    let handles = state.bridge.handles();
    let snap = handles
        .route_mode
        .as_ref()
        .map_or_else(Default::default, |rm| rm.snapshot());
    let mut s = String::with_capacity(128);
    let _ = write!(s, "{{\"configured\":{},\"modes\":[", snap.configured);
    for (i, m) in snap.modes.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        push_json_str(&mut s, m);
    }
    s.push_str("],\"defaultMode\":");
    match snap.default_mode.as_deref() {
        Some(m) => push_json_str(&mut s, m),
        None => s.push_str("null"),
    }
    s.push_str(",\"activeMode\":");
    match snap.active_mode.as_deref() {
        Some(m) => push_json_str(&mut s, m),
        None => s.push_str("null"),
    }
    let _ = write!(s, ",\"storeMode\":{}}}", snap.store_mode);
    s
}

pub(super) fn render_weneed_rulesets_array(state: &ApiEndpointState) -> String {
    let handles = state.bridge.handles();
    let mut s = String::from("[");
    for (i, item) in handles.rule_sets.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push_str("{\"tag\":");
        push_json_str(&mut s, &item.tag);
        s.push_str(",\"source\":");
        push_json_str(&mut s, item.source);
        let version = item.live.as_ref().map_or(1, |l| l.version());
        let _ = write!(
            s,
            ",\"loaded\":{},\"version\":{version},\"autoReload\":{}}}",
            version > 0,
            item.auto_reload
        );
    }
    s.push(']');
    s
}

pub(in crate::api_runtime) fn render_weneed_rulesets(state: &ApiEndpointState) -> String {
    let mut s = String::from("{\"ruleSets\":");
    s.push_str(&render_weneed_rulesets_array(state));
    s.push('}');
    s
}

pub(in crate::api_runtime) fn render_clash_configs(state: &ApiEndpointState) -> String {
    let handles = state.bridge.handles();
    let snap = handles
        .route_mode
        .as_ref()
        .map_or_else(Default::default, |rm| rm.snapshot());
    let summary = &handles.clash_summary;
    let mode = snap.active_mode.as_deref().unwrap_or("rule");
    let mut s = String::with_capacity(256);
    let _ = write!(
        s,
        "{{\"port\":{},\"socks-port\":{},\"mixed-port\":{},\"redir-port\":{},\"tproxy-port\":{},\"mode\":",
        summary.port,
        summary.socks_port,
        summary.mixed_port,
        summary.redir_port,
        summary.tproxy_port
    );
    push_json_str(&mut s, mode);
    let _ = write!(s, ",\"allow-lan\":{},\"ipv6\":{},\"log-level\":", summary.allow_lan, summary.ipv6);
    push_json_str(&mut s, summary.log_level);
    let _ = write!(s, ",\"tun\":{{\"enable\":{}}}}}", summary.tun_enabled);
    s
}

fn clash_group_type(kind: weneed_config_adapter::NativeOutboundGroupKind) -> &'static str {
    match kind {
        weneed_config_adapter::NativeOutboundGroupKind::Selector => "Selector",
        weneed_config_adapter::NativeOutboundGroupKind::UrlTest => "URLTest",
        weneed_config_adapter::NativeOutboundGroupKind::Fallback => "Fallback",
        weneed_config_adapter::NativeOutboundGroupKind::LoadBalance => "LoadBalance",
    }
}

fn append_clash_history(s: &mut String, rtt_ms: Option<u64>, now_rfc3339: &str) {
    s.push_str(",\"history\":[");
    if let Some(delay) = rtt_ms {
        s.push_str("{\"time\":");
        push_json_str(s, now_rfc3339);
        let _ = write!(s, ",\"delay\":{delay}}}");
    }
    s.push(']');
}

fn append_clash_group(s: &mut String, g: &crate::OutboundGroupSnapshot, now_rfc3339: &str) {
    s.push_str("{\"name\":");
    push_json_str(s, &g.tag);
    s.push_str(",\"type\":");
    push_json_str(s, clash_group_type(g.kind));
    s.push_str(",\"now\":");
    push_json_str(s, &g.selected);
    s.push_str(",\"udp\":");
    let _ = write!(s, "{}", g.supports_udp);
    s.push_str(",\"hidden\":");
    let _ = write!(s, "{}", g.ui_hidden);
    s.push_str(",\"icon\":");
    push_json_str(s, g.ui_icon.as_deref().unwrap_or(""));
    s.push_str(",\"all\":[");
    for (i, m) in g.members.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        push_json_str(s, &m.tag);
    }
    s.push(']');
    let rtt = g
        .members
        .iter()
        .find(|m| m.tag == g.selected)
        .and_then(|m| m.last_rtt_ms)
        .or_else(|| g.members.iter().find_map(|m| m.last_rtt_ms));
    append_clash_history(s, rtt, now_rfc3339);
    s.push('}');
}

fn append_clash_leaf_proxy(
    s: &mut String,
    leaf: &crate::api_runtime::ApiClashLeafProxy,
    rtt_ms: Option<u64>,
    now_rfc3339: &str,
) {
    s.push_str("{\"name\":");
    push_json_str(s, &leaf.tag);
    s.push_str(",\"type\":");
    push_json_str(s, leaf.clash_type);
    let _ = write!(s, ",\"udp\":{}", leaf.udp);
    append_clash_history(s, rtt_ms, now_rfc3339);
    s.push('}');
}

fn member_rtt_lookup(groups: &[crate::OutboundGroupSnapshot]) -> BTreeMap<&str, u64> {
    let mut map = BTreeMap::new();
    for g in groups {
        for m in &g.members {
            if let Some(rtt) = m.last_rtt_ms {
                map.entry(m.tag.as_ref()).or_insert(rtt);
            }
        }
    }
    map
}

pub(in crate::api_runtime) fn render_clash_proxies(state: &ApiEndpointState) -> String {
    let handles = state.bridge.handles();
    let groups = handles
        .outbound_groups
        .as_ref()
        .map_or_else(Vec::new, |g| g.snapshots());
    let rtts = member_rtt_lookup(&groups);
    let now_rfc3339 = format_rfc3339_utc(SystemTime::now());
    let mut s = String::from("{\"proxies\":{");
    let mut first = true;
    for g in &groups {
        if !first {
            s.push(',');
        }
        first = false;
        push_json_str(&mut s, &g.tag);
        s.push(':');
        append_clash_group(&mut s, g, &now_rfc3339);
    }
    for leaf in &handles.clash_summary.leaf_outbounds {
        if !first {
            s.push(',');
        }
        first = false;
        push_json_str(&mut s, &leaf.tag);
        s.push(':');
        append_clash_leaf_proxy(
            &mut s,
            leaf,
            rtts.get(leaf.tag.as_ref()).copied(),
            &now_rfc3339,
        );
    }
    s.push_str("}}");
    s
}

pub(in crate::api_runtime) fn render_clash_single_proxy(state: &ApiEndpointState, name: &str) -> Option<String> {
    let handles = state.bridge.handles();
    let groups = handles
        .outbound_groups
        .as_ref()
        .map_or_else(Vec::new, |g| g.snapshots());
    let now_rfc3339 = format_rfc3339_utc(SystemTime::now());
    for g in &groups {
        if g.tag == name {
            let mut s = String::new();
            append_clash_group(&mut s, g, &now_rfc3339);
            return Some(s);
        }
    }
    let rtts = member_rtt_lookup(&groups);
    for leaf in &handles.clash_summary.leaf_outbounds {
        if leaf.tag.as_ref() == name {
            let mut s = String::new();
            append_clash_leaf_proxy(
                &mut s,
                leaf,
                rtts.get(leaf.tag.as_ref()).copied(),
                &now_rfc3339,
            );
            return Some(s);
        }
    }
    None
}

pub(in crate::api_runtime) fn total_bytes(state: &ApiEndpointState) -> (u64, u64) {
    let handles = state.bridge.handles();
    let snap = handles.stats.snapshot();
    let up = snap.outbound.values().map(|v| v.uplink_bytes).sum();
    let down = snap.outbound.values().map(|v| v.downlink_bytes).sum();
    (up, down)
}

pub(in crate::api_runtime) fn render_clash_connections(state: &ApiEndpointState) -> String {
    let handles = state.bridge.handles();
    let snap = handles.stats.snapshot();
    let (up, down) = total_bytes(state);
    let mut s = String::with_capacity(256);
    let _ = write!(
        s,
        "{{\"downloadTotal\":{down},\"uploadTotal\":{up},\"connectionsTrackingEnabled\":{},\"connections\":[",
        handles.stats.connections_tracking_enabled(),
    );
    for (idx, c) in snap.active_connections.iter().enumerate() {
        if idx > 0 {
            s.push(',');
        }
        let id_str = c.id.to_string();
        s.push_str("{\"id\":");
        push_json_str(&mut s, &id_str);
        s.push_str(",\"metadata\":{\"network\":");
        push_json_str(&mut s, c.network);
        s.push_str(",\"host\":");
        push_json_str(&mut s, &c.target);
        s.push_str(",\"inboundName\":");
        push_json_str(&mut s, c.inbound_tag.as_deref().unwrap_or(""));
        s.push_str("},\"chains\":[");
        if let Some(out) = c.outbound_tag.as_deref() {
            push_json_str(&mut s, out);
        }
        s.push_str("],\"upload\":");
        let _ = write!(s, "{},\"download\":{}}}", c.uplink_bytes, c.downlink_bytes);
    }
    s.push_str("]}");
    s
}

fn escape_prom_label(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out
}

fn append_prom_outbound_groups(out: &mut String, groups: &[crate::OutboundGroupSnapshot]) {
    if groups.is_empty() {
        return;
    }
    out.push_str("# TYPE weneed_outbound_group_member_healthy gauge\n");
    for g in groups {
        let g_lbl = escape_prom_label(&g.tag);
        for m in &g.members {
            let m_lbl = escape_prom_label(&m.tag);
            let _ = writeln!(
                out,
                "weneed_outbound_group_member_healthy{{group=\"{g_lbl}\",member=\"{m_lbl}\"}} {}",
                u8::from(m.healthy)
            );
        }
    }
    out.push_str("# TYPE weneed_outbound_group_member_rtt_ms gauge\n");
    for g in groups {
        let g_lbl = escape_prom_label(&g.tag);
        for m in &g.members {
            if let Some(rtt) = m.last_rtt_ms {
                let m_lbl = escape_prom_label(&m.tag);
                let _ = writeln!(
                    out,
                    "weneed_outbound_group_member_rtt_ms{{group=\"{g_lbl}\",member=\"{m_lbl}\"}} {rtt}"
                );
            }
        }
    }
}

fn append_prom_scope_metrics(
    out: &mut String,
    scope_name: &str,
    scope: &BTreeMap<Box<str>, crate::ScopeCounterSnapshot>,
) {
    let _ = writeln!(out, "# TYPE weneed_{scope_name}_connections_total counter");
    for (tag, c) in scope {
        let _ = writeln!(
            out,
            "weneed_{scope_name}_connections_total{{tag=\"{}\"}} {}",
            escape_prom_label(tag),
            c.connections
        );
    }
    let _ = writeln!(out, "# TYPE weneed_{scope_name}_uplink_bytes_total counter");
    for (tag, c) in scope {
        let _ = writeln!(
            out,
            "weneed_{scope_name}_uplink_bytes_total{{tag=\"{}\"}} {}",
            escape_prom_label(tag),
            c.uplink_bytes
        );
    }
    let _ = writeln!(out, "# TYPE weneed_{scope_name}_downlink_bytes_total counter");
    for (tag, c) in scope {
        let _ = writeln!(
            out,
            "weneed_{scope_name}_downlink_bytes_total{{tag=\"{}\"}} {}",
            escape_prom_label(tag),
            c.downlink_bytes
        );
    }
}

fn append_prom_user_metrics(
    out: &mut String,
    users: &BTreeMap<Box<str>, crate::UserCounterSnapshot>,
    track_online_ips: bool,
) {
    out.push_str("# TYPE weneed_user_connections_total counter\n");
    for u in users.values() {
        let _ = writeln!(
            out,
            "weneed_user_connections_total{{inbound_tag=\"{}\",account_id=\"{}\"}} {}",
            escape_prom_label(&u.inbound_tag),
            escape_prom_label(&u.account_id),
            u.connections
        );
    }
    out.push_str("# TYPE weneed_user_uplink_bytes_total counter\n");
    for u in users.values() {
        let _ = writeln!(
            out,
            "weneed_user_uplink_bytes_total{{inbound_tag=\"{}\",account_id=\"{}\"}} {}",
            escape_prom_label(&u.inbound_tag),
            escape_prom_label(&u.account_id),
            u.uplink_bytes
        );
    }
    out.push_str("# TYPE weneed_user_downlink_bytes_total counter\n");
    for u in users.values() {
        let _ = writeln!(
            out,
            "weneed_user_downlink_bytes_total{{inbound_tag=\"{}\",account_id=\"{}\"}} {}",
            escape_prom_label(&u.inbound_tag),
            escape_prom_label(&u.account_id),
            u.downlink_bytes
        );
    }
    if track_online_ips {
        out.push_str("# TYPE weneed_user_online_ips gauge\n");
        for u in users.values() {
            let _ = writeln!(
                out,
                "weneed_user_online_ips{{inbound_tag=\"{}\",account_id=\"{}\"}} {}",
                escape_prom_label(&u.inbound_tag),
                escape_prom_label(&u.account_id),
                u.online_ips.len()
            );
        }
    }
}

fn append_prom_dns_and_rulesets(out: &mut String, handles: &crate::api_runtime::ApiBackendHandles) {
    if let Some(dns_obs) = handles.dns_observer.get()
        && let Some(ds) = dns_obs.snapshot()
    {
        let entries = ds
            .answer_cache_retained_entries
            .saturating_add(ds.bootstrap_cache_retained_entries);
        let hits = ds
            .report
            .cache_hits()
            .saturating_add(ds.report.bootstrap_cache_hits());
        let primary_misses = ds
            .report
            .lookups_succeeded()
            .saturating_add(ds.report.lookups_failed())
            .saturating_sub(ds.report.cache_hits());
        let bootstrap_misses = ds
            .report
            .bootstrap_lookups()
            .saturating_sub(ds.report.bootstrap_cache_hits());
        let misses = primary_misses.saturating_add(bootstrap_misses);
        let _ = writeln!(
            out,
            "# TYPE weneed_dns_cache_entries gauge\nweneed_dns_cache_entries {entries}"
        );
        let _ = writeln!(
            out,
            "# TYPE weneed_dns_cache_hits_total counter\nweneed_dns_cache_hits_total {hits}"
        );
        let _ = writeln!(
            out,
            "# TYPE weneed_dns_cache_misses_total counter\nweneed_dns_cache_misses_total {misses}"
        );
    }

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut updated_sets: Vec<(&str, u64)> = Vec::new();
    for rs in &handles.rule_sets {
        if let Some(ts) = rs.refresh_updated_unix_secs(now_secs) {
            updated_sets.push((rs.tag.as_ref(), ts));
        }
    }
    if !updated_sets.is_empty() {
        out.push_str("# TYPE weneed_ruleset_last_updated_timestamp_seconds gauge\n");
        for (tag, ts) in updated_sets {
            let _ = writeln!(
                out,
                "weneed_ruleset_last_updated_timestamp_seconds{{tag=\"{}\"}} {ts}",
                escape_prom_label(tag)
            );
        }
    }
}

fn append_prom_conn_and_process_metrics(
    out: &mut String,
    handles: &crate::api_runtime::ApiBackendHandles,
    snap: &crate::StatsRuntimeSnapshot,
) {
    if handles.stats.connections_tracking_enabled() {
        let active_streams = handles
            .resource_budgets
            .as_ref()
            .map_or(snap.active_connections.len(), |budgets| {
                usize::try_from(budgets.streams.occupied()).unwrap_or(usize::MAX)
            });
        let _ = writeln!(
            out,
            "# TYPE weneed_active_connections gauge\nweneed_active_connections {}",
            snap.active_connections.len()
        );
        let _ = writeln!(
            out,
            "# TYPE weneed_active_streams gauge\nweneed_active_streams {active_streams}"
        );
    }

    if let Some(rss) = weneed_network_source::process_rss_bytes() {
        let _ = writeln!(
            out,
            "# TYPE weneed_process_resident_memory_bytes gauge\nweneed_process_resident_memory_bytes {rss}"
        );
    }
    if let Some(open_fds) = weneed_network_source::process_open_fds() {
        let _ = writeln!(
            out,
            "# TYPE weneed_process_open_fds gauge\nweneed_process_open_fds {open_fds}"
        );
    }
}

pub(in crate::api_runtime) fn render_prometheus_metrics(state: &ApiEndpointState) -> String {
    let handles = state.bridge.handles();
    let snap = handles.stats.snapshot();
    let config_gen = state.bridge.config_gen();
    let uptime = state.bridge.started_at.elapsed().as_secs();
    let reload = handles
        .live_reload
        .as_ref()
        .map_or_else(Default::default, |r| r.snapshot());
    let ntp = handles
        .ntp_clock
        .as_ref()
        .map_or_else(Default::default, |c| c.snapshot());
    let groups = handles
        .outbound_groups
        .as_ref()
        .map_or_else(Vec::new, |g| g.snapshots());

    let mut out = String::with_capacity(1024);
    let _ = writeln!(out, "# TYPE weneed_up gauge\nweneed_up 1");
    let _ = writeln!(out, "# TYPE weneed_config_gen gauge\nweneed_config_gen {config_gen}");
    let _ = writeln!(out, "# TYPE weneed_uptime_seconds counter\nweneed_uptime_seconds {uptime}");
    let _ = writeln!(
        out,
        "# TYPE weneed_stats_enabled gauge\nweneed_stats_enabled {}",
        u8::from(handles.stats.is_enabled())
    );
    let _ = writeln!(
        out,
        "# TYPE weneed_connections_tracking_enabled gauge\nweneed_connections_tracking_enabled {}",
        u8::from(handles.stats.connections_tracking_enabled())
    );
    let _ = writeln!(
        out,
        "# TYPE weneed_resource_reload_successes_total counter\nweneed_resource_reload_successes_total {}",
        reload.reload_successes
    );
    let _ = writeln!(
        out,
        "# TYPE weneed_resource_reload_failures_total counter\nweneed_resource_reload_failures_total {}",
        reload.reload_failures
    );

    if ntp.enabled {
        let _ = writeln!(
            out,
            "# TYPE weneed_ntp_synced gauge\nweneed_ntp_synced {}",
            u8::from(ntp.synced)
        );
        let _ = writeln!(
            out,
            "# TYPE weneed_ntp_offset_ms gauge\nweneed_ntp_offset_ms {}",
            ntp.offset_ms
        );
    }

    append_prom_outbound_groups(&mut out, &groups);

    // L07-01: strictly omit disabled stats scopes rather than emitting fabricated zeroes!
    if handles.stats.inbound_enabled() {
        append_prom_scope_metrics(&mut out, "inbound", &snap.inbound);
    }
    if handles.stats.outbound_enabled() {
        append_prom_scope_metrics(&mut out, "outbound", &snap.outbound);
    }
    if handles.stats.users_enabled() {
        append_prom_user_metrics(&mut out, &snap.users, handles.stats.track_online_ips());
    }

    append_prom_conn_and_process_metrics(&mut out, &handles, &snap);
    append_prom_dns_and_rulesets(&mut out, &handles);

    out
}

pub(in crate::api_runtime) async fn send_immediate<T: AsyncWrite + Unpin>(
    io: &mut T,
    resp: ImmediateResponse,
    keep_alive: bool,
    is_head: bool,
) -> io::Result<()> {
    write_http_response(
        io,
        resp.status,
        resp.content_type,
        &resp.extra_headers,
        &resp.body,
        keep_alive,
        is_head,
    )
    .await
}
