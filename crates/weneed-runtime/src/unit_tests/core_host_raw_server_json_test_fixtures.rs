// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

fn plain_server_json(port: u16) -> String {
    format!(
        r#"{{"general":{{"schema":{{"major":1,"minor":0}},"lifecycle":{{"shutdownDrainSecs":0}}}},"inbound":[{{"tag":"server","protocol":"vless","listen":{{"address":"127.0.0.1","port":{port}}},"settings":{{"users":[{{"uuid":"{UUID}"}}]}},"transport":{{"type":"tcp"}}}}],"outbound":[{{"tag":"direct","protocol":"direct"}}],"route":{{"final":"direct"}}}}"#
    )
}

fn reality_server_json(port: u16, observation: SocketAddr) -> String {
    format!(
        r#"{{"general":{{"schema":{{"major":1,"minor":0}},"lifecycle":{{"shutdownDrainSecs":0}}}},"inbound":[{{"tag":"server","protocol":"vless","listen":{{"address":"127.0.0.1","port":{port}}},"settings":{{"users":[{{"uuid":"{UUID}"}}]}},"transport":{{"type":"tcp"}},"security":{{"type":"reality","settings":{{"dest":"{observation}","serverNames":["www.microsoft.com"],"privateKey":"{REALITY_SERVER_PRIVATE_KEY}","minClientVer":"26.6.27","maxClientVer":"26.6.27","maxTimeDiffSecs":5,"shortIds":["1020304050607080"]}}}}}}],"outbound":[{{"tag":"direct","protocol":"direct"}}],"route":{{"final":"direct"}}}}"#
    )
}
