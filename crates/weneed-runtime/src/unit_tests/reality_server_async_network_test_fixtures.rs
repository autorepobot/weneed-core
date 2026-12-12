// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

fn assert_drained(control: &CoreControl) {
    let snapshot = control.native_vless_server_snapshot().expect("Reality async owner");
    assert_eq!((snapshot.active, snapshot.handshakes, snapshot.raw_io), (0, 0, 0));
    assert_eq!((snapshot.reserved_active, snapshot.reserved_handshakes), (0, 0));
    assert_eq!(snapshot.tasks_started, snapshot.tasks_finished);
    assert_eq!(snapshot.tasks_started, snapshot.tasks_joined);
    assert_eq!((snapshot.bridge_inflight, snapshot.bridge_active, snapshot.bridge_queued,
        snapshot.bridge_worker_alive), (0, 0, 0, 0));
    let reality = snapshot.reality.expect("Reality observations");
    let cpu = reality.cpu.expect("CPU owner observations");
    assert_eq!((cpu.queued, cpu.active, cpu.inflight, cpu.worker_alive), (0, 0, 0, 0));
    assert_eq!(cpu.submitted, cpu.finished);
    assert_eq!((reality.buffers.client_wire_bytes, reality.buffers.client_wire_capacity,
        reality.buffers.target_replay_bytes), (0, 0, 0));
}
