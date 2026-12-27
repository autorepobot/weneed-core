// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{AntiReplayWindow, REJECT_AFTER_MESSAGES};

#[test]
fn rejects_in_window_replay_after_out_of_order_advance() {
    {
        let mut window = AntiReplayWindow::new();
        window.commit_after_auth(63);
        window.commit_after_auth(2048);
        assert!(
            !window.accepts_before_auth(63),
            "wireguard anti-replay window must reject committed in-window counters"
        );
    }
    {
        let mut window = AntiReplayWindow::new();
        window.commit_after_auth(63);
        window.commit_after_auth(100);
        window.commit_after_auth(2050);
        assert!(
            !window.accepts_before_auth(63),
            "wireguard anti-replay window must reject committed in-window counters"
        );
        assert!(
            window.accepts_before_auth(62),
            "wireguard anti-replay window must reject committed in-window counters"
        );
    }
    {
        let mut window = AntiReplayWindow::new();
        window.commit_after_auth(63);
        window.commit_after_auth(70);
        window.commit_after_auth(2070);
        assert!(
            !window.accepts_before_auth(63),
            "wireguard anti-replay window must reject committed in-window counters"
        );
    }
}

#[test]
fn preserves_boundary_and_reject_after_invariants() {
    {
        let mut window = AntiReplayWindow::new();
        assert!(window.accepts_before_auth(0), "fresh zero accepted");
        window.commit_after_auth(0);
        assert!(!window.accepts_before_auth(0), "committed zero rejected");
    }
    {
        let mut window = AntiReplayWindow::new();
        for i in 0..3_000 {
            assert!(
                window.accepts_before_auth(i),
                "sequential candidate accepted"
            );
            window.commit_after_auth(i);
            assert!(
                !window.accepts_before_auth(i),
                "sequential committed rejected"
            );
        }
        assert!(
            !window.accepts_before_auth(500),
            "aged counter outside window rejected"
        );
        assert!(
            window.accepts_before_auth(3005),
            "above last counter accepted"
        );
        assert!(
            window.accepts_before_auth(3004),
            "next above last counter accepted"
        );
        window.commit_after_auth(5200);
        assert!(
            !window.accepts_before_auth(3005),
            "counter beyond jump window rejected"
        );
        assert!(
            window.accepts_before_auth(5199),
            "in window uncommitted counter accepted"
        );
        assert!(
            !window.accepts_before_auth(3152),
            "exact window edge outside rejected"
        );
        assert!(
            !window.accepts_before_auth(REJECT_AFTER_MESSAGES),
            "reject after threshold rejected"
        );
        assert!(
            !window.accepts_before_auth(u64::MAX),
            "max u64 counter rejected"
        );
        assert!(
            window.accepts_before_auth(REJECT_AFTER_MESSAGES - 1),
            "below reject after admitted"
        );
    }
}
