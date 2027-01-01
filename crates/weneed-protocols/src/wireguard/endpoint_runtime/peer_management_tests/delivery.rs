// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Observe loss from within the completion callback, before the drop returns.
use super::{Arc, Fixture, WireguardEndpointRuntime};
use tokio::sync::oneshot;

struct LossProbe {
    endpoint: Arc<WireguardEndpointRuntime>,
    observed: Option<oneshot::Sender<bool>>,
}

impl Drop for LossProbe {
    fn drop(&mut self) {
        if let Some(sender) = self.observed.take() {
            let available = self.endpoint.reserve_edit().is_ok();
            sender
                .send(available)
                .expect("the loss observer is present");
        }
    }
}

#[tokio::test]
async fn dropping_an_unclaimed_command_releases_the_edit_gate_before_its_completion() {
    let mut fixture = Fixture::new(true, 4);
    let (notified, mut observed) = oneshot::channel();
    let probe = LossProbe {
        endpoint: Arc::clone(&fixture.endpoint),
        observed: Some(notified),
    };
    fixture
        .patch(false)
        .dispatch(|| Ok(()), || move |_| drop(probe))
        .expect("the device accepted the update");
    assert!(fixture.endpoint.reserve_edit().is_err());
    fixture.device.abandon_command();
    let available = observed.try_recv().expect("synchronous notification");
    assert_eq!(fixture.current_name().as_ref(), "original");
    fixture.shutdown().await;
    assert!(available, "the completion observed a stale edit gate");
}
