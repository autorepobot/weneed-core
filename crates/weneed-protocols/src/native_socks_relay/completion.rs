// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Resolve a writer's immutable termination contract against the host
//! policy once. This owner controls admission and waiting, never wire I/O.

use super::directions::{PostDrain, UploadStopPolicy};
use super::policy_session::AsyncPolicyMonitor;
use crate::native_socks_transport::{NativeStreamingWrite, StreamEndPolicy, StreamEndWatch};
use std::sync::Arc;
use std::time::Duration;
use weneed_reality_server_flight::CancellationToken;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UplinkIdle {
    NoMonitor,
    Unlimited,
    Enforced,
}

impl UplinkIdle {
    fn resolve(policy: Option<&AsyncPolicyMonitor>) -> Self {
        match policy.and_then(|p| p.timeouts.as_ref()) {
            None => Self::NoMonitor,
            Some(limits) if limits.uplink_only.is_some() => Self::Enforced,
            Some(_) => Self::Unlimited,
        }
    }

    fn fallback(self, end: StreamEndPolicy) -> Option<Duration> {
        match (self, end) {
            (
                Self::NoMonitor,
                StreamEndPolicy::RequestBody {
                    unmonitored_idle, ..
                },
            ) => unmonitored_idle,
            // A series of POSTs has no open request to retire, even when
            // the application explicitly disabled its own idle deadline.
            (
                Self::NoMonitor | Self::Unlimited,
                StreamEndPolicy::Packets {
                    idle_after_response,
                    ..
                },
            ) => Some(idle_after_response),
            _ => None,
        }
    }
}

/// Refreshing next-input fallback after a transport response EOF. The HTTP
/// relay observes its own message boundaries but uses the same idle policy.
#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) fn upload_idle_after_response(
    policy: Option<&AsyncPolicyMonitor>,
    end: StreamEndPolicy,
) -> Option<Duration> {
    UplinkIdle::resolve(policy).fallback(end)
}

enum UploadAdmission {
    Independent,
    Carrier(CancellationToken),
    FinalResponse(CancellationToken),
    IdleAfterResponse {
        start: CancellationToken,
        limit: Duration,
    },
}

impl UploadAdmission {
    fn new(end: StreamEndPolicy, watch: &StreamEndWatch, idle: UplinkIdle) -> Self {
        if let StreamEndWatch::CarrierClose(stop) = watch {
            return Self::Carrier(stop.clone());
        }
        if end.response_stops_upload() {
            return Self::FinalResponse(CancellationToken::new());
        }
        if let Some(limit) = idle.fallback(end) {
            return Self::IdleAfterResponse {
                start: CancellationToken::new(),
                limit,
            };
        }
        Self::Independent
    }

    fn response_ended(&self) {
        match self {
            Self::FinalResponse(start) | Self::IdleAfterResponse { start, .. } => start.cancel(),
            Self::Independent | Self::Carrier(_) => {}
        }
    }
}

pub(super) struct Completion {
    admission: UploadAdmission,
    watch: StreamEndWatch,
    post_drain: Option<PostDrain>,
    suffix: Option<Duration>,
}

impl Completion {
    pub(super) fn new(
        writer: &impl NativeStreamingWrite,
        policy: Option<&Arc<AsyncPolicyMonitor>>,
    ) -> Self {
        let end = writer.end_policy();
        let watch = writer.end_watch();
        let idle = UplinkIdle::resolve(policy.map(Arc::as_ref));
        let admission = UploadAdmission::new(end, &watch, idle);
        Self {
            admission,
            watch,
            post_drain: end.needs_post_drain().then(|| PostDrain::new(policy)),
            suffix: end.suffix_limit(),
        }
    }

    pub(super) fn upload_control(&self) -> (Option<&CancellationToken>, UploadStopPolicy) {
        match &self.admission {
            UploadAdmission::Independent => (None, UploadStopPolicy::StopAdmissions),
            UploadAdmission::Carrier(stop) | UploadAdmission::FinalResponse(stop) => {
                (Some(stop), UploadStopPolicy::DrainOwned)
            }
            UploadAdmission::IdleAfterResponse { start, limit } => {
                (Some(start), UploadStopPolicy::IdleAfterResponse(*limit))
            }
        }
    }

    pub(super) fn upload_eof(&self) -> Option<Duration> {
        self.watch.begin_upload_close()
    }

    pub(super) fn waiting_for_response(&self) -> bool {
        self.post_drain().is_some_and(PostDrain::waiting_for_response)
    }

    pub(super) fn response_eof(&self) -> Option<Duration> {
        let deadline = self.watch.begin_response_close();
        self.admission.response_ended();
        deadline
    }

    pub(super) fn post_drain(&self) -> Option<&PostDrain> {
        self.post_drain.as_ref()
    }

    pub(super) fn suffix_limit(&self) -> Option<Duration> {
        self.suffix
    }

    pub(super) async fn expired(&self) {
        self.watch.expired().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native_socks_transport::{PacketEnd, ResponseRetirement};

    #[test]
    fn the_split_idle_fallback_distinguishes_unmonitored_and_explicitly_unlimited() {
        let limit = Duration::from_secs(5);
        let suffix_limit = Duration::from_secs(1);
        let body = |unmonitored_idle| StreamEndPolicy::RequestBody {
            suffix_limit,
            unmonitored_idle,
            retirement: ResponseRetirement::AfterUpload,
        };
        let packets = |end| StreamEndPolicy::Packets {
            idle_after_response: limit,
            end,
        };
        for idle in [
            UplinkIdle::NoMonitor,
            UplinkIdle::Unlimited,
            UplinkIdle::Enforced,
        ] {
            assert_eq!(idle.fallback(StreamEndPolicy::Duplex), None);
            assert_eq!(idle.fallback(body(None)), None);
            assert_eq!(
                idle.fallback(body(Some(limit))),
                (idle == UplinkIdle::NoMonitor).then_some(limit)
            );
            for end in [
                PacketEnd::NoMarker,
                PacketEnd::Protocol(ResponseRetirement::AfterResponseFraming),
            ] {
                let plan = packets(end);
                assert_eq!(
                    idle.fallback(plan),
                    (idle != UplinkIdle::Enforced).then_some(limit)
                );
                assert_eq!(plan.needs_post_drain(), end == PacketEnd::NoMarker);
                assert_eq!(plan.suffix_limit(), None);
            }
        }
    }

    #[test]
    fn an_inner_response_does_not_own_a_carrier_stop_signal() {
        let carrier = CancellationToken::new();
        let admission = UploadAdmission::new(
            StreamEndPolicy::Duplex,
            &StreamEndWatch::CarrierClose(carrier.clone()),
            UplinkIdle::NoMonitor,
        );
        admission.response_ended();
        let UploadAdmission::Carrier(stop) = admission else {
            panic!("carrier must own the stop event");
        };
        assert!(!stop.is_cancelled());
        carrier.cancel();
        assert!(stop.is_cancelled());
        for end in [
            StreamEndPolicy::WholeSession,
            StreamEndPolicy::FinalResponse,
        ] {
            let admission = UploadAdmission::new(end, &StreamEndWatch::None, UplinkIdle::Unlimited);
            admission.response_ended();
            let UploadAdmission::FinalResponse(stop) = admission else {
                panic!("response lost its stop authority");
            };
            assert!(stop.is_cancelled());
        }
    }
}
