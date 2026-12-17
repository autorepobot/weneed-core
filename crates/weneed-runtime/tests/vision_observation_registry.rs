// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Direct control of the exact production registry module, without the whole runtime lib-test harness.
#[cfg(feature = "transport-grpc")]
use weneed_runtime::GrpcDeadlineHandle;
use weneed_runtime::{VlessRawFailure, VlessRawIoSnapshot};

// This one control does not call every production method. Production lib targets
// still check those methods normally; only this same-source test inclusion is exempt.
#[allow(dead_code, reason = "same-source module inclusion only exercises the observation subset of registry methods")]
#[path = "../../weneed-protocols/src/vless_raw_state/registry.rs"]
mod registry;
use registry::RawRegistry;

#[cfg(all(test, feature = "experimental-vision-observation"))]
mod vision_observation_tests {
    use super::*;
    use weneed_vision_core::{FrameEncoder, VisionCommand, VisionFrameDecoder};

    #[test]
    fn observation_registration_is_early_idempotent_and_bound_to_actual_core_session_id() {
        let registry = std::sync::Arc::new(RawRegistry::default());
        assert!(registry.vision_observation_snapshot().is_none());
        assert!(registry.enable_vision_observation());
        for id in 1..23 {
            assert_eq!(registry.register().id(), id);
        }
        let observed = registry.register();
        assert_eq!(observed.id(), 23);
        let facts = registry.get(23).unwrap();
        let session = facts.vision_observation.clone().unwrap();
        let mut decoder = VisionFrameDecoder::new([0x3a; 16]);
        assert!(decoder.enable_observation(session));
        let mut encoder = FrameEncoder::new([0x3a; 16]);
        let frame = encoder
            .prepare(b"bounded-control", 5, VisionCommand::Continue)
            .unwrap();
        assert_eq!(
            decoder.push(frame.bytes()).unwrap().content,
            b"bounded-control"
        );
        let recorded = registry.vision_observation_snapshot().unwrap();
        assert!(!recorded.records.is_empty(), "enabled observation must record rows: {recorded:?}");
        assert!(recorded.records.iter().all(|row| row.session_id == 23));
        drop(observed);
        assert!(registry.enable_vision_observation());
        assert_eq!(registry.vision_observation_snapshot().unwrap(), recorded);

        let other_core = std::sync::Arc::new(RawRegistry::default());
        let first = other_core.register();
        assert_eq!(first.id(), 1);
        assert!(other_core.get(1).unwrap().vision_observation.is_none());
        drop(first);
        assert!(!other_core.enable_vision_observation());
        assert!(other_core.vision_observation_snapshot().is_none());
    }
}
