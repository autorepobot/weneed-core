// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    ConfiguredCoreInstanceBuilder, CoreCleanupFailure, CoreControl, CoreHostPolicy,
    CoreHostPolicyError, CoreInstance, CoreInstanceBuilder, CoreLifecycleState,
    CoreListenerRunReport, CorePrepareError, CoreRunReport, CoreStartError, CoreStartFailure,
    CoreStatus, CoreWaitError, PreparedCorePlan,
};

#[test]
fn core_host_public_ownership_surface_exists() {
    fn assert_send_sync<T: Send + Sync>() {}

    assert_send_sync::<CoreControl>();
    assert_send_sync::<CoreRunReport>();
    let _ = std::mem::size_of::<CoreHostPolicy>();
    let _ = std::mem::size_of::<CoreHostPolicyError>();
    let _ = std::mem::size_of::<CoreInstance>();
    let _ = std::mem::size_of::<CoreInstanceBuilder<(), ()>>();
    let _ = std::mem::size_of::<ConfiguredCoreInstanceBuilder<()>>();
    let _ = std::mem::size_of::<CoreLifecycleState>();
    let _ = std::mem::size_of::<CoreListenerRunReport>();
    let _ = std::mem::size_of::<CorePrepareError>();
    let _ = std::mem::size_of::<CoreStartError>();
    let _ = std::mem::size_of::<CoreStartFailure>();
    let _ = std::mem::size_of::<CoreStatus>();
    let _ = std::mem::size_of::<CoreWaitError>();
    let _ = std::mem::size_of::<PreparedCorePlan>();
    let _ = std::mem::size_of::<CoreCleanupFailure>();
}
