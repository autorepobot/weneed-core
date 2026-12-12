// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use weneed_config_adapter::CoreConfigPlan;

fn prepare_server(plan: CoreConfigPlan, platform: PlatformNetwork) -> PreparedCorePlan {
    CoreInstanceBuilder::new(plan, NoLocalDns, FirstAddress, platform, policy())
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawServerExperimental)
        .prepare()
        .unwrap()
}
