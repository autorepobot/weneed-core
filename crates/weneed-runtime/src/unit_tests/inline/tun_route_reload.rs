// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The real generation supervisor runs an empty host. Only the TUN dry-run
//! plan and its control objects are used. No operating system device is opened.

use super::{
    Arc, CoreShared, FirstAddress, NativeNoDnsResolver, PreparedCorePlan, RuntimeSystemTunHost,
    SystemTunCoreHost, platform, policy,
};
use crate::{CorePrepareError, CoreReloadError, CoreReloadHost, CoreReloadOptions};
use serde_json::json;
use weneed_config_adapter::{NativeLifecyclePlan, TunHostPlatform, load_core_config_json_at};

fn configuration(count: u8) -> String {
    let devices = (1..=count)
        .map(|index| {
            let mut settings = json!({
                "address":[format!("192.0.{index}.1/30")],
                "dns":{"mode":"disabled"},
                "route":{"autoRoute":true, "autoDetectInterface":false}
            });
            match TunHostPlatform::current() {
                TunHostPlatform::Android => {
                    settings["fileDescriptor"] = json!(100 + u32::from(index));
                    settings["route"]["autoRoute"] = json!(false);
                }
                TunHostPlatform::Ios => settings["route"]["autoRoute"] = json!(false),
                _ => {}
            }
            json!({"tag":format!("tun-{index}"), "protocol":"tun","settings":settings})
        })
        .collect::<Vec<_>>();
    json!({
        "general":{"schema":{"major":1,"minor":0}},
        "dns":{"resolvers":[{"tag":"local","type":"hosts","settings":{"entries":{"mock.test":["127.0.0.1"]}}}],"final":"local"},
        "inbound":devices, "outbound":[{"tag":"exit","protocol":"direct"}],
        "route":{"final":"exit"}
    }).to_string()
}

#[derive(Default)]
struct SimulatedHost {
    dry_runs: usize,
    errors: Vec<String>,
}

impl SimulatedHost {
    fn prepare(
        &mut self,
        json: &str,
    ) -> Result<(PreparedCorePlan, NativeLifecyclePlan), CorePrepareError> {
        let config = load_core_config_json_at(json, &std::env::temp_dir()).map_err(|error| {
            assert_eq!(error.path(), "$.inbound", "{error}");
            self.errors.push(error.to_string());
            CorePrepareError::NoInbounds
        })?;
        self.dry_runs += 1;
        let host = RuntimeSystemTunHost::new(NativeNoDnsResolver, FirstAddress, policy(), None);
        let lifecycle = config.lifecycle();
        let dry = host
            .prepare_dry_run(&Arc::new(config), platform())
            .map_err(CorePrepareError::NativeRawSocks)?
            .planned_meta();
        let shared = Arc::new(CoreShared::new().with_stats(dry.host_meta.stats));
        shared.set_live_reload(dry.live_reload);
        shared.install_route_mode(Some(dry.host_meta.route_mode));
        let mut plan = PreparedCorePlan::new_empty(platform(), policy(), shared);
        plan.bind_inventory.has_tun = true;
        Ok((plan, lifecycle))
    }
}

#[test]
fn multi_tun_route_rejection_precedes_startup_and_preserves_the_reload_owner() {
    let valid = configuration(1);
    let conflict = configuration(2);
    let mut backend = SimulatedHost::default();
    let (plan, lifecycle) = backend.prepare(&valid).expect("dry-run single TUN");
    let mut host = CoreReloadHost::new(plan.start().expect("simulated host"), lifecycle);
    let original = host.active_control().expect("active generation");
    let registry = original
        .shared
        .live_reload()
        .expect("original DNS registry");
    let before = host.snapshot();
    let startup = backend.prepare(&conflict);
    let reload = host.reload_with(CoreReloadOptions::default(), || backend.prepare(&conflict));
    assert!(
        matches!(startup, Err(CorePrepareError::NoInbounds))
            && matches!(
                reload,
                Err(CoreReloadError::Prepare(CorePrepareError::NoInbounds))
            ),
        "dry runs={}, errors={:?}, reload={reload:?}",
        backend.dry_runs,
        backend.errors
    );
    assert_eq!(backend.errors.len(), 2);
    assert_eq!(backend.errors[0], backend.errors[1]);
    assert_eq!(
        backend.dry_runs, 1,
        "a rejected input cannot reach the host backend"
    );
    assert_eq!(host.snapshot(), before);
    let current = host.active_control().expect("unchanged active generation");
    assert!(Arc::ptr_eq(&original.shared, &current.shared));
    assert!(Arc::ptr_eq(
        &registry,
        &current.shared.live_reload().expect("DNS registry")
    ));
    assert!(!current.status().shutdown_requested());
    assert!(!host.is_active_finished());
    let denied = host.reload_with(CoreReloadOptions::default(), || backend.prepare(&valid));
    assert!(matches!(
        denied,
        Err(CoreReloadError::Blocked(crate::CoreReloadBlock::InterruptionRequired(
            crate::CoreReloadResource::Tun
        )))
    ), "{denied:?}");
    assert_eq!(host.snapshot(), before);
    let permissions = crate::CoreReloadPermissions {
        allow_interruption: true,
        allow_without_recovery: true,
    };
    let after = host
        .reload_controlled(CoreReloadOptions::default(), permissions, || backend.prepare(&valid))
        .expect("reservation released after rejection");
    assert_eq!(after.config_gen, before.config_gen + 1);
    assert_eq!(backend.dry_runs, 3);
    let (_, stopped) = host.shutdown_and_take_control();
    assert!(
        stopped
            .expect("shutdown")
            .expect("active report")
            .is_clean()
    );
}
