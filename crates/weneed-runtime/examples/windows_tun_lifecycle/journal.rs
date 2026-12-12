// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[allow(clippy::wildcard_imports, reason = "submodule inherits shared Windows TUN lifecycle types and helpers from parent example module")]
use super::*;
#[derive(Clone, Debug)]
pub struct Operation {
    sequence: u64,
    schema: Option<String>,
    action: String,
    parameters: Value,
}
pub struct Journal {
    directory: PathBuf,
    next: u64,
}
impl Journal {
    pub fn new(directory: &Path) -> Result<Self, Box<dyn Error>> {
        fs::create_dir_all(directory)?;
        let next = fs::read_dir(directory)?
            .filter_map(Result::ok)
            .filter_map(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .split('-')
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
            })
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        Ok(Self {
            directory: directory.to_owned(),
            next,
        })
    }
    fn path(&self, sequence: u64, suffix: &str) -> PathBuf {
        self.directory.join(format!("{sequence:08}-{suffix}.json"))
    }
    pub fn apply(
        &mut self,
        config: &ServiceConfig,
        created: &CreationReceipt,
        action: &str,
        parameters: Value,
    ) -> Result<Operation, Box<dyn Error>> {
        let sequence = self.next;
        self.next = self
            .next
            .checked_add(1)
            .ok_or("journal sequence exhausted")?;
        let operation = Operation {
            sequence,
            schema: Some("weneed-tun-operation-v2".into()),
            action: action.to_owned(),
            parameters,
        };
        save(
            &self.directory,
            &format!("{sequence:08}-intent.json"),
            &json!({"schema":"weneed-tun-operation-v2","instance_id":config.instance_id,"generation":config.generation,"sequence":sequence,"action":action,"parameters":operation.parameters,"intent_at_unix_nanos":now_nanos()}),
        )?;
        let receipt = self.path(sequence, "helper");
        let mut helper_parameters = operation.parameters.clone();
        helper_parameters
            .as_object_mut()
            .ok_or("operation parameters must be an object")?
            .insert("before_path".into(), json!(self.path(sequence, "before")));
        let outcome = invoke_helper(config, created, action, &helper_parameters, &receipt, false);
        fault(config, action)?;
        match outcome {
            Ok(helper) => {
                save(
                    &self.directory,
                    &format!("{sequence:08}-result.json"),
                    &json!({"success":true,"action":action,"helper":helper,"recorded_at_unix_nanos":now_nanos()}),
                )?;
                Ok(operation)
            }
            Err(error) => {
                let helper = read_json(&receipt).unwrap_or(Value::Null);
                save(
                    &self.directory,
                    &format!("{sequence:08}-result.json"),
                    &json!({"success":false,"action":action,"helper":helper,"error":error.to_string(),"recorded_at_unix_nanos":now_nanos()}),
                )?;
                Err(error)
            }
        }
    }
    pub fn operations(&self, config: &ServiceConfig) -> Result<Vec<Operation>, Box<dyn Error>> {
        let mut operations = Vec::new();
        for entry in fs::read_dir(&self.directory)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.ends_with("-intent.json")
                || name.contains("create-")
                || name.contains("recovery-")
            {
                continue;
            }
            let value = read_json(&entry.path())?;
            if value.get("instance_id").and_then(Value::as_str) != Some(&config.instance_id)
                || value.get("generation").and_then(Value::as_u64) != Some(config.generation)
            {
                return Err("journal operation belongs to another instance or generation".into());
            }
            operations.push(Operation {
                schema: value
                    .get("schema")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                sequence: value
                    .get("sequence")
                    .and_then(Value::as_u64)
                    .ok_or("operation sequence absent")?,
                action: value
                    .get("action")
                    .and_then(Value::as_str)
                    .ok_or("operation action absent")?
                    .to_owned(),
                parameters: value.get("parameters").cloned().unwrap_or(Value::Null),
            });
        }
        operations.sort_by_key(|operation| operation.sequence);
        Ok(operations)
    }
    fn recovered(&self, sequence: u64) -> Result<bool, Box<dyn Error>> {
        let prefix = format!("{sequence:08}-recovery-result-");
        for entry in fs::read_dir(&self.directory)? {
            let entry = entry?;
            if entry.file_name().to_string_lossy().starts_with(&prefix)
                && read_json(&entry.path())?
                    .get("success")
                    .and_then(Value::as_bool)
                    == Some(true)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
    fn recover_one(
        &self,
        config: &ServiceConfig,
        created: &CreationReceipt,
        operation: &Operation,
        allow_missing: bool,
    ) -> Result<(), Box<dyn Error>> {
        if self.recovered(operation.sequence)? {
            return Ok(());
        }
        let id = request_id();
        atomic_json(
            &self.directory.join(format!(
                "{:08}-recovery-intent-{id}.json",
                operation.sequence
            )),
            &json!({"sequence":operation.sequence,"action":operation.action,"parameters":operation.parameters,"recovery_at_unix_nanos":now_nanos()}),
        )?;
        let result = (|| -> Result<Value, Box<dyn Error>> {
            if !matches!(
                operation.action.as_str(),
                "apply-address" | "add-route" | "apply-routes" | "apply-dns"
            ) {
                return Err("unsupported recovery action".into());
            }
            let context = self.directory.join(format!(
                "{:08}-recovery-context-{id}.json",
                operation.sequence
            ));
            atomic_json(
                &context,
                &json!({
                    "schema": "weneed-tun-undo-v2",
                    "operation_schema": operation.schema,
                    "scope": {"interface_guid": created.guid.to_string(), "interface_name": created.name, "interface_index": created.interface_index},
                    "action": operation.action,
                    "parameters": operation.parameters,
                    "before_path": self.path(operation.sequence, "before"),
                    "receipt_path": self.path(operation.sequence, "helper")
                }),
            )?;
            let receipt = invoke_helper(
                config,
                created,
                "restore-operation",
                &json!({"context_path": context}),
                &self.directory.join(format!(
                    "{:08}-recovery-helper-{id}.json",
                    operation.sequence
                )),
                allow_missing,
            );
            fault(config, "recovery")?;
            receipt
        })();
        let success = result.is_ok();
        atomic_json(
            &self.directory.join(format!(
                "{:08}-recovery-result-{id}.json",
                operation.sequence
            )),
            &json!({"sequence":operation.sequence,"success":success,"result":result.as_ref().ok(),"error":result.as_ref().err().map(ToString::to_string),"recorded_at_unix_nanos":now_nanos()}),
        )?;
        result.map(|_| ())
    }
}
pub fn fault(config: &ServiceConfig, point: &str) -> Result<(), Box<dyn Error>> {
    let Some(fault) = config.approval.get("test_fault") else {
        return Ok(());
    };
    if fault.get("pause_after").and_then(Value::as_str) == Some(point) {
        std::thread::sleep(Duration::from_millis(
            fault
                .get("pause_ms")
                .and_then(Value::as_u64)
                .unwrap_or(5000),
        ));
    }
    if fault.get("fail_after").and_then(Value::as_str) == Some(point) {
        return Err(format!("injected failure after {point}").into());
    }
    if fault.get("exit_after").and_then(Value::as_str) == Some(point) {
        std::process::exit(120);
    }
    Ok(())
}
pub fn adapter_receipt(config: &ServiceConfig) -> Result<CreationReceipt, Box<dyn Error>> {
    let recorded = config.directory.join("journal/00000000-create-result.json");
    let value = if recorded.exists() {
        read_json(&recorded)?
    } else {
        read_json(&config.directory.join("RECOVERED_CREATE_IDENTITY.json"))?
    };
    Ok(CreationReceipt {
        name: text(&value, "name")?.to_owned(),
        guid: AdapterGuid::parse(text(&value, "guid")?)?,
        luid: value
            .get("luid")
            .and_then(Value::as_u64)
            .ok_or("LUID absent")?,
        interface_index: u32::try_from(
            value
                .get("interface_index")
                .and_then(Value::as_u64)
                .ok_or("index absent")?,
        )?,
        mtu: usize::try_from(
            value
                .get("mtu")
                .and_then(Value::as_u64)
                .ok_or("MTU absent")?,
        )?,
        ring_capacity: u32::try_from(
            value
                .get("ring_capacity")
                .and_then(Value::as_u64)
                .ok_or("ring absent")?,
        )?,
    })
}
fn network_empty(state: &Value) -> bool {
    ["addresses", "routes", "dns_servers"].iter().all(|name| {
        state
            .get(*name)
            .and_then(Value::as_array)
            .is_some_and(Vec::is_empty)
    })
}

fn network_matches(state: &Value, baseline: &Value) -> bool {
    for (name, automatic) in [
        ("addresses", automatic_address as fn(&Value) -> bool),
        ("routes", automatic_route as fn(&Value) -> bool),
    ] {
        let (Some(current), Some(original)) = (
            state.get(name).and_then(Value::as_array),
            baseline.get(name).and_then(Value::as_array),
        ) else {
            return false;
        };
        if !current
            .iter()
            .filter(|row| !automatic(row))
            .eq(original.iter().filter(|row| !automatic(row)))
        {
            return false;
        }
    }
    ["dns_servers", "mtu"]
        .iter()
        .all(|name| state.get(*name).is_some() && state.get(*name) == baseline.get(*name))
}

// Windows may finish APIPA initialization while the newly created adapter is
// retained for rollback. These OS-origin rows disappear with that adapter.
// Manual addresses, managed routes, DNS and MTU still require exact comparison.
fn automatic_address(row: &Value) -> bool {
    row.get("IPAddress")
        .and_then(Value::as_str)
        .and_then(|text| text.parse::<Ipv4Addr>().ok())
        .is_some_and(|address| address.is_link_local())
        && row.get("PrefixLength").and_then(Value::as_u64) == Some(16)
        && row.get("PrefixOrigin").and_then(Value::as_u64) == Some(2)
        && row.get("SuffixOrigin").and_then(Value::as_u64) == Some(4)
        && row.get("SkipAsSource").and_then(Value::as_bool) == Some(false)
}

fn automatic_route(row: &Value) -> bool {
    let prefix = row.get("DestinationPrefix").and_then(Value::as_str);
    let automatic_destination = prefix.is_some_and(|prefix| {
        prefix == "224.0.0.0/4"
            || prefix == "255.255.255.255/32"
            || prefix.split_once('/').is_some_and(|(address, length)| {
                matches!(length, "16" | "32")
                    && address
                        .parse::<Ipv4Addr>()
                        .is_ok_and(|ip| ip.is_link_local())
            })
    });
    automatic_destination
        && row.get("Protocol").and_then(Value::as_u64) == Some(2)
        && row.get("RouteMetric").and_then(Value::as_u64) == Some(256)
        && row.get("Publish").and_then(Value::as_u64) == Some(0)
        && row.get("NextHop").and_then(Value::as_str) == Some("0.0.0.0")
}

fn network_has_no_manual_configuration(state: &Value) -> bool {
    state
        .get("addresses")
        .and_then(Value::as_array)
        .is_some_and(|rows| rows.iter().all(automatic_address))
        && state
            .get("routes")
            .and_then(Value::as_array)
            .is_some_and(|rows| rows.iter().all(automatic_route))
        && state
            .get("dns_servers")
            .and_then(Value::as_array)
            .is_some_and(Vec::is_empty)
}

fn query_network(
    config: &ServiceConfig,
    created: &CreationReceipt,
) -> Result<Value, Box<dyn Error>> {
    let result = invoke_helper(
        config,
        created,
        "query",
        &json!({}),
        &config
            .directory
            .join("journal")
            .join(format!("query-{}.json", request_id())),
        true,
    )?;
    result
        .get("state")
        .cloned()
        .ok_or_else(|| "network query has no state".into())
}

#[allow(
    clippy::too_many_lines,
    reason = "Recovery keeps creation ownership until every journal and final-state check is complete"
)]
pub fn recover_all(
    config: &ServiceConfig,
    settings: &Settings,
    session: Option<&mut Session>,
    hold: Option<&mut AdapterHold>,
) -> Result<Value, Box<dyn Error>> {
    let had_session = session.is_some();
    let had_hold = hold.is_some();
    let before = read_json(&config.directory.join("ADAPTERS_BEFORE.json"))?
        .as_array()
        .ok_or("adapter baseline must be an array")?
        .iter()
        .map(identity_json)
        .collect::<Result<Vec<_>, _>>()?;
    let current = adapter_snapshot()?;
    let intent_path = config.directory.join("journal/00000000-create-intent.json");
    let created = match adapter_receipt(config) {
        Ok(created) => created,
        Err(error) => {
            if !intent_path.exists() {
                let preserved = before.iter().all(|item| current.contains(item));
                let result = json!({"success":preserved,"pending":if preserved {Vec::<String>::new()} else {vec!["preexisting adapter identity changed".into()]},"owned_adapter_absent":true,"preexisting_adapter_identities_preserved":preserved,"identity_source":"creation was not attempted"});
                atomic_json(&config.directory.join("RECOVERY_STATUS.json"), &result)?;
                return Ok(result);
            }
            let intent = read_json(&intent_path)?;
            if intent.get("instance_id").and_then(Value::as_str) != Some(&config.instance_id)
                || intent.get("generation").and_then(Value::as_u64) != Some(config.generation)
                || text(&intent, "guid")? != settings.options.guid.to_string()
            {
                return Err("creation intent differs from recovery identity".into());
            }
            if before.iter().any(|item| {
                item.guid == settings.options.guid
                    || item.name.eq_ignore_ascii_case(&settings.options.name)
            }) {
                let preserved = before.iter().all(|item| current.contains(item));
                let result = json!({"success":preserved,"pending":if preserved {Vec::<String>::new()} else {vec!["preexisting adapter identity changed".into()]},"owned_adapter_absent":true,"preexisting_adapter_identities_preserved":preserved,"identity_source":"requested identity was preexisting; no owned creation"});
                atomic_json(&config.directory.join("RECOVERY_STATUS.json"), &result)?;
                return Ok(result);
            }
            let candidates: Vec<_> = current
                .iter()
                .filter(|item| {
                    item.guid == settings.options.guid
                        || item.name.eq_ignore_ascii_case(&settings.options.name)
                })
                .collect();
            if candidates.is_empty() {
                let preserved = before.iter().all(|item| current.contains(item));
                let result = json!({"success":preserved,"pending":if preserved {Vec::<String>::new()} else {vec!["preexisting adapter identity changed".into()]},"owned_adapter_absent":true,"preexisting_adapter_identities_preserved":preserved,"identity_source":"creation result absent and requested identity absent"});
                atomic_json(&config.directory.join("RECOVERY_STATUS.json"), &result)?;
                return Ok(result);
            }
            if candidates.len() != 1
                || candidates[0].guid != settings.options.guid
                || candidates[0].name != settings.options.name
            {
                return Err(format!("creation identity is ambiguous: {error}").into());
            }
            let identity = candidates[0];
            let created = CreationReceipt {
                name: identity.name.clone(),
                guid: identity.guid,
                luid: identity.luid,
                interface_index: identity.interface_index,
                mtu: settings.options.mtu,
                ring_capacity: settings.options.ring_capacity,
            };
            atomic_json(
                &config.directory.join("RECOVERED_CREATE_IDENTITY.json"),
                &receipt(&created),
            )?;
            created
        }
    };
    let matching: Vec<_> = current
        .iter()
        .filter(|item| item.guid == created.guid || item.name.eq_ignore_ascii_case(&created.name))
        .collect();
    if matching.len() > 1
        || matching.first().is_some_and(|item| {
            item.guid != created.guid
                || item.name != created.name
                || item.luid != created.luid
                || item.interface_index != created.interface_index
        })
    {
        return Err("current adapter differs from the creation receipt".into());
    }
    if let Some(session) = session {
        if !had_hold {
            return Err("normal recovery requires the retained creation handle".into());
        }
        session.close();
    }
    let initial = query_network(config, &created)?;
    let disappeared = initial.get("adapter_present").and_then(Value::as_bool) == Some(false)
        && network_empty(&initial);
    let journal = Journal::new(&config.directory.join("journal"))?;
    let mut pending = Vec::new();
    if disappeared {
        fault(config, "recovery")?;
    } else {
        for operation in journal.operations(config)?.iter().rev() {
            if let Err(error) = journal.recover_one(config, &created, operation, true) {
                pending.push(format!(
                    "{} {}: {error}",
                    operation.sequence, operation.action
                ));
            }
        }
    }
    let final_state = if disappeared {
        initial
    } else {
        query_network(config, &created)?
    };
    let baseline_path = config.directory.join("NETWORK_BASELINE.json");
    let restored = if final_state.get("adapter_present").and_then(Value::as_bool) == Some(false) {
        network_empty(&final_state)
    } else if baseline_path.exists() {
        let baseline = read_json(&baseline_path)?;
        network_matches(
            &final_state,
            baseline
                .get("state")
                .ok_or("network baseline has no state")?,
        )
    } else {
        network_has_no_manual_configuration(&final_state)
    };
    if !restored {
        pending.push(
            "network state differs from the recorded creation baseline; preserving current objects"
                .into(),
        );
    }
    if !pending.is_empty() {
        let result = json!({"success":false,"pending":pending,"owned_adapter_absent":final_state.get("adapter_present").and_then(Value::as_bool)==Some(false),"preexisting_adapter_identities_preserved":before.iter().all(|item|current.contains(item)),"network_state":final_state,"adapter_handle_retained":had_hold,"session_owner_present":had_session});
        atomic_json(&config.directory.join("RECOVERY_STATUS.json"), &result)?;
        return Ok(result);
    }
    let verification = if let Some(hold) = hold {
        hold.close();
        verify_adapter_closed(&created, &before)
    } else {
        close_recovered_adapter(&settings.dll, &created, &before)?
    };
    if !verification.stable {
        pending.push(format!(
            "adapter close verification: {:?}",
            verification.verification_error
        ));
    }
    let result = json!({"success":pending.is_empty(),"pending":pending,"owned_adapter_absent":verification.owned_adapter_absent,"preexisting_adapter_identities_preserved":verification.preexisting_adapter_identities_preserved,"close_verification":format!("{verification:#?}"),"network_state":final_state,"adapter_handle_retained":false,"session_owner_present":had_session});
    atomic_json(&config.directory.join("RECOVERY_STATUS.json"), &result)?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn creation_baseline_accepts_windows_autoconfiguration_and_preserves_manual_changes() {
        let baseline = json!({"addresses":[],"routes":[],"dns_servers":[],"mtu":65535});
        let mut current = baseline.clone();
        current["addresses"] = json!([{"IPAddress":"169.254.135.141","PrefixLength":16,"PrefixOrigin":2,"SuffixOrigin":4,"SkipAsSource":false}]);
        current["routes"] = json!([{"DestinationPrefix":"224.0.0.0/4","NextHop":"0.0.0.0","Protocol":2,"Publish":0,"RouteMetric":256},{"DestinationPrefix":"169.254.0.0/16","NextHop":"0.0.0.0","Protocol":2,"Publish":0,"RouteMetric":256}]);
        assert!(network_matches(&current, &baseline));
        assert!(network_has_no_manual_configuration(&current));
        let mut manual = current.clone();
        manual["addresses"][0]["PrefixOrigin"] = json!(1);
        assert!(!network_matches(&manual, &baseline));
        assert!(!network_has_no_manual_configuration(&manual));
        let mut managed_route = current.clone();
        managed_route["routes"][0]["Protocol"] = json!(3);
        assert!(!network_matches(&managed_route, &baseline));
        assert!(!network_has_no_manual_configuration(&managed_route));
        current["mtu"] = json!(1500);
        assert!(!network_matches(&current, &baseline));
        assert!(!network_matches(&json!({}), &baseline));
    }
    #[test]
    fn journal_preserves_intent_and_recovery_retry() {
        let directory = std::env::current_dir().unwrap().join(format!(
            ".lifecycle-journal-{}-{}",
            std::process::id(),
            now_nanos()
        ));
        fs::create_dir(&directory).unwrap();
        let config = test_config(&directory, 1);
        let journal = Journal::new(&directory).unwrap();
        let sequence = journal.next;
        save(&directory,&format!("{sequence:08}-intent.json"),&json!({"instance_id":config.instance_id,"generation":config.generation,"sequence":sequence,"action":"add-route","parameters":{"destination_prefix":"198.18.0.53/32"}})).unwrap();
        assert_eq!(journal.operations(&config).unwrap().len(), 1);
        assert!(journal.operations(&test_config(&directory, 2)).is_err());
        assert!(!journal.recovered(sequence).unwrap());
        atomic_json(
            &directory.join(format!("{sequence:08}-recovery-result-test.json")),
            &json!({"success":true}),
        )
        .unwrap();
        assert!(journal.recovered(sequence).unwrap());
        fs::remove_dir_all(directory).unwrap();
    }
}
