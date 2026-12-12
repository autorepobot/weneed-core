// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! No-argument validation is inert. Device create/close requires an explicit gate.
#[cfg(windows)]
mod probe {
    use serde_json::{Value, json};
    use std::error::Error;
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use weneed_windows_tun::{
        AdapterGuid, AdapterIdentity, CreateOptions, Session, adapter_snapshot,
        verify_adapter_closed,
    };

    fn save(path: &Path, value: &Value) -> Result<(), Box<dyn Error>> {
        let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
        file.write_all(serde_json::to_string_pretty(value)?.as_bytes())?;
        file.sync_all()?;
        Ok(())
    }
    fn text<'a>(value: &'a Value, field: &str) -> Result<&'a str, Box<dyn Error>> {
        value
            .get(field)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("missing {field}").into())
    }
    fn identities(values: &[AdapterIdentity]) -> Value {
        json!(values.iter().map(|item| json!({"name":item.name,"guid":item.guid.to_string(),"luid":item.luid,"interface_index":item.interface_index})).collect::<Vec<_>>())
    }
    fn run(control: &Value) -> Result<(), Box<dyn Error>> {
        if control
            .get("network_change_approved")
            .and_then(Value::as_bool)
            != Some(true)
            || text(control, "approval_reference")?.is_empty()
        {
            return Err("prior explicit user approval is required; a control file does not itself grant approval".into());
        }
        let guid = AdapterGuid::parse(text(control, "guid")?)?;
        let options = CreateOptions {
            name: format!("WeneedTcp-{guid}"),
            guid,
            mtu: 1500,
            ring_capacity: 0x2_0000,
        };
        options.validate()?;
        let dll = PathBuf::from(text(control, "wintun_dll")?);
        let output = PathBuf::from(text(control, "evidence_directory")?);
        if !dll.is_absolute() || !output.is_absolute() {
            return Err("absolute DLL and evidence paths required".into());
        }
        fs::create_dir(&output)?;
        fs::create_dir(output.join("private"))?;
        let before = adapter_snapshot()?;
        save(
            &output.join("private/ADAPTERS_BEFORE.json"),
            &identities(&before),
        )?;
        let mut device = match Session::create(&dll, options) {
            Ok(device) => device,
            Err(error) => {
                save(
                    &output.join("RESULT.json"),
                    &json!({"created":false,"error":error.to_string(),"host_routes_or_addresses_modified_by_probe":false}),
                )?;
                return Err(error.into());
            }
        };
        let receipt = device.receipt().clone();
        // If writing this receipt fails, the owned device still closes via Drop.
        let receipt_value = json!({"name":receipt.name,"guid":receipt.guid.to_string(),"luid":receipt.luid,"interface_index":receipt.interface_index,"mtu":receipt.mtu,"ring_capacity":receipt.ring_capacity});
        let receipt_result = save(&output.join("CREATE_RECEIPT.json"), &receipt_value);
        device.close();
        device.close(); // intentional idempotence check, no second native close
        let verification = verify_adapter_closed(&receipt, &before);
        save(
            &output.join("RESULT.json"),
            &json!({"created":true,"create_receipt_saved":receipt_result.is_ok(),"owned_identity":receipt_value,
                "owned_adapter_absent":verification.owned_adapter_absent,
                "preexisting_adapter_identities_preserved":verification.preexisting_adapter_identities_preserved,
                "close_verification_stable":verification.stable,"verification_error":verification.verification_error,
                "observations":verification.observations.iter().map(|item|json!({"elapsed_ms":item.elapsed.as_millis(),
                    "owned_adapter_absent":item.owned_adapter_absent,"preexisting_adapter_identities_preserved":item.preexisting_adapter_identities_preserved,
                    "error_kind":item.error_kind.map(|kind|format!("{kind:?}")),"raw_os_error":item.raw_os_error,"error":item.error})).collect::<Vec<_>>(),
                "process_dependency_dll_pinned":true,"core_started":false,"host_routes_or_addresses_modified_by_probe":false}),
        )?;
        receipt_result?;
        if !verification.stable {
            return Err("adapter close verification failed".into());
        }
        println!("guest Wintun create/close verified; no Core or address/route changes");
        Ok(())
    }
    pub fn main() -> Result<(), Box<dyn Error>> {
        let args: Vec<String> = std::env::args().skip(1).collect();
        if args.is_empty() || args == ["--check"] {
            let guid = AdapterGuid([1; 16]);
            CreateOptions {
                name: format!("WeneedTcp-{guid}"),
                guid,
                mtu: 1500,
                ring_capacity: 0x2_0000,
            }
            .validate()?;
            println!("configuration validated; no DLL load, device or network operation");
            return Ok(());
        }
        if args.len() != 2 || args[0] != "--create-close" {
            return Err("expected --check or --create-close <approved-control.json>".into());
        }
        run(&serde_json::from_slice(&fs::read(&args[1])?)?)
    }
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(windows)]
    {
        probe::main()
    }
    #[cfg(not(windows))]
    {
        Err("Windows is required".into())
    }
}
