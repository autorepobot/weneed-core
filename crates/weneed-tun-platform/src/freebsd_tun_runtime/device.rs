// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Hold device identity through the last rollback operation. A route plan can
//! request a teardown phase, but it cannot grant ownership of an interface.

use std::collections::BTreeMap;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::sync::{Mutex, OnceLock};

use weneed_config_adapter::NativeTunPlan;
use weneed_network_source::freebsd::{
    CreatedFreeBsdTun, FreeBsdTunCreationFailure, attach_freebsd_tun, dup_fd_cloexec,
    get_freebsd_interface_mtu, query_freebsd_interfaces, query_freebsd_tun_ifname,
    set_fd_nonblocking,
};
use weneed_tun_tcp::PiHeaderFlavor;

use super::{FreeBsdPlannedCommand, FreeBsdTeardownPhase, commands};
use crate::tun_device_verify::{
    ObservedTunInterface, VerifiedTunGeometry, verify_and_readback_existing_tun_interface,
    verify_fd_ifname,
};
use crate::tun_hooks::{SystemTunRollback, SystemTunRollbackOutcome};
use crate::unix_tun_helpers::FakeIpRanges;

enum Handle {
    Created(CreatedFreeBsdTun),
    Attached(File),
}

pub(super) struct TunLease {
    name: String,
    handle: Handle,
    teardown: Vec<FreeBsdPlannedCommand>,
}

pub(super) struct PacketDevice {
    pub(super) file: File,
    pub(super) geometry: VerifiedTunGeometry,
    pub(super) framing: PiHeaderFlavor,
}

fn read_existing(
    tun: &NativeTunPlan,
    name: &str,
    fake: &FakeIpRanges,
) -> io::Result<VerifiedTunGeometry> {
    let interfaces = query_freebsd_interfaces()?;
    let observed = interfaces
        .iter()
        .find(|i| i.name == name)
        .map(|i| ObservedTunInterface {
            name: &i.name,
            is_up: i.is_up(),
            mtu: get_freebsd_interface_mtu(name).ok(),
            addresses: i.addresses.iter().map(|a| (a.addr, a.prefix_len)).collect(),
        });
    verify_and_readback_existing_tun_interface(
        "FreeBSD",
        observed.as_ref(),
        name,
        tun,
        &fake.v4,
        &fake.v6,
        true,
    )
}

fn external(tun: &NativeTunPlan, fake: &FakeIpRanges) -> io::Result<File> {
    static EXTERNAL_DEVICE_FDS: OnceLock<Mutex<BTreeMap<String, File>>> = OnceLock::new();
    let name = tun.interface_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "externalDevice TUN requires interfaceName",
        )
    })?;
    let mut registry = EXTERNAL_DEVICE_FDS
        .get_or_init(|| Mutex::new(BTreeMap::new()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(held) = registry.get(name) {
        verify_fd_ifname(
            "FreeBSD",
            Some(name),
            &query_freebsd_tun_ifname(held.as_raw_fd())?,
        )?;
        return held.try_clone();
    }
    // Looking up a missing devfs unit can materialize a new interface. Check
    // externally managed geometry before touching the device node.
    read_existing(tun, name, fake)?;
    let file = attach_freebsd_tun(name)?;
    registry.insert(name.to_owned(), file.try_clone()?);
    Ok(file)
}

fn record_creation_failure(error: io::Error) -> io::Error {
    let failure = match error.downcast::<FreeBsdTunCreationFailure>() {
        Ok(failure) => failure,
        Err(before_clone) => return before_clone,
    };
    let outcome = if failure.cleanup.is_some() {
        SystemTunRollbackOutcome::Incomplete
    } else {
        SystemTunRollbackOutcome::Complete
    };
    SystemTunRollback {
        started_at: failure.started_at,
        outcome,
    }
    .attach(failure.primary, failure.cleanup)
}

pub(super) fn acquire(tun: &NativeTunPlan, fake: &FakeIpRanges) -> io::Result<TunLease> {
    let handle = if let Some(raw) = tun.file_descriptor() {
        let raw = RawFd::try_from(raw)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "FreeBSD FD overflow"))?;
        Handle::Attached(File::from(dup_fd_cloexec(raw, 3)?))
    } else if tun.external_device() {
        Handle::Attached(external(tun, fake)?)
    } else {
        Handle::Created(
            CreatedFreeBsdTun::create(tun.interface_name()).map_err(record_creation_failure)?,
        )
    };
    let name = match &handle {
        Handle::Created(owned) => owned.name().to_owned(),
        Handle::Attached(file) => {
            let name = query_freebsd_tun_ifname(file.as_raw_fd())?;
            verify_fd_ifname("FreeBSD", tun.interface_name(), &name)?;
            name
        }
    };
    Ok(TunLease {
        name,
        handle,
        teardown: Vec::new(),
    })
}

impl TunLease {
    pub(super) fn packet_device(
        &self,
        tun: &NativeTunPlan,
        fake: &FakeIpRanges,
    ) -> io::Result<PacketDevice> {
        match &self.handle {
            Handle::Created(owned) => Ok(PacketDevice {
                file: owned.packet_file()?,
                geometry: (
                    tun.ipv4_addresses().to_vec(),
                    tun.ipv6_addresses().to_vec(),
                    tun.mtu(),
                ),
                framing: PiHeaderFlavor::FreeBsd,
            }),
            Handle::Attached(file) => {
                let geometry = read_existing(tun, &self.name, fake)?;
                set_fd_nonblocking(file.as_raw_fd(), true)?;
                Ok(PacketDevice {
                    file: file.try_clone()?,
                    geometry,
                    framing: if tun.file_descriptor().is_some() {
                        PiHeaderFlavor::AutoDetect
                    } else {
                        PiHeaderFlavor::FreeBsd
                    },
                })
            }
        }
    }

    pub(super) fn name(&self) -> &str {
        &self.name
    }

    pub(super) fn is_owned(&self) -> bool {
        matches!(self.handle, Handle::Created(_))
    }

    pub(super) fn verify(&self) -> io::Result<()> {
        match &self.handle {
            Handle::Created(owned) => owned.verify(),
            Handle::Attached(file) => {
                let name = query_freebsd_tun_ifname(file.as_raw_fd())?;
                verify_fd_ifname("FreeBSD", Some(&self.name), &name)
            }
        }
    }

    pub(super) fn apply(
        &mut self,
        command: &commands::SetupCommand,
        inverse: Option<FreeBsdPlannedCommand>,
    ) -> io::Result<()> {
        self.verify()?;
        commands::apply(command, inverse, &mut self.teardown)
    }

    pub(super) fn roll_back(&self, phase: FreeBsdTeardownPhase) -> bool {
        let mut clean = true;
        for step in self.teardown.iter().filter(|s| s.phase == phase) {
            if let Err(error) = self
                .verify()
                .and_then(|()| commands::run(&step.program, &step.args, step.stdin.as_deref()))
            {
                eprintln!(
                    "WARN [freebsd-tun] teardown {phase:?} for {} failed: {error}",
                    self.name
                );
                clean = false;
            }
        }
        clean
    }

    pub(super) fn release(self) -> io::Result<()> {
        match self.handle {
            Handle::Created(owned) => owned.destroy(),
            Handle::Attached(_) => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tun_hooks::{SystemTunStartError, SystemTunStartFailure};
    use std::time::Instant;

    #[test]
    fn local_cleanup_is_merged_without_replacing_the_first_error_or_start_time() {
        for incomplete in [true, false] {
            let started_at = Instant::now();
            let cause = io::ErrorKind::InvalidData;
            let local = FreeBsdTunCreationFailure {
                primary: io::Error::new(cause, "descriptor setup failed"),
                started_at,
                cleanup: incomplete.then(|| io::Error::other("release denied")),
            };
            let error = record_creation_failure(io::Error::new(cause, local));
            assert!(error.to_string().contains("descriptor setup failed"));
            assert_eq!(error.to_string().contains("release denied"), incomplete);
            let failure = SystemTunStartFailure::roll_back_io(&error, true, || Ok(()));
            assert_eq!(failure.cause, SystemTunStartError::Io { kind: cause });
            let receipt = failure.rollback.expect("merged receipt");
            assert_eq!(receipt.started_at, started_at);
            assert_eq!(
                receipt.outcome,
                if incomplete {
                    SystemTunRollbackOutcome::Incomplete
                } else {
                    SystemTunRollbackOutcome::Complete
                }
            );
        }
        let untouched = record_creation_failure(io::ErrorKind::AlreadyExists.into());
        assert!(SystemTunRollback::from_start_error(&untouched).is_none());
    }
}
