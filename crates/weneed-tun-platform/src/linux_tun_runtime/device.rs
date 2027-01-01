// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Acquisition and configuration are deliberately separate. Only a successful
//! exclusive create may authorize address, MTU and link-state changes.

use std::fs::File;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsFd, AsRawFd, OwnedFd, RawFd};
use std::sync::Arc;

use weneed_config_adapter::NativeTunPlan;
use weneed_network_source::linux::{
    IFF_NO_PI, IFF_TUN, create_tun_device, dup_fd_cloexec, if_name_to_index, inspect_tun_fd,
    open_tun_device, set_fd_nonblocking, set_if_mtu,
};

use super::netlink_cli::{in_tun_netns, inspect_existing_tun_interface, run_ip_in_netns};
use crate::netns_runtime::LinuxNetnsHandle;
use crate::unix_tun_helpers::FakeIpRanges;

#[derive(Clone, Copy)]
enum Source {
    Created(u32),
    Attached(u32),
    Inherited,
}

pub(super) struct TunLease {
    file: File,
    name: String,
    source: Source,
}

pub(super) struct AcquiredTun {
    pub(super) lease: Arc<TunLease>,
    pub(super) v4: Vec<(Ipv4Addr, u8)>,
    pub(super) v6: Vec<(Ipv6Addr, u8)>,
    pub(super) mtu: u16,
}

fn check_index(name: &str, expected: u32) -> io::Result<()> {
    if if_name_to_index(name)? != expected {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Linux TUN interface changed during ownership check",
        ));
    }
    Ok(())
}

fn inherit(raw: u32, requested: Option<&str>) -> io::Result<(OwnedFd, String)> {
    let fd = RawFd::try_from(raw).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Linux TUN fileDescriptor overflows RawFd",
        )
    })?;
    let file = dup_fd_cloexec(fd, 3)?;
    let info = inspect_tun_fd(file.as_fd())?;
    if (info.flags & IFF_TUN) == 0 || (info.flags & IFF_NO_PI) == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Linux TUN fileDescriptor must use IFF_TUN | IFF_NO_PI",
        ));
    }
    crate::tun_device_verify::verify_fd_ifname("Linux", requested, &info.name)?;
    Ok((file, info.name))
}

fn attach(name: &str, index: u32) -> io::Result<OwnedFd> {
    check_index(name, index)?;
    let (fd, assigned) = match open_tun_device(Some(name), false) {
        Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {
            check_index(name, index)?;
            open_tun_device(Some(name), true)?
        }
        result => result?,
    };
    crate::tun_device_verify::verify_fd_ifname("Linux", Some(name), &assigned)?;
    check_index(name, index)?;
    Ok(fd)
}

pub(super) fn acquire(
    tun: &NativeTunPlan,
    netns: Option<&LinuxNetnsHandle>,
    fake_ip_ranges: &FakeIpRanges,
) -> io::Result<AcquiredTun> {
    let (file, name, source, v4, v6, mtu) = if let Some(raw) = tun.file_descriptor() {
        let (file, name) = inherit(raw, tun.interface_name())?;
        let (v4, v6, mtu, _) = inspect_existing_tun_interface(netns, &name, tun, fake_ip_ranges)?;
        (file, name, Source::Inherited, v4, v6, mtu)
    } else if tun.external_device() {
        let name = tun.interface_name().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "externalDevice requires interfaceName on Linux",
            )
        })?;
        let (v4, v6, mtu, index) =
            inspect_existing_tun_interface(netns, name, tun, fake_ip_ranges)?;
        let requested = name.to_owned();
        let file = in_tun_netns(netns, move || attach(&requested, index))?;
        (file, name.to_owned(), Source::Attached(index), v4, v6, mtu)
    } else {
        let requested = tun.interface_name().map(str::to_owned);
        let (file, name, index) = in_tun_netns(netns, move || {
            let (file, name) = create_tun_device(requested.as_deref())?;
            let index = if_name_to_index(&name)?;
            Ok((file, name, index))
        })?;
        (
            file,
            name,
            Source::Created(index),
            tun.ipv4_addresses().to_vec(),
            tun.ipv6_addresses().to_vec(),
            tun.mtu(),
        )
    };
    let lease = TunLease {
        file: File::from(file),
        name,
        source,
    };
    Ok(AcquiredTun {
        lease: Arc::new(lease),
        v4,
        v6,
        mtu,
    })
}

impl TunLease {
    #[cfg(test)]
    pub(super) fn route_fixture() -> Self {
        Self {
            file: File::open("/dev/null").expect("inert descriptor for synthetic route operations"),
            name: "test-tun".to_owned(),
            source: Source::Inherited,
        }
    }

    pub(super) fn name(&self) -> &str {
        &self.name
    }

    pub(super) fn packet_file(&self) -> io::Result<File> {
        if matches!(self.source, Source::Inherited) {
            set_fd_nonblocking(self.file.as_raw_fd(), true)?;
        }
        dup_fd_cloexec(self.file.as_raw_fd(), 3).map(File::from)
    }

    pub(super) fn metadata(&self) -> io::Result<std::fs::Metadata> {
        self.file.metadata()
    }

    pub(super) fn verify(&self, netns: Option<&LinuxNetnsHandle>) -> io::Result<()> {
        let name = inspect_tun_fd(self.file.as_fd())?.name;
        crate::tun_device_verify::verify_fd_ifname("Linux", Some(&self.name), &name)?;
        match self.source {
            Source::Created(index) | Source::Attached(index) => {
                in_tun_netns(netns, move || check_index(&name, index))
            }
            Source::Inherited => Ok(()),
        }
    }
}

impl AcquiredTun {
    pub(super) fn configure(&self, netns: Option<&LinuxNetnsHandle>) -> io::Result<()> {
        let lease = &self.lease;
        let Source::Created(index) = lease.source else {
            return lease.verify(netns);
        };
        let name = lease.name();
        for (ip, prefix) in &self.v4 {
            lease.verify(netns)?;
            run_ip_in_netns(
                netns,
                &[
                    "-4",
                    "addr",
                    "replace",
                    &format!("{ip}/{prefix}"),
                    "dev",
                    name,
                ],
            )?;
        }
        let mtu = u32::from(self.mtu);
        let held = Arc::clone(lease);
        in_tun_netns(netns, move || {
            let current = inspect_tun_fd(held.file.as_fd())?.name;
            crate::tun_device_verify::verify_fd_ifname("Linux", Some(held.name()), &current)?;
            check_index(&current, index)?;
            set_if_mtu(&current, mtu)
        })?;
        lease.verify(netns)?;
        run_ip_in_netns(netns, &["link", "set", "dev", name, "up"])?;
        // Bring the link up before IPv6 so every address is retained immediately.
        for (ip, prefix) in &self.v6 {
            lease.verify(netns)?;
            run_ip_in_netns(
                netns,
                &[
                    "-6",
                    "addr",
                    "replace",
                    &format!("{ip}/{prefix}"),
                    "dev",
                    name,
                    "nodad",
                ],
            )?;
        }
        lease.verify(netns)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use weneed_network_source::linux::query_linux_interface;

    #[test]
    #[ignore = "requires an isolated privileged TUN guest with iproute2"]
    fn renamed_queue_cannot_configure_the_replacement_at_its_old_name() {
        assert_eq!(
            std::fs::read("/tun-ownership-guest").expect("disposable guest marker"),
            b"isolated-disposable-device-test\n"
        );
        let (file, name) = create_tun_device(Some("tun71")).expect("original interface");
        let index = if_name_to_index(&name).expect("original interface index");
        let device = AcquiredTun {
            lease: Arc::new(TunLease {
                file: File::from(file),
                name,
                source: Source::Created(index),
            }),
            v4: vec![(Ipv4Addr::new(198, 18, 0, 1), 30)],
            v6: Vec::new(),
            mtu: 1330,
        };
        device.lease.verify(None).expect("bound before rename");
        run_ip_in_netns(None, &["link", "set", "dev", "tun71", "name", "tun72"])
            .expect("rename original before activation");
        let (replacement, assigned) = create_tun_device(Some("tun71")).expect("replacement");
        let before = query_linux_interface(&assigned).expect("read replacement");
        let failure = device.configure(None).expect_err("ownership changed");
        assert_eq!(failure.kind(), io::ErrorKind::InvalidInput);
        drop(device);
        assert_eq!(
            query_linux_interface(&assigned).expect("replacement retained"),
            before
        );
        drop(replacement);
    }
}
