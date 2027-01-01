// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Linux service registration and the lifetime of the owned name.

use super::ownership::{ActiveResolvedOwnerGuard, request_service_name};
use super::{manager, service_loop, transport};
use crate::config_driven_dns::{SharedOwner, resolved::ResolvedState};
use std::io;
use std::sync::Arc;
use tokio::net::UnixStream;
use tokio::sync::watch;

pub(in crate::config_driven_dns) struct ResolvedDbusService {
    stream: UnixStream,
    next_serial: u32,
    state: Arc<ResolvedState>,
    shared: Arc<SharedOwner>,
    owner_guard: ActiveResolvedOwnerGuard,
}

pub(in crate::config_driven_dns) async fn start_service(
    state: Arc<ResolvedState>,
    shared: Arc<SharedOwner>,
) -> io::Result<ResolvedDbusService> {
    let addr_spec = transport::system_dbus_addr_spec(true);
    let targets = transport::targets(&addr_spec)?;
    let (mut bus, hello) = transport::connect(&targets).await?;
    let owner_guard = request_service_name(&mut bus, addr_spec, &hello).await?;
    let (stream, next_serial) = bus.into_parts();
    Ok(ResolvedDbusService {
        stream,
        next_serial,
        state,
        shared,
        owner_guard,
    })
}

impl ResolvedDbusService {
    pub(in crate::config_driven_dns) async fn run(self, cancellation: watch::Receiver<bool>) {
        // Keep the registration across the full abort and join sequence.
        let _owner_guard = self.owner_guard;
        let (reader, writer) = self.stream.into_split();
        service_loop::serve(
            reader,
            writer,
            self.next_serial,
            &self.shared,
            cancellation,
            |msg, serial| {
                manager::dispatch_sync_method(
                    &self.state,
                    msg,
                    serial,
                    msg.serial,
                    msg.fields.sender.as_deref(),
                )
            },
        )
        .await;
    }
}
