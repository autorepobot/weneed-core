// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A datagram association can outlive an individual path. Keep a socket,
//! its permit and the exact lease alive only for its reader and senders.
//! The pool remembers slot identities without pinning retired transports.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, Weak};

use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use weneed_config_adapter::NativeTunUdpNatPolicy;
use weneed_platform_net::connection_budget::ConnectionPermit;
use weneed_platform_net::platform_network::UdpEgressBinding;
use weneed_reality_server_flight::CancellationToken;

use super::{DirectIncomingDatagram, MAX_FRAME};
use crate::{NetworkAuthority, PathLease};

type ReplyQueue = mpsc::Sender<Result<DirectIncomingDatagram, io::ErrorKind>>;

#[cfg(test)]
mod reply_commit;
#[cfg(test)]
mod tests;

pub struct DirectSocket {
    pub(super) io: UdpSocket,
    pub(super) lease: Option<PathLease>,
    _permit: Option<ConnectionPermit>,
}

impl DirectSocket {
    #[must_use]
    pub fn new(io: UdpSocket, lease: Option<PathLease>, permit: Option<ConnectionPermit>) -> Self {
        Self {
            io,
            lease,
            _permit: permit,
        }
    }

    async fn revoked(&self) {
        match &self.lease {
            Some(lease) => lease.cancelled().await,
            None => std::future::pending().await,
        }
    }
}

// Only the table and pending writers hold this outer handle. The reader
// holds the transport separately, so it does not count as an active write.
pub(super) struct DirectSender {
    pub(super) binding: UdpEgressBinding,
    pub(super) socket: Arc<DirectSocket>,
}

pub(super) type DirectSocketEntry = Arc<DirectSender>;

pub struct AdaptiveDirectTable {
    pub(super) senders: HashMap<u64, DirectSocketEntry>,
    pub(super) flows: HashMap<SocketAddr, (u64, SocketAddr)>,
    pub(super) reverse: HashMap<(u64, SocketAddr), SocketAddr>,
    pub(super) allowed: HashSet<(u64, SocketAddr)>,
    filtering: NativeTunUdpNatPolicy,
}

impl AdaptiveDirectTable {
    #[must_use]
    pub fn initial(
        filtering: NativeTunUdpNatPolicy,
        id: u64,
        remote: SocketAddr,
        original: Option<SocketAddr>,
    ) -> Self {
        let mut table = Self {
            senders: HashMap::new(),
            flows: HashMap::new(),
            reverse: HashMap::new(),
            allowed: HashSet::from([(id, remote)]),
            filtering,
        };
        if let Some(original) = original {
            table.flows.insert(original, (id, remote));
            table.reverse.insert((id, remote), original);
        }
        table
    }

    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn registered_sockets(&self) -> usize {
        self.senders.len()
    }

    // Keep the previous association-wide filtering rules. Resolve the virtual
    // address in this same critical section, before handing off the response.
    fn reply_source(&self, id: u64, peer: SocketAddr) -> Option<SocketAddr> {
        let sender = self.senders.get(&id)?;
        if sender
            .socket
            .lease
            .as_ref()
            .is_some_and(PathLease::is_revoked)
        {
            return None;
        }
        let accepted = match self.filtering {
            NativeTunUdpNatPolicy::EndpointIndependent => !self.allowed.is_empty(),
            NativeTunUdpNatPolicy::AddressDependent => self
                .allowed
                .iter()
                .any(|(_, d)| d.ip().to_canonical() == peer.ip()),
            NativeTunUdpNatPolicy::AddressAndPortDependent => self.allowed.contains(&(id, peer)),
        };
        accepted.then(|| self.reverse.get(&(id, peer)).copied().unwrap_or(peer))
    }

    pub(super) fn withdraw(&mut self, id: u64) -> Option<DirectSocketEntry> {
        let sender = self.senders.remove(&id)?;
        self.reverse.retain(|(slot, _), _| *slot != id);
        self.allowed.retain(|(slot, _)| *slot != id);
        Some(sender)
    }
}

pub struct BoundDirectSocket {
    pub(super) id: u64,
    writers: Weak<DirectSender>,
    pub(super) reader_task: tokio::task::JoinHandle<()>,
}

impl BoundDirectSocket {
    #[must_use]
    pub fn register(
        id: u64,
        binding: UdpEgressBinding,
        socket: DirectSocket,
        table: &Arc<Mutex<AdaptiveDirectTable>>,
        authority: NetworkAuthority,
        replies: ReplyQueue,
        cancel: CancellationToken,
    ) -> Self {
        let socket = Arc::new(socket);
        let handle = Arc::new(DirectSender {
            binding,
            socket: Arc::clone(&socket),
        });
        let writers = Arc::downgrade(&handle);
        // The pool owns id allocation. Publish before a reader can see an
        // already-revoked lease, including when a task is never first polled.
        table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .senders
            .insert(id, handle);
        let reader = ReplyReader {
            id,
            socket,
            table: Arc::downgrade(table),
        };
        let reader_task = tokio::spawn(reader.run(authority, replies, cancel));
        Self {
            id,
            writers,
            reader_task,
        }
    }

    pub(super) fn handle(&self) -> Option<DirectSocketEntry> {
        self.writers.upgrade()
    }

    pub(super) fn in_use(&self) -> bool {
        self.writers.strong_count() != 0
    }
}

impl Drop for BoundDirectSocket {
    fn drop(&mut self) {
        self.reader_task.abort();
    }
}

struct ReplyReader {
    id: u64,
    socket: Arc<DirectSocket>,
    table: Weak<Mutex<AdaptiveDirectTable>>,
}

impl Drop for ReplyReader {
    fn drop(&mut self) {
        if let Some(table) = self.table.upgrade() {
            // Logical keys stay assigned for the association lifetime. A
            // later allocation must not turn a retired virtual destination
            // into an ordinary direct target.
            let retired = table
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .withdraw(self.id);
            drop(retired);
        }
    }
}

impl ReplyReader {
    // A slot can become available after the authority selected revocation
    // but before its token was signalled. Admission ends at queue handoff.
    fn stopped(&self, cancel: &CancellationToken) -> bool {
        cancel.is_cancelled()
            || self
                .socket
                .lease
                .as_ref()
                .is_some_and(PathLease::is_revoked)
    }

    async fn run(
        self,
        authority: NetworkAuthority,
        replies: ReplyQueue,
        cancel: CancellationToken,
    ) {
        let mut buf = vec![0; MAX_FRAME + 1];
        let revoked = self.socket.revoked();
        tokio::pin!(revoked);
        loop {
            let received = tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                () = &mut revoked => break,
                res = self.socket.io.recv_from(&mut buf) => res,
            };
            let (n, raw) = match received {
                Ok(received) => received,
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::Interrupted
                            | io::ErrorKind::ConnectionReset
                    ) =>
                {
                    continue;
                }
                Err(err) => {
                    let kind = err.kind();
                    tokio::select! {
                        biased;
                        () = cancel.cancelled() => {},
                        () = &mut revoked => {},
                        ready = replies.reserve() => {
                            if let Ok(slot) = ready && !self.stopped(&cancel) {
                                slot.send(Err(kind));
                            }
                        }
                    }
                    break;
                }
            };
            if let Some(lease) = &self.socket.lease
                && authority.with_path_lease_admission(lease, || ()).is_err()
            {
                break;
            }
            let peer = SocketAddr::new(raw.ip().to_canonical(), raw.port());
            let Some(table) = self.table.upgrade() else {
                break;
            };
            let resolved = table
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .reply_source(self.id, peer);
            drop(table);
            let Some(restored_source) = resolved else {
                continue;
            };
            let Some(payload) = buf.get(..n) else {
                continue;
            };
            let reply = DirectIncomingDatagram {
                source: peer,
                restored_source,
                payload: payload.to_vec(),
                path: self
                    .socket
                    .lease
                    .as_ref()
                    .map(|_| Arc::downgrade(&self.socket)),
            };
            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                () = &mut revoked => break,
                ready = replies.reserve() => {
                    let Ok(slot) = ready else { break };
                    if self.stopped(&cancel) {
                        break;
                    }
                    slot.send(Ok(reply));
                }
            }
        }
    }
}
