// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Separate route lifetimes without imposing a different mapping for every
//! destination. A direct bucket can still isolate physical DNS collisions.

use super::capacity::Admitted;
use super::{
    AdaptiveUdpNatPool, DirectBucket, LogicalDestKey, ProxyBucket, Routed, ServerUdpOutboundKind,
    ServerUdpRoutePlan, UdpAssociationMode, UdpDispatchError, UdpRouteBucket, active_write,
};
use super::{direct_bucket, publication};
use crate::udp_hooks::destinations;
use std::sync::Arc;
use std::time::{Duration, Instant};
use weneed_routing_core::{Destination, Host, Network};

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
enum Transport {
    Direct,
    Connected,
    Proxy {
        multiple: bool,
        mode: UdpAssociationMode,
    },
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub(super) struct Generation {
    pub(super) revision: u64,
    pub(super) alias: u64,
}

pub(super) struct Selection<'a> {
    pub(super) plan: &'a ServerUdpRoutePlan,
    pub(super) logical: LogicalDestKey,
    pub(super) uncached_epoch: Option<u64>,
}

pub(super) struct Upload<'a> {
    pub(super) payload: Vec<u8>,
    pub(super) completion: Routed<'a>,
    pub(super) admission: destinations::Admission,
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub(super) struct BucketKey {
    pub(super) route: UdpRouteBucket,
    pub(super) generation: Generation,
    idle: Option<u64>,
    transport: Transport,
}

struct DirectRoute {
    owner: Admitted<DirectBucket>,
    packet: direct_bucket::Admission,
    publication: publication::Admission,
}

impl AdaptiveUdpNatPool {
    async fn direct_bucket(
        &self,
        key: BucketKey,
        idle: Option<Duration>,
        selection: Selection<'_>,
        destination: destinations::Admission,
    ) -> Result<DirectRoute, UdpDispatchError> {
        let mut map = self.direct_buckets.lock().await;
        self.ensure_open()?;
        let admitted = self.mapping_capacity.admit(map.entry(key), |capacity| {
            DirectBucket::new(
                key.route,
                capacity,
                self.aliases.scope(key.generation.alias),
                Arc::clone(&self.dispatcher),
                self.source,
                self.reply_tx.clone(),
                self.max_payload_bytes,
                Arc::clone(&self.counters),
                Arc::clone(&self.last_active_ns),
                idle,
                self.rate_limiter.clone(),
                self.created_at,
                &self.cancel,
            )
        })?;
        let publication = self.register_route(
            key,
            idle,
            admitted.bucket.bucket_last_active_handle(),
            &selection,
            destination,
        )?;
        let packet = admitted
            .bucket
            .admit(selection.logical, &selection.plan.effective_target)?;
        admitted.bucket.set_effective_idle(idle);
        Ok(DirectRoute {
            owner: admitted,
            packet,
            publication,
        })
    }

    async fn proxy_bucket(
        &self,
        key: BucketKey,
        idle: Option<Duration>,
        selection: &Selection<'_>,
        destination: destinations::Admission,
    ) -> Result<(Admitted<ProxyBucket>, publication::Admission), UdpDispatchError> {
        let mut map = self.proxy_buckets.lock().await;
        self.ensure_open()?;
        let (multiple, mode, seed) = match key.transport {
            Transport::Proxy { multiple, mode } => {
                (multiple, mode, Some(Arc::clone(&self.preopened_seed)))
            }
            Transport::Connected => (false, UdpAssociationMode::PerTarget, None),
            Transport::Direct => return Err(UdpDispatchError::Unsupported),
        };
        let admitted = self.mapping_capacity.admit(map.entry(key), |capacity| {
            ProxyBucket::new(
                key.route,
                capacity,
                self.aliases.scope(key.generation.alias),
                multiple,
                mode,
                Arc::clone(&self.dispatcher),
                self.source,
                self.establishment_timeout,
                self.max_payload_bytes,
                self.reply_tx.clone(),
                Arc::clone(&self.counters),
                Arc::clone(&self.last_active_ns),
                idle,
                self.rate_limiter.clone(),
                seed,
                self.created_at,
                &self.cancel,
            )
        })?;
        let publication = self.register_route(
            key,
            idle,
            admitted.bucket.bucket_last_active_handle(),
            selection,
            destination,
        )?;
        admitted.bucket.set_effective_idle(idle);
        Ok((admitted, publication))
    }

    pub(super) async fn forward(
        &self,
        selection: Selection<'_>,
        mut generation: Generation,
        original: Destination,
        deadline: Instant,
        upload: Upload<'_>,
    ) -> Result<(), UdpDispatchError> {
        let Upload {
            payload,
            completion,
            admission,
        } = upload;
        completion.check()?;
        let plan = selection.plan;
        let transport = match &plan.outbound_kind {
            ServerUdpOutboundKind::Blackhole => return Err(UdpDispatchError::Unsupported),
            ServerUdpOutboundKind::Direct {
                udp_connect: false, ..
            } => Transport::Direct,
            ServerUdpOutboundKind::Direct {
                udp_connect: true, ..
            } => Transport::Connected,
            ServerUdpOutboundKind::Proxy {
                supports_multi_target,
                assoc_mode,
                ..
            } => Transport::Proxy {
                multiple: *supports_multi_target,
                mode: *assoc_mode,
            },
        };
        if self.preopened_planner.is_some() {
            generation.revision = 0;
        }
        let key = BucketKey {
            route: plan.bucket,
            generation,
            idle: plan.udp_timeout_secs_override,
            transport,
        };
        let idle = self.compute_effective_idle(key.idle, key.route.outbound_index);
        if let ServerUdpOutboundKind::Direct {
            real_remote,
            binding,
            route_udp_noise,
            udp_connect: false,
        } = &plan.outbound_kind
        {
            let route = self.direct_bucket(key, idle, selection, admission).await?;
            let bucket = &route.owner.bucket;
            let progress = {
                let write = std::pin::pin!(bucket.send_to(
                    route.packet,
                    original,
                    *real_remote,
                    binding.clone(),
                    route_udp_noise.clone(),
                    plan.udp_disable_domain_unmapping,
                    deadline,
                    &payload,
                    &completion,
                ));
                bucket
                    .active_write()
                    .submit(self.upload_drain.as_ref(), write)
                    .await?
            };
            progress
                .finish(self, key, active_write::Slot::Direct(bucket))
                .await?;
            // Direct writes report success in the same poll as the syscall.
            // A dropped bind or an explicit bind error cannot spend this key.
            route.publication.commit();
            return Ok(());
        }
        let (admitted, publication) = self.proxy_bucket(key, idle, &selection, admission).await?;
        let bucket = &admitted.bucket;
        let actual = match &plan.outbound_kind {
            ServerUdpOutboundKind::Direct { real_remote, .. } => Destination::new(
                Network::Udp,
                Host::Ip(real_remote.ip().to_canonical()),
                real_remote.port(),
            ),
            _ => plan.effective_target.clone(),
        };
        let progress = {
            let write = std::pin::pin!(bucket.send_to(
                original,
                actual,
                plan,
                payload,
                completion,
                publication
            ));
            bucket
                .active_write()
                .submit(self.upload_drain.as_ref(), write)
                .await?
        };
        progress
            .finish(self, key, active_write::Slot::Proxy(bucket))
            .await
    }
}
