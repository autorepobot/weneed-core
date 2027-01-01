// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The source of a direct socket may differ from the first address in a path.
use super::*;

fn with_alternate(primary: IpAddr, generation: u64) -> NetworkSourceSnapshot {
    let mut state = snapshot(Some(1), generation);
    state.paths = vec![
        NetworkPath::new(PathId(1), Some(primary))
            .with_additional_local_addresses(vec![FIRST.into()]),
    ];
    state
}

async fn receiver() -> UdpSocket {
    UdpSocket::bind((FIRST, 0))
        .await
        .expect("held UDP endpoint")
}

async fn keep_actual_source(server: bool, explicit: bool) {
    // Only FIRST is bound. The alternate address is a synthetic observation.
    let primary = if explicit {
        IpAddr::V4(ALIAS)
    } else {
        IpAddr::V6(Ipv6Addr::LOCALHOST)
    };
    let authority = NetworkAuthority::from_snapshot(with_alternate(primary, 1))
        .expect("two addresses on one path");
    let original = receiver().await;
    let another = receiver().await;
    let dispatcher = configured(
        &authority,
        address(&original).port(),
        explicit,
        Arc::new(RequirePath),
    );
    let mut writer = Writer::open_from(server, dispatcher, address(&original)).await;
    let from = writer.observe(&original, b"original").await;
    assert_eq!(from.ip(), IpAddr::V4(FIRST));
    authority
        .apply_snapshot(snapshot(Some(1), 2))
        .expect("remove only the unused primary");
    let continued = writer.send(address(&original), b"continued").await;
    println!("retained server={server} explicit={explicit} peer={from} old={continued:?}");
    continued.expect("the actual bound address was retained");
    let mut packet = [0; 32];
    let (len, source) = original
        .recv_from(&mut packet)
        .await
        .expect("continued packet");
    assert_eq!((&packet[..len], source), (b"continued".as_slice(), from));
    assert_eq!(writer.observe(&another, b"shared").await, from);
    assert_eq!(authority.snapshot().active_leases, 1);
    writer.close().await;
    assert_eq!(authority.snapshot().active_leases, 0);
}

async fn lose_actual_source(server: bool) {
    let authority = NetworkAuthority::from_snapshot(with_alternate(ALIAS.into(), 1))
        .expect("two addresses on one path");
    let original = receiver().await;
    let another = receiver().await;
    let dispatcher = configured(
        &authority,
        address(&original).port(),
        true,
        Arc::new(RequirePath),
    );
    let mut writer = Writer::open_from(server, dispatcher, address(&original)).await;
    let from = writer.observe(&original, b"bound").await;
    assert_eq!(from.ip(), IpAddr::V4(FIRST));
    let mut next = snapshot(Some(1), 2);
    next.paths = vec![NetworkPath::new(PathId(1), Some(ALIAS.into()))];
    authority
        .apply_snapshot(next)
        .expect("lose only the bound address");
    let stale = writer.send(address(&original), b"stale").await;
    let mut packet = [0; 32];
    if stale.is_ok() {
        let (len, source) = original
            .recv_from(&mut packet)
            .await
            .expect("unexpected stale write");
        assert_eq!((&packet[..len], source), (b"stale".as_slice(), from));
    }
    let new = writer.send(address(&another), b"unavailable").await;
    println!("lost server={server} peer={from} previous={stale:?} new={new:?}");
    // The server reader can have detached an already revoked mapping. In
    // that case the fresh bind must refuse the absent explicit address.
    let reason = stale.expect_err("lost source cannot be used again");
    assert!(
        reason == UdpDispatchError::Platform(crate::PlatformNetworkError::Cancelled)
            || (server
                && reason
                    == UdpDispatchError::Platform(
                        crate::PlatformNetworkError::SourceSelectionConflict
                    )),
        "wrong loss category {reason:?}"
    );
    assert!(matches!(
        new,
        Err(UdpDispatchError::Platform(
            crate::PlatformNetworkError::SourceSelectionConflict
        ))
    ));
    authority
        .apply_snapshot(with_alternate(ALIAS.into(), 3))
        .expect("restore address");
    let recovered = writer.observe(&another, b"fresh").await;
    assert_eq!(recovered.ip(), IpAddr::V4(FIRST));
    writer.close().await;
    while authority.snapshot().active_leases != 0 {
        tokio::task::yield_now().await;
    }
}

struct FixedPath;

#[test]
fn a_socket_lease_tracks_the_bound_address_through_withdrawal_and_reappearance() {
    let authority = NetworkAuthority::from_snapshot(with_alternate(ALIAS.into(), 1))
        .expect("initial observation");
    let platform = PlatformNetwork::new(Arc::new(RequirePath), PlatformNetworkCoverage::all())
        .with_network_authority(authority.clone());
    let (socket, lease) = platform
        .create_bound_udp_with_options_for_target(
            crate::PlatformNetworkPurpose::FreedomUdp,
            SocketAddr::from((FIRST, 0)),
            None,
            false,
            None,
            None,
            Instant::now() + Duration::from_secs(30),
            &CancellationToken::new(),
            Some(FIRST.into()),
        )
        .expect("bind explicit alias");
    let lease = lease.expect("physical lease");
    let actual = socket.local_addr().expect("local endpoint").ip();
    assert_eq!(actual, IpAddr::V4(FIRST));
    let mut withdrawn = snapshot(Some(1), 2);
    withdrawn.paths = vec![NetworkPath::new(PathId(1), Some(ALIAS.into()))];
    authority
        .apply_snapshot(withdrawn)
        .expect("withdraw binding");
    authority
        .apply_snapshot(with_alternate(ALIAS.into(), 3))
        .expect("new address lifetime");
    println!(
        "bound={actual} lease={:?} revoked={}",
        lease.path().local_address,
        lease.is_revoked()
    );
    assert_eq!(lease.path().local_address, Some(actual));
    assert!(lease.is_revoked());
    assert_eq!(
        authority.with_path_lease_admission(&lease, || ()),
        Err(crate::NetworkAdmissionError::StaleCandidate)
    );
    drop(socket);
    drop(lease);
    assert_eq!(authority.snapshot().active_leases, 0);
}

impl PlatformSocketPolicy for FixedPath {
    fn requires_network_path(&self) -> bool {
        true
    }

    fn validate_network_path(&self, path: &NetworkPath) -> Result<(), PlatformPolicyError> {
        if path.id == PathId(1) && path.local_address == Some(FIRST.into()) {
            Ok(())
        } else {
            Err(PlatformPolicyError::InterfaceUnavailable)
        }
    }

    fn protect(
        &self,
        _: PlatformSocketDescriptor,
        _: PlatformSocketRef<'_>,
    ) -> Result<(), PlatformPolicyError> {
        Ok(())
    }
}

async fn fixed_path(server: bool) {
    let authority = NetworkAuthority::from_snapshot(snapshot(Some(1), 1)).expect("fixed path");
    let old = receiver().await;
    let new = receiver().await;
    let dispatcher = configured(&authority, address(&old).port(), false, Arc::new(FixedPath));
    let mut writer = Writer::open_from(server, dispatcher, address(&old)).await;
    let from = writer.observe(&old, b"old").await;
    authority
        .apply_snapshot(snapshot(Some(2), 2))
        .expect("other selection");
    let rejected = writer.send(address(&new), b"reject").await;
    println!("fixed server={server} peer={from} new={rejected:?}");
    assert!(matches!(
        rejected,
        Err(UdpDispatchError::Platform(
            crate::PlatformNetworkError::PolicyDenied {
                reason: PlatformPolicyError::InterfaceUnavailable
            }
        ))
    ));
    assert_eq!(writer.observe(&old, b"existing").await, from);
    authority
        .apply_snapshot(snapshot(Some(1), 3))
        .expect("path restored");
    assert_eq!(writer.observe(&new, b"now").await, from);
    writer.close().await;
    assert_eq!(authority.snapshot().active_leases, 0);
}

#[tokio::test]
async fn a_server_keeps_the_physical_source_when_only_an_unrelated_primary_disappears() {
    for explicit in [true, false] {
        tokio::time::timeout(Duration::from_secs(45), keep_actual_source(true, explicit))
            .await
            .expect("retained server binding");
    }
}

#[tokio::test]
async fn a_full_cone_keeps_the_physical_source_when_only_an_unrelated_primary_disappears() {
    for explicit in [true, false] {
        tokio::time::timeout(Duration::from_secs(45), keep_actual_source(false, explicit))
            .await
            .expect("retained full-cone binding");
    }
}

#[tokio::test]
async fn a_server_loses_the_actual_explicit_source_even_if_the_primary_survives() {
    tokio::time::timeout(Duration::from_secs(45), lose_actual_source(true))
        .await
        .expect("revoked server binding");
}

#[tokio::test]
async fn a_full_cone_loses_the_actual_explicit_source_even_if_the_primary_survives() {
    tokio::time::timeout(Duration::from_secs(45), lose_actual_source(false))
        .await
        .expect("revoked full-cone binding");
}

#[tokio::test]
async fn a_fixed_policy_blocks_an_unrelated_new_path_without_ending_old_io() {
    for server in [true, false] {
        tokio::time::timeout(Duration::from_secs(45), fixed_path(server))
            .await
            .expect("fixed binding");
    }
}
