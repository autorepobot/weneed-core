// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::cell::Cell;
use std::fs;
use std::path::Path;

use rustls::sign::CertifiedKey;
use weneed_config_adapter::{
    AcmeCaPlan, AcmeChallengePlan, AcmeIdentifierPlan, CertKeyType, CloudflareAuthPlan,
    DomainPatternPlan, NativeAcmePlan, NativeCloudflareOriginCaPlan, RedactedSecret, RemoteOrigin,
};
use weneed_reality_server_flight::CancellationToken;

use super::{Fault, Metadata, Store, files::Guard};
use crate::cert_crypto::now_unix_secs;
use crate::cert_manager::fixtures::{Identity, TestDirectory, legacy_files, renewal_identity};

#[path = "../../unit_tests/generation_recovery_tests.rs"]
mod generation_recovery_tests;
#[path = "../../unit_tests/legacy_migration_tests.rs"]
mod legacy_migration;
#[path = "../../unit_tests/renewal_conflict_tests.rs"]
mod renewal_conflict_tests;

#[cfg(windows)]
#[path = "../../unit_tests/issued_process_tests.rs"]
mod process_checks;

thread_local! {
    static CONTENTION: Cell<Option<CancellationToken>> = const { Cell::new(None) };
    static BEFORE_SELECTION: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
    #[cfg(windows)]
    static EXIT_AT: Cell<Option<&'static str>> = const { Cell::new(None) };
    static INTERRUPT: Cell<Option<&'static str>> = const { Cell::new(None) };
    static INTERRUPT_INDEX_SYNC: Cell<bool> = const { Cell::new(false) };
    #[cfg(windows)]
    static AT_LEGACY_PIN: Cell<Option<Box<dyn FnOnce()>>> = const { Cell::new(None) };
    static AFTER_LEASE: Cell<Option<Box<dyn FnOnce()>>> = const { Cell::new(None) };
}

pub(super) fn before_record_sync(path: &Path) -> super::Result<()> {
    if path.file_name().is_some_and(|name| name == "current") && INTERRUPT_INDEX_SYNC.replace(false)
    {
        return Err(Fault::Write);
    }
    Ok(())
}

impl Store<'_> {
    pub(in crate::cert_manager) fn on_acquired(operation: impl FnOnce() + 'static) {
        assert!(AFTER_LEASE.replace(Some(Box::new(operation))).is_none());
    }

    pub(super) fn interrupt_next_index_sync() -> impl FnOnce() {
        assert!(!INTERRUPT_INDEX_SYNC.replace(true));
        || assert!(!INTERRUPT_INDEX_SYNC.get(), "missing current record rename")
    }

    pub(in crate::cert_manager) fn observe_contention() -> CancellationToken {
        let signal = CancellationToken::new();
        assert!(CONTENTION.replace(Some(signal.clone())).is_none());
        signal
    }

    pub(in crate::cert_manager) fn on_verified(operation: impl FnOnce() + 'static) {
        assert!(
            BEFORE_SELECTION
                .replace(Some(Box::new(operation)))
                .is_none()
        );
    }
}

pub(super) fn checkpoint(boundary: &str) {
    #[cfg(windows)]
    if boundary == "legacy-pinned"
        && let Some(operation) = AT_LEGACY_PIN.take()
    {
        operation();
    }
    if boundary == "lease-acquired"
        && let Some(operation) = AFTER_LEASE.take()
    {
        operation();
    }
    if boundary == "storage-busy"
        && let Some(signal) = CONTENTION.take()
    {
        signal.cancel();
    }
    if boundary == "verified"
        && let Some(action) = BEFORE_SELECTION.take()
    {
        action();
    }
    #[cfg(windows)]
    if EXIT_AT.get() == Some(boundary) {
        // The parent verifies recovery without running destructors.
        std::process::exit(43);
    }
    INTERRUPT.with(|value| {
        if value.get() == Some(boundary) {
            value.set(None);
            std::panic::resume_unwind(Box::new("interrupted publication"));
        }
    });
}

fn load_warm_cert(
    dir: &Path,
    fp: &str,
    clock: Option<&std::sync::Arc<weneed_platform_net::NtpClock>>,
) -> Option<(CertifiedKey, Metadata)> {
    let now = crate::cert_crypto::now_unix_secs_with_clock(clock);
    Store::fixture(dir, fp)
        .inspect(now)
        .ok()?
        .map(|active| (active.key, active.meta))
}

fn persist_issued_cert(dir: &Path, cert: &str, key: &str, meta: &Metadata) -> super::Result<()> {
    let now = now_unix_secs();
    let stop = CancellationToken::new();
    let store = Store::fixture(dir, &meta.domains_fingerprint);
    let lease = store.acquire(now, &stop)?;
    let published = lease.commit(cert, key, meta, now, &stop)?;
    assert!(!published.adopted);
    assert_eq!(&published.active.meta, meta);
    Ok(())
}

fn save_renewal_state(dir: &Path, meta: &Metadata, _log: Option<()>) {
    let now = now_unix_secs();
    let stop = CancellationToken::new();
    let store = Store::fixture(dir, &meta.domains_fingerprint);
    let snapshot = store
        .reconcile(now, &stop)
        .expect("read the current generation");
    if let Some(id) = &meta.ari_last_replaced_cert_id {
        store
            .remember_replaced(id, meta.expires_at_unix, now, &stop)
            .expect("record replacement");
    }
    let result = store.save_schedule(snapshot.epoch, meta, &stop);
    if snapshot
        .active
        .as_ref()
        .is_some_and(|a| a.meta.ari_cert_id == meta.ari_cert_id)
    {
        result.expect("save schedule for matching generation");
    } else {
        assert_eq!(result, Err(Fault::Changed));
    }
}

fn publish(store: &Store<'_>, identity: &Identity, now: u64) {
    let stop = CancellationToken::new();
    let lease = store.acquire(now, &stop).expect("issuance lease");
    let receipt = lease
        .commit(&identity.cert, &identity.key, &identity.meta, now, &stop)
        .expect("commit");
    assert!(!receipt.adopted);
    assert_eq!(receipt.active.key.cert, identity.certified.cert);
}

fn contents(dir: &Path) -> Vec<(std::path::PathBuf, String)> {
    let mut entries = Vec::new();
    for item in fs::read_dir(dir).expect("list files") {
        let path = item.expect("file entry").path();
        if path.is_dir() {
            entries.extend(contents(&path));
        } else if path
            .extension()
            .is_some_and(|extension| extension == "lock")
        {
            // Windows denies reads from a range locked by another handle.
            // The coordination files have no content, including while held.
            let attributes = fs::symlink_metadata(&path).expect("inspect coordination file");
            assert!(attributes.is_file());
            assert_eq!(attributes.len(), 0);
            entries.push((path, String::new()));
        } else {
            entries.push((
                path.clone(),
                crate::cert_crypto::sha256_hex(&fs::read(path).expect("read synthetic file")),
            ));
        }
    }
    entries.sort();
    entries
}

#[test]
fn interruption_selects_only_a_complete_generation_and_inspection_is_read_only() {
    let a = renewal_identity("shared.example.test");
    let b = renewal_identity("shared.example.test");
    let now = now_unix_secs();
    for boundary in ["intent", "private-key", "chain", "verified", "committed"] {
        let dir = TestDirectory::new("interrupted-certificate");
        let store = Store::fixture(&dir.0, "fixture");
        publish(&store, &a, now);
        INTERRUPT.set(Some(boundary));
        let interruption = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            publish(&store, &b, now + 1);
        }));
        assert!(interruption.is_err(), "checkpoint not reached: {boundary}");
        assert_eq!(
            INTERRUPT.get(),
            None,
            "unexpected failure before {boundary}"
        );
        let before = contents(&dir.0);
        let visible = store
            .inspect(now + 2)
            .expect("inspect original")
            .expect("committed");
        let expected = if boundary == "committed" { &b } else { &a };
        assert_eq!(visible.key.cert, expected.certified.cert);
        assert_eq!(visible.meta, expected.meta);
        assert_eq!(
            contents(&dir.0),
            before,
            "a read changed storage at {boundary}"
        );
        let recovered = store
            .reconcile(now + 2, &CancellationToken::new())
            .expect("recover")
            .active
            .expect("active generation");
        let expected = if matches!(boundary, "intent" | "private-key") {
            &a
        } else {
            &b
        };
        assert_eq!(recovered.key.cert, expected.certified.cert);
        assert_eq!(recovered.meta, expected.meta);
        let durable = contents(&dir.0);
        store
            .reconcile(now + 3, &CancellationToken::new())
            .expect("idempotent restart");
        assert_eq!(durable, contents(&dir.0));
        assert!(
            !store
                .root
                .join("pending")
                .try_exists()
                .expect("intent retired")
        );
    }
}

#[test]
fn issuer_exclusion_does_not_block_inspection_and_a_busy_store_is_not_empty() {
    let dir = TestDirectory::new("distinct-permits");
    let store = Store::fixture(&dir.0, "fixture");
    let cert = renewal_identity("shared.example.test");
    let stop = CancellationToken::new();
    let now = now_unix_secs();
    publish(&store, &cert, now);
    let lease = store.acquire(now, &stop).expect("owner");
    assert!(matches!(store.acquire(now, &stop), Err(Fault::Busy)));
    assert!(store.inspect(now).expect("parallel inspection").is_some());
    drop(lease);
    let guard = Guard::storage(&store.root).expect("writer");
    assert!(matches!(store.inspect(now), Err(Fault::Busy)));
    assert!(matches!(store.acquire(now, &stop), Err(Fault::Busy)));
    drop(guard);
    assert!(store.acquire(now, &stop).is_ok());
}

#[test]
fn cancelled_writer_cannot_activate_or_migrate() {
    let dir = TestDirectory::new("cancelled-writer");
    let store = Store::fixture(&dir.0, "fixture");
    let cert = renewal_identity("shared.example.test");
    legacy_files(&dir.0, &cert, &cert.meta);
    let now = now_unix_secs();
    let stop = CancellationToken::new();
    stop.cancel();
    let original = contents(&dir.0);
    assert!(matches!(store.reconcile(now, &stop), Err(Fault::Cancelled)));
    assert_eq!(original, contents(&dir.0));
    let fresh = CancellationToken::new();
    let lease = store.acquire(now, &fresh).expect("activate migration");
    assert!(lease.snapshot.active.is_some());
    let committed = contents(&dir.0);
    assert!(matches!(
        lease.commit(&cert.cert, &cert.key, &cert.meta, now, &stop),
        Err(Fault::Cancelled)
    ));
    assert_eq!(committed, contents(&dir.0));
}

#[test]
fn renewal_does_not_advance_the_epoch_and_a_stale_result_adopts_the_winner() {
    let dir = TestDirectory::new("conditional-publication");
    let store = Store::fixture(&dir.0, "fixture");
    let a = renewal_identity("shared.example.test");
    let b = renewal_identity("shared.example.test");
    let c = renewal_identity("shared.example.test");
    let now = now_unix_secs();
    let stop = CancellationToken::new();
    publish(&store, &a, now);
    let lease = store.acquire(now, &stop).expect("first writer");
    let origin = lease.snapshot.epoch;
    let mut update = a.meta.clone();
    update.ari_next_check_unix = Some(now + 600);
    store
        .save_schedule(origin, &update, &stop)
        .expect("schedule");
    let status = store.reconcile(now, &stop).expect("snapshot after ARI");
    assert_eq!(status.epoch, origin);
    assert_eq!(status.active.expect("current").meta, update);
    let won = lease
        .commit(&c.cert, &c.key, &c.meta, now + 1, &stop)
        .expect("C publication");
    assert!(!won.adopted);
    // Model a result queued before the successful commit. The receipt,
    // rather than expiry or arrival time, decides which generation wins.
    assert_eq!(lease.snapshot.epoch, origin);
    let late = lease
        .commit(&b.cert, &b.key, &b.meta, now + 2, &stop)
        .expect("adopt C");
    assert!(late.adopted);
    assert_eq!(late.active.key.cert, c.certified.cert);
    assert_eq!(
        store.save_schedule(origin, &update, &stop),
        Err(Fault::Changed)
    );
    assert_eq!(
        store.inspect(now + 3).expect("inspect").expect("C").meta,
        c.meta
    );
}

fn acme_plan(dir: &Path) -> NativeAcmePlan {
    NativeAcmePlan {
        domains: vec![AcmeIdentifierPlan::DnsExact(
            "shared.example.test".to_owned(),
        )]
        .into_boxed_slice(),
        default_server_name: "shared.example.test".into(),
        ca: AcmeCaPlan::CustomUrl {
            directory_url: "http://127.0.0.1:1/dir".into(),
            origin: RemoteOrigin {
                https: false,
                host: "127.0.0.1".into(),
                port: 1,
            },
            is_loopback_http: true,
        },
        email: None,
        account_key: None,
        data_dir: dir.to_owned(),
        key_type: CertKeyType::P256,
        profile: "".into(),
        external_account: None,
        ocsp_stapling: false,
        ca_cert: None,
        detour: None,
        detour_index: None,
        domain_resolver: None,
        detour_solely_self_dependent: false,
        challenge: AcmeChallengePlan::Http01 {
            listen: Box::new([]),
            default_port_80: false,
        },
    }
}

#[test]
fn live_owner_names_provider_kind_and_key_type_are_checked_before_migration() {
    let dir = TestDirectory::new("provider-identity");
    let mut plan = acme_plan(&dir.0);
    let a = renewal_identity("shared.example.test");
    legacy_files(&dir.0, &a, &a.meta);
    let now = now_unix_secs();
    assert!(
        Store::acme(&plan, "fixture")
            .inspect(now)
            .expect("valid legacy")
            .is_some()
    );
    plan.key_type = CertKeyType::P384;
    assert!(
        Store::acme(&plan, "fixture")
            .inspect(now)
            .expect("inspect type")
            .is_none()
    );
    plan.key_type = CertKeyType::P256;
    plan.domains =
        vec![AcmeIdentifierPlan::DnsExact("another.example.test".into())].into_boxed_slice();
    assert!(
        Store::acme(&plan, "fixture")
            .inspect(now)
            .expect("inspect name")
            .is_none()
    );
    let cf = NativeCloudflareOriginCaPlan {
        domains: vec![DomainPatternPlan::Exact("shared.example.test".to_owned())]
            .into_boxed_slice(),
        auth: CloudflareAuthPlan::ApiToken(RedactedSecret::new("fixture".into())),
        key_type: CertKeyType::P256,
        validity_days: 7,
        data_dir: dir.0.clone(),
        detour: None,
        detour_index: None,
        domain_resolver: None,
        detour_solely_self_dependent: false,
    };
    let store = Store::cloudflare(&cf, "fixture");
    assert!(store.inspect(now).expect("wrong owner").is_none());
    let mut other = renewal_identity("shared.example.test");
    other.meta.provider_kind = "cloudflareOriginCa".to_owned();
    other.meta.ari_cert_id = None;
    publish(&store, &other, now);
    assert_eq!(
        store
            .inspect(now)
            .expect("Cloudflare")
            .expect("fresh publication")
            .meta,
        other.meta
    );
}

#[test]
fn an_unrelated_renewal_sidecar_is_rebuilt_only_during_active_recovery() {
    let dir = TestDirectory::new("schedule-proof");
    let store = Store::fixture(&dir.0, "fixture");
    let now = now_unix_secs();
    let stop = CancellationToken::new();
    let a = renewal_identity("shared.example.test");
    let b = renewal_identity("shared.example.test");
    publish(&store, &a, now);
    let first = store.reconcile(now, &stop).expect("first");
    let mut schedule = a.meta.clone();
    schedule.ari_selected_renew_unix = Some(now + 10);
    store
        .save_schedule(first.epoch, &schedule, &stop)
        .expect("first schedule");
    let old_head = store.current().expect("read head").expect("first head");
    let stale = fs::read(store.slot_path(old_head.active.slot, "renewal")).expect("first sidecar");
    publish(&store, &b, now + 1);
    let head = store.current().expect("read head").expect("second head");
    let path = store.slot_path(head.active.slot, "renewal");
    for bad in [stale, b"broken record".to_vec()] {
        fs::write(&path, &bad).expect("simulate stale schedule");
        let inspected = store
            .inspect(now + 2)
            .expect("inspect")
            .expect("verified receipt");
        assert_eq!(inspected.meta, b.meta);
        assert_eq!(fs::read(&path).expect("read-only"), bad);
        let active = store
            .reconcile(now + 2, &stop)
            .expect("repair")
            .active
            .expect("active leaf");
        assert_eq!(active.key.cert, b.certified.cert);
        assert_eq!(active.meta, b.meta);
        assert_ne!(fs::read(&path).expect("repaired record"), bad);
        assert_eq!(
            store
                .inspect(now + 2)
                .expect("inspect repaired")
                .expect("current")
                .meta,
            b.meta
        );
    }
}

#[test]
fn only_one_standby_is_retained_and_restarts_do_not_extend_it() {
    let dir = TestDirectory::new("limited-retention");
    let now = now_unix_secs();
    let activated = now + 2;
    let stop = CancellationToken::new();
    let count_keys = || {
        contents(&dir.0)
            .iter()
            .filter(|(p, _)| p.extension().is_some_and(|x| x == "key"))
            .count()
    };
    {
        let store = Store::fixture(&dir.0, "fixture");
        for index in 0..3 {
            let next = renewal_identity("shared.example.test");
            publish(&store, &next, now + index);
            assert_eq!(count_keys(), if index == 0 { 1 } else { 2 });
        }
    }
    let restarted = Store::fixture(&dir.0, "fixture");
    restarted
        .reconcile(activated + 72 * 3600 - 1, &stop)
        .expect("still eligible");
    assert_eq!(count_keys(), 2);
    restarted
        .inspect(activated + 72 * 3600)
        .expect("read-only expiry");
    assert_eq!(count_keys(), 2);
    restarted
        .reconcile(activated + 72 * 3600, &stop)
        .expect("retire");
    assert_eq!(count_keys(), 1);
}

#[test]
fn a_corrupt_selection_cannot_be_replaced_by_a_late_commit() {
    let dir = TestDirectory::new("damaged-selection");
    let now = now_unix_secs();
    let stop = CancellationToken::new();
    let store = Store::fixture(&dir.0, "fixture");
    publish(&store, &renewal_identity("shared.example.test"), now);
    let lease = store.acquire(now, &stop).expect("lease");
    let other = renewal_identity("shared.example.test");
    fs::write(store.root.join("current"), b"incomplete").expect("broken selector");
    let before = contents(&dir.0);
    assert!(matches!(
        lease.commit(&other.cert, &other.key, &other.meta, now, &stop),
        Err(Fault::Damaged)
    ));
    assert_eq!(before, contents(&dir.0));
}

#[test]
fn conflict_is_durable_even_when_the_current_generation_is_temporarily_unreadable() {
    let dir = TestDirectory::new("conflict-at-reload");
    let store = Store::fixture(&dir.0, "fixture");
    let old = renewal_identity("shared.example.test");
    let now = now_unix_secs();
    let stop = CancellationToken::new();
    publish(&store, &old, now);
    let head = store.current().expect("read").expect("snapshot");
    let path = store.slot_path(head.active.slot, "pem");
    let retained = dir.0.join("retained");
    fs::rename(&path, &retained).expect("move synthetic certificate");
    fs::create_dir(&path).expect("block read");
    let id = old.meta.ari_cert_id.as_deref().expect("renewal id");
    assert!(matches!(
        store.remember_replaced(id, old.meta.expires_at_unix, now, &stop),
        Err(Fault::Unrecognized)
    ));
    fs::remove_dir(&path).expect("restore readable path");
    fs::rename(retained, path).expect("restore chain");
    let after = Store::fixture(&dir.0, "fixture")
        .inspect(now)
        .expect("restart")
        .expect("old generation");
    assert_eq!(after.meta.ari_last_replaced_cert_id.as_deref(), Some(id));
}

#[tokio::test]
async fn staged_host_cannot_migrate_and_retired_host_cannot_publish() {
    let dir = TestDirectory::new("staged-certificate-manager");
    let old = renewal_identity("shared.example.test");
    let new = renewal_identity("shared.example.test");
    let plan = acme_plan(&dir.0);
    let live = crate::cert_manager::fixtures::pending_registry();
    let store = Store::acme(&plan, "fixture").for_registry(&live);
    let stop = CancellationToken::new();
    legacy_files(&dir.0, &old, &old.meta);
    let before = contents(&dir.0);
    let now = now_unix_secs();
    let ready = live.issuance.wait(&stop);
    tokio::pin!(ready);
    tokio::select! {
        biased;
        value=&mut ready=>panic!("candidate unexpectedly ready: {value}"),
        ()=std::future::ready(())=>{}
    }
    assert!(store.inspect(now).expect("read prior").is_some());
    assert!(matches!(store.reconcile(now, &stop), Err(Fault::Cancelled)));
    assert!(matches!(store.acquire(now, &stop), Err(Fault::Cancelled)));
    assert_eq!(contents(&dir.0), before);
    live.activate_certificate_publication();
    assert!(ready.await);
    let lease = store.acquire(now, &stop).expect("published host");
    assert!(lease.snapshot.active.is_some());
    let committed = contents(&dir.0);
    live.retire_certificate_publication();
    assert!(!live.issuance.wait(&stop).await);
    assert!(matches!(
        lease.commit(&new.cert, &new.key, &new.meta, now, &stop),
        Err(Fault::Cancelled)
    ));
    assert_eq!(
        store.save_schedule(lease.snapshot.epoch, &old.meta, &stop),
        Err(Fault::Cancelled)
    );
    assert_eq!(contents(&dir.0), committed);
}

#[tokio::test]
async fn discarded_host_never_becomes_eligible_for_publication() {
    let live = crate::cert_manager::fixtures::pending_registry();
    let stop = CancellationToken::new();
    live.retire_certificate_publication();
    live.activate_certificate_publication();
    assert!(!live.issuance.wait(&stop).await);
    assert!(live.issuance.permission().is_none());
}
