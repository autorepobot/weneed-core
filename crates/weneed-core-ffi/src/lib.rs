#![cfg(all(windows, target_arch = "x86_64"))]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause
#![forbid(unsafe_op_in_unsafe_fn)]
#![forbid(clippy::undocumented_unsafe_blocks)]
#![cfg_attr(
    not(test),
    forbid(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::allow_attributes_without_reason,
    )
)]

//! Candidate C ABI for embedded Windows x64 socket and host packet frontends.

mod instance;
mod packet;

use instance::{HostPolicy, Instance};
use packet::{MAX_BATCH, Packet, PacketStatus, PacketTrace};
use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::MaybeUninit;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::slice;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::time::Duration;

type Code = i32;
type AbiResult<T> = Result<T, Code>;

const OK: Code = 0;
const PENDING: Code = 1;
const ALREADY_STOPPING: Code = 2;
const BACKPRESSURE: Code = 3;
const SESSION_RECORDS_DISABLED: Code = 4;
const INVALID_ARGUMENT: Code = -1;
const UNKNOWN_HANDLE: Code = -2;
const BAD_STATE: Code = -3;
const BUSY: Code = -4;
const STALE_GENERATION: Code = -5;
const STALE_SOURCE: Code = -6;
const STALE_SEQUENCE: Code = -7;
const CORE_FAILED: Code = -8;
const INTERNAL: Code = -9;
const NOT_READY: Code = -10;

const PREPARED: u32 = 1;
const STARTING: u32 = 2;
const RUNNING: u32 = 3;
const STOPPING: u32 = 4;
const STOPPED: u32 = 5;
const FAILED: u32 = 6;
const SOURCE_EPOCH: u64 = 1;

const NETWORK_TYPE_UNSET: u32 = 0;
const NETWORK_TYPE_WIFI: u32 = 1;
const NETWORK_TYPE_CELLULAR: u32 = 2;
const NETWORK_TYPE_ETHERNET: u32 = 3;
const NETWORK_TYPE_OTHER: u32 = 4;

const TRISTATE_UNSET: i8 = -1;
const TRISTATE_FALSE: i8 = 0;
const TRISTATE_TRUE: i8 = 1;

const HOST_NET_MAX_SSID_BYTES: usize = 256;
const HOST_NET_MAX_BSSID_BYTES: usize = 64;

type SocketPolicy = unsafe extern "C" fn(*mut c_void, u64, u64, usize) -> i32;

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Observation {
    generation: u64,
    source_epoch: u64,
    sequence: u64,
    path_id: u64,
    resolver_view: u64,
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct ObservationReceipt {
    observation: Observation,
    result: Code,
    selection_changed: u32,
}

#[repr(C)]
pub struct Status {
    generation: u64,
    source_epoch: u64,
    accepted_sequence: u64,
    selected_path: u64,
    selection_version: u64,
    path_version: u64,
    resolver_version: u64,
    active_leases: u64,
    phase: u32,
    socks_port: u32,
    active_sessions: u32,
    callbacks_in_flight: u32,
}

#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct StopReceipt {
    generation: u64,
    shutdown_us: u64,
    phase: u32,
    result: Code,
    clean: u32,
    cleanup_failures: u32,
    authority_stopped: u32,
    active_leases: u32,
    active_sessions: u32,
    sockets: u32,
    callbacks_in_flight: u32,
    listener_alive: u32,
    owner_alive: u32,
    worker_threads: u32,
    tasks_started: u64,
    tasks_finished: u64,
    tasks_joined: u64,
    records_dropped: u64,
    policy_calls: u64,
    connects_started: u64,
    direct_established: u64,
}

#[repr(C)]
#[allow(
    clippy::struct_field_names,
    reason = "field names match weneed_session in include/weneed_core.h C ABI verbatim"
)]
pub struct Session {
    generation: u64,
    session_id: u64,
    uploaded: u64,
    downloaded: u64,
    client_port: u32,
    socks_reply: i32,
    termination: u32,
    close_error: u32,
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct HostNetworkAttributes {
    flags: u32,
    network_type: u32,
    is_expensive: i8,
    is_constrained: i8,
    reserved: [u8; 6],
    wifi_ssid: *const u8,
    wifi_ssid_len: usize,
    wifi_bssid: *const u8,
    wifi_bssid_len: usize,
}

static INSTANCES: LazyLock<Mutex<HashMap<u64, Arc<Instance>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static NEXT_GENERATION: Mutex<u64> = Mutex::new(1);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn instance(handle: u64) -> AbiResult<Arc<Instance>> {
    lock(&INSTANCES).get(&handle).cloned().ok_or(UNKNOWN_HANDLE)
}

fn boundary(action: impl FnOnce() -> AbiResult<()>) -> Code {
    match catch_unwind(AssertUnwindSafe(action)) {
        Ok(Ok(())) => OK,
        Ok(Err(code)) => code,
        Err(_) => INTERNAL,
    }
}

fn ptr_range_valid(addr: usize, len_bytes: usize) -> bool {
    len_bytes <= isize::MAX.cast_unsigned() && addr.checked_add(len_bytes).is_some()
}

fn ranges_overlap(a_start: usize, a_len: usize, b_start: usize, b_len: usize) -> bool {
    let Some(a_end) = a_start.checked_add(a_len) else {
        return true;
    };
    let Some(b_end) = b_start.checked_add(b_len) else {
        return true;
    };
    a_start < b_end && b_start < a_end
}

// The C caller supplies writable, aligned storage disjoint from other parameters.
unsafe fn write_result<T>(out: *mut T, action: impl FnOnce() -> AbiResult<T>) -> Code {
    boundary(|| {
        if out.is_null() || !out.is_aligned() || !ptr_range_valid(out.addr(), size_of::<T>()) {
            return Err(INVALID_ARGUMENT);
        }
        let value = action()?;
        // SAFETY: `out` was verified non-null and aligned above; caller guarantees
        // exclusive write access for one `T` for the duration of this FFI call.
        unsafe { out.write(value) };
        Ok(())
    })
}

fn create_instance(
    callback: Option<SocketPolicy>,
    context: *mut c_void,
    prepare: impl FnOnce(u64, HostPolicy) -> AbiResult<Instance>,
) -> AbiResult<u64> {
    let callback = callback.ok_or(INVALID_ARGUMENT)?;
    let generation = {
        let mut next = lock(&NEXT_GENERATION);
        let current = *next;
        *next = current.checked_add(1).ok_or(INTERNAL)?;
        current
    };
    let instance = prepare(generation, HostPolicy::new(generation, callback, context))?;
    lock(&INSTANCES).insert(generation, Arc::new(instance));
    Ok(generation)
}

/// Creates a prepared Core with detailed session recording disabled.
///
/// # Safety
/// A non-null `out` must point to properly aligned storage writable for one
/// `u64`, exclusively available to this call and disjoint from the callback
/// context. If supplied, `callback` must be a valid C function pointer. Its code and the
/// caller-owned `context` must remain valid through successful release. The
/// callback must be safe to invoke concurrently on Core threads. It must return
/// without reentering the ABI or crossing it by unwinding or `longjmp`. The
/// socket is borrowed for the call only and must never be saved, closed, or transferred.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weneed_core_create(
    socks_port: u16,
    callback: Option<SocketPolicy>,
    context: *mut c_void,
    out: *mut u64,
) -> Code {
    // SAFETY: The pointer and callback contracts are identical.
    unsafe { weneed_core_create_with_session_capacity(socks_port, 0, callback, context, out) }
}

/// Prepares a SOCKS frontend with a bounded session FIFO. Zero disables
/// recording. Values above 4096 return `INVALID_ARGUMENT`.
///
/// # Safety
/// The callback, context and output requirements are those of
/// [`weneed_core_create`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weneed_core_create_with_session_capacity(
    socks_port: u16,
    session_capacity: u32,
    callback: Option<SocketPolicy>,
    context: *mut c_void,
    out: *mut u64,
) -> Code {
    // SAFETY: Caller's `weneed_core_create` contract guarantees `out`, when non-null,
    // points to aligned, exclusively writable storage for one `u64`.
    unsafe {
        write_result(out, || {
            if socks_port == 0 {
                return Err(INVALID_ARGUMENT);
            }
            create_instance(callback, context, |generation, policy| {
                Instance::prepare_socks(generation, socks_port, session_capacity, policy)
            })
        })
    }
}

/// Creates a prepared IPv4 packet frontend over the shared Core lifecycle.
///
/// # Safety
/// `out`, `callback`, and `context` have the same contract as `weneed_core_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weneed_core_create_packet(
    queue_capacity: u32,
    trace_capacity: u32,
    callback: Option<SocketPolicy>,
    context: *mut c_void,
    out: *mut u64,
) -> Code {
    // SAFETY: Caller's `weneed_core_create_packet` contract guarantees `out`, when non-null,
    // points to aligned, exclusively writable storage for one `u64`.
    unsafe {
        write_result(out, || {
            create_instance(callback, context, |generation, policy| {
                Instance::prepare_packets(generation, policy, queue_capacity, trace_capacity)
            })
        })
    }
}

unsafe fn native_document(
    json: *const u8,
    length: usize,
) -> AbiResult<weneed_config_adapter::CoreConfigPlan> {
    if json.is_null()
        || !(1..=1024 * 1024).contains(&length)
        || !ptr_range_valid(json.addr(), length)
    {
        return Err(INVALID_ARGUMENT);
    }
    // SAFETY: `json` is non-null, byte-aligned, `length` is in `1..=1_048_576` without
    // address-space wrap, and caller guarantees `length` stable readable bytes through return.
    let bytes = unsafe { std::slice::from_raw_parts(json, length) };
    let text = std::str::from_utf8(bytes).map_err(|_| INVALID_ARGUMENT)?;
    weneed_config_adapter::parse_native_config_json(text).map_err(|_| INVALID_ARGUMENT)
}

/// Prepares native socket inbounds from a UTF-8 document. Supported inbound
/// types are SOCKS (at most one), `nowhere` and `nowhereEgress`. DNS listeners
/// may coexist or run alone. TUN configurations use the packet constructor.
/// Recording is disabled.
///
/// # Safety
/// The caller provides `length` readable bytes at `json`, stable through
/// return and disjoint from `out`. The other arguments follow
/// [`weneed_core_create`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weneed_core_create_json(
    json: *const u8,
    length: usize,
    callback: Option<SocketPolicy>,
    context: *mut c_void,
    out: *mut u64,
) -> Code {
    // SAFETY: The document, output and callback contracts are identical.
    unsafe {
        weneed_core_create_json_with_session_capacity(json, length, 0, callback, context, out)
    }
}

/// Prepares a native socket frontend with a bounded session FIFO.
/// A DNS-only instance never produces SOCKS session records.
///
/// # Safety
/// All document, output and callback requirements are those of
/// [`weneed_core_create_json`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weneed_core_create_json_with_session_capacity(
    json: *const u8,
    length: usize,
    session_capacity: u32,
    callback: Option<SocketPolicy>,
    context: *mut c_void,
    out: *mut u64,
) -> Code {
    // SAFETY: Caller's `weneed_core_create_json` contract guarantees `out` is exclusively
    // writable for one `u64` and `json` is readable for `length` bytes disjoint from `out`.
    unsafe {
        write_result(out, || {
            if !json.is_null() && ranges_overlap(json.addr(), length, out.addr(), size_of::<u64>())
            {
                return Err(INVALID_ARGUMENT);
            }
            let config = native_document(json, length)?;
            create_instance(callback, context, |generation, policy| {
                Instance::prepare_native_sockets(generation, config, session_capacity, policy)
            })
        })
    }
}

/// Prepares one native TUN with IPv4 or IPv6 prefixes over the host packet
/// channel. DNS listeners may coexist. Ordinary socket inbounds are excluded.
///
/// # Safety
/// The document and callback arguments follow [`weneed_core_create_json`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weneed_core_create_packet_json(
    json: *const u8,
    length: usize,
    queue_capacity: u32,
    trace_capacity: u32,
    callback: Option<SocketPolicy>,
    context: *mut c_void,
    out: *mut u64,
) -> Code {
    // SAFETY: Caller's `weneed_core_create_packet_json` contract guarantees `out` is
    // exclusively writable for one `u64` and `json` is readable for `length` bytes disjoint from `out`.
    unsafe {
        write_result(out, || {
            if !json.is_null() && ranges_overlap(json.addr(), length, out.addr(), size_of::<u64>())
            {
                return Err(INVALID_ARGUMENT);
            }
            let config = native_document(json, length)?;
            create_instance(callback, context, |generation, policy| {
                Instance::prepare_native_packets(
                    generation,
                    config,
                    policy,
                    queue_capacity,
                    trace_capacity,
                )
            })
        })
    }
}

/// Copies an ingress prefix. A non-null `accepted` is initialized on every return.
///
/// # Safety
/// If non-null, `accepted` is aligned, writable and exclusively available to
/// this call. With a valid count, non-null `packets` refers to that many aligned
/// `Packet` slots with initialized `len` and `bytes[..len]`, kept immutable until
/// return and disjoint from `accepted`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weneed_core_submit_packets(
    handle: u64,
    generation: u64,
    packets: *const Packet,
    count: u32,
    accepted: *mut u32,
) -> Code {
    boundary(|| {
        if accepted.is_null() || !accepted.is_aligned() {
            return Err(INVALID_ARGUMENT);
        }
        // SAFETY: `accepted` is verified non-null and aligned; caller grants exclusive write access.
        unsafe { accepted.write(0) };
        if !(1..=MAX_BATCH).contains(&count) || packets.is_null() || !packets.is_aligned() {
            return Err(INVALID_ARGUMENT);
        }
        let byte_len = (count as usize)
            .checked_mul(size_of::<Packet>())
            .ok_or(INVALID_ARGUMENT)?;
        if !ptr_range_valid(packets.addr(), byte_len)
            || ranges_overlap(packets.addr(), byte_len, accepted.addr(), size_of::<u32>())
        {
            return Err(INVALID_ARGUMENT);
        }
        let instance = instance(handle)?;
        let channel = instance.packet_channel(generation)?;
        // SAFETY: `packets` is verified non-null, aligned, disjoint from `accepted`, and
        // `count` is bounded by `MAX_BATCH`; viewing as `MaybeUninit<Packet>` avoids UB even
        // if a C caller left unused packet tail bytes uninitialized.
        let input =
            unsafe { slice::from_raw_parts(packets.cast::<MaybeUninit<Packet>>(), count as usize) };
        // SAFETY: Caller guarantees each slot's `len` and `bytes[..len]` are initialized and
        // immutable for the duration of this call.
        let copied = unsafe { channel.submit_uninit(input) }?;
        // SAFETY: `accepted` remains valid, aligned, exclusively writable, and disjoint from `input`.
        unsafe { accepted.write(copied) };
        if copied < count {
            Err(BACKPRESSURE)
        } else {
            Ok(())
        }
    })
}

/// Copies egress packets into caller-owned slots. A non-null `taken` is always initialized.
///
/// # Safety
/// If non-null, `taken` is aligned and writable for one `u32`. With a valid
/// capacity, non-null `packets` must be aligned and writable for that many
/// `Packet`s. The disjoint outputs must be exclusively available to this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weneed_core_take_packets(
    handle: u64,
    generation: u64,
    packets: *mut Packet,
    capacity: u32,
    taken: *mut u32,
) -> Code {
    boundary(|| {
        if taken.is_null() || !taken.is_aligned() {
            return Err(INVALID_ARGUMENT);
        }
        // SAFETY: `taken` is verified non-null and aligned; caller grants exclusive write access.
        unsafe { taken.write(0) };
        if !(1..=MAX_BATCH).contains(&capacity) || packets.is_null() || !packets.is_aligned() {
            return Err(INVALID_ARGUMENT);
        }
        let byte_len = (capacity as usize)
            .checked_mul(size_of::<Packet>())
            .ok_or(INVALID_ARGUMENT)?;
        if !ptr_range_valid(packets.addr(), byte_len)
            || ranges_overlap(packets.addr(), byte_len, taken.addr(), size_of::<u32>())
        {
            return Err(INVALID_ARGUMENT);
        }
        let instance = instance(handle)?;
        let channel = instance.packet_channel(generation)?;
        // SAFETY: `packets` is verified non-null, aligned, disjoint from `taken`, and
        // `capacity` is bounded by `MAX_BATCH`; `MaybeUninit<Packet>` permits uninitialized slots.
        let output = unsafe {
            slice::from_raw_parts_mut(packets.cast::<MaybeUninit<Packet>>(), capacity as usize)
        };
        let count = channel.take(output)?;
        // SAFETY: `taken` remains valid, aligned, exclusively writable, and disjoint from `output`.
        unsafe { taken.write(count) };
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn weneed_core_wait_packet_writable(
    handle: u64,
    generation: u64,
    timeout_ms: u32,
) -> Code {
    boundary(|| {
        instance(handle)?
            .packet_channel(generation)?
            .wait_writable(Duration::from_millis(timeout_ms.into()))
    })
}

/// Writes a packet-frontend snapshot on success.
///
/// # Safety
/// Non-null `out` is aligned and exclusively writable for one `PacketStatus`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weneed_core_get_packet_status(
    handle: u64,
    generation: u64,
    out: *mut PacketStatus,
) -> Code {
    // SAFETY: Caller guarantees non-null `out` is aligned and exclusively writable for `PacketStatus`.
    unsafe {
        write_result(out, || {
            Ok(instance(handle)?.packet_channel(generation)?.status())
        })
    }
}

/// Pops an optional diagnostic event. `PENDING` leaves the output untouched.
///
/// # Safety
/// Non-null `out` is aligned and exclusively writable for one `PacketTrace`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weneed_core_take_packet_trace(
    handle: u64,
    generation: u64,
    out: *mut PacketTrace,
) -> Code {
    // SAFETY: Caller guarantees non-null `out` is aligned and exclusively writable for `PacketTrace`.
    unsafe {
        write_result(out, || {
            instance(handle)?.packet_channel(generation)?.take_trace()
        })
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn weneed_core_start(handle: u64) -> Code {
    boundary(|| instance(handle)?.start())
}

/// Writes a snapshot of the instance on success.
///
/// # Safety
/// A non-null `out` must point to properly aligned storage writable for one
/// `Status` and be exclusively available to this call until it returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weneed_core_get_status(handle: u64, out: *mut Status) -> Code {
    // SAFETY: Caller guarantees non-null `out` is aligned and exclusively writable for `Status`.
    unsafe { write_result(out, || Ok(instance(handle)?.status())) }
}

/// Copies an observation into the instance on success.
///
/// # Safety
/// A non-null `observation` must point to a properly aligned, initialized
/// `Observation` readable for the duration of the call. The caller must keep it
/// free from concurrent writes until the call returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weneed_core_submit_observation(
    handle: u64,
    observation: *const Observation,
) -> Code {
    boundary(|| {
        if observation.is_null() || !observation.is_aligned() {
            return Err(INVALID_ARGUMENT);
        }
        // SAFETY: `observation` is verified non-null and aligned; caller guarantees initialized
        // storage free from concurrent writes for the duration of this call.
        let observation = unsafe { observation.read() };
        instance(handle)?.submit(observation)
    })
}

/// Takes a pending observation receipt and writes it on success.
///
/// # Safety
/// A non-null `out` must point to properly aligned storage writable for one
/// `ObservationReceipt` and be exclusively available to this call until it returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weneed_core_take_observation(
    handle: u64,
    out: *mut ObservationReceipt,
) -> Code {
    // SAFETY: Caller guarantees non-null `out` is aligned and exclusively writable for `ObservationReceipt`.
    unsafe { write_result(out, || instance(handle)?.take_observation()) }
}

#[unsafe(no_mangle)]
pub extern "C" fn weneed_core_request_stop(handle: u64) -> Code {
    boundary(|| instance(handle)?.request_stop())
}

/// Waits for the Core to join and writes the cached terminal receipt on success.
///
/// # Safety
/// A non-null `out` must point to properly aligned storage writable for one
/// `StopReceipt` and be exclusively available throughout the wait. The callback
/// and its context remain subject to `weneed_core_create`'s lifetime contract
/// through successful release, including when this call times out.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weneed_core_wait_stopped(
    handle: u64,
    timeout_ms: u32,
    out: *mut StopReceipt,
) -> Code {
    // SAFETY: Caller guarantees non-null `out` is aligned and exclusively writable for `StopReceipt`.
    unsafe {
        write_result(out, || {
            instance(handle)?.wait_stopped(Duration::from_millis(timeout_ms.into()))
        })
    }
}

/// Pops the oldest completed session directly from the Core FIFO. Returns
/// `SESSION_RECORDS_DISABLED` when off, `PENDING` when empty, or `BAD_STATE` on a
/// packet frontend. Only a successful pop writes to the output.
///
/// # Safety
/// A non-null `out` must point to properly aligned storage writable for one
/// `Session` and be exclusively available to this call until it returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weneed_core_take_session(handle: u64, out: *mut Session) -> Code {
    // SAFETY: Caller guarantees non-null `out` is aligned and exclusively writable for `Session`.
    unsafe { write_result(out, || instance(handle)?.take_session()) }
}

#[unsafe(no_mangle)]
pub extern "C" fn weneed_core_release(handle: u64) -> Code {
    boundary(|| {
        let removed = {
            let mut instances = lock(&INSTANCES);
            let instance = instances.get(&handle).ok_or(UNKNOWN_HANDLE)?;
            // Lookups clone the Arc under this same lock. An API call already
            // holding it must finish before the host can retire the context.
            // `try_seal_for_release` also permanently seals `HostPolicy` once
            // in-flight callbacks reach zero so no straggler can ever invoke the
            // C callback after release succeeds.
            if Arc::strong_count(instance) != 1 || !instance.try_seal_for_release() {
                return Err(BUSY);
            }
            let removed = instances.remove(&handle);
            if instances.is_empty() {
                *instances = HashMap::new();
            }
            removed
        };
        drop(removed);
        Ok(())
    })
}

unsafe fn parse_optional_utf8_field(
    ptr: *const u8,
    len: usize,
    max_len: usize,
) -> AbiResult<Option<Box<str>>> {
    if len == 0 {
        return Ok(None);
    }
    if len > max_len || ptr.is_null() || !ptr_range_valid(ptr.addr(), len) {
        return Err(INVALID_ARGUMENT);
    }
    // SAFETY: `ptr` is verified non-null, byte-aligned, `len` is bounded by `max_len` without
    // address-space wrap, and the C caller guarantees `len` immutable readable bytes through return.
    let bytes = unsafe { slice::from_raw_parts(ptr, len) };
    if bytes.contains(&0) {
        return Err(INVALID_ARGUMENT);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| INVALID_ARGUMENT)?;
    Ok(Some(Box::from(text)))
}

fn decode_tristate(raw: i8) -> AbiResult<Option<bool>> {
    match raw {
        TRISTATE_UNSET => Ok(None),
        TRISTATE_FALSE => Ok(Some(false)),
        TRISTATE_TRUE => Ok(Some(true)),
        _ => Err(INVALID_ARGUMENT),
    }
}

fn decode_network_type(raw: u32) -> AbiResult<Option<weneed_runtime::HostNetworkType>> {
    match raw {
        NETWORK_TYPE_UNSET => Ok(None),
        NETWORK_TYPE_WIFI => Ok(Some(weneed_runtime::HostNetworkType::Wifi)),
        NETWORK_TYPE_CELLULAR => Ok(Some(weneed_runtime::HostNetworkType::Cellular)),
        NETWORK_TYPE_ETHERNET => Ok(Some(weneed_runtime::HostNetworkType::Ethernet)),
        NETWORK_TYPE_OTHER => Ok(Some(weneed_runtime::HostNetworkType::Other)),
        _ => Err(INVALID_ARGUMENT),
    }
}

/// Publish the device timezone ID, or wake OS detection with a zero length.
///
/// # Safety
/// For nonzero length, the pointer must be readable for `len` bytes and
/// immutable for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weneed_core_set_host_time_zone(name: *const u8, len: usize) -> Code {
    boundary(|| {
        // SAFETY: The caller supplies a stable input. The helper checks length and nullability.
        let id = unsafe { parse_optional_utf8_field(name, len, 128)? };
        weneed_runtime::set_host_time_zone(id.as_deref()).map_err(|_| INVALID_ARGUMENT)
    })
}

/// Pushes process-wide host network attributes (`wifiSsid`, `wifiBssid`, `networkType`,
/// `networkIsExpensive`, `networkIsConstrained`) that overlay native OS probes immediately.
///
/// # Safety
/// Non-null `attrs` must point to a properly aligned, initialized `HostNetworkAttributes`
/// readable and free from concurrent writes through return. When `wifi_ssid_len > 0` or
/// `wifi_bssid_len > 0`, the corresponding non-null byte pointer must remain readable and
/// immutable for that exact byte count through return.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn weneed_core_set_host_network_attributes(
    attrs: *const HostNetworkAttributes,
) -> Code {
    boundary(|| {
        if attrs.is_null()
            || !attrs.is_aligned()
            || !ptr_range_valid(attrs.addr(), size_of::<HostNetworkAttributes>())
        {
            return Err(INVALID_ARGUMENT);
        }
        // SAFETY: `attrs` is verified non-null, aligned, and address-range valid; caller
        // guarantees initialized storage free from concurrent writes through return.
        let raw = unsafe { attrs.read() };
        if raw.flags != 0 || raw.reserved != [0; 6] {
            return Err(INVALID_ARGUMENT);
        }
        let network_type = decode_network_type(raw.network_type)?;
        let network_is_expensive = decode_tristate(raw.is_expensive)?;
        let network_is_constrained = decode_tristate(raw.is_constrained)?;
        // SAFETY: Caller guarantees `raw.wifi_ssid` (when `raw.wifi_ssid_len > 0`) points to
        // `raw.wifi_ssid_len` stable readable bytes through return.
        let wifi_ssid = unsafe {
            parse_optional_utf8_field(raw.wifi_ssid, raw.wifi_ssid_len, HOST_NET_MAX_SSID_BYTES)?
        };
        // SAFETY: Caller guarantees `raw.wifi_bssid` (when `raw.wifi_bssid_len > 0`) points to
        // `raw.wifi_bssid_len` stable readable bytes through return.
        let ap_bssid = unsafe {
            parse_optional_utf8_field(raw.wifi_bssid, raw.wifi_bssid_len, HOST_NET_MAX_BSSID_BYTES)?
        };
        weneed_runtime::set_host_network_attributes_override(
            weneed_runtime::HostNetworkAttributesOverride {
                network_type,
                wifi_ssid,
                wifi_bssid: ap_bssid,
                network_is_expensive,
                network_is_constrained,
            },
        );
        Ok(())
    })
}

/// Clears process-wide host-pushed network attributes so Core falls back to native OS probing.
#[unsafe(no_mangle)]
pub extern "C" fn weneed_core_clear_host_network_attributes() -> Code {
    boundary(|| {
        weneed_runtime::clear_host_network_attributes_override();
        Ok(())
    })
}

#[cfg(test)]
mod ffi_boundary_tests {
    use super::*;
    use std::mem::{align_of, offset_of, size_of};

    #[test]
    fn host_time_zone_checks_id_and_byte_boundaries() {
        for bytes in [
            b"posix/Etc/UTC".as_slice(), b"right/America/New_York", b"Etc/UTC\0", b"\xff", &[b'a'; 129],
        ] {
            // SAFETY: Each immutable slice remains live through the call.
            let code = unsafe { weneed_core_set_host_time_zone(bytes.as_ptr(), bytes.len()) };
            assert_eq!(code, INVALID_ARGUMENT);
        }
        let id = b"Asia/Shanghai";
        // SAFETY: The static byte array is readable for its full length.
        let code = unsafe { weneed_core_set_host_time_zone(id.as_ptr(), id.len()) };
        // A zero length explicitly clears the process-wide host setting.
        // SAFETY: No input bytes are read for a null pointer with zero length.
        let cleared = unsafe { weneed_core_set_host_time_zone(std::ptr::null(), 0) };
        assert_eq!((code, cleared), (OK, OK));
    }

    unsafe extern "C" fn allow_all(
        _ctx: *mut c_void,
        _gen: u64,
        _attempt: u64,
        _sock: usize,
    ) -> i32 {
        0
    }

    #[test]
    fn session_reads_distinguish_disabled_empty_and_invalid_capacity() {
        let mut handle = u64::MAX;
        let mut output = std::mem::MaybeUninit::<Session>::uninit();
        // SAFETY: All outputs are aligned and exclusive. The callback is
        // static and none of these prepared instances starts a listener.
        unsafe {
            assert_eq!(
                weneed_core_create_with_session_capacity(
                    1080,
                    4097,
                    Some(allow_all),
                    std::ptr::null_mut(),
                    &raw mut handle,
                ),
                INVALID_ARGUMENT
            );
            assert_eq!(handle, u64::MAX);
            assert_eq!(
                weneed_core_create(1080, Some(allow_all), std::ptr::null_mut(), &raw mut handle),
                OK
            );
            assert_eq!(
                weneed_core_take_session(handle, output.as_mut_ptr()),
                SESSION_RECORDS_DISABLED
            );
            assert_eq!(weneed_core_release(handle), OK);
            assert_eq!(
                weneed_core_create_with_session_capacity(
                    1080,
                    3,
                    Some(allow_all),
                    std::ptr::null_mut(),
                    &raw mut handle,
                ),
                OK
            );
            assert_eq!(
                weneed_core_take_session(handle, output.as_mut_ptr()),
                PENDING
            );
            assert_eq!(weneed_core_release(handle), OK);
        }
    }

    #[test]
    fn c_abi_struct_layouts_match_header() {
        assert_eq!(size_of::<Observation>(), 40);
        assert_eq!(size_of::<ObservationReceipt>(), 48);
        assert_eq!(size_of::<Status>(), 80);
        assert_eq!(size_of::<StopReceipt>(), 120);
        assert_eq!(offset_of!(StopReceipt, tasks_started), 64);
        assert_eq!(size_of::<Session>(), 48);
        assert_eq!(size_of::<Packet>(), 1504);
        assert_eq!(align_of::<Packet>(), 4);
        assert_eq!(size_of::<PacketStatus>(), 104);
        assert_eq!(size_of::<PacketTrace>(), 1536);
        assert_eq!(size_of::<HostNetworkAttributes>(), 48);
        assert_eq!(align_of::<HostNetworkAttributes>(), 8);
        assert_eq!(offset_of!(HostNetworkAttributes, flags), 0);
        assert_eq!(offset_of!(HostNetworkAttributes, network_type), 4);
        assert_eq!(offset_of!(HostNetworkAttributes, is_expensive), 8);
        assert_eq!(offset_of!(HostNetworkAttributes, is_constrained), 9);
        assert_eq!(offset_of!(HostNetworkAttributes, reserved), 10);
        assert_eq!(offset_of!(HostNetworkAttributes, wifi_ssid), 16);
        assert_eq!(offset_of!(HostNetworkAttributes, wifi_ssid_len), 24);
        assert_eq!(offset_of!(HostNetworkAttributes, wifi_bssid), 32);
        assert_eq!(offset_of!(HostNetworkAttributes, wifi_bssid_len), 40);
    }

    #[test]
    #[allow(
        clippy::cast_ptr_alignment,
        reason = "test intentionally constructs misaligned pointers to verify FFI fail-closed rejection"
    )]
    fn misaligned_and_overlapping_pointers_fail_closed_with_invalid_argument() {
        let mut storage = [0_u8; 64];
        let unaligned_u64 = storage.as_mut_ptr().wrapping_add(1).cast::<u64>();
        assert_eq!(
            // SAFETY: FFI entry point checks alignment before dereferencing `unaligned_u64`.
            unsafe {
                weneed_core_create(1080, Some(allow_all), std::ptr::null_mut(), unaligned_u64)
            },
            INVALID_ARGUMENT
        );

        let unaligned_obs = storage.as_ptr().wrapping_add(1).cast::<Observation>();
        assert_eq!(
            // SAFETY: FFI entry point checks alignment before dereferencing `unaligned_obs`.
            unsafe { weneed_core_submit_observation(1, unaligned_obs) },
            INVALID_ARGUMENT
        );

        let unaligned_u32 = storage.as_mut_ptr().wrapping_add(1).cast::<u32>();
        let mut pkt = MaybeUninit::<Packet>::uninit();
        assert_eq!(
            // SAFETY: FFI entry point rejects misaligned `accepted` before dereferencing `pkt` or `unaligned_u32`.
            unsafe { weneed_core_submit_packets(1, 1, pkt.as_ptr(), 1, unaligned_u32) },
            INVALID_ARGUMENT
        );
        assert_eq!(
            // SAFETY: FFI entry point rejects misaligned `taken` before dereferencing `pkt` or `unaligned_u32`.
            unsafe { weneed_core_take_packets(1, 1, pkt.as_mut_ptr(), 1, unaligned_u32) },
            INVALID_ARGUMENT
        );

        // Overlapping `accepted` / `taken` inside `packets` storage must be rejected and zeroed.
        let mut pkt_init = MaybeUninit::<Packet>::zeroed();
        let pkt_ptr = pkt_init.as_mut_ptr();
        let overlapping_count = pkt_ptr.cast::<u32>();
        // SAFETY: `pkt_init` is aligned for `Packet` (align 4 >= align 4 for `u32`) and exclusively owned here.
        unsafe { overlapping_count.write(77) };
        assert_eq!(
            // SAFETY: FFI entry point detects overlap with `accepted` after zeroing `accepted` and returns `INVALID_ARGUMENT`.
            unsafe { weneed_core_submit_packets(1, 1, pkt_ptr, 1, overlapping_count) },
            INVALID_ARGUMENT
        );
        assert_eq!(
            // SAFETY: `overlapping_count` points to initialized `u32` written by the call above.
            unsafe { overlapping_count.read() },
            0
        );

        // SAFETY: `overlapping_count` is aligned and exclusively writable within `pkt_init`.
        unsafe { overlapping_count.write(88) };
        assert_eq!(
            // SAFETY: FFI entry point detects overlap with `taken` after zeroing `taken` and returns `INVALID_ARGUMENT`.
            unsafe { weneed_core_take_packets(1, 1, pkt_ptr, 1, overlapping_count) },
            INVALID_ARGUMENT
        );
        assert_eq!(
            // SAFETY: `overlapping_count` points to initialized `u32` written by the call above.
            unsafe { overlapping_count.read() },
            0
        );
    }

    #[test]
    #[allow(
        clippy::cast_ptr_alignment,
        clippy::too_many_lines,
        reason = "test intentionally constructs misaligned pointer and exercises full FFI boundary matrix"
    )]
    fn host_network_attributes_ffi_roundtrip_and_boundary_validation() {
        static HOST_FFI_LOCK: Mutex<()> = Mutex::new(());
        struct ResetHostAttributes;
        impl Drop for ResetHostAttributes {
            fn drop(&mut self) {
                weneed_runtime::clear_host_network_attributes_override();
            }
        }

        let _guard = lock(&HOST_FFI_LOCK);
        let _reset = ResetHostAttributes;
        assert_eq!(weneed_core_clear_host_network_attributes(), OK);

        // Null and misaligned pointers fail closed.
        assert_eq!(
            // SAFETY: FFI entry point checks for null before dereferencing.
            unsafe { weneed_core_set_host_network_attributes(std::ptr::null()) },
            INVALID_ARGUMENT
        );
        let storage = [0_u8; 64];
        let unaligned = storage
            .as_ptr()
            .wrapping_add(1)
            .cast::<HostNetworkAttributes>();
        assert_eq!(
            // SAFETY: FFI entry point checks alignment before dereferencing `unaligned`.
            unsafe { weneed_core_set_host_network_attributes(unaligned) },
            INVALID_ARGUMENT
        );

        let base = HostNetworkAttributes {
            flags: 0,
            network_type: NETWORK_TYPE_WIFI,
            is_expensive: TRISTATE_TRUE,
            is_constrained: TRISTATE_FALSE,
            reserved: [0; 6],
            wifi_ssid: std::ptr::null(),
            wifi_ssid_len: 0,
            wifi_bssid: std::ptr::null(),
            wifi_bssid_len: 0,
        };

        // Non-zero flags, non-zero reserved, bad enum, bad tristate all fail closed.
        assert_eq!(
            // SAFETY: Temporary `HostNetworkAttributes` is aligned, initialized, and immutable for the call.
            unsafe {
                weneed_core_set_host_network_attributes(&HostNetworkAttributes { flags: 1, ..base })
            },
            INVALID_ARGUMENT
        );
        assert_eq!(
            // SAFETY: Temporary `HostNetworkAttributes` is aligned, initialized, and immutable for the call.
            unsafe {
                weneed_core_set_host_network_attributes(&HostNetworkAttributes {
                    reserved: [0, 0, 0, 0, 0, 1],
                    ..base
                })
            },
            INVALID_ARGUMENT
        );
        assert_eq!(
            // SAFETY: Temporary `HostNetworkAttributes` is aligned, initialized, and immutable for the call.
            unsafe {
                weneed_core_set_host_network_attributes(&HostNetworkAttributes {
                    network_type: 99,
                    ..base
                })
            },
            INVALID_ARGUMENT
        );
        assert_eq!(
            // SAFETY: Temporary `HostNetworkAttributes` is aligned, initialized, and immutable for the call.
            unsafe {
                weneed_core_set_host_network_attributes(&HostNetworkAttributes {
                    is_expensive: 2,
                    ..base
                })
            },
            INVALID_ARGUMENT
        );
        assert_eq!(
            // SAFETY: Temporary `HostNetworkAttributes` is aligned, initialized, and immutable for the call.
            unsafe {
                weneed_core_set_host_network_attributes(&HostNetworkAttributes {
                    is_constrained: -2,
                    ..base
                })
            },
            INVALID_ARGUMENT
        );

        // Null pointer with non-zero length, invalid UTF-8, interior NUL, and oversized lengths fail closed.
        assert_eq!(
            // SAFETY: Struct is initialized; null `wifi_ssid` with non-zero length is rejected before reading.
            unsafe {
                weneed_core_set_host_network_attributes(&HostNetworkAttributes {
                    wifi_ssid: std::ptr::null(),
                    wifi_ssid_len: 4,
                    ..base
                })
            },
            INVALID_ARGUMENT
        );
        let bad_utf8 = [0xff_u8, 0xfe, 0xfd];
        assert_eq!(
            // SAFETY: `bad_utf8` is readable for `bad_utf8.len()` bytes through return.
            unsafe {
                weneed_core_set_host_network_attributes(&HostNetworkAttributes {
                    wifi_ssid: bad_utf8.as_ptr(),
                    wifi_ssid_len: bad_utf8.len(),
                    ..base
                })
            },
            INVALID_ARGUMENT
        );
        let with_nul = b"corp\0net";
        assert_eq!(
            // SAFETY: `with_nul` is readable for `with_nul.len()` bytes through return.
            unsafe {
                weneed_core_set_host_network_attributes(&HostNetworkAttributes {
                    wifi_ssid: with_nul.as_ptr(),
                    wifi_ssid_len: with_nul.len(),
                    ..base
                })
            },
            INVALID_ARGUMENT
        );
        let oversized_ssid = [b'a'; HOST_NET_MAX_SSID_BYTES + 1];
        assert_eq!(
            // SAFETY: `oversized_ssid` is readable for its length and rejected on size limit.
            unsafe {
                weneed_core_set_host_network_attributes(&HostNetworkAttributes {
                    wifi_ssid: oversized_ssid.as_ptr(),
                    wifi_ssid_len: oversized_ssid.len(),
                    ..base
                })
            },
            INVALID_ARGUMENT
        );
        let too_long_bssid = [b'0'; HOST_NET_MAX_BSSID_BYTES + 1];
        assert_eq!(
            // SAFETY: `too_long_bssid` is readable for its length and rejected on size limit.
            unsafe {
                weneed_core_set_host_network_attributes(&HostNetworkAttributes {
                    wifi_bssid: too_long_bssid.as_ptr(),
                    wifi_bssid_len: too_long_bssid.len(),
                    ..base
                })
            },
            INVALID_ARGUMENT
        );

        // Valid push succeeds and updates Core's live host attributes override immediately.
        let ssid = b"Office-WiFi";
        let ap_mac = b"aa:bb:cc:dd:ee:ff";
        let valid = HostNetworkAttributes {
            wifi_ssid: ssid.as_ptr(),
            wifi_ssid_len: ssid.len(),
            wifi_bssid: ap_mac.as_ptr(),
            wifi_bssid_len: ap_mac.len(),
            ..base
        };
        assert_eq!(
            // SAFETY: `valid`, `ssid`, and `ap_mac` are aligned, initialized, and immutable through return.
            unsafe { weneed_core_set_host_network_attributes(&raw const valid) },
            OK
        );
        let active = weneed_runtime::current_host_network_attributes_override()
            .expect("host attributes override should be installed");
        assert_eq!(
            active.network_type,
            Some(weneed_runtime::HostNetworkType::Wifi)
        );
        assert_eq!(active.wifi_ssid.as_deref(), Some("Office-WiFi"));
        assert_eq!(active.wifi_bssid.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
        assert_eq!(active.network_is_expensive, Some(true));
        assert_eq!(active.network_is_constrained, Some(false));

        assert_eq!(weneed_core_clear_host_network_attributes(), OK);
        assert!(weneed_runtime::current_host_network_attributes_override().is_none());
    }
}
