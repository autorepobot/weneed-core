// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#ifndef WENEED_CORE_H
#define WENEED_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Candidate ABI for Windows x64. Structures use the platform's default packing. */
typedef uint64_t weneed_handle;

enum {
    WENEED_OK = 0,
    WENEED_PENDING = 1,
    WENEED_ALREADY_STOPPING = 2,
    WENEED_BACKPRESSURE = 3,
    WENEED_SESSION_RECORDS_DISABLED = 4,
    WENEED_INVALID_ARGUMENT = -1,
    WENEED_UNKNOWN_HANDLE = -2,
    WENEED_BAD_STATE = -3,
    WENEED_BUSY = -4,
    WENEED_STALE_GENERATION = -5,
    WENEED_STALE_SOURCE = -6,
    WENEED_STALE_SEQUENCE = -7,
    WENEED_CORE_FAILED = -8,
    WENEED_INTERNAL = -9,
    WENEED_NOT_READY = -10
};

enum {
    WENEED_PREPARED = 1,
    WENEED_STARTING = 2,
    WENEED_RUNNING = 3,
    WENEED_STOPPING = 4,
    WENEED_STOPPED = 5,
    WENEED_FAILED = 6
};

enum {
    WENEED_DIRECTIONS_CLOSED = 1,
    WENEED_CANCELLED = 2,
    WENEED_BLOCKED = 3,
    WENEED_ADDRESS_REJECTED = 4,
    WENEED_SESSION_FAILED = 5,
    WENEED_DISPATCH_STALE_CANDIDATE = 6,
    WENEED_DISPATCH_AUTHORITY_STOPPED = 7
};

/* One logical source per instance. The associated local IPv4 is 127.0.0.1. */
typedef struct {
    uint64_t generation, source_epoch, sequence, path_id, resolver_view;
} weneed_observation;

typedef struct {
    weneed_observation observation;
    int32_t result;
    uint32_t selection_changed;
} weneed_observation_receipt;

typedef struct {
    uint64_t generation, source_epoch, accepted_sequence, selected_path;
    uint64_t selection_version, path_version, resolver_version, active_leases;
    uint32_t phase, socks_port, active_sessions, callbacks_in_flight;
} weneed_status;

typedef struct {
    uint64_t generation, shutdown_us;
    uint32_t phase;
    int32_t result;
    uint32_t clean, cleanup_failures, authority_stopped, active_leases;
    uint32_t active_sessions, sockets, callbacks_in_flight;
    uint32_t listener_alive, owner_alive, worker_threads;
    uint64_t tasks_started, tasks_finished, tasks_joined, records_dropped;
    uint64_t policy_calls, connects_started, direct_established;
} weneed_stop_receipt;

typedef struct {
    uint64_t generation, session_id, uploaded, downloaded;
    uint32_t client_port;
    int32_t socks_reply; /* RFC 1928 reply byte, or -1 if none was committed */
    uint32_t termination, close_error;
} weneed_session;

/* The caller owns the context and keeps it and callback code valid through
 * successful release. Core may invoke the callback on concurrent runtime
 * threads before binding or connecting an outbound socket. The socket is
 * borrowed through the return only. Do not save, close or transfer it. Return
 * zero to allow. The callback must return, must not reenter the ABI, and must
 * not unwind or longjmp across it. */
typedef int32_t (__cdecl *weneed_socket_policy)(
    void *context, uint64_t generation, uint64_t attempt_id, uintptr_t borrowed_socket);

/* Inputs/output structures are caller-owned, aligned and valid for each call.
 * Lifecycle, observation, session and packet status/trace outputs are written
 * on WENEED_OK only.
 * Packet batch counts have the separate rules below. No allocation or string
 * crosses the boundary. Handles double as generation IDs, unique for this DLL load.
 * Serialize unload against every call, and release all handles before unload. */
/* For create, out is writable handle storage separate from the callback context.
 * After success the host may copy the returned handle into its context before start. */
typedef int32_t (__cdecl weneed_create_fn)(uint16_t socks_port, weneed_socket_policy callback,
                                           void *context, weneed_handle *out);
/* UTF-8 native JSON, 1..1048576 bytes. The document is borrowed through return
 * and may be reused afterward. Socket inbounds may include at most one SOCKS
 * inbound as well as nowhere and nowhereEgress. DNS listeners are optional
 * and can run alone. This constructor does not accept a TUN. socks_port is
 * zero without a SOCKS TCP listener. The callback and handle lifetime follow
 * weneed_core_create. */
typedef int32_t (__cdecl weneed_create_json_fn)(const uint8_t *json, size_t length,
    weneed_socket_policy callback, void *context, weneed_handle *out);
/* Both create functions above disable per-session records. To retain the
 * oldest unread records, select a socket constructor below and set capacity
 * in [0, WENEED_MAX_SESSION_RECORDS]. The callback and pointer contracts are
 * unchanged. At capacity the newest record is dropped and records_dropped in
 * the stop receipt increases. Disabled recording never counts as overflow. */
enum { WENEED_MAX_SESSION_RECORDS = 4096 };
typedef int32_t (__cdecl weneed_create_with_session_capacity_fn)(uint16_t socks_port,
    uint32_t session_capacity, weneed_socket_policy callback, void *context, weneed_handle *out);
typedef int32_t (__cdecl weneed_create_json_with_session_capacity_fn)(const uint8_t *json,
    size_t length, uint32_t session_capacity, weneed_socket_policy callback, void *context, weneed_handle *out);
typedef int32_t (__cdecl weneed_start_fn)(weneed_handle); /* accepted; poll status for readiness */
typedef int32_t (__cdecl weneed_get_status_fn)(weneed_handle, weneed_status *);

/* Nonblocking callback ingress. Success copies one observation. Within the
 * current generation/source, sequence and path_id must be nonzero. The slot
 * remains occupied until take_observation returns the apply/reject receipt.
 * A stale generation/source is rejected at ingress and produces no queued receipt. */
typedef int32_t (__cdecl weneed_submit_observation_fn)(weneed_handle, const weneed_observation *);
typedef int32_t (__cdecl weneed_take_observation_fn)(weneed_handle, weneed_observation_receipt *);

/* Sticky stop acceptance is distinct from completion. Already dequeued
 * observations can finish; a queued observation may complete as BAD_STATE. */
typedef int32_t (__cdecl weneed_request_stop_fn)(weneed_handle);
/* Zero timeout polls. PENDING preserves all ownership. OK returns the cached
 * result after join, including a FAILED result if Core reports an error. */
typedef int32_t (__cdecl weneed_wait_stopped_fn)(weneed_handle, uint32_t timeout_ms, weneed_stop_receipt *);
/* Pop one record in completion order before release, including after stop.
 * SESSION_RECORDS_DISABLED means recording is off or the instance is DNS-only.
 * PENDING means enabled but currently empty. Neither writes to the output. */
typedef int32_t (__cdecl weneed_take_session_fn)(weneed_handle, weneed_session *);
/* Release an unstarted handle or one joined by wait_stopped. BUSY means the
 * handle/context remain live. After OK, free the context using host ownership. */
typedef int32_t (__cdecl weneed_release_fn)(weneed_handle);

extern weneed_create_fn weneed_core_create;
extern weneed_create_json_fn weneed_core_create_json;
extern weneed_create_with_session_capacity_fn weneed_core_create_with_session_capacity;
extern weneed_create_json_with_session_capacity_fn weneed_core_create_json_with_session_capacity;
extern weneed_start_fn weneed_core_start;
extern weneed_get_status_fn weneed_core_get_status;
extern weneed_submit_observation_fn weneed_core_submit_observation;
extern weneed_take_observation_fn weneed_core_take_observation;
extern weneed_request_stop_fn weneed_core_request_stop;
extern weneed_wait_stopped_fn weneed_core_wait_stopped;
extern weneed_take_session_fn weneed_core_take_session;
extern weneed_release_fn weneed_core_release;

/* PacketChannel. The built-in IPv4 config routes 127.0.0.1/32 over the
 * loopback path and blocks other destinations. This mode has no SOCKS listener
 * or session records: socks_port and the live SOCKS active_sessions are zero,
 * and take_session returns BAD_STATE. Stop receipt task counts cover TCP and
 * UDP flows. The stop receipt includes the outcome of joining the packet owner. */
enum {
    WENEED_PACKET_MTU = 1500,
    WENEED_PACKET_MAX_BATCH = 64,
    WENEED_PACKET_MAX_QUEUE = 64,
    WENEED_PACKET_MAX_TRACE = 256
};

enum {
    WENEED_PACKET_NOT_READY = 1,
    WENEED_PACKET_READY = 2,
    WENEED_PACKET_STOPPING = 3,
    WENEED_PACKET_CLOSED = 4
};

typedef struct {
    uint32_t len;
    uint8_t bytes[WENEED_PACKET_MTU];
} weneed_packet;

typedef struct {
    uint64_t generation, accepted, core_received, core_queued, returned;
    uint64_t ingress_discarded, egress_discarded, egress_stalls, trace_dropped;
    uint32_t phase, capacity, ingress_depth, egress_depth, ingress_peak, egress_peak;
    uint32_t writable_waiters, reserved;
} weneed_packet_status;

enum {
    WENEED_TRACE_READY = 1,
    WENEED_TRACE_CORE_RECEIVE = 2,
    WENEED_TRACE_CORE_SEND = 3,
    WENEED_TRACE_EGRESS_FULL = 4,
    WENEED_TRACE_WAIT_BEGIN = 5,
    WENEED_TRACE_WAIT_END = 6,
    WENEED_TRACE_STOP_REQUESTED = 7,
    WENEED_TRACE_DISCARD_INGRESS = 8,
    WENEED_TRACE_DISCARD_EGRESS = 9,
    WENEED_TRACE_CLOSED = 10,
    WENEED_TRACE_CORE_JOINED = 11
};

typedef struct {
    uint64_t sequence;
    uint32_t event;
    int32_t detail; /* WAIT_END return code or CORE_JOINED stack discard count */
    uint32_t ingress_depth, egress_depth, writable_waiters;
    weneed_packet packet; /* len is zero for events without a packet */
} weneed_packet_trace;

/* Same callback, context and out-handle rules as create. Capacity is per FIFO
 * in whole packets (1..MAX_QUEUE). trace_capacity is 0..MAX_TRACE. Zero
 * disables raw tracing. A full trace queue drops diagnostic events only. After
 * start, wait for get_packet_status to report PACKET_READY. This publishes the
 * installed config/path and a started PacketIo owner. Valid data calls before
 * that return NOT_READY. Use the generation the host assigned to the batch.
 * With a live handle and valid arguments, a different generation returns
 * STALE_GENERATION even if that frontend is not ready. */
typedef int32_t (__cdecl weneed_create_packet_fn)(uint32_t capacity, uint32_t trace_capacity,
    weneed_socket_policy callback, void *context, weneed_handle *out);
typedef int32_t (__cdecl weneed_get_packet_status_fn)(weneed_handle, uint64_t generation,
    weneed_packet_status *out);

/* Count/capacity is 1..MAX_BATCH. Slot arrays and the count output are disjoint.
 * Initialize every input slot (including its unused tail) and keep it stable
 * through the call. Each slot holds one complete IPv4 or IPv6 packet.
 * An invalid length or IP envelope rejects the whole batch. Core separately
 * validates and processes the packet. OK copies all input. BACKPRESSURE
 * copies only the first *accepted slots, possibly zero. Retry only the
 * remaining suffix. Any other result sets *accepted to zero (given valid
 * count storage). Reuse all original storage as soon as the call returns. */
typedef int32_t (__cdecl weneed_submit_packets_fn)(weneed_handle, uint64_t generation,
    const weneed_packet *packets, uint32_t count, uint32_t *accepted);

/* Caller supplies writable slots. OK copies the first *taken packets in FIFO
 * order. PENDING means currently empty. Other results set *taken to zero as
 * well (given valid count storage). Slots beyond *taken are untouched. */
typedef int32_t (__cdecl weneed_take_packets_fn)(weneed_handle, uint64_t generation,
    weneed_packet *packets, uint32_t capacity, uint32_t *taken);

/* Wait for any ingress space (zero timeout polls). PENDING means timeout.
 * OK is a hint and reserves no slot. The caller holds no packet buffer during
 * the wait. Accepted stop fences both FIFOs and wakes these waits with BAD_STATE.
 * The packet owner drops any remaining copies when it closes. wait_stopped
 * joins the Core worker. The cached shutdown_us includes the time from first
 * accepted stop through cleanup, including callbacks in flight. Exceeding
 * the five-second budget gives FAILED / CORE_FAILED with clean=0 after join.
 * Let outstanding ABI calls return before release. BUSY leaves the handle
 * live. See the DLL unload rule above. */
typedef int32_t (__cdecl weneed_wait_packet_writable_fn)(weneed_handle, uint64_t generation,
    uint32_t timeout_ms);

/* Diagnostics may be read through stop and before release. PENDING means
 * currently empty. egress_stalls counts full-queue episodes separated by a
 * successful Core enqueue, and EGRESS_FULL records the first pending packet.
 * Read trace_dropped to detect gaps. Raw contents follow the handle lifetime. */
typedef int32_t (__cdecl weneed_take_packet_trace_fn)(weneed_handle, uint64_t generation,
    weneed_packet_trace *out);

extern weneed_create_packet_fn weneed_core_create_packet;
/* Native JSON supplies one user-space TUN at WENEED_PACKET_MTU with one
 * to eight IPv4 or IPv6 prefixes in total. DNS listeners may coexist, but
 * ordinary socket inbounds cannot share this instance. The caller owns
 * packet delivery and system interface configuration. */
typedef int32_t (__cdecl weneed_create_packet_json_fn)(const uint8_t *json, size_t length,
    uint32_t queue_capacity, uint32_t trace_capacity, weneed_socket_policy callback,
    void *context, weneed_handle *out);
extern weneed_create_packet_json_fn weneed_core_create_packet_json;
extern weneed_get_packet_status_fn weneed_core_get_packet_status;
extern weneed_submit_packets_fn weneed_core_submit_packets;
extern weneed_take_packets_fn weneed_core_take_packets;
extern weneed_wait_packet_writable_fn weneed_core_wait_packet_writable;
extern weneed_take_packet_trace_fn weneed_core_take_packet_trace;

/* A valid IANA device timezone is published before this call returns.
 * Supply up to 128 UTF-8 bytes without NUL. NULL and zero wake each live
 * owner to restore OS detection asynchronously, retaining good data on failure. */
typedef int32_t (__cdecl weneed_set_host_time_zone_fn)(const uint8_t *name, size_t len);
extern weneed_set_host_time_zone_fn weneed_core_set_host_time_zone;

/* Host-pushed network attributes overlay.
 * Non-unset fields immediately overlay native OS network probes for route.rules
 * and dns.rules without waiting for the native probe cache TTL. Unset fields
 * fall back to native OS probing (or UNKNOWN when unavailable). */
enum {
    WENEED_NETWORK_TYPE_UNSET = 0,
    WENEED_NETWORK_TYPE_WIFI = 1,
    WENEED_NETWORK_TYPE_CELLULAR = 2,
    WENEED_NETWORK_TYPE_ETHERNET = 3,
    WENEED_NETWORK_TYPE_OTHER = 4
};

enum {
    WENEED_TRISTATE_UNSET = -1,
    WENEED_TRISTATE_FALSE = 0,
    WENEED_TRISTATE_TRUE = 1
};

enum {
    WENEED_HOST_NET_MAX_SSID_BYTES = 256,
    WENEED_HOST_NET_MAX_BSSID_BYTES = 64
};

typedef struct {
    uint32_t flags;             /* reserved; must be 0 */
    uint32_t network_type;      /* WENEED_NETWORK_TYPE_* */
    int8_t is_expensive;        /* WENEED_TRISTATE_* */
    int8_t is_constrained;      /* WENEED_TRISTATE_* */
    uint8_t reserved[6];        /* reserved; must be all zero */
    const uint8_t *wifi_ssid;   /* UTF-8 bytes without NUL, or NULL when wifi_ssid_len == 0 */
    size_t wifi_ssid_len;       /* 0..=WENEED_HOST_NET_MAX_SSID_BYTES */
    const uint8_t *wifi_bssid;  /* UTF-8 bytes without NUL, or NULL when wifi_bssid_len == 0 */
    size_t wifi_bssid_len;      /* 0..=WENEED_HOST_NET_MAX_BSSID_BYTES */
} weneed_host_network_attributes;

typedef int32_t (__cdecl weneed_set_host_network_attributes_fn)(
    const weneed_host_network_attributes *attrs);
typedef int32_t (__cdecl weneed_clear_host_network_attributes_fn)(void);

extern weneed_set_host_network_attributes_fn weneed_core_set_host_network_attributes;
extern weneed_clear_host_network_attributes_fn weneed_core_clear_host_network_attributes;

#ifdef __cplusplus
}
#endif
#endif
