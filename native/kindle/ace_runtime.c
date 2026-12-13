#define _POSIX_C_SOURCE 200809L

#include "ace_runtime.h"
#include "gatt.h"

#include <errno.h>
#include <stdatomic.h>
#include <string.h>
#include <time.h>

_Static_assert(ATOMIC_BOOL_LOCK_FREE == 2 && ATOMIC_INT_LOCK_FREE == 2,
               "ACE callbacks require lock-free atomics");

double ace_now_ms(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return -1;
    return now.tv_sec * 1000.0 + now.tv_nsec / 1000000.0;
}

void ace_fail(struct ace_runtime *runtime, const char *error)
{
    if (runtime->error == NULL)
        runtime->error = error;
}

double ace_elapsed_ms(struct ace_runtime *runtime, double start)
{
    double now = ace_now_ms();
    if (start < 0 || now < 0) {
        ace_fail(runtime, "cannot measure monotonic elapsed time");
        return -1;
    }
    return now - start;
}

bool ace_poll(struct ace_runtime *runtime, double deadline, bool cleanup)
{
    if (!cleanup && (ace_stop_requested(runtime) || runtime->error != NULL))
        return false;
    double now = ace_now_ms();
    if (now < 0) {
        ace_fail(runtime, "cannot read monotonic clock");
        return false;
    }
    double remaining = deadline - now;
    if (remaining <= 0)
        return false;
    const struct timespec slice = {
        .tv_nsec = (long)((remaining > 5 ? 5 : remaining) * 1000000.0)
    };
    if (nanosleep(&slice, NULL) != 0 && errno != EINTR) {
        ace_fail(runtime, "cannot sleep while waiting for ACE callback");
        return false;
    }
    return true;
}

struct registration_event {
    atomic_uint count;
    atomic_bool returned;
    atomic_bool ready;
    bool before_return;
    int32_t status;
    double time_ms;
};

static struct registration_event ble_event;
static struct registration_event beacon_event;

static void on_registered(struct registration_event *event, int32_t status)
{
    if (atomic_fetch_add_explicit(&event->count, 1, memory_order_relaxed) != 0)
        return;
    event->before_return = !atomic_load_explicit(&event->returned, memory_order_acquire);
    event->time_ms = ace_now_ms();
    event->status = status;
    atomic_store_explicit(&event->ready, true, memory_order_release);
}

static void on_ble_registered(int32_t status)
{
    on_registered(&ble_event, status);
}

static void on_beacon_registered(int32_t status)
{
    on_registered(&beacon_event, status);
}

static aceBT_bleCallbacks_t ble_callbacks = {
    .size = sizeof ble_callbacks,
    .common_cbs_size = 16,
    .ble_registered_cb = on_ble_registered,
};

static aceBT_bleCallbacks_t ble_gatt_callbacks = {
    .size = sizeof ble_gatt_callbacks,
    .common_cbs_size = 16,
    .ble_registered_cb = on_ble_registered,
    .connection_state_change_cb = ace_gatt_on_connection,
    .conn_priority_cb = ace_gatt_on_conn_priority,
    .mtu_updated_cb = ace_gatt_on_mtu,
};

static void read_registration(const struct registration_event *event,
                              struct ace_registration *result)
{
    result->callback_received = atomic_load_explicit(&event->ready, memory_order_acquire);
    result->callback_count = atomic_load_explicit(&event->count, memory_order_relaxed);
    if (result->callback_received) {
        result->callback_status = event->status;
        result->callback_before_return = event->before_return;
    }
}

bool ace_registration_duplicate(void)
{
    return atomic_load_explicit(&ble_event.count, memory_order_acquire) > 1 ||
           atomic_load_explicit(&beacon_event.count, memory_order_acquire) > 1;
}

void ace_registration_snapshot(struct ace_runtime *runtime, struct ace_registration *ble,
                               struct ace_registration *beacon)
{
    read_registration(&ble_event, ble);
    read_registration(&beacon_event, beacon);
    if (ble->callback_count > 1)
        ble->confirmed = false;
    if (beacon->callback_count > 1)
        beacon->confirmed = false;
    if (ace_registration_duplicate())
        ace_fail(runtime, "duplicate ACE registration callback");
}

static bool finish_registration(struct ace_runtime *runtime, struct registration_event *event,
                                struct ace_registration *result, double started,
                                const char *call_error)
{
    atomic_store_explicit(&event->returned, true, memory_order_release);
    result->accepted = result->reg.status == 0;
    result->reg.ms = ace_elapsed_ms(runtime, started);
    if (!result->accepted) {
        read_registration(event, result);
        ace_fail(runtime, call_error);
        return false;
    }
    double wait_started = ace_now_ms();
    double deadline = started + ACE_ASYNC_TIMEOUT_MS;
    do {
        read_registration(event, result);
        if (result->callback_received || result->callback_count > 1)
            break;
    } while (ace_poll(runtime, deadline, false));
    result->callback_wait_ms = ace_elapsed_ms(runtime, wait_started);
    bool stop = ace_stop_requested(runtime);
    if (result->callback_count > 1) {
        ace_fail(runtime, "duplicate ACE registration callback");
    } else if (!result->callback_received || event->time_ms < 0 || event->time_ms > deadline) {
        if (!stop)
            ace_fail(runtime, "ACE registration callback timed out");
    } else if (result->callback_status != 0) {
        ace_fail(runtime, "ACE registration callback reported failure");
    } else {
        result->confirmed = true;
    }
    return runtime->error == NULL;
}

static void finish_deregistration(struct ace_runtime *runtime, struct ace_registration *result,
                                  const struct registration_event *event, double started,
                                  const char *error)
{
    result->dereg.ms = ace_elapsed_ms(runtime, started);
    if (result->dereg.status != 0)
        ace_fail(runtime, error);
    read_registration(event, result);
    if (result->callback_count > 1) {
        result->confirmed = false;
        ace_fail(runtime, "duplicate ACE registration callback");
    }
}

bool ace_ble_register(struct ace_runtime *runtime, bool use_gatt, struct ace_registration *result)
{
    if (ace_stop_requested(runtime))
        return false;
    double started = ace_now_ms();
    result->reg.attempted = true;
    result->reg.status = runtime->api->ble_register(runtime->session,
                                                   use_gatt ? &ble_gatt_callbacks : &ble_callbacks);
    return finish_registration(runtime, &ble_event, result, started, "aceBT_bleRegister failed");
}

void ace_ble_deregister(struct ace_runtime *runtime, struct ace_registration *result)
{
    if (!result->accepted)
        return;
    double started = ace_now_ms();
    result->dereg.attempted = true;
    result->dereg.status = runtime->api->ble_deregister(runtime->session);
    finish_deregistration(runtime, result, &ble_event, started, "aceBT_bleDeRegister failed");
}

enum {
    SCAN_EVENT_CAP = 128,
    SCAN_CONTROL_CAP = 8,
};

struct scan_event {
    aceBT_scanInstanceHandle scan;
    double time_ms;
    uint32_t state;
    bool null_record;
    uint8_t record[KINDLE_BEACON_RECORD_MIN_SIZE];
};

struct scan_ring {
    atomic_flag producer;
    atomic_uint read;
    atomic_uint write;
    struct scan_event *events;
    unsigned int capacity;
};

static struct scan_event scan_records[SCAN_EVENT_CAP];
static struct scan_event scan_controls[SCAN_CONTROL_CAP];
static struct scan_ring record_ring = {
    .producer = ATOMIC_FLAG_INIT, .events = scan_records, .capacity = SCAN_EVENT_CAP,
};
static struct scan_ring control_ring = {
    .producer = ATOMIC_FLAG_INIT, .events = scan_controls, .capacity = SCAN_CONTROL_CAP,
};
/* Odd generations accept callbacks. Each scan invalidates an earlier producer. */
static atomic_uint scan_generation;
static atomic_bool collect_records;
static atomic_uint dropped_events;
static atomic_uint result_callbacks;
static atomic_uint scan_record_limit;

static void push_scan_event(aceBT_scanInstanceHandle scan, uint32_t state,
                            bool is_record, const void *record)
{
    unsigned int generation = atomic_load_explicit(&scan_generation, memory_order_acquire);
    if ((generation & 1u) == 0)
        return;
    struct scan_ring *ring = is_record ? &record_ring : &control_ring;
    if (is_record) {
        atomic_fetch_add_explicit(&result_callbacks, 1, memory_order_relaxed);
        if (!atomic_load_explicit(&collect_records, memory_order_acquire))
            return;
    }
    if (atomic_flag_test_and_set_explicit(&ring->producer, memory_order_acquire)) {
        atomic_fetch_add_explicit(&dropped_events, 1, memory_order_relaxed);
        return;
    }
    if (atomic_load_explicit(&scan_generation, memory_order_relaxed) == generation) {
        unsigned int read = atomic_load_explicit(&ring->read, memory_order_acquire);
        unsigned int write = atomic_load_explicit(&ring->write, memory_order_relaxed);
        unsigned int limit = is_record ? atomic_load_explicit(&scan_record_limit,
                                                               memory_order_relaxed)
                                       : ring->capacity;
        if (write - read >= limit) {
            atomic_fetch_add_explicit(&dropped_events, 1, memory_order_relaxed);
        } else {
            struct scan_event *event = &ring->events[write % ring->capacity];
            event->scan = scan;
            event->time_ms = ace_now_ms();
            event->state = state;
            event->null_record = record == NULL;
            if (is_record && record != NULL)
                memcpy(event->record, record, sizeof event->record);
            atomic_store_explicit(&ring->write, write + 1, memory_order_release);
        }
    }
    atomic_flag_clear_explicit(&ring->producer, memory_order_release);
}

static void on_scan_state(aceBT_scanInstanceHandle scan, uint32_t state,
                          uint32_t interval, uint32_t window)
{
    (void)interval;
    (void)window;
    if (state == ACE_BT_SCAN_STARTED || state == ACE_BT_SCAN_STOPPED)
        push_scan_event(scan, state, false, NULL);
}

static void on_scan_result(aceBT_scanInstanceHandle scan, const void *record)
{
    push_scan_event(scan, 0, true, record);
}

static aceBT_beaconCallbacks_t beacon_callbacks = {
    .size = sizeof beacon_callbacks,
    .scan_state_changed_cb = on_scan_state,
    .scan_results_cb = on_scan_result,
    .beacon_client_registered_cb = on_beacon_registered,
};

bool ace_beacon_register(struct ace_runtime *runtime, struct ace_registration *result)
{
    if (ace_stop_requested(runtime))
        return false;
    double started = ace_now_ms();
    result->reg.attempted = true;
    result->reg.status = runtime->api->beacon_register(runtime->session, &beacon_callbacks);
    return finish_registration(runtime, &beacon_event, result, started,
                               "aceBT_RegisterBeaconClient failed");
}

void ace_beacon_deregister(struct ace_runtime *runtime, struct ace_registration *result)
{
    if (!result->accepted)
        return;
    double started = ace_now_ms();
    result->dereg.attempted = true;
    result->dereg.status = runtime->api->beacon_deregister(runtime->session);
    finish_deregistration(runtime, result, &beacon_event, started,
                          "aceBT_deregisterBeaconClient failed");
}

static bool pop_scan_event(struct scan_ring *ring, struct scan_event *event)
{
    unsigned int read = atomic_load_explicit(&ring->read, memory_order_relaxed);
    if (read == atomic_load_explicit(&ring->write, memory_order_acquire))
        return false;
    *event = ring->events[read % ring->capacity];
    atomic_store_explicit(&ring->read, read + 1, memory_order_release);
    return true;
}

static bool discard_scan_events(struct scan_ring *ring)
{
    if (atomic_flag_test_and_set_explicit(&ring->producer, memory_order_acquire))
        return false;
    unsigned int write = atomic_load_explicit(&ring->write, memory_order_relaxed);
    atomic_store_explicit(&ring->read, write, memory_order_relaxed);
    atomic_flag_clear_explicit(&ring->producer, memory_order_release);
    return true;
}

static bool reset_scan_queues(struct ace_runtime *runtime, bool ipc)
{
    if (!discard_scan_events(&record_ring) || !discard_scan_events(&control_ring)) {
        ace_fail(runtime, "previous ACE scan callback still active");
        return false;
    }
    atomic_store_explicit(&dropped_events, 0, memory_order_relaxed);
    atomic_store_explicit(&result_callbacks, 0, memory_order_relaxed);
    /* IPC scans keep at most 64 controls and records, with up to 8 KiB of raw records. */
    atomic_store_explicit(&scan_record_limit, ipc ? 8192 / KINDLE_BEACON_RECORD_MIN_SIZE
                                                : SCAN_EVENT_CAP, memory_order_relaxed);
    atomic_store_explicit(&collect_records, true, memory_order_relaxed);
    atomic_fetch_add_explicit(&scan_generation, 1, memory_order_release);
    return true;
}

static void add_candidate(struct ace_scan_result *result, const struct ace_scan_options *options,
                          const kindle_beacon_result_t *packet, double first_seen_ms)
{
    struct kindle_beacon_ad ad;
    kindle_beacon_describe(packet, options->target_uuid, &ad);
    bool matched = (options->dynamic_d1 ? ad.has_d1 && !ad.ambiguous_d1 : ad.matched_target) &&
        (options->target_address == NULL ||
         memcmp(packet->address, options->target_address->bytes, sizeof packet->address) == 0);
    if (options->only_matches && !matched)
        return;
    if (matched && !result->has_match) {
        result->has_match = true;
        memcpy(result->matched_address.bytes, packet->address, sizeof packet->address);
    }

    struct ace_scan_candidate *available = NULL;
    for (size_t i = 0; i < result->candidate_count; ++i) {
        struct ace_scan_candidate *candidate = &result->candidates[i];
        if (candidate->packet.address_type == packet->address_type &&
            memcmp(candidate->packet.address, packet->address, sizeof packet->address) == 0) {
            ++result->dedup_count;
            ++candidate->seen_count;
            if (matched || !candidate->matched) {
                struct kindle_beacon_ad prior;
                kindle_beacon_describe(&candidate->packet, options->target_uuid, &prior);
                if (options->dynamic_d1 || (matched && !candidate->matched) || prior.service_data == NULL ||
                    (ad.service_data != NULL &&
                     (!prior.service_data_matches || ad.service_data_matches))) {
                    candidate->packet = *packet;
                    candidate->matched = matched;
                }
            }
            candidate->packet.rssi = packet->rssi;
            return;
        }
        if (!candidate->matched)
            available = candidate;
    }
    if (result->candidate_count < ACE_SCAN_CANDIDATE_CAP) {
        available = &result->candidates[result->candidate_count++];
    } else {
        ++result->overflow_count;
        if (!matched)
            available = NULL;
    }
    if (available == NULL)
        return;
    *available = (struct ace_scan_candidate){
        .packet = *packet,
        .first_seen_ms = first_seen_ms,
        .seen_count = 1,
        .matched = matched,
    };
}

struct scan_progress {
    aceBT_scanInstanceHandle handle;
    double started;
    double started_callback;
    double stopping;
    double stopped_callback;
};

static void drain_scan_controls(struct ace_runtime *runtime, struct ace_scan_result *result,
                                struct scan_progress *progress)
{
    struct scan_event event;
    for (size_t i = 0; i < SCAN_CONTROL_CAP && pop_scan_event(&control_ring, &event); ++i) {
        if (event.scan != progress->handle) {
            ++result->ignored_handle_count;
        } else if (event.time_ms < 0) {
            ace_fail(runtime, "cannot timestamp ACE scan callback");
        } else if (event.state == ACE_BT_SCAN_STARTED && event.time_ms >= progress->started) {
            if (result->start_count++ == 0)
                progress->started_callback = event.time_ms;
        } else if (event.state == ACE_BT_SCAN_STOPPED) {
            if (progress->stopping < 0 || event.time_ms < progress->stopping) {
                ace_fail(runtime, "ACE scan stopped before stop request");
            } else if (result->stop_count++ == 0) {
                progress->stopped_callback = event.time_ms;
            }
        }
    }
    if (atomic_load_explicit(&dropped_events, memory_order_relaxed) != 0)
        ace_fail(runtime, "ACE scan callback queue overflow or contention");
}

static void drain_scan_records(struct ace_runtime *runtime, const struct ace_scan_options *options,
                               struct ace_scan_result *result, const struct scan_progress *progress,
                               double collect_until)
{
    struct scan_event event;
    for (size_t i = 0; i < SCAN_EVENT_CAP && pop_scan_event(&record_ring, &event); ++i) {
        if (event.scan != progress->handle) {
            ++result->ignored_handle_count;
        } else if (event.time_ms < 0) {
            ace_fail(runtime, "cannot timestamp ACE scan callback");
        } else if (event.time_ms >= progress->started && event.time_ms <= collect_until) {
            kindle_beacon_result_t packet;
            if (event.null_record || !kindle_beacon_parse(event.record, sizeof event.record, &packet)) {
                ++result->malformed_count;
            } else {
                double seen_ms = event.time_ms - progress->started_callback;
                add_candidate(result, options, &packet, seen_ms < 0 ? 0 : seen_ms);
            }
        }
    }
    if (atomic_load_explicit(&dropped_events, memory_order_relaxed) != 0)
        ace_fail(runtime, "ACE scan callback queue overflow or contention");
}

static double earlier(double a, double b)
{
    return a < b ? a : b;
}

static void collect_scan(struct ace_runtime *runtime, const struct ace_scan_options *options,
                         struct ace_scan_result *result, struct scan_progress *progress,
                         double overall_deadline)
{
    double wait_started = ace_now_ms();
    double start_deadline = earlier(overall_deadline, progress->started + ACE_ASYNC_TIMEOUT_MS);
    do {
        drain_scan_controls(runtime, result, progress);
        if (progress->started_callback >= 0)
            break;
    } while (ace_poll(runtime, start_deadline, false));
    result->start_wait_ms = ace_elapsed_ms(runtime, wait_started);
    result->started = progress->started_callback >= 0 && progress->started_callback <= start_deadline;
    if (ace_stop_requested(runtime))
        return;
    if (!result->started) {
        ace_fail(runtime, "ACE scan start callback timed out");
        return;
    }
    double deadline = earlier(overall_deadline, progress->started_callback + options->duration_ms);
    bool interrupted = false;
    while (runtime->error == NULL && !ace_stop_requested(runtime)) {
        drain_scan_controls(runtime, result, progress);
        drain_scan_records(runtime, options, result, progress, deadline);
        if (runtime->error == NULL && options->on_progress != NULL &&
            !options->on_progress(result, options->progress_context)) {
            interrupted = true;
            break;
        }
        if (options->stop_on_match && result->has_match)
            break;
        if (!ace_poll(runtime, deadline, false))
            break;
    }
    if (!interrupted && runtime->error == NULL && !ace_stop_requested(runtime)) {
        drain_scan_records(runtime, options, result, progress, deadline);
        if (runtime->error == NULL && options->on_progress != NULL)
            options->on_progress(result, options->progress_context);
    }
    result->collect_ms = ace_elapsed_ms(runtime, progress->started_callback);
    if (options->require_match && !result->has_match)
        ace_fail(runtime, "ACE scan did not find the target");
}

static void stop_scan(struct ace_runtime *runtime, struct ace_scan_result *result,
                      struct scan_progress *progress)
{
    progress->stopping = ace_now_ms();
    result->stop.attempted = true;
    result->stop.status = runtime->api->scan_stop(progress->handle);
    result->stop.ms = ace_elapsed_ms(runtime, progress->stopping);
    if (result->stop.status != 0) {
        ace_fail(runtime, "aceBT_stopBeaconScan failed");
        return;
    }
    double started = ace_now_ms();
    double deadline = progress->stopping + ACE_ASYNC_TIMEOUT_MS;
    do {
        drain_scan_controls(runtime, result, progress);
        if (progress->stopped_callback >= 0)
            break;
    } while (ace_poll(runtime, deadline, true));
    result->stop_wait_ms = ace_elapsed_ms(runtime, started);
    result->stopped = progress->stopped_callback >= 0 && progress->stopped_callback <= deadline;
    if (!result->stopped)
        ace_fail(runtime, "ACE scan stop callback timed out");
}

bool ace_scan(struct ace_runtime *runtime, const struct ace_scan_options *options,
              double overall_deadline, struct ace_scan_result *result)
{
    *result = (struct ace_scan_result){.start_wait_ms = -1, .stop_wait_ms = -1, .collect_ms = -1};
    if (ace_stop_requested(runtime) || runtime->error != NULL)
        return false;
    struct scan_progress progress = {
        .started = ace_now_ms(),
        .started_callback = -1,
        .stopping = -1,
        .stopped_callback = -1,
    };
    if (progress.started < 0 || progress.started >= overall_deadline) {
        ace_fail(runtime, "ACE scan deadline reached before start");
        return false;
    }
    if (!reset_scan_queues(runtime, options->on_progress != NULL))
        return false;
    result->start.attempted = true;
    result->start.status = runtime->api->scan_start(runtime->session, ACE_BT_SCAN_MODE_DEFAULT,
                                                  &progress.handle);
    result->start.ms = ace_elapsed_ms(runtime, progress.started);
    result->start_accepted = result->start.status == 0;
    if (!result->start_accepted)
        ace_fail(runtime, "aceBT_startBeaconScanWithDefaultParams failed");
    else if (progress.handle == NULL)
        ace_fail(runtime, "ACE scan start returned a null handle");
    else
        collect_scan(runtime, options, result, &progress, overall_deadline);

    atomic_store_explicit(&collect_records, false, memory_order_release);
    if (result->start_accepted && progress.handle != NULL)
        stop_scan(runtime, result, &progress);
    atomic_fetch_add_explicit(&scan_generation, 1, memory_order_release);
    result->callback_count = atomic_load_explicit(&result_callbacks, memory_order_relaxed);
    result->queue_dropped = atomic_load_explicit(&dropped_events, memory_order_relaxed);
    if (result->queue_dropped != 0)
        ace_fail(runtime, "ACE scan callback queue overflow or contention");
    ace_stop_requested(runtime);
    return runtime->error == NULL;
}

bool ace_parse_address(const char *text, aceBT_bdAddr_t *address)
{
    if (strlen(text) != 17)
        return false;
    for (size_t i = 0; i < sizeof address->bytes; ++i) {
        if (i != 0 && *text++ != ':')
            return false;
        int high = kindle_hex_digit(*text++);
        int low = kindle_hex_digit(*text++);
        if (high < 0 || low < 0)
            return false;
        address->bytes[i] = (uint8_t)(high * 16 + low);
    }
    return true;
}

void ace_format_address(const uint8_t address[6], char text[18])
{
    static const char hex[] = "0123456789ABCDEF";
    for (size_t i = 0; i < 6; ++i) {
        if (i != 0)
            *text++ = ':';
        *text++ = hex[address[i] >> 4];
        *text++ = hex[address[i] & 15];
    }
    *text = '\0';
}
