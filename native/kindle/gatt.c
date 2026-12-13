#define _POSIX_C_SOURCE 200809L

#include "gatt.h"
#include "ace_runtime.h"
#include "framing.h"

#include <errno.h>
#include <fcntl.h>
#include <float.h>
#include <inttypes.h>
#include <stdatomic.h>
#include <string.h>
#include <unistd.h>

enum {
    EVENT_CAPACITY = 32,
    MAX_SERVICES = 32,
    MAX_CHARACTERISTICS = 64,
    MAX_DESCRIPTORS = 16,
    CHALLENGE_SIZE = 196,
    MAX_CONNECT_ATTEMPTS = 3,
    CONNECT_RETRY_BACKOFF_MS = 200,
    CONNECT_CALLBACK_BUDGET_MS = 200,
    CONN_PARAM_TIMEOUT_MS = 20,
    FRAGMENT_TIMEOUT_MS = 3000,
    MTU_TIMEOUT_MS = 5000,
    UNSUBSCRIBE_GRACE_MS = 1000,
    PENDING_CONNECTION_GRACE_MS = 1000,
    DISCONNECT_GRACE_MS = 5000,
    PHASE_MASK = 31,
    ROUND_SHIFT = 24,
    PHASE_WINDOW_MASK = (1u << ROUND_SHIFT) - 1
};

_Static_assert(ATOMIC_INT_LOCK_FREE == 2 && ATOMIC_BOOL_LOCK_FREE == 2 &&
               ATOMIC_POINTER_LOCK_FREE == 2, "callback queue requires lock-free atomics");

static aceBT_uuid_t service_uuid = {
    .uu = {0x10, 0x30, 0x5c, 0xe4, 0x4b, 0x3b, 0x52, 0x9f,
           0x35, 0x4d, 0xb7, 0x77, 0x00, 0xf1, 0xe4, 0xb6},
    .type = ACE_BT_UUID_128
};
/* A dedicated helper process serves one candidate and never switches while registered.
 * ACE uses little-endian UUIDs for discovery, database callbacks and the cloned service. */
void ace_gatt_select_d1(const uint8_t uuid[16])
{
    for (size_t i = 0; i < 16; ++i)
        service_uuid.uu[i] = uuid[15 - i];
}

static const aceBT_uuid_t control_uuid = {
    .uu = {0x10, 0x30, 0x5c, 0xe4, 0x4b, 0x3b, 0x52, 0x9f,
           0x35, 0x4d, 0xb7, 0x77, 0x10, 0xf1, 0xe4, 0xb6},
    .type = ACE_BT_UUID_128
};

enum phase {
    PHASE_OFF,
    PHASE_CONNECT,
    PHASE_CONNECT_BACKOFF,
    PHASE_LINK,
    PHASE_CONN_PARAM,
    PHASE_MTU,
    PHASE_DISCOVER,
    PHASE_DATABASE,
    PHASE_SUBSCRIBE,
    PHASE_WRITE,
    PHASE_FINAL_WRITE,
    PHASE_ECHO,
    PHASE_RAW_SUBSCRIBE,
    PHASE_RAW_IDLE,
    PHASE_RAW_WRITE,
    PHASE_UNSUBSCRIBE,
    PHASE_DISCONNECT
};

enum event_kind {
    EVENT_CONNECTION,
    EVENT_CONN_PARAM,
    EVENT_MTU,
    EVENT_DISCOVERED,
    EVENT_DATABASE,
    EVENT_DESCRIPTOR_WRITTEN,
    EVENT_WRITTEN,
    EVENT_NOTIFY
};

/* The queue owns the snapshot until the control thread can rebase it.
 * The rejection reason, if present, refers to a string literal.
 */
struct database_snapshot {
    aceBT_bleGattService_t service;
    aceBT_bleGattsCharRec_t control;
    aceBT_bleGattDescriptor_t descriptors[MAX_DESCRIPTORS];
    struct ace_gatt_db_summary summary;
    const char *reject_reason;
};

struct gatt_event {
    unsigned int window;
    enum event_kind kind;
    aceBT_bleConnHandle conn;
    aceBT_status_t status;
    double timestamp;
    union {
        struct {
            uint32_t state;
            aceBT_bdAddr_t address;
        } connection;
        int32_t mtu;
        struct database_snapshot database;
        struct {
            uint16_t size;
            uint8_t bytes[ACE_FRAME_MAX_VALUE];
        } notification;
    } detail;
};

struct event_slot {
    atomic_bool ready;
    struct gatt_event event;
};

static struct event_slot event_queue[EVENT_CAPACITY];
static atomic_uint write_index;
static atomic_uint read_index;
static atomic_uint fault_round;
static atomic_uint malformed_att_round;
static atomic_uint callback_window;
static _Atomic(aceBT_bleConnHandle) callback_conn;
static atomic_uint callback_peer_low;
static atomic_uint callback_peer_high;
static unsigned int next_round;
static bool registered;

enum {
    ATT_EVENT_CAPACITY = 64,
    ATT_VALUE_CAPACITY = 8192,
    ATT_EVENT_CURSOR_BITS = 18,
    ATT_EVENT_CURSOR_MASK = (1u << ATT_EVENT_CURSOR_BITS) - 1,
    ATT_VALUE_CURSOR_MASK = ATT_VALUE_CAPACITY * 2 - 1
};

struct att_slot {
    atomic_bool ready;
    unsigned int window;
    enum ace_gatt_att_event kind;
    uint16_t value;
};

static struct att_slot att_queue[ATT_EVENT_CAPACITY];
static uint8_t att_values[ATT_VALUE_CAPACITY];
static atomic_uint att_write;
static atomic_uint att_read;
static atomic_uint att_mtu;

static unsigned int event_round(unsigned int window)
{
    return window >> ROUND_SHIFT;
}

static void mark_round(atomic_uint *marker, unsigned int window)
{
    unsigned int round = event_round(window);
    unsigned int previous = atomic_load_explicit(marker, memory_order_relaxed);
    /* A late producer may only advance the recorded fault to a newer round. */
    while (previous < round &&
           !atomic_compare_exchange_strong_explicit(marker, &previous, round,
                                                    memory_order_relaxed, memory_order_relaxed)) {
    }
}

static void mark_queue_fault(unsigned int window)
{
    mark_round(&fault_round, window);
}

/* Reserve the event slot and its variable-length data together. An event holds
 * its budget until the consumer has copied its bytes. The extra bit in each
 * cursor distinguishes full from empty when the physical offsets coincide. */
static unsigned int att_advance(unsigned int cursor, size_t size)
{
    unsigned int slot = (cursor + 1) & ATT_EVENT_CURSOR_MASK;
    unsigned int value = ((cursor >> ATT_EVENT_CURSOR_BITS) + (unsigned int)size) &
                         ATT_VALUE_CURSOR_MASK;
    return (value << ATT_EVENT_CURSOR_BITS) | slot;
}

static struct att_slot *att_reserve(unsigned int window, size_t size, unsigned int *cursor)
{
    for (unsigned int attempt = 0; attempt < ATT_EVENT_CAPACITY; ++attempt) {
        unsigned int read = atomic_load_explicit(&att_read, memory_order_acquire);
        unsigned int write = atomic_load_explicit(&att_write, memory_order_relaxed);
        unsigned int events = (write - read) & ATT_EVENT_CURSOR_MASK;
        unsigned int bytes = ((write >> ATT_EVENT_CURSOR_BITS) -
                              (read >> ATT_EVENT_CURSOR_BITS)) & ATT_VALUE_CURSOR_MASK;
        if (events >= ATT_EVENT_CAPACITY || bytes + size > ATT_VALUE_CAPACITY)
            break;
        if (atomic_compare_exchange_strong_explicit(&att_write, &write, att_advance(write, size),
                                                    memory_order_relaxed, memory_order_relaxed)) {
            *cursor = write;
            return &att_queue[write & (ATT_EVENT_CAPACITY - 1)];
        }
    }
    mark_queue_fault(window);
    return NULL;
}

static void att_copy(unsigned int cursor, void *destination, const void *source, size_t size,
                     bool into_queue)
{
    size_t offset = (cursor >> ATT_EVENT_CURSOR_BITS) & (ATT_VALUE_CAPACITY - 1);
    size_t first = ATT_VALUE_CAPACITY - offset;
    if (first > size)
        first = size;
    if (into_queue) {
        memcpy(att_values + offset, source, first);
        memcpy(att_values, (const uint8_t *)source + first, size - first);
    } else {
        memcpy(destination, att_values + offset, first);
        memcpy((uint8_t *)destination + first, att_values, size - first);
    }
}

static void queue_att(unsigned int window, enum ace_gatt_att_event kind, uint16_t value,
                      const void *bytes)
{
    size_t size = kind == ACE_GATT_ATT_NOTIFY ? value : 0;
    unsigned int cursor;
    struct att_slot *slot = att_reserve(window, size, &cursor);
    if (!slot)
        return;
    slot->window = window;
    slot->kind = kind;
    slot->value = value;
    if (size)
        att_copy(cursor, NULL, bytes, size, true);
    atomic_store_explicit(&slot->ready, true, memory_order_release);
}

static bool raw_phase(enum phase phase)
{
    return phase == PHASE_RAW_SUBSCRIBE || phase == PHASE_RAW_IDLE || phase == PHASE_RAW_WRITE;
}

static struct event_slot *reserve_event(unsigned int window, enum event_kind kind,
                                        aceBT_bleConnHandle conn, aceBT_status_t status)
{
    for (unsigned int attempt = 0; attempt < EVENT_CAPACITY; ++attempt) {
        unsigned int read = atomic_load_explicit(&read_index, memory_order_acquire);
        unsigned int index = atomic_load_explicit(&write_index, memory_order_relaxed);
        if (index - read >= EVENT_CAPACITY)
            break;
        if (!atomic_compare_exchange_strong_explicit(&write_index, &index, index + 1,
                                                     memory_order_relaxed, memory_order_relaxed))
            continue;
        struct event_slot *slot = &event_queue[index % EVENT_CAPACITY];
        slot->event.window = window;
        slot->event.kind = kind;
        slot->event.conn = conn;
        slot->event.status = status;
        slot->event.timestamp = ace_now_ms();
        return slot;
    }
    mark_queue_fault(window);
    return NULL;
}

static void publish_event(struct event_slot *slot)
{
    atomic_store_explicit(&slot->ready, true, memory_order_release);
}

static bool pop_event(struct gatt_event *event)
{
    unsigned int index = atomic_load_explicit(&read_index, memory_order_relaxed);
    struct event_slot *slot = &event_queue[index % EVENT_CAPACITY];
    if (!atomic_load_explicit(&slot->ready, memory_order_acquire))
        return false;
    *event = slot->event;
    atomic_store_explicit(&slot->ready, false, memory_order_relaxed);
    atomic_store_explicit(&read_index, index + 1, memory_order_release);
    return true;
}

static unsigned int connection_window(aceBT_bleConnHandle conn)
{
    unsigned int window = atomic_load_explicit(&callback_window, memory_order_acquire);
    if (!conn || conn != atomic_load_explicit(&callback_conn, memory_order_acquire))
        return PHASE_OFF;
    return window;
}

static unsigned int address_low(const aceBT_bdAddr_t *address)
{
    uint32_t low;
    memcpy(&low, address->bytes, sizeof low);
    return low;
}

static unsigned int address_high(const aceBT_bdAddr_t *address)
{
    uint16_t high;
    memcpy(&high, address->bytes + 4, sizeof high);
    return high;
}

static bool same_callback_peer(const aceBT_bdAddr_t *address)
{
    return address &&
           address_low(address) == atomic_load_explicit(&callback_peer_low, memory_order_relaxed) &&
           address_high(address) == atomic_load_explicit(&callback_peer_high, memory_order_relaxed);
}

void ace_gatt_on_connection(uint32_t state, aceBT_status_t status,
                            aceBT_bleConnHandle conn, aceBT_bdAddr_t *address)
{
    unsigned int window = atomic_load_explicit(&callback_window, memory_order_acquire);
    enum phase phase = window & PHASE_MASK;
    if (!address || phase == PHASE_OFF)
        return;
    aceBT_bleConnHandle active = atomic_load_explicit(&callback_conn, memory_order_acquire);
    if (phase == PHASE_CONNECT_BACKOFF) {
        if (!conn || (state != ACE_BT_CONNECTION_CONNECTED &&
                      state != ACE_BT_CONNECTION_DISCONNECTED))
            return;
    } else if (state != ACE_BT_CONNECTION_DISCONNECTED &&
               !(phase == PHASE_CONNECT && (state == ACE_BT_CONNECTION_CONNECTED || status != 0)))
        return;
    if ((active && conn != active) || !same_callback_peer(address))
        return;
    struct event_slot *slot = reserve_event(window, EVENT_CONNECTION, conn, status);
    if (!slot)
        return;
    slot->event.detail.connection.state = state;
    slot->event.detail.connection.address = *address;
    publish_event(slot);
}

void ace_gatt_on_conn_priority(aceBT_status_t status, aceBT_bdAddr_t *address, int32_t priority)
{
    (void)priority;
    unsigned int window = atomic_load_explicit(&callback_window, memory_order_acquire);
    if ((window & PHASE_MASK) != PHASE_CONN_PARAM || !same_callback_peer(address))
        return;
    aceBT_bleConnHandle conn = atomic_load_explicit(&callback_conn, memory_order_acquire);
    struct event_slot *slot = reserve_event(window, EVENT_CONN_PARAM, conn, status);
    if (slot)
        publish_event(slot);
}

void ace_gatt_on_mtu(aceBT_status_t status, aceBT_bleConnHandle conn, int32_t mtu)
{
    unsigned int window = connection_window(conn);
    if (raw_phase(window & PHASE_MASK)) {
        if (status == 0 && mtu >= 23 && mtu <= 517) {
            atomic_store_explicit(&att_mtu, (unsigned int)mtu, memory_order_release);
            queue_att(window, ACE_GATT_ATT_MTU, (uint16_t)mtu, NULL);
        }
        return;
    }
    if ((window & PHASE_MASK) != PHASE_MTU)
        return;
    struct event_slot *slot = reserve_event(window, EVENT_MTU, conn, status);
    if (!slot)
        return;
    slot->event.detail.mtu = mtu;
    publish_event(slot);
}

static void on_registered(uint32_t state)
{
    (void)state;
}

static void on_discovered(aceBT_bleConnHandle conn, aceBT_status_t status)
{
    unsigned int window = connection_window(conn);
    if ((window & PHASE_MASK) != PHASE_DISCOVER)
        return;
    struct event_slot *slot = reserve_event(window, EVENT_DISCOVERED, conn, status);
    if (slot)
        publish_event(slot);
}

static bool same_uuid(const aceBT_uuid_t *left, const aceBT_uuid_t *right)
{
    return left->type == right->type && memcmp(left->uu, right->uu, sizeof left->uu) == 0;
}

static const aceBT_uuid_t expanded_cccd_uuid = {
    .uu = {0xfb, 0x34, 0x9b, 0x5f, 0x80, 0x00, 0x00, 0x80,
           0x00, 0x10, 0x00, 0x00, 0x02, 0x29, 0x00, 0x00},
    .type = ACE_BT_UUID_128
};

static bool is_cccd(const aceBT_uuid_t *uuid)
{
    static const uint8_t cccd_uuid_32[] = {0x00, 0x00, 0x29, 0x02};
    if (uuid->type == ACE_BT_UUID_16)
        return uuid->uu[0] == 0x29 && uuid->uu[1] == 0x02;
    if (uuid->type == ACE_BT_UUID_32)
        return memcmp(uuid->uu, cccd_uuid_32, sizeof cccd_uuid_32) == 0;
    return same_uuid(uuid, &expanded_cccd_uuid);
}

static bool expanded_cccd_with_short_type(const aceBT_uuid_t *uuid)
{
    return uuid->type == ACE_BT_UUID_16 &&
           memcmp(uuid->uu, expanded_cccd_uuid.uu, sizeof uuid->uu) == 0;
}

static const char *inline_cccd_rejection(const aceBT_bleGattCharacteristicsValue_t *value)
{
    static const aceBT_uuid_t empty = {0};
    const aceBT_uuid_t *uuid = &value->inline_desc.uuid;
    if (is_cccd(uuid))
        return NULL;
    if (!value->has_inline_desc && same_uuid(uuid, &empty))
        return "inline_cccd_missing";
    if (expanded_cccd_with_short_type(uuid))
        return "inline_cccd_type16_expanded";
    return "inline_uuid_not_cccd";
}

static struct ace_gatt_service_summary summarize_service(const aceBT_bleGattService_t *service)
{
    uint16_t no_descriptors;
    /* The stock ACE database builder stores the total descriptor count at +0x1c. */
    memcpy(&no_descriptors, service->opaque_1c, sizeof no_descriptors);
    return (struct ace_gatt_service_summary) {
        .present = true,
        .uuid = service->uuid,
        .service_type = service->service_type,
        .no_chars = service->no_characteristics,
        .no_included = service->no_included_services,
        .no_descriptors = no_descriptors
    };
}

static struct ace_gatt_char_summary summarize_char(const aceBT_bleGattCharacteristicsValue_t *value)
{
    return (struct ace_gatt_char_summary) {
        .present = true,
        .uuid = value->uuid,
        .inline_uuid = value->inline_desc.uuid,
        .has_inline_desc = value->has_inline_desc,
        .is_notify = value->is_notify,
        .no_descriptors = value->no_descriptors
    };
}

static struct ace_gatt_desc_summary summarize_desc(const aceBT_bleGattDescriptor_t *desc)
{
    return (struct ace_gatt_desc_summary) {
        .present = true,
        .uuid = desc->uuid,
        .is_notify = desc->is_notify
    };
}

static const char *copy_database(struct database_snapshot *snapshot,
                                 const aceBT_bleGattService_t *services, uint32_t count)
{
    struct ace_gatt_db_summary *summary = &snapshot->summary;
    summary->present = true;
    summary->count = count;
    if (!count)
        return "empty_db";
    if (!services)
        return "services_null";
    if (count > MAX_SERVICES)
        return "services_limit";
    for (uint32_t i = 0; i < count && i < ACE_GATT_SERVICE_SUMMARY_CAP; ++i)
        summary->services[i] = summarize_service(&services[i]);
    const aceBT_bleGattService_t *service = NULL;
    for (uint32_t i = 0; i < count; ++i) {
        if (!same_uuid(&services[i].uuid, &service_uuid))
            continue;
        if (service)
            return "service_duplicate";
        service = &services[i];
        summary->matched_service = summarize_service(service);
    }
    if (!service)
        return "service_missing";
    if (service->no_included_services)
        return "included_count_nonzero";
    if (service->included_services.first)
        return "included_list_nonempty";
    if (!service->no_characteristics)
        return "chars_empty";
    if (service->no_characteristics > MAX_CHARACTERISTICS)
        return "chars_limit";

    const aceBT_bleGattsCharRec_t *control = NULL;
    const aceBT_bleGattsCharRec_t *characteristic = service->chars.first;
    for (unsigned int i = 0; i < service->no_characteristics; ++i) {
        if (!characteristic)
            return "chars_short";
        if (i == 0)
            summary->first_char = summarize_char(&characteristic->value);
        if (same_uuid(&characteristic->value.uuid, &control_uuid)) {
            if (control)
                return "control_duplicate";
            control = characteristic;
            summary->matched_char = summarize_char(&control->value);
        }
        characteristic = characteristic->next;
    }
    if (characteristic)
        return "chars_long";
    if (!control)
        return "control_missing";
    if (control->value.no_descriptors > MAX_DESCRIPTORS)
        return "descriptors_limit";

    snapshot->service = *service;
    snapshot->service.no_characteristics = 1;
    snapshot->service.included_services.first = NULL;
    snapshot->service.included_services.last = NULL;
    snapshot->service.chars.first = NULL;
    snapshot->service.chars.last = NULL;
    snapshot->control = *control;
    snapshot->control.next = NULL;
    aceBT_bleGattCharacteristicsValue_t *value = &snapshot->control.value;
    value->blob_size = 0;
    value->blob_data = NULL;
    value->inline_desc.blob_size = 0;
    value->inline_desc.blob_data = NULL;
    value->descs.first = NULL;
    value->descs.last = NULL;

    const aceBT_bleGattDescriptor_t *source = control->value.descs.first;
    const aceBT_bleGattDescriptor_t *unflagged_cccd = NULL;
    struct ace_gatt_desc_summary duplicate_cccd = {0};
    unsigned int matched_cccd = 0;
    for (unsigned int i = 0; i < value->no_descriptors; ++i) {
        if (!source)
            return "descriptors_short";
        if (i == 0)
            summary->first_desc = summarize_desc(source);
        if (source->is_notify) {
            if (!is_cccd(&source->uuid)) {
                summary->offending_desc = summarize_desc(source);
                return expanded_cccd_with_short_type(&source->uuid) ? "notify_cccd_type16_expanded"
                                                                    : "notify_uuid_not_cccd";
            }
            ++matched_cccd;
            if (matched_cccd == 1)
                summary->matched_desc = summarize_desc(source);
            if (matched_cccd == 2)
                duplicate_cccd = summarize_desc(source);
        } else if (is_cccd(&source->uuid) ||
                   (!unflagged_cccd && expanded_cccd_with_short_type(&source->uuid)))
            unflagged_cccd = source;
        aceBT_bleGattDescriptor_t *destination = &snapshot->descriptors[i];
        *destination = *source;
        destination->next = NULL;
        destination->blob_size = 0;
        destination->blob_data = NULL;
        source = source->next;
    }
    /* The vendor clone allocates for the count and copies nodes until NULL. */
    if (source)
        return "descriptors_long";
    if (!value->no_descriptors)
        return inline_cccd_rejection(value);
    if (!matched_cccd) {
        if (unflagged_cccd) {
            summary->offending_desc = summarize_desc(unflagged_cccd);
            return expanded_cccd_with_short_type(&unflagged_cccd->uuid)
                ? "notify_cccd_type16_expanded" : "desc_is_notify_zero";
        }
        return "notify_cccd_missing";
    }
    if (matched_cccd > 1) {
        summary->offending_desc = duplicate_cccd;
        return "notify_cccd_duplicate";
    }
    return NULL;
}

static void on_database(aceBT_bleConnHandle conn, void *services, uint32_t count)
{
    unsigned int window = connection_window(conn);
    if ((window & PHASE_MASK) != PHASE_DATABASE)
        return;
    struct event_slot *slot = reserve_event(window, EVENT_DATABASE, conn, 0);
    if (!slot)
        return;
    struct database_snapshot *snapshot = &slot->event.detail.database;
    memset(snapshot, 0, sizeof *snapshot);
    snapshot->reject_reason = copy_database(snapshot, services, count);
    if (snapshot->reject_reason)
        slot->event.status = -1;
    publish_event(slot);
}

static void on_descriptor_written(aceBT_bleConnHandle conn, aceBT_bleGattCharacteristicsValue_t value,
                                  aceBT_status_t status)
{
    unsigned int window = connection_window(conn);
    enum phase phase = window & PHASE_MASK;
    if (phase != PHASE_SUBSCRIBE && phase != PHASE_RAW_SUBSCRIBE && phase != PHASE_UNSUBSCRIBE)
        return;
    if (!is_cccd(&value.inline_desc.uuid) && !is_cccd(&value.uuid) &&
        !same_uuid(&value.uuid, &control_uuid))
        return;
    struct event_slot *slot = reserve_event(window, EVENT_DESCRIPTOR_WRITTEN, conn, status);
    if (slot)
        publish_event(slot);
}

static void on_written(aceBT_bleConnHandle conn, aceBT_bleGattCharacteristicsValue_t value,
                       aceBT_status_t status)
{
    unsigned int window = connection_window(conn);
    enum phase phase = window & PHASE_MASK;
    if ((phase != PHASE_WRITE && phase != PHASE_FINAL_WRITE && phase != PHASE_RAW_WRITE) ||
        !same_uuid(&value.uuid, &control_uuid))
        return;
    struct event_slot *slot = reserve_event(window, EVENT_WRITTEN, conn, status);
    if (slot)
        publish_event(slot);
}

static void on_notification(aceBT_bleConnHandle conn, aceBT_bleGattCharacteristicsValue_t value)
{
    unsigned int window = connection_window(conn);
    enum phase phase = window & PHASE_MASK;
    if (phase != PHASE_FINAL_WRITE && phase != PHASE_ECHO && !raw_phase(phase))
        return;
    if (!same_uuid(&value.uuid, &control_uuid))
        return;
    if (raw_phase(phase)) {
        unsigned int mtu = atomic_load_explicit(&att_mtu, memory_order_acquire);
        if (!value.blob_data || !value.blob_size || value.blob_size > 512 ||
            mtu < 23 || value.blob_size > mtu - 3) {
            mark_round(&malformed_att_round, window);
            return;
        }
        queue_att(window, ACE_GATT_ATT_NOTIFY, value.blob_size, value.blob_data);
        return;
    }
    struct event_slot *slot = reserve_event(window, EVENT_NOTIFY, conn, 0);
    if (!slot)
        return;
    slot->event.detail.notification.size = value.blob_size;
    if (!value.blob_data || !value.blob_size || value.blob_size > ACE_FRAME_MAX_VALUE)
        slot->event.status = -1;
    else
        memcpy(slot->event.detail.notification.bytes, value.blob_data, value.blob_size);
    publish_event(slot);
}

static aceBT_bleGattClientCallbacks_t callbacks = {
    .size = sizeof callbacks,
    .registered = on_registered,
    .service_discovered = on_discovered,
    .write_char = on_written,
    .notify_char = on_notification,
    .write_desc = on_descriptor_written,
    .get_gatt_db = on_database
};

bool ace_gatt_register(struct ace_runtime *runtime, struct ace_call *call)
{
    if (ace_stop_requested(runtime))
        return false;
    double started = ace_now_ms();
    call->attempted = true;
    call->status = runtime->api->gatt_register(runtime->session, &callbacks);
    call->ms = ace_elapsed_ms(runtime, started);
    registered = call->status == 0;
    if (!registered)
        ace_fail(runtime, "aceBT_bleRegisterGattClient failed");
    return registered && runtime->error == NULL;
}

void ace_gatt_deregister(struct ace_runtime *runtime, struct ace_call *call)
{
    if (!registered)
        return;
    registered = false;
    double started = ace_now_ms();
    call->attempted = true;
    call->status = runtime->api->gatt_deregister(runtime->session);
    call->ms = ace_elapsed_ms(runtime, started);
    if (call->status != 0)
        ace_fail(runtime, "aceBT_bleDeRegisterGattClient failed");
}

struct gatt_link {
    struct ace_runtime *runtime;
    struct ace_gatt_round *round;
    aceBT_bdAddr_t address;
    aceBT_bleConnHandle conn;
    void *cloned;
    aceBT_bleGattCharacteristicsValue_t control;
    aceBT_bleGattDescriptor_t descriptors[MAX_DESCRIPTORS];
    unsigned int window;
    unsigned int retry_window;
    unsigned int conn_window;
    double deadline;
    double disconnected_at;
    bool connecting;
    bool connect_accepted;
    bool setting_up;
    bool subscribed;
    bool disconnected;
};

static struct gatt_link ipc_link;

static void set_phase(struct gatt_link *link, enum phase phase)
{
    unsigned int identity = link->window & ~(unsigned int)PHASE_WINDOW_MASK;
    unsigned int position = (link->window + PHASE_MASK + 1u) & (PHASE_WINDOW_MASK & ~PHASE_MASK);
    link->window = identity | position | phase;
    atomic_store_explicit(&callback_window, link->window, memory_order_release);
}

static double earlier(double first, double second)
{
    return first < second ? first : second;
}

static bool queue_faulted(const struct gatt_link *link)
{
    return atomic_load_explicit(&fault_round, memory_order_relaxed) == event_round(link->window);
}

static bool queue_ok(struct gatt_link *link)
{
    if (queue_faulted(link))
        ace_fail(link->runtime, "ACE GATT callback queue overflow");
    if (atomic_load_explicit(&malformed_att_round, memory_order_relaxed) == event_round(link->window))
        ace_fail(link->runtime, "ACE notification has an invalid ATT value size");
    return link->runtime->error == NULL;
}

static bool able_to_run(struct gatt_link *link, double deadline)
{
    if (ace_stop_requested(link->runtime) || !queue_ok(link))
        return false;
    double now = ace_now_ms();
    if (now < 0)
        ace_fail(link->runtime, "cannot read monotonic clock");
    else if (now >= deadline)
        ace_fail(link->runtime, "ACE GATT round deadline elapsed");
    return link->runtime->error == NULL;
}

static void retain_connection(struct gatt_link *link, const struct gatt_event *event)
{
    link->conn = event->conn;
    link->conn_window = event->window;
    atomic_store_explicit(&callback_conn, link->conn, memory_order_release);
}

static void record_failure(struct gatt_link *link, enum ace_failure_phase phase,
                           aceBT_status_t status, uint32_t state)
{
    if (!link->round->failure.phase)
        link->round->failure = (struct ace_failure_detail) {phase, status, state};
}

static void fail_on_link_loss(struct gatt_link *link, const struct gatt_event *event)
{
    if (link->setting_up)
        record_failure(link, ACE_FAILURE_LINK_SETUP, event->status,
                       event->detail.connection.state);
    if (link->setting_up || !raw_phase(link->window & PHASE_MASK))
        ace_fail(link->runtime, "ACE link closed during GATT exchange");
}

static bool apply_connection(struct gatt_link *link, const struct gatt_event *event)
{
    if (memcmp(event->detail.connection.address.bytes, link->address.bytes,
               sizeof link->address.bytes) != 0)
        return false;

    uint32_t state = event->detail.connection.state;
    bool has_live_handle = state == ACE_BT_CONNECTION_CONNECTED && event->conn;
    if (link->connecting && event->window == link->window) {
        link->connecting = false;
        if (has_live_handle)
            retain_connection(link, event);
        return true;
    }
    if (!link->conn) {
        /* A producer may publish a live handle after the retry window changes. */
        if (has_live_handle && link->retry_window && event->window >= link->retry_window) {
            link->connecting = false;
            retain_connection(link, event);
            record_failure(link, ACE_FAILURE_CONNECT_CALLBACK, event->status, state);
            ace_fail(link->runtime, "ACE connection callback returned a handle during retry backoff");
        }
        return false;
    }
    /* Disconnections may cross GATT phases, but must follow this attempt's handle. */
    enum phase callback_phase = event->window & PHASE_MASK;
    bool earlier_attempt = (callback_phase == PHASE_CONNECT || callback_phase == PHASE_CONNECT_BACKOFF) &&
                           event->window < link->conn_window;
    if (earlier_attempt || event->conn != link->conn ||
        state != ACE_BT_CONNECTION_DISCONNECTED)
        return false;
    link->disconnected = true;
    link->disconnected_at = event->timestamp;
    if (event->status != 0 && !link->round->cleanup_error) {
        link->round->cleanup_error = "ACE disconnect callback reported failure";
        if (!link->setting_up)
            record_failure(link, ACE_FAILURE_SESSION, event->status, state);
    }
    return true;
}

static bool matches_event(struct gatt_link *link, const struct gatt_event *event)
{
    if (event_round(event->window) != event_round(link->window))
        return false;
    if (event->kind == EVENT_CONNECTION)
        return apply_connection(link, event);
    if (event->conn != link->conn)
        return false;
    if (event->kind == EVENT_NOTIFY) {
        enum phase phase = link->window & PHASE_MASK;
        return phase == PHASE_FINAL_WRITE || phase == PHASE_ECHO;
    }
    return event->window == link->window;
}

static bool ready_for_request(struct gatt_link *link)
{
    if (link->disconnected || !able_to_run(link, link->deadline))
        return false;
    struct gatt_event event;
    for (size_t i = 0; i < EVENT_CAPACITY && pop_event(&event); ++i) {
        if (event.kind == EVENT_CONNECTION && matches_event(link, &event)) {
            fail_on_link_loss(link, &event);
            return false;
        }
    }
    return queue_ok(link);
}

static bool next_event(struct gatt_link *link, struct gatt_event *event,
                       double deadline, bool cleanup)
{
    while (true) {
        if (!cleanup && (ace_stop_requested(link->runtime) || !queue_ok(link)))
            return false;
        double now = ace_now_ms();
        if (now < 0) {
            ace_fail(link->runtime, "cannot read monotonic clock");
            return false;
        }
        if (now >= deadline)
            return false;
        if (!pop_event(event)) {
            if (!ace_poll(link->runtime, deadline, cleanup))
                return false;
            continue;
        }
        if (!matches_event(link, event))
            continue;
        if (event->timestamp < 0) {
            ace_fail(link->runtime, "cannot timestamp ACE GATT callback");
            return false;
        }
        if (event->timestamp > deadline)
            return false;
        if (!cleanup && event->kind == EVENT_CONNECTION &&
            (link->window & PHASE_MASK) != PHASE_CONNECT) {
            fail_on_link_loss(link, event);
            return false;
        }
        return true;
    }
}

static bool wait_event(struct gatt_link *link, enum event_kind kind, struct gatt_event *event,
                       double deadline, bool cleanup)
{
    while (next_event(link, event, deadline, cleanup)) {
        if (event->kind == kind)
            return true;
    }
    return false;
}

static bool check_status(struct gatt_link *link, aceBT_status_t status, const char *failure)
{
    if (status != 0) {
        if (link->setting_up)
            record_failure(link, ACE_FAILURE_LINK_SETUP, status, ACE_FAILURE_NO_STATE);
        ace_fail(link->runtime, failure);
    }
    return link->runtime->error == NULL;
}

static void record_connect_callback(struct ace_gatt_round *round, const struct gatt_event *event)
{
    round->connect_callback = (struct ace_gatt_connect_callback) {
        .received = true,
        .status = event->status,
        .state = event->detail.connection.state
    };
    if (!round->first_connect_error.received &&
        (event->status != 0 || event->detail.connection.state != ACE_BT_CONNECTION_CONNECTED ||
         !event->conn))
        round->first_connect_error = round->connect_callback;
}

static void read_inline_connect_callback(struct gatt_link *link, double returned_at)
{
    struct gatt_event event;
    for (size_t i = 0; i < EVENT_CAPACITY && link->connecting && pop_event(&event); ++i) {
        if (event.kind != EVENT_CONNECTION || !matches_event(link, &event))
            continue;
        if (event.timestamp >= 0 && event.timestamp <= earlier(returned_at, link->deadline))
            record_connect_callback(link->round, &event);
        return;
    }
}

static bool wait_for_connect_retry(struct gatt_link *link)
{
    if (!link->retry_window)
        link->retry_window = link->window;
    set_phase(link, PHASE_CONNECT_BACKOFF);
    double now = ace_now_ms();
    if (now < 0) {
        ace_fail(link->runtime, "cannot read monotonic clock");
        return false;
    }
    double retry_at = now + CONNECT_RETRY_BACKOFF_MS;
    if (retry_at + CONNECT_CALLBACK_BUDGET_MS > link->deadline)
        return false;

    struct gatt_event event;
    wait_event(link, EVENT_CONNECTION, &event, retry_at, false);
    if (!able_to_run(link, link->deadline))
        return false;

    /* Check events queued at the backoff boundary before issuing the next call. */
    for (size_t i = 0; i < EVENT_CAPACITY && pop_event(&event); ++i) {
        if (event.kind == EVENT_CONNECTION)
            matches_event(link, &event);
    }
    if (!able_to_run(link, link->deadline))
        return false;
    now = ace_now_ms();
    if (now < 0)
        ace_fail(link->runtime, "cannot read monotonic clock");
    return now >= 0 && now + CONNECT_CALLBACK_BUDGET_MS <= link->deadline;
}

static bool connect_link(struct gatt_link *link)
{
    if (!able_to_run(link, link->deadline))
        return false;
    double started = ace_now_ms();
    struct ace_runtime *runtime = link->runtime;
    struct ace_gatt_round *round = link->round;
    bool connected = false;
    atomic_store_explicit(&callback_peer_low, address_low(&link->address), memory_order_relaxed);
    atomic_store_explicit(&callback_peer_high, address_high(&link->address), memory_order_relaxed);
    while (true) {
        link->connecting = true;
        link->connect_accepted = false;
        round->connect_callback = (struct ace_gatt_connect_callback) {0};
        ++round->connect_attempts;
        set_phase(link, PHASE_CONNECT);
        aceBT_status_t status = runtime->api->connect(runtime->session, &link->address,
                                                      0, 0, false, 10);
        if (status != 0) {
            record_failure(link, ACE_FAILURE_CONNECT_SYNC, status, ACE_FAILURE_NO_STATE);
            ace_fail(runtime, "aceBt_bleConnect failed");
            read_inline_connect_callback(link, ace_now_ms());
            break;
        }
        link->connect_accepted = true;

        struct gatt_event event;
        if (!wait_event(link, EVENT_CONNECTION, &event, link->deadline, false)) {
            if (runtime->error == NULL && !ace_stop_requested(runtime)) {
                record_failure(link, ACE_FAILURE_CONNECT_TIMEOUT,
                               ACE_FAILURE_NO_STATUS, ACE_FAILURE_NO_STATE);
                ace_fail(runtime, "ACE connection callback timed out");
            }
            break;
        }
        record_connect_callback(round, &event);
        uint32_t state = event.detail.connection.state;
        if (state == ACE_BT_CONNECTION_CONNECTED && event.status == 0 && link->conn) {
            set_phase(link, PHASE_LINK);
            connected = true;
            break;
        }
        bool retryable = state == ACE_BT_CONNECTION_DISCONNECTED ||
                         (state == ACE_BT_CONNECTION_CONNECTED && event.status != 0 && !event.conn);
        if (!retryable || round->connect_attempts == MAX_CONNECT_ATTEMPTS ||
            !wait_for_connect_retry(link)) {
            if (runtime->error == NULL && !ace_stop_requested(runtime)) {
                record_failure(link, ACE_FAILURE_CONNECT_CALLBACK, event.status, state);
                ace_fail(runtime, "ACE connection callback reported failure");
            }
            break;
        }
    }
    round->connect_ms = ace_elapsed_ms(runtime, started);
    return connected && runtime->error == NULL;
}

static bool configure_conn_param(struct gatt_link *link, enum ace_gatt_conn_param param)
{
    struct ace_runtime *runtime = link->runtime;
    struct ace_gatt_round *round = link->round;
    if (param == ACE_GATT_CONN_PARAM_OFF || !runtime->api->set_conn_param)
        return true;

    double started = ace_now_ms();
    set_phase(link, PHASE_CONN_PARAM);
    round->conn_param_attempted = true;
    round->conn_param_status = runtime->api->set_conn_param(runtime->session, &link->address,
                                                           (uint32_t)param);
    if (round->conn_param_status == 0) {
        struct gatt_event event;
        double deadline = earlier(link->deadline, started + CONN_PARAM_TIMEOUT_MS);
        round->conn_param_callback_received = wait_event(link, EVENT_CONN_PARAM, &event,
                                                         deadline, false);
        if (round->conn_param_callback_received)
            round->conn_param_callback_status = event.status;
    }
    round->conn_param_ms = ace_elapsed_ms(runtime, started);
    set_phase(link, PHASE_LINK);
    return ready_for_request(link);
}

static bool mtu_valid(int32_t mtu)
{
    return mtu >= 23 && mtu <= 517;
}

static bool configure_mtu(struct gatt_link *link, const struct ace_gatt_options *options)
{
    if (!ready_for_request(link))
        return false;
    double started = ace_now_ms();
    struct ace_runtime *runtime = link->runtime;
    struct ace_gatt_round *round = link->round;
    int32_t mtu = 0;
    if (options->request_mtu && runtime->api->request_mtu) {
        struct gatt_event event;
        double mtu_deadline = earlier(link->deadline, started + MTU_TIMEOUT_MS);
        round->mtu_requested = true;
        set_phase(link, PHASE_MTU);
        round->mtu_request_status = runtime->api->request_mtu(link->conn, options->mtu);
        round->mtu_callback_received = round->mtu_request_status == 0 &&
            wait_event(link, EVENT_MTU, &event, mtu_deadline, false);
        set_phase(link, PHASE_LINK);
        if (round->mtu_callback_received) {
            round->mtu_callback_status = event.status;
            round->mtu_callback_value = event.detail.mtu;
            if (event.status == 0)
                mtu = event.detail.mtu;
        } else if (round->mtu_request_status == 0) {
            ace_fail(runtime, "ACE MTU callback timed out");
            round->mtu_ms = ace_elapsed_ms(runtime, started);
            return false;
        }
    }
    if (!mtu_valid(mtu) && runtime->api->get_mtu && ready_for_request(link)) {
        round->get_mtu_attempted = true;
        round->get_mtu_status = runtime->api->get_mtu(runtime->session, link->conn,
                                                     &round->get_mtu_value);
        if (round->get_mtu_status == 0)
            mtu = round->get_mtu_value;
    }
    if (!mtu_valid(mtu))
        mtu = 23;
    round->negotiated_mtu = (uint16_t)mtu;
    round->software_mtu = options->request_mtu ? (uint16_t)mtu : 23;
    round->mtu_ms = ace_elapsed_ms(runtime, started);
    return ready_for_request(link);
}

static void prepare_clone_source(struct database_snapshot *snapshot)
{
    aceBT_bleGattService_t *service = &snapshot->service;
    aceBT_bleGattCharacteristicsValue_t *value = &snapshot->control.value;
    service->included_services.last = &service->included_services.first;
    service->chars.first = &snapshot->control;
    service->chars.last = &snapshot->control.next;
    value->descs.first = NULL;
    value->descs.last = &value->descs.first;
}

static double diagnostic_elapsed_ms(double started)
{
    double now = ace_now_ms();
    return started < 0 || now < 0 ? -1 : now - started;
}

static bool discover_control(struct gatt_link *link)
{
    struct ace_runtime *runtime = link->runtime;
    struct ace_gatt_round *round = link->round;
    struct gatt_event event;
    if (!round->skip_discover) {
        set_phase(link, PHASE_DISCOVER);
        double started = ace_now_ms();
        bool requested;
        if (round->discover_all)
            requested = check_status(link, runtime->api->discover_all(runtime->session, link->conn),
                                     "aceBT_bleDiscoverAllServices failed");
        else
            requested = check_status(link, runtime->api->discover(link->conn, service_uuid),
                                     "aceBT_bleDiscoverPrimaryServicesByUuid failed");
        round->discover_svc_call_ms = diagnostic_elapsed_ms(started);
        bool received = requested && wait_event(link, EVENT_DISCOVERED, &event, link->deadline, false);
        if (requested && !received)
            ace_fail(runtime, "ACE service discovery callback timed out");
        bool discovered = received &&
            check_status(link, event.status, "ACE service discovery callback reported failure");
        round->discover_svc_ms = diagnostic_elapsed_ms(started);
        if (!discovered || !ready_for_request(link))
            return false;
    }

    set_phase(link, PHASE_DATABASE);
    double started = ace_now_ms();
    bool requested = check_status(link, runtime->api->get_service(link->conn, service_uuid),
                                  "aceBT_bleGetServiceByUuid failed");
    round->get_db_call_ms = diagnostic_elapsed_ms(started);
    bool received = requested && wait_event(link, EVENT_DATABASE, &event, link->deadline, false);
    if (requested && !received)
        ace_fail(runtime, "ACE GATT database callback timed out");
    struct database_snapshot *snapshot = &event.detail.database;
    if (received) {
        round->db_summary = snapshot->summary;
        round->db_reject_reason = snapshot->reject_reason;
    }
    bool valid = received && !snapshot->reject_reason;
    if (received && !valid)
        ace_fail(runtime, "ACE GATT database has an unsupported bootstrap service");
    round->get_db_ms = diagnostic_elapsed_ms(started);
    if (!valid || !ready_for_request(link))
        return false;
    if (round->skip_discover) {
        set_phase(link, PHASE_LINK);
        return true;
    }

    prepare_clone_source(snapshot);
    /*
     * The stock clone initially shallow-copies the descriptor head. If its
     * descriptor allocation fails, it frees that borrowed head during unwind.
     * Clone the service and control metadata with an empty descriptor list.
     */
    uint8_t descriptor_count = snapshot->control.value.no_descriptors;
    snapshot->control.value.no_descriptors = 0;
    if (!check_status(link, runtime->api->clone_service(&link->cloned, &snapshot->service, 1),
                      "aceBT_bleCloneGattService failed"))
        return false;

    aceBT_bleGattService_t *service = link->cloned;
    if (!service || !same_uuid(&service->uuid, &service_uuid) ||
        service->no_characteristics != 1 || !service->chars.first || service->chars.first->next ||
        !same_uuid(&service->chars.first->value.uuid, &control_uuid) ||
        service->chars.first->value.no_descriptors || service->chars.first->value.descs.first) {
        ace_fail(runtime, "ACE GATT clone has no unique control characteristic");
        return false;
    }
    /* Empty queue heads are shallow-copied by the stock clone. */
    service->included_services.last = &service->included_services.first;
    aceBT_bleGattCharacteristicsValue_t *cloned = &service->chars.first->value;
    cloned->descs.last = &cloned->descs.first;
    link->control = *cloned;
    link->control.no_descriptors = descriptor_count;
    link->control.descs.last = &link->control.descs.first;
    for (size_t i = 0; i < descriptor_count; ++i) {
        aceBT_bleGattDescriptor_t *descriptor = &link->descriptors[i];
        *descriptor = snapshot->descriptors[i];
        *link->control.descs.last = descriptor;
        link->control.descs.last = &descriptor->next;
    }
    set_phase(link, PHASE_LINK);
    return true;
}

static aceBT_status_t set_notification(struct gatt_link *link, bool enable)
{
    struct ace_runtime *runtime = link->runtime;
    aceBT_status_t status = runtime->api->set_notification(runtime->session, link->conn,
                                                           link->control, enable);
    /* The stock call briefly points the linked CCCD value at its own stack. */
    for (size_t i = 0; i < link->control.no_descriptors; ++i) {
        aceBT_bleGattDescriptor_t *desc = &link->descriptors[i];
        desc->blob_size = 0;
        desc->blob_data = NULL;
    }
    return status;
}

static bool subscribe(struct gatt_link *link, bool raw)
{
    set_phase(link, raw ? PHASE_RAW_SUBSCRIBE : PHASE_SUBSCRIBE);
    if (!check_status(link, set_notification(link, true), "aceBT_bleSetNotification failed")) {
        set_phase(link, PHASE_LINK);
        return false;
    }
    struct gatt_event event;
    if (!wait_event(link, EVENT_DESCRIPTOR_WRITTEN, &event, link->deadline, false)) {
        /* Teardown can still observe an accepted write's queued completion. */
        ace_fail(link->runtime, "ACE CCCD write callback timed out");
        return false;
    }
    link->subscribed = event.status == 0;
    set_phase(link, raw ? PHASE_RAW_IDLE : PHASE_LINK);
    return check_status(link, event.status, "ACE CCCD write callback reported failure");
}

static bool fill_challenge(struct gatt_link *link, uint8_t challenge[CHALLENGE_SIZE])
{
    int source = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (source < 0) {
        ace_fail(link->runtime, "cannot open system random source");
        return false;
    }
    size_t size = 0;
    while (size < CHALLENGE_SIZE && able_to_run(link, link->deadline)) {
        ssize_t received = read(source, challenge + size, CHALLENGE_SIZE - size);
        if (received < 0 && errno == EINTR)
            continue;
        if (received <= 0) {
            ace_fail(link->runtime, "cannot read system random source");
            break;
        }
        size += (size_t)received;
    }
    close(source);
    return size == CHALLENGE_SIZE;
}

static aceBT_status_t write_value(struct gatt_link *link, uint8_t *bytes, size_t size, bool response)
{
    struct ace_runtime *runtime = link->runtime;
    aceBT_bleGattCharacteristicsValue_t value = link->control;
    value.blob_size = (uint16_t)size;
    value.blob_data = bytes;
    uint32_t request = response ? ACE_BT_WRITE_RESPONSE : ACE_BT_WRITE_NO_RESPONSE;
    return runtime->api->write_characteristics(runtime->session, link->conn, &value, request);
}

static bool write_fragment(struct gatt_link *link, uint8_t *bytes, size_t size, bool response)
{
    return check_status(link, write_value(link, bytes, size, response),
                        "aceBT_bleWriteCharacteristics failed");
}

static bool wait_write(struct gatt_link *link)
{
    struct gatt_event event;
    if (!wait_event(link, EVENT_WRITTEN, &event, link->deadline, false)) {
        ace_fail(link->runtime, "ACE GATT characteristic write callback timed out");
        return false;
    }
    return check_status(link, event.status, "ACE GATT characteristic write reported failure");
}

static bool receive_echo(struct gatt_link *link, const uint8_t challenge[CHALLENGE_SIZE],
                         bool write_pending)
{
    struct ace_frame_receiver receiver;
    struct ace_frame_record record;
    struct gatt_event event;
    bool echo_complete = false;
    ace_frame_receiver_init(&receiver, FRAGMENT_TIMEOUT_MS);
    while (write_pending || !echo_complete) {
        double deadline = link->deadline;
        if (receiver.pending)
            deadline = earlier(deadline, receiver.started_ms + FRAGMENT_TIMEOUT_MS);
        if (!next_event(link, &event, deadline, false)) {
            ace_fail(link->runtime, receiver.pending && deadline < link->deadline
                         ? "ACE echo reassembly timed out"
                         : "ACE echo or final characteristic write callback timed out");
            return false;
        }
        if (event.kind == EVENT_WRITTEN) {
            if (!check_status(link, event.status, "ACE final characteristic write reported failure"))
                return false;
            write_pending = false;
            continue;
        }
        if (event.kind != EVENT_NOTIFY)
            continue;
        if (!check_status(link, event.status, "ACE echo notification has invalid data"))
            return false;
        ++link->round->echo_fragments;
        enum ace_frame_result result = ace_frame_push(&receiver, event.timestamp,
            link->round->software_mtu, event.detail.notification.bytes,
            event.detail.notification.size, &record);
        if (result == ACE_FRAME_OK)
            continue;
        if (result != ACE_FRAME_COMPLETE) {
            ace_fail(link->runtime, ace_frame_error(result));
            return false;
        }
        if (echo_complete || record.kind != ACE_FRAME_ECHO || record.sequence != 1 ||
            record.size != CHALLENGE_SIZE || memcmp(record.payload, challenge, CHALLENGE_SIZE) != 0) {
            ace_fail(link->runtime, "ACE echo did not match the challenge");
            return false;
        }
        echo_complete = true;
    }
    return true;
}

static bool exchange(struct gatt_link *link, bool response)
{
    uint8_t challenge[CHALLENGE_SIZE];
    uint8_t wire[ACE_FRAME_MAX_VALUE];
    struct ace_frame_sender sender;
    uint16_t mtu = link->round->software_mtu;
    if (!fill_challenge(link, challenge))
        return false;
    enum ace_frame_result encoded =
        ace_frame_encode(&sender, mtu, ACE_FRAME_CHALLENGE, 1, challenge, sizeof challenge);
    if (encoded != ACE_FRAME_OK) {
        ace_fail(link->runtime, ace_frame_error(encoded));
        return false;
    }
    for (size_t i = 0; i < sender.count; ++i) {
        if (!ready_for_request(link))
            return false;
        bool final = i + 1 == sender.count;
        /* The peripheral may send the entire echo before the final write returns. */
        set_phase(link, final ? (response ? PHASE_FINAL_WRITE : PHASE_ECHO)
                              : (response ? PHASE_WRITE : PHASE_LINK));
        size_t wire_size = ace_frame_fragment(&sender, i, wire);
        if (!write_fragment(link, wire, wire_size, response))
            return false;
        ++link->round->challenge_fragments;
        if (response && !final && !wait_write(link))
            return false;
    }
    return receive_echo(link, challenge, response);
}

static bool send_ack(struct gatt_link *link, bool response)
{
    if (!ready_for_request(link))
        return false;
    struct ace_frame_sender sender;
    uint8_t wire[ACE_FRAME_MAX_VALUE];
    enum ace_frame_result encoded =
        ace_frame_encode(&sender, link->round->software_mtu, ACE_FRAME_ACK, 2, NULL, 0);
    if (encoded != ACE_FRAME_OK) {
        ace_fail(link->runtime, ace_frame_error(encoded));
        return false;
    }
    set_phase(link, response ? PHASE_WRITE : PHASE_LINK);
    size_t wire_size = ace_frame_fragment(&sender, 0, wire);
    if (!write_fragment(link, wire, wire_size, response))
        return false;
    ++link->round->ack_fragments;
    return !response || wait_write(link);
}

static void drain_teardown_events(struct gatt_link *link)
{
    struct gatt_event event;
    for (size_t i = 0; i < EVENT_CAPACITY && pop_event(&event); ++i) {
        if (!matches_event(link, &event))
            continue;
        if (((link->window & PHASE_MASK) == PHASE_SUBSCRIBE ||
                  (link->window & PHASE_MASK) == PHASE_RAW_SUBSCRIBE) &&
                 event.kind == EVENT_DESCRIPTOR_WRITTEN) {
            link->subscribed = event.status == 0;
            set_phase(link, PHASE_LINK);
        }
    }
}

static const char *wait_for_unsubscribe(struct gatt_link *link, double deadline)
{
    struct ace_runtime diagnostic = {0};
    struct gatt_event event;
    while (true) {
        if (queue_faulted(link))
            return "ACE GATT callback queue overflow during notification unsubscribe";
        double now = ace_now_ms();
        if (now < 0)
            return "cannot read monotonic clock";
        if (now >= deadline)
            break;
        if (!pop_event(&event)) {
            if (!ace_poll(&diagnostic, deadline, true))
                break;
            continue;
        }
        if (!matches_event(link, &event))
            continue;
        if (event.kind == EVENT_CONNECTION)
            return "ACE link closed during notification unsubscribe";
        if (event.kind != EVENT_DESCRIPTOR_WRITTEN)
            continue;
        if (event.timestamp < 0)
            return "cannot timestamp ACE GATT callback";
        if (event.timestamp > deadline)
            break;
        link->round->unsubscribe_callback_received = true;
        link->round->unsubscribe_callback_status = event.status;
        return event.status == 0 ? NULL : "ACE CCCD unsubscribe callback reported failure";
    }
    return diagnostic.error ? diagnostic.error : "ACE CCCD unsubscribe callback timed out";
}

static void unsubscribe(struct gatt_link *link)
{
    struct ace_gatt_round *round = link->round;
    double started = ace_now_ms();
    set_phase(link, PHASE_UNSUBSCRIBE);
    round->unsubscribe_attempted = true;
    round->unsubscribe_status = set_notification(link, false);
    round->unsubscribe_error = round->unsubscribe_status == 0
        ? wait_for_unsubscribe(link, started + UNSUBSCRIBE_GRACE_MS)
        : "aceBT_bleSetNotification disable failed";
    set_phase(link, PHASE_LINK);
    round->unsubscribe_ms = diagnostic_elapsed_ms(started);
}

static void wait_for_disconnect(struct gatt_link *link)
{
    struct gatt_event event;
    struct ace_runtime *runtime = link->runtime;
    double started = ace_now_ms();
    if (link->connecting && link->connect_accepted)
        wait_event(link, EVENT_CONNECTION, &event, started + PENDING_CONNECTION_GRACE_MS, true);

    /* A peer may already have disconnected while an earlier stage failed. */
    drain_teardown_events(link);
    if (link->connecting && link->connect_accepted)
        link->round->cleanup_error = "pending ACE connection teardown unconfirmed";

    double unsubscribe_ms = 0;
    if (link->subscribed && link->conn && !link->disconnected) {
        unsubscribe(link);
        if (link->round->unsubscribe_ms > 0)
            unsubscribe_ms = link->round->unsubscribe_ms;
        drain_teardown_events(link);
    }
    link->round->peer_closed_before_disconnect = link->disconnected;
    if (link->conn && !link->disconnected) {
        set_phase(link, PHASE_DISCONNECT);
        double deadline = ace_now_ms() + DISCONNECT_GRACE_MS;
        aceBT_status_t status = runtime->api->disconnect(link->conn);
        if (status != 0) {
            link->round->cleanup_error = "aceBT_bleDisconnect failed";
            record_failure(link, ACE_FAILURE_SESSION, status, ACE_FAILURE_NO_STATE);
        }
        bool reported = status == 0 && wait_event(link, EVENT_CONNECTION, &event, deadline, true);
        if (!link->round->cleanup_error && (!reported || !link->disconnected))
            link->round->cleanup_error = "ACE disconnect callback did not confirm closure";
    }
    /* The optional CCCD wait must not consume the round's disconnect budget. */
    double unsubscribe_grace = earlier(unsubscribe_ms, UNSUBSCRIBE_GRACE_MS);
    if (link->disconnected && link->disconnected_at > link->deadline + unsubscribe_grace)
        ace_fail(runtime, "ACE GATT round deadline elapsed before disconnect");
    link->round->disconnect_ms = ace_elapsed_ms(runtime, started);
    if (link->round->disconnect_ms >= 0)
        link->round->disconnect_ms -= unsubscribe_ms;
    set_phase(link, PHASE_OFF);
    atomic_store_explicit(&callback_conn, NULL, memory_order_release);
}

static bool start_link(struct gatt_link *link, const struct ace_gatt_options *options,
                       double cold_started_at, bool raw)
{
    struct ace_runtime *runtime = link->runtime;
    struct ace_gatt_round *round = link->round;
    round->discover_all = options->discover_all;
    round->skip_discover = options->skip_discover;
    if (!connect_link(link)) {
        record_failure(link, ACE_FAILURE_SESSION, ACE_FAILURE_NO_STATUS, ACE_FAILURE_NO_STATE);
        return false;
    }
    link->setting_up = true;
    if (!ready_for_request(link) || !configure_conn_param(link, options->conn_param))
        return false;
    double started = ace_now_ms();
    bool discovered = discover_control(link);
    round->discover_ms = ace_elapsed_ms(runtime, started);
    if (!discovered || options->skip_discover)
        return discovered;
    if (!configure_mtu(link, options))
        return false;
    if (raw)
        atomic_store_explicit(&att_mtu, round->software_mtu, memory_order_relaxed);
    started = ace_now_ms();
    bool subscribed = subscribe(link, raw);
    round->subscribe_ms = ace_elapsed_ms(runtime, started);
    if (subscribed)
        round->cold_start_ms = diagnostic_elapsed_ms(cold_started_at);
    bool ready = subscribed && ready_for_request(link);
    link->setting_up = false;
    return ready;
}

static struct gatt_link new_link(struct ace_runtime *runtime, const aceBT_bdAddr_t *target,
                                 struct ace_gatt_round *round, double deadline)
{
    return (struct gatt_link) {
        .runtime = runtime,
        .round = round,
        .address = *target,
        .window = ++next_round << ROUND_SHIFT,
        .deadline = deadline
    };
}

static void close_link(struct gatt_link *link)
{
    struct ace_runtime *runtime = link->runtime;
    struct ace_gatt_round *round = link->round;
    wait_for_disconnect(link);
    if (link->cloned) {
        aceBT_status_t status = runtime->api->cleanup_service(link->cloned, 1);
        if (status != 0 && !round->cleanup_error) {
            round->cleanup_error = "aceBT_bleCleanupGattService failed";
            record_failure(link, ACE_FAILURE_SESSION, status, ACE_FAILURE_NO_STATE);
        }
    }
    if (round->cleanup_error)
        ace_fail(runtime, round->cleanup_error);
    queue_ok(link);
    ace_stop_requested(runtime);
}

int ace_gatt_run(struct ace_runtime *runtime, const aceBT_bdAddr_t *target,
                 const struct ace_gatt_options *options, struct ace_gatt_round *round,
                 double cold_started_at, double deadline)
{
    struct gatt_link link = new_link(runtime, target, round, deadline);
    if (start_link(&link, options, cold_started_at, false) && !options->skip_discover) {
        double started = ace_now_ms();
        bool echoed = exchange(&link, options->write_with_response);
        round->echo_ms = ace_elapsed_ms(runtime, started);
        if (echoed)
            send_ack(&link, options->write_with_response);
    }
    close_link(&link);
    return runtime->error == NULL ? 0 : -1;
}

bool ace_gatt_open_link(struct ace_runtime *runtime, const aceBT_bdAddr_t *target,
                        const struct ace_gatt_options *options, struct ace_gatt_round *round,
                        double cold_started_at, double deadline)
{
    ipc_link = new_link(runtime, target, round, deadline);
    if (!start_link(&ipc_link, options, cold_started_at, true))
        return false;
    ipc_link.deadline = DBL_MAX;
    return ipc_link.subscribed;
}

bool ace_gatt_write_att(const uint8_t *bytes, size_t size, bool response, aceBT_status_t *status,
                        double deadline)
{
    struct gatt_link *link = &ipc_link;
    if (!able_to_run(link, deadline) || !ready_for_request(link))
        return false;
    unsigned int mtu = atomic_load_explicit(&att_mtu, memory_order_acquire);
    if (!size || size > 512 || mtu < 23 || size > mtu - 3) {
        *status = -11;
        return true;
    }
    uint8_t copy[512];
    memcpy(copy, bytes, size);
    set_phase(link, PHASE_RAW_WRITE);
    *status = write_value(link, copy, size, response);
    if (*status == 0 && response) {
        struct gatt_event event;
        if (!wait_event(link, EVENT_WRITTEN, &event, deadline, false)) {
            if (!link->disconnected)
                ace_fail(link->runtime, "ACE GATT characteristic write callback timed out");
            return false;
        }
        *status = event.status;
    }
    set_phase(link, PHASE_RAW_IDLE);
    return ready_for_request(link);
}

static enum ace_gatt_att_event pop_att(unsigned int window, uint8_t bytes[512], size_t *size,
                                      uint16_t *mtu)
{
    for (size_t i = 0; i < ATT_EVENT_CAPACITY; ++i) {
        unsigned int cursor = atomic_load_explicit(&att_read, memory_order_relaxed);
        struct att_slot *slot = &att_queue[cursor & (ATT_EVENT_CAPACITY - 1)];
        if (!atomic_load_explicit(&slot->ready, memory_order_acquire))
            break;
        uint16_t value = slot->value;
        enum ace_gatt_att_event kind = slot->kind;
        bool current = window && event_round(slot->window) == event_round(window);
        size_t byte_count = kind == ACE_GATT_ATT_NOTIFY ? value : 0;
        if (current && kind == ACE_GATT_ATT_NOTIFY) {
            if (byte_count)
                att_copy(cursor, bytes, NULL, byte_count, false);
            *size = byte_count;
        } else if (current) {
            *mtu = value;
        }
        atomic_store_explicit(&slot->ready, false, memory_order_relaxed);
        atomic_store_explicit(&att_read, att_advance(cursor, byte_count), memory_order_release);
        if (current)
            return kind;
    }
    return ACE_GATT_ATT_NONE;
}

enum ace_gatt_att_event ace_gatt_next_att(uint8_t bytes[512], size_t *size, uint16_t *mtu)
{
    struct gatt_link *link = &ipc_link;
    if (!link->runtime)
        return ACE_GATT_ATT_NONE;
    bool ready = ready_for_request(link);
    if (link->disconnected)
        return ACE_GATT_ATT_DISCONNECTED;
    if (!ready)
        return ACE_GATT_ATT_FAILED;
    return pop_att(link->window, bytes, size, mtu);
}

void ace_gatt_close_link(void)
{
    if (!ipc_link.runtime)
        return;
    close_link(&ipc_link);
    /* Discard bytes from the closed phase without racing late publishers. */
    pop_att(0, NULL, NULL, NULL);
    ipc_link = (struct gatt_link) {0};
}

static void print_uuid_fields(FILE *stream, const aceBT_uuid_t *uuid)
{
    fputs("\"uuid_hex\":\"", stream);
    for (size_t i = 0; i < sizeof uuid->uu; ++i)
        fprintf(stream, "%02x", (unsigned int)uuid->uu[i]);
    fprintf(stream, "\",\"type\":%" PRIu32, uuid->type);
}

static void print_service_summary(FILE *stream, const struct ace_gatt_service_summary *service)
{
    if (!service->present) {
        fputs("null", stream);
        return;
    }
    fputc('{', stream);
    print_uuid_fields(stream, &service->uuid);
    fprintf(stream, ",\"service_type\":%" PRIu32 ",\"no_chars\":%u,\"no_included\":%u"
                    ",\"no_descriptors\":%u}",
            service->service_type, (unsigned int)service->no_chars,
            (unsigned int)service->no_included, (unsigned int)service->no_descriptors);
}

static void print_char_summary(FILE *stream, const struct ace_gatt_char_summary *characteristic)
{
    if (!characteristic->present) {
        fputs("null", stream);
        return;
    }
    fputc('{', stream);
    print_uuid_fields(stream, &characteristic->uuid);
    fprintf(stream, ",\"has_inline_desc\":%u,\"is_notify\":%u,\"no_descriptors\":%u"
                    ",\"inline_desc\":{",
            (unsigned int)characteristic->has_inline_desc, (unsigned int)characteristic->is_notify,
            (unsigned int)characteristic->no_descriptors);
    print_uuid_fields(stream, &characteristic->inline_uuid);
    fputs("}}", stream);
}

static void print_desc_summary(FILE *stream, const struct ace_gatt_desc_summary *desc)
{
    if (!desc->present) {
        fputs("null", stream);
        return;
    }
    fputc('{', stream);
    print_uuid_fields(stream, &desc->uuid);
    fprintf(stream, ",\"is_notify\":%u}", (unsigned int)desc->is_notify);
}

static void print_db_summary(FILE *stream, const struct ace_gatt_db_summary *summary)
{
    if (!summary->present) {
        fputs("null", stream);
        return;
    }
    fprintf(stream, "{\"count\":%" PRIu32 ",\"first_service\":", summary->count);
    print_service_summary(stream, &summary->services[0]);
    fputs(",\"matched_service\":", stream);
    print_service_summary(stream, &summary->matched_service);
    fputs(",\"services\":[", stream);
    for (size_t i = 0; i < ACE_GATT_SERVICE_SUMMARY_CAP && summary->services[i].present; ++i) {
        if (i)
            fputc(',', stream);
        print_service_summary(stream, &summary->services[i]);
    }
    fputc(']', stream);
    fputs(",\"first_char\":", stream);
    print_char_summary(stream, &summary->first_char);
    fputs(",\"matched_char\":", stream);
    print_char_summary(stream, &summary->matched_char);
    fputs(",\"first_desc\":", stream);
    print_desc_summary(stream, &summary->first_desc);
    fputs(",\"matched_desc\":", stream);
    print_desc_summary(stream, &summary->matched_desc);
    fputs(",\"offending_desc\":", stream);
    print_desc_summary(stream, &summary->offending_desc);
    fputc('}', stream);
}

static void print_optional_int(FILE *stream, const char *name, bool present, int32_t value)
{
    fprintf(stream, ",\"%s\":", name);
    if (present)
        fprintf(stream, "%" PRId32, value);
    else
        fputs("null", stream);
}

static void print_connect_callback(FILE *stream, const char *name,
                                   const struct ace_gatt_connect_callback *callback)
{
    fprintf(stream, ",\"%s_status\":", name);
    if (callback->received)
        fprintf(stream, "%" PRId32 ",\"%s_state\":%" PRIu32,
                callback->status, name, callback->state);
    else
        fprintf(stream, "null,\"%s_state\":null", name);
}

void ace_gatt_print_round(FILE *stream, const struct ace_gatt_round *round)
{
    fprintf(stream, ",\"discover_mode\":\"%s\",\"skip_discover\":%s,\"scan_ms\":%.3f"
                    ",\"connect_ms\":%.3f,\"conn_param_ms\":%.3f,\"cold_start_ms\":%.3f,\"mtu_ms\":%.3f"
                    ",\"discover_ms\":%.3f,\"discover_svc_ms\":%.3f,\"get_db_ms\":%.3f"
                    ",\"discover_svc_call_ms\":%.3f,\"get_db_call_ms\":%.3f"
                    ",\"subscribe_ms\":%.3f,\"echo_ms\":%.3f,\"unsubscribe_ms\":%.3f"
                    ",\"disconnect_ms\":%.3f,\"negotiated_mtu\":%u,\"software_mtu\":%u"
                    ",\"challenge_fragments\":%zu,\"echo_fragments\":%zu,\"ack_fragments\":%zu"
                    ",\"cleanup_error\":",
            round->skip_discover ? "cache-only" : (round->discover_all ? "all" : "uuid"),
            round->skip_discover ? "true" : "false", round->scan_ms, round->connect_ms,
            round->conn_param_ms, round->cold_start_ms, round->mtu_ms,
            round->discover_ms, round->discover_svc_ms, round->get_db_ms,
            round->discover_svc_call_ms, round->get_db_call_ms, round->subscribe_ms, round->echo_ms,
            round->unsubscribe_ms, round->disconnect_ms, (unsigned int)round->negotiated_mtu,
            (unsigned int)round->software_mtu, round->challenge_fragments,
            round->echo_fragments, round->ack_fragments);
    if (round->cleanup_error)
        fprintf(stream, "\"%s\"", round->cleanup_error);
    else
        fputs("null", stream);
    fprintf(stream, ",\"connect_attempts\":%u,\"connect_retry_count\":%u",
            round->connect_attempts, round->connect_attempts ? round->connect_attempts - 1 : 0);
    print_connect_callback(stream, "connect_callback", &round->connect_callback);
    print_connect_callback(stream, "first_connect_error", &round->first_connect_error);
    fprintf(stream, ",\"conn_param_attempted\":%s,\"conn_param_callback_received\":%s",
            round->conn_param_attempted ? "true" : "false",
            round->conn_param_callback_received ? "true" : "false");
    print_optional_int(stream, "conn_param_status", round->conn_param_attempted,
                       round->conn_param_status);
    print_optional_int(stream, "conn_param_callback_status", round->conn_param_callback_received,
                       round->conn_param_callback_status);
    fprintf(stream, ",\"mtu_requested\":%s,\"mtu_callback_received\":%s"
                    ",\"unsubscribe_attempted\":%s,\"unsubscribe_callback_received\":%s",
            round->mtu_requested ? "true" : "false",
            round->mtu_callback_received ? "true" : "false",
            round->unsubscribe_attempted ? "true" : "false",
            round->unsubscribe_callback_received ? "true" : "false");
    print_optional_int(stream, "mtu_request_status", round->mtu_requested, round->mtu_request_status);
    print_optional_int(stream, "mtu_callback_status", round->mtu_callback_received,
                       round->mtu_callback_status);
    print_optional_int(stream, "mtu_callback_value", round->mtu_callback_received,
                       round->mtu_callback_value);
    print_optional_int(stream, "get_mtu_status", round->get_mtu_attempted, round->get_mtu_status);
    print_optional_int(stream, "get_mtu_value", round->get_mtu_attempted && round->get_mtu_status == 0,
                       round->get_mtu_value);
    print_optional_int(stream, "unsubscribe_status", round->unsubscribe_attempted,
                       round->unsubscribe_status);
    print_optional_int(stream, "unsubscribe_callback_status", round->unsubscribe_callback_received,
                       round->unsubscribe_callback_status);
    fputs(",\"unsubscribe_error\":", stream);
    if (round->unsubscribe_error)
        fprintf(stream, "\"%s\"", round->unsubscribe_error);
    else
        fputs("null", stream);
    fputs(",\"db_reject_reason\":", stream);
    if (round->db_reject_reason)
        fprintf(stream, "\"%s\"", round->db_reject_reason);
    else
        fputs("null", stream);
    fputs(",\"db_summary\":", stream);
    print_db_summary(stream, &round->db_summary);
}
