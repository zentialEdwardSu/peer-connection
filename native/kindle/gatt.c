#define _POSIX_C_SOURCE 200809L

#include "gatt.h"
#include "ace_runtime.h"

#include <float.h>
#include <stdatomic.h>
#include <string.h>

enum {
    EVENT_CAPACITY = 32,
    MAX_SERVICES = 32,
    MAX_CHARACTERISTICS = 64,
    MAX_DESCRIPTORS = 16,
    MAX_CONNECT_ATTEMPTS = 3,
    CONNECT_RETRY_BACKOFF_MS = 200,
    CONNECT_CALLBACK_BUDGET_MS = 200,
    CONN_PARAM_TIMEOUT_MS = 20,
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
    EVENT_WRITTEN
};

/* The queue owns the snapshot until the control thread can rebase it.
 * The rejection reason, if present, refers to a string literal.
 */
struct database_snapshot {
    aceBT_bleGattService_t service;
    aceBT_bleGattsCharRec_t control;
    aceBT_bleGattDescriptor_t descriptors[MAX_DESCRIPTORS];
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

static const char *copy_database(struct database_snapshot *snapshot,
                                 const aceBT_bleGattService_t *services, uint32_t count)
{
    if (!count)
        return "empty_db";
    if (!services)
        return "services_null";
    if (count > MAX_SERVICES)
        return "services_limit";
    const aceBT_bleGattService_t *service = NULL;
    for (uint32_t i = 0; i < count; ++i) {
        if (!same_uuid(&services[i].uuid, &service_uuid))
            continue;
        if (service)
            return "service_duplicate";
        service = &services[i];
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
        if (same_uuid(&characteristic->value.uuid, &control_uuid)) {
            if (control)
                return "control_duplicate";
            control = characteristic;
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
    unsigned int matched_cccd = 0;
    for (unsigned int i = 0; i < value->no_descriptors; ++i) {
        if (!source)
            return "descriptors_short";
        if (source->is_notify) {
            if (!is_cccd(&source->uuid)) {
                return expanded_cccd_with_short_type(&source->uuid) ? "notify_cccd_type16_expanded"
                                                                    : "notify_uuid_not_cccd";
            }
            ++matched_cccd;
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
            return expanded_cccd_with_short_type(&unflagged_cccd->uuid)
                ? "notify_cccd_type16_expanded" : "desc_is_notify_zero";
        }
        return "notify_cccd_missing";
    }
    if (matched_cccd > 1)
        return "notify_cccd_duplicate";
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
    if (phase != PHASE_RAW_SUBSCRIBE && phase != PHASE_UNSUBSCRIBE)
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
    if (phase != PHASE_RAW_WRITE ||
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
    if (!raw_phase(phase) || !same_uuid(&value.uuid, &control_uuid))
        return;
    unsigned int mtu = atomic_load_explicit(&att_mtu, memory_order_acquire);
    if (!value.blob_data || !value.blob_size || value.blob_size > 512 ||
        mtu < 23 || value.blob_size > mtu - 3) {
        mark_round(&malformed_att_round, window);
        return;
    }
    queue_att(window, ACE_GATT_ATT_NOTIFY, value.blob_size, value.blob_data);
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

bool ace_gatt_register(struct ace_runtime *runtime)
{
    if (ace_stop_requested(runtime))
        return false;
    registered = runtime->api->gatt_register(runtime->session, &callbacks) == 0;
    if (!registered)
        ace_fail(runtime, "aceBT_bleRegisterGattClient failed");
    return registered;
}

void ace_gatt_deregister(struct ace_runtime *runtime)
{
    if (!registered)
        return;
    registered = false;
    if (runtime->api->gatt_deregister(runtime->session) != 0)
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

static void fail_on_link_loss(struct gatt_link *link)
{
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
    if (event->status != 0 && !link->round->cleanup_error)
        link->round->cleanup_error = "ACE disconnect callback reported failure";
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
    return event->window == link->window;
}

static bool ready_for_request(struct gatt_link *link)
{
    if (link->disconnected || !able_to_run(link, link->deadline))
        return false;
    struct gatt_event event;
    for (size_t i = 0; i < EVENT_CAPACITY && pop_event(&event); ++i) {
        if (event.kind == EVENT_CONNECTION && matches_event(link, &event)) {
            fail_on_link_loss(link);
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
            fail_on_link_loss(link);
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
    if (status != 0)
        ace_fail(link->runtime, failure);
    return link->runtime->error == NULL;
}

static void read_inline_connect_callback(struct gatt_link *link)
{
    struct gatt_event event;
    for (size_t i = 0; i < EVENT_CAPACITY && link->connecting && pop_event(&event); ++i) {
        if (event.kind == EVENT_CONNECTION && matches_event(link, &event))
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
    struct ace_runtime *runtime = link->runtime;
    unsigned int attempts = 0;
    atomic_store_explicit(&callback_peer_low, address_low(&link->address), memory_order_relaxed);
    atomic_store_explicit(&callback_peer_high, address_high(&link->address), memory_order_relaxed);
    while (true) {
        link->connecting = true;
        link->connect_accepted = false;
        ++attempts;
        set_phase(link, PHASE_CONNECT);
        aceBT_status_t status = runtime->api->connect(runtime->session, &link->address,
                                                      0, 0, false, 10);
        if (status != 0) {
            ace_fail(runtime, "aceBt_bleConnect failed");
            read_inline_connect_callback(link);
            break;
        }
        link->connect_accepted = true;

        struct gatt_event event;
        if (!wait_event(link, EVENT_CONNECTION, &event, link->deadline, false)) {
            if (runtime->error == NULL && !ace_stop_requested(runtime))
                ace_fail(runtime, "ACE connection callback timed out");
            break;
        }
        uint32_t state = event.detail.connection.state;
        if (state == ACE_BT_CONNECTION_CONNECTED && event.status == 0 && link->conn) {
            set_phase(link, PHASE_LINK);
            return runtime->error == NULL;
        }
        bool retryable = state == ACE_BT_CONNECTION_DISCONNECTED ||
                         (state == ACE_BT_CONNECTION_CONNECTED && event.status != 0 && !event.conn);
        if (!retryable || attempts == MAX_CONNECT_ATTEMPTS ||
            !wait_for_connect_retry(link)) {
            if (runtime->error == NULL && !ace_stop_requested(runtime))
                ace_fail(runtime, "ACE connection callback reported failure");
            break;
        }
    }
    return false;
}

static bool configure_conn_param(struct gatt_link *link)
{
    struct ace_runtime *runtime = link->runtime;
    double deadline = earlier(link->deadline, ace_now_ms() + CONN_PARAM_TIMEOUT_MS);
    set_phase(link, PHASE_CONN_PARAM);
    if (runtime->api->set_conn_param(runtime->session, &link->address, 1) == 0) {
        struct gatt_event event;
        wait_event(link, EVENT_CONN_PARAM, &event, deadline, false);
    }
    set_phase(link, PHASE_LINK);
    return ready_for_request(link);
}

static bool mtu_valid(int32_t mtu)
{
    return mtu >= 23 && mtu <= 517;
}

static bool configure_mtu(struct gatt_link *link)
{
    if (!ready_for_request(link))
        return false;
    struct ace_runtime *runtime = link->runtime;
    double deadline = earlier(link->deadline, ace_now_ms() + MTU_TIMEOUT_MS);
    int32_t mtu = 0;
    set_phase(link, PHASE_MTU);
    if (runtime->api->request_mtu(link->conn, 247) == 0) {
        struct gatt_event event;
        if (!wait_event(link, EVENT_MTU, &event, deadline, false)) {
            set_phase(link, PHASE_LINK);
            ace_fail(runtime, "ACE MTU callback timed out");
            return false;
        }
        if (event.status == 0)
            mtu = event.detail.mtu;
    }
    set_phase(link, PHASE_LINK);
    if (!mtu_valid(mtu) && ready_for_request(link) &&
        runtime->api->get_mtu(runtime->session, link->conn, &mtu) != 0)
        mtu = 0;
    link->round->software_mtu = mtu_valid(mtu) ? (uint16_t)mtu : 23;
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
    struct gatt_event event;
    set_phase(link, PHASE_DISCOVER);
    if (!check_status(link, runtime->api->discover(link->conn, service_uuid),
                      "aceBT_bleDiscoverPrimaryServicesByUuid failed"))
        return false;
    if (!wait_event(link, EVENT_DISCOVERED, &event, link->deadline, false)) {
        ace_fail(runtime, "ACE service discovery callback timed out");
        return false;
    }
    if (!check_status(link, event.status, "ACE service discovery callback reported failure") ||
        !ready_for_request(link))
        return false;

    set_phase(link, PHASE_DATABASE);
    if (!check_status(link, runtime->api->get_service(link->conn, service_uuid),
                      "aceBT_bleGetServiceByUuid failed"))
        return false;
    if (!wait_event(link, EVENT_DATABASE, &event, link->deadline, false)) {
        ace_fail(runtime, "ACE GATT database callback timed out");
        return false;
    }
    struct database_snapshot *snapshot = &event.detail.database;
    if (snapshot->reject_reason) {
        ace_fail(runtime, "ACE GATT database has an unsupported bootstrap service");
        return false;
    }
    if (!ready_for_request(link))
        return false;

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

static bool subscribe(struct gatt_link *link)
{
    set_phase(link, PHASE_RAW_SUBSCRIBE);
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
    set_phase(link, PHASE_RAW_IDLE);
    return check_status(link, event.status, "ACE CCCD write callback reported failure");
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

static void drain_teardown_events(struct gatt_link *link)
{
    struct gatt_event event;
    for (size_t i = 0; i < EVENT_CAPACITY && pop_event(&event); ++i) {
        if (!matches_event(link, &event))
            continue;
        if ((link->window & PHASE_MASK) == PHASE_RAW_SUBSCRIBE &&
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
        return event.status == 0 ? NULL : "ACE CCCD unsubscribe callback reported failure";
    }
    return diagnostic.error ? diagnostic.error : "ACE CCCD unsubscribe callback timed out";
}

static double unsubscribe(struct gatt_link *link)
{
    struct ace_gatt_round *round = link->round;
    double started = ace_now_ms();
    set_phase(link, PHASE_UNSUBSCRIBE);
    round->unsubscribe_error = set_notification(link, false) == 0
        ? wait_for_unsubscribe(link, started + UNSUBSCRIBE_GRACE_MS)
        : "aceBT_bleSetNotification disable failed";
    set_phase(link, PHASE_LINK);
    return diagnostic_elapsed_ms(started);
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
        double elapsed = unsubscribe(link);
        if (elapsed > 0)
            unsubscribe_ms = elapsed;
        drain_teardown_events(link);
    }
    link->round->peer_closed_before_disconnect = link->disconnected;
    if (link->conn && !link->disconnected) {
        set_phase(link, PHASE_DISCONNECT);
        double deadline = ace_now_ms() + DISCONNECT_GRACE_MS;
        aceBT_status_t status = runtime->api->disconnect(link->conn);
        if (status != 0)
            link->round->cleanup_error = "aceBT_bleDisconnect failed";
        bool reported = status == 0 && wait_event(link, EVENT_CONNECTION, &event, deadline, true);
        if (!link->round->cleanup_error && (!reported || !link->disconnected))
            link->round->cleanup_error = "ACE disconnect callback did not confirm closure";
    }
    /* The optional CCCD wait must not consume the round's disconnect budget. */
    double unsubscribe_grace = earlier(unsubscribe_ms, UNSUBSCRIBE_GRACE_MS);
    if (link->disconnected && link->disconnected_at > link->deadline + unsubscribe_grace)
        ace_fail(runtime, "ACE GATT round deadline elapsed before disconnect");
    set_phase(link, PHASE_OFF);
    atomic_store_explicit(&callback_conn, NULL, memory_order_release);
}

static bool start_link(struct gatt_link *link)
{
    struct ace_gatt_round *round = link->round;
    if (!connect_link(link))
        return false;
    link->setting_up = true;
    if (!ready_for_request(link) || !configure_conn_param(link) ||
        !discover_control(link) || !configure_mtu(link))
        return false;
    atomic_store_explicit(&att_mtu, round->software_mtu, memory_order_relaxed);
    bool ready = subscribe(link) && ready_for_request(link);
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
        if (status != 0 && !round->cleanup_error)
            round->cleanup_error = "aceBT_bleCleanupGattService failed";
    }
    if (round->cleanup_error)
        ace_fail(runtime, round->cleanup_error);
    queue_ok(link);
    ace_stop_requested(runtime);
}

bool ace_gatt_open_link(struct ace_runtime *runtime, const aceBT_bdAddr_t *target,
                        struct ace_gatt_round *round,
                        double deadline)
{
    ipc_link = new_link(runtime, target, round, deadline);
    if (!start_link(&ipc_link))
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
