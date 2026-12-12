#include "framing.h"

#include <string.h>

/* Keep the wire format and receiver semantics in sync with peer_proto::bootstrap. */
enum {
    VERSION_FLAGS = 0x10,
    HEADER_SIZE = 6,
    LENGTH_SIZE = 2,
    MIN_MTU = 23,
    ATT_OVERHEAD = 3,
    MIN_STRIDE = MIN_MTU - ATT_OVERHEAD - HEADER_SIZE,
    MAX_FRAGMENTS = (ACE_FRAME_ENVELOPE_SIZE + MIN_STRIDE - 1) / MIN_STRIDE
};

_Static_assert(MAX_FRAGMENTS <= UINT8_MAX, "fragment count fits in the header");
_Static_assert(sizeof(struct ace_frame_receiver) + sizeof(struct ace_frame_record) <= 8192,
               "receiver storage fits the protocol limit");

size_t ace_frame_value_limit(uint16_t mtu)
{
    if (mtu < MIN_MTU)
        return 0;
    size_t limit = (size_t)mtu - ATT_OVERHEAD;
    return limit < ACE_FRAME_MAX_VALUE ? limit : ACE_FRAME_MAX_VALUE;
}

static bool valid_kind(enum ace_frame_kind kind)
{
    return kind == ACE_FRAME_CHALLENGE || kind == ACE_FRAME_ECHO || kind == ACE_FRAME_ACK;
}

static size_t divide_ceil(size_t size, size_t stride)
{
    return (size + stride - 1) / stride;
}

enum ace_frame_result ace_frame_encode(struct ace_frame_sender *sender, uint16_t mtu,
                                       enum ace_frame_kind kind, uint16_t sequence,
                                       const uint8_t *payload, size_t size)
{
    size_t limit = ace_frame_value_limit(mtu);
    if (!limit)
        return ACE_FRAME_MTU;
    if (!sequence || !valid_kind(kind))
        return ACE_FRAME_MALFORMED;
    if (size > ACE_FRAME_MAX_PAYLOAD)
        return ACE_FRAME_TOO_LARGE;
    if (size && !payload)
        return ACE_FRAME_MALFORMED;

    sender->kind = kind;
    sender->sequence = sequence;
    sender->stride = limit - HEADER_SIZE;
    sender->size = size + LENGTH_SIZE;
    sender->count = divide_ceil(sender->size, sender->stride);
    sender->body[0] = (uint8_t)(size >> 8);
    sender->body[1] = (uint8_t)size;
    if (size)
        memcpy(sender->body + LENGTH_SIZE, payload, size);
    return ACE_FRAME_OK;
}

size_t ace_frame_fragment(const struct ace_frame_sender *sender, size_t index,
                          uint8_t wire[ACE_FRAME_MAX_VALUE])
{
    if (index >= sender->count)
        return 0;
    size_t start = index * sender->stride;
    size_t size = sender->size - start;
    if (size > sender->stride)
        size = sender->stride;

    wire[0] = VERSION_FLAGS;
    wire[1] = (uint8_t)sender->kind;
    wire[2] = (uint8_t)(sender->sequence >> 8);
    wire[3] = (uint8_t)sender->sequence;
    wire[4] = (uint8_t)index;
    wire[5] = (uint8_t)sender->count;
    memcpy(wire + HEADER_SIZE, sender->body + start, size);
    return HEADER_SIZE + size;
}

void ace_frame_receiver_init(struct ace_frame_receiver *receiver, double timeout_ms)
{
    *receiver = (struct ace_frame_receiver){.timeout_ms = timeout_ms};
}

bool ace_frame_expire(struct ace_frame_receiver *receiver, double now_ms)
{
    if (!receiver->pending || now_ms - receiver->started_ms < receiver->timeout_ms)
        return false;
    receiver->pending = false;
    return true;
}

struct ace_fragment {
    enum ace_frame_kind kind;
    uint16_t sequence;
    size_t index;
    size_t count;
    const uint8_t *body;
    size_t size;
};

static enum ace_frame_result parse_fragment(uint16_t mtu, const uint8_t *wire,
                                            size_t size, struct ace_fragment *fragment)
{
    if (size <= HEADER_SIZE || !wire)
        return ACE_FRAME_MALFORMED;
    size_t limit = ace_frame_value_limit(mtu);
    if (!limit)
        return ACE_FRAME_MTU;
    if (size > limit)
        return ACE_FRAME_MALFORMED;

    *fragment = (struct ace_fragment){
        .kind = (enum ace_frame_kind)wire[1],
        .sequence = (uint16_t)((uint16_t)wire[2] << 8 | wire[3]),
        .index = wire[4],
        .count = wire[5],
        .body = wire + HEADER_SIZE,
        .size = size - HEADER_SIZE
    };
    if (wire[0] != VERSION_FLAGS || !valid_kind(fragment->kind) || !fragment->sequence ||
        fragment->index >= fragment->count || fragment->count > MAX_FRAGMENTS ||
        (fragment->index + 1 < fragment->count && fragment->size < MIN_STRIDE))
        return ACE_FRAME_MALFORMED;
    return ACE_FRAME_OK;
}

static enum ace_frame_result add_fragment(struct ace_frame_receiver *receiver,
                                           const struct ace_fragment *fragment,
                                           struct ace_frame_record *record)
{
    struct ace_frame_sender *incoming = &receiver->incoming;
    if (fragment->kind != incoming->kind || fragment->count != incoming->count ||
        fragment->index > receiver->next)
        return ACE_FRAME_MALFORMED;

    if (!receiver->next) {
        if (fragment->size < LENGTH_SIZE)
            return ACE_FRAME_MALFORMED;
        incoming->size = LENGTH_SIZE + ((size_t)fragment->body[0] << 8 | fragment->body[1]);
        if (incoming->size > ACE_FRAME_ENVELOPE_SIZE)
            return ACE_FRAME_TOO_LARGE;
        if (divide_ceil(incoming->size, fragment->size) != fragment->count)
            return ACE_FRAME_MALFORMED;
        incoming->stride = fragment->size;
    }

    const size_t start = fragment->index * incoming->stride;
    size_t size = incoming->size - start;
    if (size > incoming->stride)
        size = incoming->stride;
    uint8_t *destination = incoming->body + start;
    if (fragment->index < receiver->next) {
        return size == fragment->size && memcmp(destination, fragment->body, size) == 0
                   ? ACE_FRAME_OK
                   : ACE_FRAME_CONFLICTING_DUPLICATE;
    }
    if (size != fragment->size)
        return ACE_FRAME_MALFORMED;
    memcpy(destination, fragment->body, size);
    if (++receiver->next < incoming->count)
        return ACE_FRAME_OK;

    record->kind = incoming->kind;
    record->sequence = incoming->sequence;
    record->size = incoming->size - LENGTH_SIZE;
    memcpy(record->payload, incoming->body + LENGTH_SIZE, record->size);
    return ACE_FRAME_COMPLETE;
}

enum ace_frame_result ace_frame_push(struct ace_frame_receiver *receiver, double now_ms,
                                     uint16_t mtu, const uint8_t *wire, size_t size,
                                     struct ace_frame_record *record)
{
    ace_frame_expire(receiver, now_ms);
    struct ace_fragment fragment;
    enum ace_frame_result result = parse_fragment(mtu, wire, size, &fragment);
    if (result != ACE_FRAME_OK)
        return result;
    if (fragment.sequence <= receiver->completed)
        return ACE_FRAME_OK;
    if (receiver->pending && fragment.sequence != receiver->incoming.sequence)
        return ACE_FRAME_IN_PROGRESS;
    if (fragment.sequence != receiver->completed + 1u)
        return ACE_FRAME_MALFORMED;
    if (!receiver->pending) {
        receiver->pending = true;
        receiver->started_ms = now_ms;
        receiver->incoming.kind = fragment.kind;
        receiver->incoming.sequence = fragment.sequence;
        receiver->incoming.count = fragment.count;
        receiver->next = 0;
    }

    result = add_fragment(receiver, &fragment, record);
    if (result == ACE_FRAME_COMPLETE)
        receiver->completed = record->sequence;
    if (result != ACE_FRAME_OK)
        receiver->pending = false;
    return result;
}

const char *ace_frame_error(enum ace_frame_result result)
{
    switch (result) {
    case ACE_FRAME_MTU: return "ATT MTU below 23";
    case ACE_FRAME_TOO_LARGE: return "BLE record payload exceeds 1024 bytes";
    case ACE_FRAME_MALFORMED: return "malformed BLE fragment or record";
    case ACE_FRAME_IN_PROGRESS: return "another BLE record is already in progress";
    case ACE_FRAME_CONFLICTING_DUPLICATE: return "BLE fragment does not match its earlier copy";
    default: return "unexpected BLE framing result";
    }
}
