#ifndef KINDLE_FRAMING_H
#define KINDLE_FRAMING_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ACE_FRAME_MAX_PAYLOAD 1024u
#define ACE_FRAME_MAX_VALUE 512u
#define ACE_FRAME_ENVELOPE_SIZE (ACE_FRAME_MAX_PAYLOAD + 2u)

enum ace_frame_kind {
    ACE_FRAME_CHALLENGE = 1,
    ACE_FRAME_ECHO = 2,
    ACE_FRAME_ACK = 3
};

enum ace_frame_result {
    ACE_FRAME_OK,
    ACE_FRAME_COMPLETE,
    ACE_FRAME_MTU,
    ACE_FRAME_TOO_LARGE,
    ACE_FRAME_MALFORMED,
    ACE_FRAME_IN_PROGRESS,
    ACE_FRAME_CONFLICTING_DUPLICATE
};

struct ace_frame_sender {
    enum ace_frame_kind kind;
    uint16_t sequence;
    size_t stride;
    size_t count;
    size_t size;
    uint8_t body[ACE_FRAME_ENVELOPE_SIZE];
};

struct ace_frame_record {
    enum ace_frame_kind kind;
    uint16_t sequence;
    size_t size;
    uint8_t payload[ACE_FRAME_MAX_PAYLOAD];
};

struct ace_frame_receiver {
    double timeout_ms;
    double started_ms;
    uint16_t completed;
    bool pending;
    struct ace_frame_sender incoming;
    size_t next;
};

size_t ace_frame_value_limit(uint16_t mtu);
enum ace_frame_result ace_frame_encode(struct ace_frame_sender *, uint16_t mtu,
                                       enum ace_frame_kind, uint16_t sequence,
                                       const uint8_t *payload, size_t size);
size_t ace_frame_fragment(const struct ace_frame_sender *, size_t index,
                          uint8_t wire[ACE_FRAME_MAX_VALUE]);
void ace_frame_receiver_init(struct ace_frame_receiver *, double timeout_ms);
bool ace_frame_expire(struct ace_frame_receiver *, double now_ms);
enum ace_frame_result ace_frame_push(struct ace_frame_receiver *, double now_ms,
                                     uint16_t mtu, const uint8_t *wire, size_t size,
                                     struct ace_frame_record *record);
const char *ace_frame_error(enum ace_frame_result);

#endif
