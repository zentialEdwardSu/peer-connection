#include "framing.h"

#include <assert.h>
#include <string.h>

static void round_trip(uint16_t mtu, size_t count)
{
    uint8_t challenge[196];
    uint8_t wire[ACE_FRAME_MAX_VALUE];
    struct ace_frame_sender sender;
    struct ace_frame_receiver receiver;
    struct ace_frame_record record;
    for (size_t i = 0; i < sizeof challenge; ++i)
        challenge[i] = (uint8_t)(i + 1);

    ace_frame_receiver_init(&receiver, 3000);
    assert(ace_frame_encode(&sender, mtu, ACE_FRAME_CHALLENGE, 1, challenge,
                            sizeof challenge) == ACE_FRAME_OK);
    assert(sender.count == count);
    for (size_t i = 0; i < count; ++i) {
        size_t size = ace_frame_fragment(&sender, i, wire);
        assert(size <= ace_frame_value_limit(mtu));
        if (mtu == 23 && i + 1 == count)
            assert(size == 8);
        if (mtu == 206 && i + 1 == count)
            assert(size == 7);
        const uint8_t header[] = {0x10, 1, 0, 1, (uint8_t)i, (uint8_t)count};
        assert(memcmp(wire, header, sizeof header) == 0);
        if (i == 0) {
            assert(wire[6] == 0 && wire[7] == 196);
            assert(wire[8] == challenge[0]);
        }
        assert(ace_frame_push(&receiver, 0, mtu, wire, size, &record) ==
               (i + 1 == count ? ACE_FRAME_COMPLETE : ACE_FRAME_OK));
    }
    assert(ace_frame_fragment(&sender, count, wire) == 0);
    assert(record.kind == ACE_FRAME_CHALLENGE && record.sequence == 1);
    assert(record.size == sizeof challenge);
    assert(memcmp(record.payload, challenge, sizeof challenge) == 0);
}

static void rejects_malformed(void)
{
    struct ace_frame_sender sender;
    struct ace_frame_receiver receiver;
    struct ace_frame_record record;
    uint8_t payload[ACE_FRAME_MAX_PAYLOAD] = {0};
    uint8_t first[ACE_FRAME_MAX_VALUE];
    uint8_t second[ACE_FRAME_MAX_VALUE];
    uint8_t last[ACE_FRAME_MAX_VALUE];
    assert(ace_frame_encode(&sender, 22, ACE_FRAME_ECHO, 1, payload, 40) == ACE_FRAME_MTU);
    assert(ace_frame_encode(&sender, 23, ACE_FRAME_ECHO, 0, payload, 40) == ACE_FRAME_MALFORMED);
    assert(ace_frame_encode(&sender, 23, ACE_FRAME_ECHO, 1, payload,
                            sizeof payload + 1) == ACE_FRAME_TOO_LARGE);
    assert(ace_frame_encode(&sender, 23, ACE_FRAME_ECHO, 1, payload, 40) == ACE_FRAME_OK);
    assert(sender.count == 3);
    size_t first_size = ace_frame_fragment(&sender, 0, first);
    size_t second_size = ace_frame_fragment(&sender, 1, second);
    size_t last_size = ace_frame_fragment(&sender, 2, last);
    ace_frame_receiver_init(&receiver, 3000);

    assert(ace_frame_push(&receiver, 0, 23, first, 6, &record) == ACE_FRAME_MALFORMED);
    assert(ace_frame_push(&receiver, 0, 23, first, first_size - 1, &record) == ACE_FRAME_MALFORMED);
    assert(ace_frame_push(&receiver, 0, 23, first, first_size + 1, &record) == ACE_FRAME_MALFORMED);
    assert(ace_frame_push(&receiver, 0, 23, second, second_size, &record) == ACE_FRAME_MALFORMED);
    assert(ace_frame_push(&receiver, 0, 23, first, first_size, &record) == ACE_FRAME_OK);
    assert(ace_frame_push(&receiver, 0, 23, first, first_size, &record) == ACE_FRAME_OK);
    assert(ace_frame_push(&receiver, 0, 23, last, last_size, &record) == ACE_FRAME_MALFORMED);
    assert(ace_frame_push(&receiver, 0, 23, first, first_size, &record) == ACE_FRAME_OK);
    ++first[8];
    assert(ace_frame_push(&receiver, 0, 23, first, first_size, &record) ==
           ACE_FRAME_CONFLICTING_DUPLICATE);

    first[6] = 4;
    first[7] = 1;
    assert(ace_frame_push(&receiver, 0, 23, first, first_size, &record) == ACE_FRAME_TOO_LARGE);
    assert(ace_frame_encode(&sender, 23, ACE_FRAME_ECHO, 1, payload,
                            sizeof payload) == ACE_FRAME_OK);
    assert(sender.count == 74);
    for (size_t i = 0; i < sender.count; ++i) {
        size_t size = ace_frame_fragment(&sender, i, first);
        if (i + 1 == sender.count)
            assert(size == 10);
        assert(ace_frame_push(&receiver, 0, 23, first, size, &record) ==
               (i + 1 < sender.count ? ACE_FRAME_OK : ACE_FRAME_COMPLETE));
    }
    assert(record.size == sizeof payload);
    assert(memcmp(record.payload, payload, sizeof payload) == 0);
}

static void times_out_and_encodes_ack(void)
{
    struct ace_frame_sender sender;
    struct ace_frame_receiver receiver;
    struct ace_frame_record record;
    const uint8_t payload[26] = {0};
    uint8_t first[ACE_FRAME_MAX_VALUE];
    uint8_t second[ACE_FRAME_MAX_VALUE];
    uint8_t ack[ACE_FRAME_MAX_VALUE];
    const uint8_t expected_ack[] = {0x10, 3, 0, 2, 0, 1, 0, 0};
    assert(ace_frame_encode(&sender, 23, ACE_FRAME_ECHO, 1, payload,
                            sizeof payload) == ACE_FRAME_OK);
    size_t first_size = ace_frame_fragment(&sender, 0, first);
    size_t second_size = ace_frame_fragment(&sender, 1, second);
    assert(ace_frame_encode(&sender, 23, ACE_FRAME_ACK, 2, NULL, 0) == ACE_FRAME_OK);
    assert(sender.count == 1);
    size_t ack_size = ace_frame_fragment(&sender, 0, ack);
    assert(ack_size == sizeof expected_ack && memcmp(ack, expected_ack, ack_size) == 0);

    ace_frame_receiver_init(&receiver, 3000);
    assert(ace_frame_push(&receiver, 0, 23, ack, ack_size, &record) == ACE_FRAME_MALFORMED);
    assert(ace_frame_push(&receiver, 0, 23, first, first_size, &record) == ACE_FRAME_OK);
    assert(ace_frame_push(&receiver, 0, 23, ack, ack_size, &record) == ACE_FRAME_IN_PROGRESS);
    assert(ace_frame_push(&receiver, 2999, 23, first, first_size, &record) == ACE_FRAME_OK);
    assert(ace_frame_push(&receiver, 3000, 23, second, second_size, &record) == ACE_FRAME_MALFORMED);
    assert(ace_frame_push(&receiver, 3001, 23, first, first_size, &record) == ACE_FRAME_OK);
    assert(ace_frame_push(&receiver, 3001, 23, second, second_size - 1, &record) ==
           ACE_FRAME_MALFORMED);
    assert(ace_frame_push(&receiver, 3002, 23, first, first_size, &record) == ACE_FRAME_OK);
    assert(ace_frame_expire(&receiver, 6002));
    assert(!ace_frame_expire(&receiver, 6003));
    assert(ace_frame_push(&receiver, 6003, 23, first, first_size, &record) == ACE_FRAME_OK);
    assert(ace_frame_push(&receiver, 6004, 23, second, second_size, &record) == ACE_FRAME_COMPLETE);
    assert(record.kind == ACE_FRAME_ECHO && record.sequence == 1);
    assert(ace_frame_push(&receiver, 6004, 23, second, second_size, &record) == ACE_FRAME_OK);
    assert(ace_frame_push(&receiver, 6005, 23, ack, ack_size, &record) == ACE_FRAME_COMPLETE);
    assert(record.kind == ACE_FRAME_ACK && record.sequence == 2 && record.size == 0);
}

int main(void)
{
    assert(ace_frame_value_limit(23) == 20);
    assert(ace_frame_value_limit(247) == 244);
    assert(ace_frame_value_limit(517) == 512);
    round_trip(23, 15);
    round_trip(206, 2);
    round_trip(207, 1);
    round_trip(247, 1);
    round_trip(517, 1);
    rejects_malformed();
    times_out_and_encodes_ack();
    return 0;
}
