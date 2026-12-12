#include "beacon.h"

#include <string.h>

/* b6e4f100-77b7-4d35-9f52-3b4be45c3010 in BLE AD byte order. */
static const uint8_t bootstrap_service_le[] = {
    0x10, 0x30, 0x5c, 0xe4, 0x4b, 0x3b, 0x52, 0x9f,
    0x35, 0x4d, 0xb7, 0x77, 0x00, 0xf1, 0xe4, 0xb6
};

static uint32_t read_le32(const uint8_t *source)
{
    uint8_t bytes[4];
    memcpy(bytes, source, sizeof(bytes));
    return (uint32_t)bytes[0] | ((uint32_t)bytes[1] << 8) |
           ((uint32_t)bytes[2] << 16) | ((uint32_t)bytes[3] << 24);
}

static uint16_t read_le16(const uint8_t *source)
{
    uint8_t bytes[2];
    memcpy(bytes, source, sizeof(bytes));
    return (uint16_t)((uint16_t)bytes[0] | ((uint16_t)bytes[1] << 8));
}

static int32_t read_signed_le32(const uint8_t *source)
{
    const uint32_t bits = read_le32(source);
    if (bits > INT32_MAX) {
        return -(int32_t)(UINT32_MAX - bits) - 1;
    }
    return (int32_t)bits;
}

static bool parse_ad(const uint8_t *payload, size_t size, bool *has_service)
{
    size_t offset = 0;
    while (offset < size) {
        const size_t field_size = payload[offset++];
        if (field_size == 0) {
            /* A zero-length field terminates the list. Allow zero padding. */
            while (offset < size) {
                if (payload[offset++] != 0) {
                    return false;
                }
            }
            return true;
        }
        if (field_size > size - offset) {
            return false;
        }

        const uint8_t type = payload[offset];
        const size_t data_size = field_size - 1;
        if ((type == 0x02 || type == 0x03) && data_size % 2 != 0) {
            return false;
        }
        if ((type == 0x04 || type == 0x05) && data_size % 4 != 0) {
            return false;
        }
        if (type == 0x06 || type == 0x07) {
            const size_t uuid_size = sizeof(bootstrap_service_le);
            if (data_size % uuid_size != 0) {
                return false;
            }
            const uint8_t *const data = payload + offset + 1;
            for (size_t i = 0; i < data_size; i += uuid_size) {
                if (memcmp(data + i, bootstrap_service_le, uuid_size) == 0) {
                    *has_service = true;
                }
            }
        }
        offset += field_size;
    }
    return true;
}

bool kindle_beacon_parse(const void *record, size_t record_size,
                         kindle_beacon_result_t *result)
{
    if (record == NULL || result == NULL ||
        record_size < KINDLE_BEACON_RECORD_MIN_SIZE) {
        return false;
    }

    const uint8_t *bytes = record;
    kindle_beacon_result_t parsed = {0};
    parsed.payload_len = read_le16(bytes + KINDLE_BEACON_PAYLOAD_LEN_OFFSET);
    if (parsed.payload_len > sizeof(parsed.payload)) {
        return false;
    }

    _Static_assert(KINDLE_BEACON_PAYLOAD_OFFSET + KINDLE_BEACON_PAYLOAD_CAP <=
                   KINDLE_BEACON_RSSI_OFFSET, "payload ends before RSSI");
    memcpy(parsed.address, bytes + KINDLE_BEACON_ADDR_OFFSET,
           sizeof(parsed.address));
    parsed.address_type = read_le32(bytes + KINDLE_BEACON_ADDR_TYPE_OFFSET);
    memcpy(parsed.payload, bytes + KINDLE_BEACON_PAYLOAD_OFFSET,
           parsed.payload_len);
    parsed.rssi = read_signed_le32(bytes + KINDLE_BEACON_RSSI_OFFSET);
    if (!parse_ad(parsed.payload, parsed.payload_len,
                  &parsed.has_bootstrap_service)) {
        return false;
    }

    *result = parsed;
    return true;
}
