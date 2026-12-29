#include "beacon.h"

#include <string.h>

const uint8_t kindle_bootstrap_service_uuid[16] = {
    0xb6, 0xe4, 0xf1, 0x00, 0x77, 0xb7, 0x4d, 0x35,
    0x9f, 0x52, 0x3b, 0x4b, 0xe4, 0x5c, 0x30, 0x10
};

static const uint8_t base_uuid[16] = {
    0, 0, 0, 0, 0, 0, 0x10, 0, 0x80, 0, 0, 0x80, 0x5f, 0x9b, 0x34, 0xfb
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

/* ACE supplies 128-bit UUIDs in little-endian advertising byte order. */
static const uint8_t dynamic_suffix[] = {0x52, 0x94, 0x91, 0x7a, 0x6f, 0xd3};

bool kindle_beacon_may_be_dynamic(const void *record, size_t record_size)
{
    if (record == NULL || record_size < KINDLE_BEACON_RECORD_MIN_SIZE)
        return false;
    const uint8_t *bytes = record;
    size_t length = read_le16(bytes + KINDLE_BEACON_PAYLOAD_LEN_OFFSET);
    if (length > KINDLE_BEACON_PAYLOAD_CAP)
        return false;
    const uint8_t *payload = bytes + KINDLE_BEACON_PAYLOAD_OFFSET;
    for (size_t end = 18; end <= length; ++end) {
        if (!memcmp(payload + end - sizeof dynamic_suffix, dynamic_suffix, sizeof dynamic_suffix))
            return true;
    }
    return false;
}

static bool describe_uuid(struct kindle_beacon_ad *ad, const uint8_t *data, size_t width,
                          const uint8_t *target_uuid, bool list, const uint8_t *name, size_t name_len)
{
    uint8_t uuid[16];
    memcpy(uuid, base_uuid, sizeof uuid);
    size_t end = width == sizeof uuid ? sizeof uuid : 4;
    for (size_t i = 0; i < width; ++i)
        uuid[end - i - 1] = data[i];
    /* Dynamic discovery uses a complete UUID list or named service-data scan response. */
    const uint8_t version = uuid[6];
    const bool valid_version_flags =
        (version == 0xd1 && !(uuid[7] & 0x80)) ||
        (version == 0xd2 && !(uuid[7] & 0xc0) &&
         (!(uuid[7] & 0x20) || (uuid[7] & 0x12) == 0x12)) ||
        (version == 0xd3 && (uuid[7] & 0x92) == 0x92) ||
        (version == 0xd4 && (uuid[7] & 0x90) == 0x10 &&
         (!(uuid[7] & 0x40) || !(uuid[7] & 0x22)) &&
         (!(uuid[7] & 0x20) || (uuid[7] & 0x02)));
    if ((list || name_len != 0) && width == 16 &&
        !memcmp(data + width - sizeof dynamic_suffix, dynamic_suffix, sizeof dynamic_suffix) &&
        valid_version_flags &&
        (uuid[7] & 0x0c) && read_le32(uuid + 8) != 0) {
        if (ad->has_dynamic_hint && memcmp(uuid, ad->dynamic_uuid, sizeof uuid))
            ad->ambiguous_dynamic_hint = true;
        memcpy(ad->dynamic_uuid, uuid, sizeof uuid);
        ad->has_dynamic_hint = true;
        if (name_len != 0) {
            ad->dynamic_name = name;
            ad->dynamic_name_len = name_len;
        }
    }
    bool matched = target_uuid != NULL && memcmp(uuid, target_uuid, sizeof uuid) == 0;
    ad->matched_target |= matched;
    for (size_t i = 0; i < ad->uuid_count; ++i) {
        if (memcmp(ad->uuids[i], uuid, sizeof uuid) == 0)
            return matched;
    }
    if (ad->uuid_count < KINDLE_BEACON_UUID_CAP)
        memcpy(ad->uuids[ad->uuid_count++], uuid, sizeof uuid);
    return matched;
}

static bool parse_ad(const uint8_t *payload, size_t size, const uint8_t *target_uuid,
                     struct kindle_beacon_ad *ad)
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
        const uint8_t *data = payload + offset + 1;
        if (type >= 0x02 && type <= 0x07) {
            const size_t widths[] = {2, 4, 16};
            size_t width = widths[(type - 0x02) / 2];
            if (data_size % width != 0)
                return false;
            for (size_t i = 0; i < data_size; i += width)
                describe_uuid(ad, data + i, width, target_uuid, true, NULL, 0);
        } else if (type == 0x16 || type == 0x20 || type == 0x21) {
            size_t width = type == 0x16 ? 2 : type == 0x20 ? 4 : 16;
            if (data_size < width)
                return false;
            const size_t name_len = width == 16 && data_size - width <= 48 ? data_size - width : 0;
            bool matched = describe_uuid(ad, data, width, target_uuid, false, data + width, name_len);
            if (ad->service_data == NULL || (matched && !ad->service_data_matches)) {
                ad->service_data = data + width;
                ad->service_data_len = data_size - width;
                ad->service_data_matches = matched;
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
    struct kindle_beacon_ad ad = {0};
    if (!parse_ad(parsed.payload, parsed.payload_len, kindle_bootstrap_service_uuid, &ad)) {
        return false;
    }

    parsed.has_bootstrap_service = ad.matched_target;
    *result = parsed;
    return true;
}

void kindle_beacon_describe(const kindle_beacon_result_t *result, const uint8_t *target_uuid,
                            struct kindle_beacon_ad *ad)
{
    if (ad == NULL)
        return;
    *ad = (struct kindle_beacon_ad){0};
    if (result == NULL || result->payload_len > sizeof(result->payload))
        return;
    if (!parse_ad(result->payload, result->payload_len, target_uuid, ad))
        *ad = (struct kindle_beacon_ad){0};
}

int kindle_hex_digit(char digit)
{
    if (digit >= '0' && digit <= '9')
        return digit - '0';
    if (digit >= 'a' && digit <= 'f')
        return digit - 'a' + 10;
    if (digit >= 'A' && digit <= 'F')
        return digit - 'A' + 10;
    return -1;
}

bool kindle_uuid_parse(const char *text, uint8_t uuid[16])
{
    if (text == NULL || uuid == NULL || strlen(text) != 36)
        return false;
    for (size_t i = 0; i < 16; ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) {
            if (*text++ != '-')
                return false;
        }
        int hi = kindle_hex_digit(*text++);
        int lo = kindle_hex_digit(*text++);
        if (hi < 0 || lo < 0)
            return false;
        uuid[i] = (uint8_t)(hi * 16 + lo);
    }
    return true;
}

void kindle_uuid_format(const uint8_t uuid[16], char text[37])
{
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < 16; ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10)
            *text++ = '-';
        *text++ = hex[uuid[i] >> 4];
        *text++ = hex[uuid[i] & 15];
    }
    *text = '\0';
}
