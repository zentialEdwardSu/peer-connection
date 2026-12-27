#ifndef KINDLE_BEACON_H
#define KINDLE_BEACON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    KINDLE_BEACON_ADDR_OFFSET = 0,
    KINDLE_BEACON_ADDR_TYPE_OFFSET = 6,
    KINDLE_BEACON_PAYLOAD_LEN_OFFSET = 14,
    KINDLE_BEACON_PAYLOAD_OFFSET = 16,
    KINDLE_BEACON_RSSI_OFFSET = 0x111,
    KINDLE_BEACON_RECORD_MIN_SIZE = KINDLE_BEACON_RSSI_OFFSET + 4,
    /* Conservative local cap for the parser. */
    KINDLE_BEACON_PAYLOAD_CAP = 255,
    KINDLE_BEACON_UUID_CAP = KINDLE_BEACON_PAYLOAD_CAP / 2
};

typedef struct {
    uint8_t address[6];
    uint32_t address_type;
    uint16_t payload_len;
    uint8_t payload[KINDLE_BEACON_PAYLOAD_CAP];
    int32_t rssi;
    bool has_bootstrap_service;
} kindle_beacon_result_t;

struct kindle_beacon_ad {
    uint8_t uuids[KINDLE_BEACON_UUID_CAP][16];
    size_t uuid_count;
    const uint8_t *service_data;
    size_t service_data_len;
    bool service_data_matches;
    bool matched_target;
    bool has_dynamic_hint;
    bool ambiguous_dynamic_hint;
    uint8_t dynamic_uuid[16];
    const uint8_t *dynamic_name;
    size_t dynamic_name_len;
};

extern const uint8_t kindle_bootstrap_service_uuid[16];

/* Cheap prefilter for the dynamic discovery queue. A match still requires parsing. */
bool kindle_beacon_may_be_dynamic(const void *record, size_t record_size);

/*
 * Parse one length-delimited ARM32 little-endian observation. On success all
 * fields are owned by result. On failure result is left alone.
 */
bool kindle_beacon_parse(const void *record, size_t record_size,
                         kindle_beacon_result_t *result);

/* Describe UUID lists and service-data fields in a validated advertisement. */
void kindle_beacon_describe(const kindle_beacon_result_t *, const uint8_t *target_uuid,
                            struct kindle_beacon_ad *);
bool kindle_uuid_parse(const char *, uint8_t uuid[16]);
void kindle_uuid_format(const uint8_t uuid[16], char text[37]);
int kindle_hex_digit(char);

#endif
