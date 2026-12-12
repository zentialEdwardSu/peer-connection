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
    KINDLE_BEACON_PAYLOAD_CAP = 255
};

typedef struct {
    uint8_t address[6];
    uint32_t address_type;
    uint16_t payload_len;
    uint8_t payload[KINDLE_BEACON_PAYLOAD_CAP];
    int32_t rssi;
    bool has_bootstrap_service;
} kindle_beacon_result_t;

/*
 * Parse one length-delimited ARM32 little-endian observation. On success all
 * fields are owned by result. On failure result is left alone.
 */
bool kindle_beacon_parse(const void *record, size_t record_size,
                         kindle_beacon_result_t *result);

#endif
