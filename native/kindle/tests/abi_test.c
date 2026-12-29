#include "../ace_bt_abi.h"
#include "../beacon.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "abi_test.c:%d: %s failed\n", __LINE__, #expr); \
        exit(EXIT_FAILURE); \
    } \
} while (0)

static const uint8_t bootstrap_service_rfc4122[] = {
    0xb6, 0xe4, 0xf1, 0x00, 0x77, 0xb7, 0x4d, 0x35,
    0x9f, 0x52, 0x3b, 0x4b, 0xe4, 0x5c, 0x30, 0x10
};

static void set_payload_len(uint8_t *record, uint16_t len)
{
    record[14] = (uint8_t)len;
    record[15] = (uint8_t)(len >> 8);
}

static void make_scan_record(uint8_t *record)
{
    memset(record, 0, KINDLE_BEACON_RECORD_MIN_SIZE);
    for (size_t i = 0; i < 6; ++i) {
        record[i] = (uint8_t)(0xa1 + i);
    }
    record[6] = 0x78;
    record[7] = 0x56;
    record[8] = 0x34;
    record[9] = 0x12;
    set_payload_len(record, 21);
    record[16] = 2;
    record[17] = 0x01;
    record[18] = 0x06;
    record[19] = 17;
    record[20] = 0x07;
    for (size_t i = 0; i < sizeof(bootstrap_service_rfc4122); ++i) {
        record[21 + i] =
            bootstrap_service_rfc4122[sizeof(bootstrap_service_rfc4122) - 1 - i];
    }
    record[0x111] = 0xc1;
    record[0x112] = 0xff;
    record[0x113] = 0xff;
    record[0x114] = 0xff;
}

static void test_layout_and_uuid(void)
{
    _Alignas(4) uint8_t storage[KINDLE_BEACON_RECORD_MIN_SIZE + 2];
    uint8_t *record = storage + 1;
    const size_t size = KINDLE_BEACON_RECORD_MIN_SIZE;
    kindle_beacon_result_t result;

    make_scan_record(record);
    CHECK(!kindle_beacon_may_be_dynamic(record, size));
    CHECK(kindle_beacon_parse(record, size, &result));
    static const uint8_t expected_address[] = {0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6};
    CHECK(memcmp(result.address, expected_address, sizeof(expected_address)) == 0);
    CHECK(result.address_type == UINT32_C(0x12345678));
    CHECK(result.payload_len == 21);
    CHECK(memcmp(result.payload, record + 16, result.payload_len) == 0);
    CHECK(result.rssi == -63);
    CHECK(result.has_bootstrap_service);

    record[20] = 0x06;
    CHECK(kindle_beacon_parse(record, size, &result));
    CHECK(result.has_bootstrap_service);

    /* A list with two UUIDs can match the second entry. */
    memcpy(record + 37, record + 21, sizeof(bootstrap_service_rfc4122));
    memset(record + 21, 0x42, sizeof(bootstrap_service_rfc4122));
    set_payload_len(record, 37);
    record[19] = 33;
    CHECK(kindle_beacon_parse(record, size, &result));
    CHECK(result.has_bootstrap_service);

    /* The same UUID in RFC 4122 order is not a match in BLE AD data. */
    memcpy(record + 37, bootstrap_service_rfc4122,
           sizeof(bootstrap_service_rfc4122));
    CHECK(kindle_beacon_parse(record, size, &result));
    CHECK(!result.has_bootstrap_service);

    record[0x111] = 0;
    record[0x112] = 0;
    record[0x113] = 0;
    record[0x114] = 0x80;
    CHECK(kindle_beacon_parse(record, size, &result));
    CHECK(result.rssi == INT32_MIN);
}

static void test_dynamic_uuid(void)
{
    const uint8_t d2_uuid[] = {
        0xd3, 0x6f, 0x7a, 0x91, 0x94, 0x52, 0xd2, 0x1f,
        0x81, 0x73, 0x4a, 0xb2, 0x10, 0x7c, 0x55, 0xe9
    };
    kindle_beacon_result_t result = {.payload_len = 18, .payload = {17, 7}};
    struct kindle_beacon_ad ad;
    for (size_t i = 0; i < sizeof d2_uuid; ++i)
        result.payload[2 + i] = d2_uuid[sizeof d2_uuid - 1 - i];
    uint8_t raw[KINDLE_BEACON_RECORD_MIN_SIZE] = {0};
    set_payload_len(raw, 18);
    memcpy(raw + KINDLE_BEACON_PAYLOAD_OFFSET, result.payload, 18);
    CHECK(kindle_beacon_may_be_dynamic(raw, sizeof raw));
    CHECK(!kindle_beacon_may_be_dynamic(raw, sizeof raw - 1));
    set_payload_len(raw, 17);
    CHECK(!kindle_beacon_may_be_dynamic(raw, sizeof raw));
    set_payload_len(raw, UINT16_MAX);
    CHECK(!kindle_beacon_may_be_dynamic(raw, sizeof raw));
    kindle_beacon_describe(&result, d2_uuid, &ad);
    CHECK(ad.has_dynamic_hint && !ad.ambiguous_dynamic_hint && ad.matched_target);
    CHECK(memcmp(ad.dynamic_uuid, d2_uuid, sizeof d2_uuid) == 0);

    result.payload[11] = 0xd3;
    result.payload[10] = 0x9e;
    kindle_beacon_describe(&result, NULL, &ad);
    CHECK(ad.has_dynamic_hint && ad.dynamic_uuid[6] == 0xd3 && ad.dynamic_uuid[7] == 0x9e);
    const uint8_t bad_d3[] = {0x1e, 0x9c, 0x8e, 0x92};
    for (size_t i = 0; i < sizeof bad_d3; ++i) {
        result.payload[10] = bad_d3[i];
        kindle_beacon_describe(&result, NULL, &ad);
        CHECK(!ad.has_dynamic_hint);
    }
    result.payload[11] = 0xd4;
    const uint8_t good_d4[] = {0x1c, 0x1f, 0x3e, 0x5c};
    for (size_t i = 0; i < sizeof good_d4; ++i) {
        result.payload[10] = good_d4[i];
        kindle_beacon_describe(&result, NULL, &ad);
        CHECK(ad.has_dynamic_hint && ad.dynamic_uuid[6] == 0xd4 &&
              ad.dynamic_uuid[7] == good_d4[i]);
    }
    const uint8_t bad_d4[] = {0x0c, 0x10, 0x3c, 0x5e, 0x7e, 0x9e};
    for (size_t i = 0; i < sizeof bad_d4; ++i) {
        result.payload[10] = bad_d4[i];
        kindle_beacon_describe(&result, NULL, &ad);
        CHECK(!ad.has_dynamic_hint);
    }
    result.payload[11] = 0xd2;
    result.payload[10] = 0x1f;

    result.payload[1] = 0x21;
    kindle_beacon_describe(&result, NULL, &ad);
    CHECK(!ad.has_dynamic_hint);
    result.payload_len = 21;
    result.payload[0] = 20;
    memcpy(result.payload + 18, "PC1", 3);
    set_payload_len(raw, 24);
    memcpy(raw + KINDLE_BEACON_PAYLOAD_OFFSET, "\x02\x01\x06", 3);
    memcpy(raw + KINDLE_BEACON_PAYLOAD_OFFSET + 3, result.payload, 21);
    CHECK(kindle_beacon_may_be_dynamic(raw, sizeof raw));
    kindle_beacon_describe(&result, NULL, &ad);
    CHECK(ad.has_dynamic_hint && !ad.ambiguous_dynamic_hint);
    CHECK(memcmp(ad.dynamic_uuid, d2_uuid, sizeof d2_uuid) == 0);
    CHECK(ad.dynamic_name_len == 3 && memcmp(ad.dynamic_name, "PC1", 3) == 0);
    result.payload_len = 18;
    result.payload[0] = 17;
    result.payload[1] = 7;
    result.payload[10] = 0x3e;
    kindle_beacon_describe(&result, NULL, &ad);
    CHECK(ad.has_dynamic_hint && ad.dynamic_uuid[7] == 0x3e);
    const uint8_t invalid_flags[] = {0x13, 0x3c, 0x2e, 0x5f, 0x9f};
    for (size_t i = 0; i < sizeof invalid_flags; ++i) {
        result.payload[10] = invalid_flags[i];
        kindle_beacon_describe(&result, NULL, &ad);
        CHECK(!ad.has_dynamic_hint);
    }
    result.payload[10] = 0x1f;
    memset(result.payload + 6, 0, 4);
    kindle_beacon_describe(&result, NULL, &ad);
    CHECK(!ad.has_dynamic_hint);
    for (size_t i = 0; i < sizeof d2_uuid; ++i)
        result.payload[2 + i] = d2_uuid[sizeof d2_uuid - 1 - i];

    result.payload_len = 34;
    result.payload[0] = 33;
    memcpy(result.payload + 18, result.payload + 2, 16);
    result.payload[27] = 0xd1;
    kindle_beacon_describe(&result, NULL, &ad);
    CHECK(ad.has_dynamic_hint && ad.ambiguous_dynamic_hint);
}

static void test_rejections(void)
{
    uint8_t record[KINDLE_BEACON_RECORD_MIN_SIZE];
    kindle_beacon_result_t result = {.rssi = 42};
    make_scan_record(record);

    for (size_t size = 0; size < sizeof(record); ++size) {
        CHECK(!kindle_beacon_parse(record, size, &result));
    }
    CHECK(!kindle_beacon_parse(NULL, sizeof(record), &result));
    CHECK(!kindle_beacon_parse(record, sizeof(record), NULL));
    CHECK(result.rssi == 42);

    /* Truncated AD field, with the scanner's full record still present. */
    set_payload_len(record, 20);
    CHECK(!kindle_beacon_parse(record, sizeof(record), &result));

    /* A 128-bit UUID list with fifteen data bytes. */
    record[19] = 16;
    CHECK(!kindle_beacon_parse(record, sizeof(record), &result));

    /* The parser validates the rest of the payload after finding a match. */
    make_scan_record(record);
    set_payload_len(record, 22);
    record[37] = 1;
    CHECK(!kindle_beacon_parse(record, sizeof(record), &result));
    CHECK(result.rssi == 42);

    memset(record + 16, 0, 255);
    set_payload_len(record, 2);
    CHECK(kindle_beacon_parse(record, sizeof(record), &result));
    CHECK(!result.has_bootstrap_service);
    record[17] = 1;
    CHECK(!kindle_beacon_parse(record, sizeof(record), &result));

    set_payload_len(record, 255);
    record[16] = 254;
    record[17] = 0xff;
    CHECK(kindle_beacon_parse(record, sizeof(record), &result));
    CHECK(result.payload_len == 255);
    for (uint16_t length = 256; length <= 258; ++length) {
        set_payload_len(record, length);
        CHECK(!kindle_beacon_parse(record, sizeof(record), &result));
    }
    set_payload_len(record, UINT16_MAX);
    CHECK(!kindle_beacon_parse(record, sizeof(record), &result));
}

/*
 * Single-threaded mock dispatch. The caller owns the queue and supplies the
 * generation captured at registration. Callback memory is borrowed only
 * until return. The mock models late delivery while queue storage is alive.
 */
enum { MOCK_QUEUE_CAP = 2 };
typedef struct {
    uint64_t generation;
    bool active;
    size_t head;
    size_t count;
    kindle_beacon_result_t results[MOCK_QUEUE_CAP];
} mock_scan_queue_t;

static bool mock_scan_start(mock_scan_queue_t *queue, uint64_t generation)
{
    if (queue->active || generation <= queue->generation) {
        return false;
    }
    queue->generation = generation;
    queue->active = true;
    return true;
}

static void mock_scan_stop(mock_scan_queue_t *queue)
{
    queue->active = false;
    queue->head = 0;
    queue->count = 0;
}

static bool mock_scan_callback(mock_scan_queue_t *queue, uint64_t generation,
                               const void *record, size_t size)
{
    if (!queue->active || generation != queue->generation ||
        queue->count == MOCK_QUEUE_CAP) {
        return false;
    }
    const size_t tail = (queue->head + queue->count) % MOCK_QUEUE_CAP;
    if (!kindle_beacon_parse(record, size, &queue->results[tail])) {
        return false;
    }
    ++queue->count;
    return true;
}

static bool mock_scan_pop(mock_scan_queue_t *queue, kindle_beacon_result_t *out)
{
    if (queue->count == 0) {
        return false;
    }
    *out = queue->results[queue->head];
    queue->head = (queue->head + 1) % MOCK_QUEUE_CAP;
    --queue->count;
    return true;
}

static void test_mock_callback_queue(void)
{
    mock_scan_queue_t queue = {0};
    kindle_beacon_result_t result;
    uint8_t record[KINDLE_BEACON_RECORD_MIN_SIZE];
    make_scan_record(record);

    CHECK(!mock_scan_start(&queue, 0));
    CHECK(!mock_scan_callback(&queue, 1, record, sizeof(record)));
    CHECK(mock_scan_start(&queue, 1));
    CHECK(!mock_scan_start(&queue, 2));
    CHECK(!mock_scan_callback(&queue, 1, record, sizeof(record) - 1));

    record[0] = 1;
    CHECK(mock_scan_callback(&queue, 1, record, sizeof(record)));
    record[0] = 2;
    CHECK(mock_scan_callback(&queue, 1, record, sizeof(record)));
    record[0] = 3;
    CHECK(!mock_scan_callback(&queue, 1, record, sizeof(record)));
    record[21] = 0;
    CHECK(mock_scan_pop(&queue, &result));
    CHECK(result.address[0] == 1);
    CHECK(result.payload[5] == 0x10);
    CHECK(result.has_bootstrap_service);
    CHECK(mock_scan_callback(&queue, 1, record, sizeof(record)));
    CHECK(mock_scan_pop(&queue, &result));
    CHECK(result.address[0] == 2);
    CHECK(mock_scan_pop(&queue, &result));
    CHECK(result.address[0] == 3);
    CHECK(!result.has_bootstrap_service);
    CHECK(!mock_scan_pop(&queue, &result));

    CHECK(mock_scan_callback(&queue, 1, record, sizeof(record)));
    mock_scan_stop(&queue);
    CHECK(!mock_scan_callback(&queue, 1, record, sizeof(record)));
    CHECK(!mock_scan_pop(&queue, &result));
    CHECK(!mock_scan_start(&queue, 1));
    CHECK(mock_scan_start(&queue, 2));
    CHECK(!mock_scan_callback(&queue, 1, record, sizeof(record)));
    CHECK(mock_scan_callback(&queue, 2, record, sizeof(record)));
    CHECK(mock_scan_pop(&queue, &result));
    CHECK(!mock_scan_pop(&queue, &result));
}

typedef struct {
    const aceBT_bleGattClientCallbacks_t *callbacks;
    uint64_t generation;
    bool active;
} mock_gatt_subscription_t;

/* One observation sink for the mock's serial callback dispatcher. */
static struct {
    unsigned notifications;
    unsigned writes;
    aceBT_bleConnHandle connection;
    aceBT_status_t status;
    uint8_t payload[4];
} mock_gatt_observation;
static int mock_connection_token;

static void mock_notify_char(aceBT_bleConnHandle connection,
                             aceBT_bleGattCharacteristicsValue_t value)
{
    CHECK(value.blob_size == sizeof(mock_gatt_observation.payload));
    mock_gatt_observation.connection = connection;
    memcpy(mock_gatt_observation.payload, value.blob_data, value.blob_size);
    ++mock_gatt_observation.notifications;
}

static void mock_write_char(aceBT_bleConnHandle connection,
                            aceBT_bleGattCharacteristicsValue_t value,
                            aceBT_status_t status)
{
    CHECK(value.blob_size == sizeof(mock_gatt_observation.payload));
    mock_gatt_observation.connection = connection;
    mock_gatt_observation.status = status;
    memcpy(mock_gatt_observation.payload, value.blob_data, value.blob_size);
    ++mock_gatt_observation.writes;
}

static void mock_gatt_start(mock_gatt_subscription_t *subscription,
                            aceBT_bleGattClientCallbacks_t *storage,
                            uint64_t generation)
{
    *storage = (aceBT_bleGattClientCallbacks_t){
        .size = sizeof(*storage),
        .notify_char = mock_notify_char,
        .write_char = mock_write_char,
        .write_desc = mock_write_char
    };
    *subscription = (mock_gatt_subscription_t){
        .callbacks = storage, .generation = generation, .active = true
    };
}

static const aceBT_bleGattClientCallbacks_t *mock_gatt_callbacks_for(
    const mock_gatt_subscription_t *subscription, uint64_t generation)
{
    if (!subscription->active || subscription->generation != generation) {
        return NULL;
    }
    return subscription->callbacks;
}

static void test_mock_gatt_table_lifetime(void)
{
    mock_gatt_subscription_t subscription;
    aceBT_bleGattClientCallbacks_t callback_storage;
    mock_gatt_start(&subscription, &callback_storage, 1);

    const aceBT_bleGattClientCallbacks_t *callbacks =
        mock_gatt_callbacks_for(&subscription, 1);
    CHECK(callbacks == &callback_storage);
    CHECK(callbacks->size == sizeof(callback_storage));
    {
        uint8_t borrowed[] = {1, 2, 3, 4};
        const aceBT_bleGattCharacteristicsValue_t value = {
            .blob_size = sizeof(borrowed), .blob_data = borrowed
        };
        callbacks->notify_char(&mock_connection_token, value);
        memset(borrowed, 0, sizeof(borrowed));
    }
    CHECK(mock_gatt_observation.notifications == 1);
    CHECK(mock_gatt_observation.connection == &mock_connection_token);
    CHECK(mock_gatt_observation.payload[0] == 1);
    CHECK(mock_gatt_observation.payload[3] == 4);

    subscription.active = false;
    CHECK(mock_gatt_callbacks_for(&subscription, 1) == NULL);
    mock_gatt_start(&subscription, &callback_storage, 2);
    CHECK(mock_gatt_callbacks_for(&subscription, 1) == NULL);
    callbacks = mock_gatt_callbacks_for(&subscription, 2);
    CHECK(callbacks == &callback_storage);
    {
        uint8_t borrowed[] = {5, 6, 7, 8};
        const aceBT_bleGattCharacteristicsValue_t value = {
            .blob_size = sizeof(borrowed), .blob_data = borrowed
        };
        callbacks->write_char(&mock_connection_token, value, INT32_C(0x11223344));
        CHECK(mock_gatt_observation.writes == 1);
        CHECK(mock_gatt_observation.status == INT32_C(0x11223344));
        callbacks->write_desc(&mock_connection_token, value, -4);
        memset(borrowed, 0, sizeof(borrowed));
    }
    CHECK(mock_gatt_observation.writes == 2);
    CHECK(mock_gatt_observation.status == -4);
    CHECK(mock_gatt_observation.payload[0] == 5);
    CHECK(mock_gatt_observation.payload[3] == 8);
    CHECK(mock_gatt_observation.notifications == 1);
}

static void test_invalid_descriptions(void)
{
    struct kindle_beacon_ad ad = {.uuid_count = 1};
    kindle_beacon_result_t result = {0};
    uint8_t uuid[16];
    CHECK(!kindle_uuid_parse(NULL, uuid));
    CHECK(!kindle_uuid_parse("b6e4f100-77b7-4d35-9f52-3b4be45c3010", NULL));
    kindle_beacon_describe(&result, NULL, NULL);
    kindle_beacon_describe(NULL, NULL, &ad);
    CHECK(ad.uuid_count == 0);
    result.payload_len = sizeof(result.payload) + 1;
    ad.uuid_count = 1;
    kindle_beacon_describe(&result, NULL, &ad);
    CHECK(ad.uuid_count == 0);
    /* Valid UUID followed by a truncated field must not leak partial results. */
    const uint8_t malformed[] = {3, 3, 0x0d, 0x18, 9, 0x01};
    memcpy(result.payload, malformed, sizeof malformed);
    result.payload_len = sizeof malformed;
    kindle_beacon_describe(&result, NULL, &ad);
    CHECK(ad.uuid_count == 0 && !ad.matched_target);
}

int main(void)
{
    test_invalid_descriptions();
    test_layout_and_uuid();
    test_dynamic_uuid();
    test_rejections();
    test_mock_callback_queue();
    test_mock_gatt_table_lifetime();
    puts("Offline BeaconScanResult and mock callback tests passed");
    return EXIT_SUCCESS;
}
