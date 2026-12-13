#define _GNU_SOURCE
#include "../ace_bt_abi.h"

#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

void mock_ace_mark(const char *);

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "mock_active:%d: %s\n", __LINE__, #condition); \
        abort(); \
    } \
} while (0)

static pthread_t control, worker;
static bool worker_started, opened, closed, ble_owned, beacon_owned, scan_owned;
static bool gatt_owned, subscribed, mtu_configured;
static atomic_bool link_owned;
static unsigned radio_calls, write_index, round_count, connect_calls;
static int session_token, scan_token, connection_token, unrelated_token;
static aceBT_sessionCallbacks_t *session_callbacks;
static aceBT_bleCallbacks_t *ble_callbacks;
static aceBT_beaconCallbacks_t *beacon_callbacks;
static aceBT_bleGattClientCallbacks_t *gatt_callbacks;
static aceBT_bleGattService_t *cloned;
static aceBT_bleGattCharacteristicsValue_t pending_unsubscribe;
static void *borrowed_db;
static size_t page_size;
static aceBT_bdAddr_t address = {{0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6}};
static aceBT_uuid_t service_uuid = {
    {0x10, 0x30, 0x5c, 0xe4, 0x4b, 0x3b, 0x52, 0x9f,
     0x35, 0x4d, 0xb7, 0x77, 0x00, 0xf1, 0xe4, 0xb6}, ACE_BT_UUID_128
};
static const aceBT_uuid_t control_uuid = {
    {0x10, 0x30, 0x5c, 0xe4, 0x4b, 0x3b, 0x52, 0x9f,
     0x35, 0x4d, 0xb7, 0x77, 0x10, 0xf1, 0xe4, 0xb6}, ACE_BT_UUID_128
};
static const aceBT_uuid_t cccd_uuid = {{0x29, 0x02}, ACE_BT_UUID_16};
static const aceBT_uuid_t cccd_uuid32 = {{0x00, 0x00, 0x29, 0x02}, ACE_BT_UUID_32};
static const aceBT_uuid_t cccd_expanded = {
    {0xfb, 0x34, 0x9b, 0x5f, 0x80, 0x00, 0x00, 0x80,
     0x00, 0x10, 0x00, 0x00, 0x02, 0x29, 0x00, 0x00}, ACE_BT_UUID_128
};

static bool env_is(const char *key, const char *value)
{
    const char *text = getenv(key);
    return text != NULL && strcmp(text, value) == 0;
}

static bool scenario(const char *name)
{
    return env_is("MOCK_ACE_SCENARIO", name);
}

static bool mode(const char *name)
{
#ifdef MOCK_ACE_IPC_B4
    if (!getenv("MOCK_ACE_TEST_MODE"))
        return strcmp(name, "ipc") == 0;
#endif
    return env_is("MOCK_ACE_TEST_MODE", name);
}

static bool gatt_mode(void)
{
    return mode("gatt-echo") || mode("ipc");
}

static bool inline_db(void)
{
    return scenario("inline-db") || scenario("db-inline-expanded") ||
           scenario("db-inline-false-expanded") || scenario("db-inline-missing") ||
           scenario("db-inline-uuid") || scenario("db-inline-expanded-order");
}

static void check_thread(void)
{
    CHECK(pthread_equal(pthread_self(), control));
}

static void check_session(aceBT_sessionHandle session)
{
    check_thread();
    CHECK(opened && !closed && session == &session_token);
}

static void check_conn(aceBT_bleConnHandle conn)
{
    check_thread();
    CHECK(gatt_owned && link_owned && conn == &connection_token);
}

static void sleep_ms(long ms)
{
    struct timespec duration = {ms / 1000, ms % 1000 * 1000000};
    while (nanosleep(&duration, &duration) != 0)
        CHECK(errno == EINTR);
}

static void call_ble_callback(aceBT_status_t status)
{
    mock_ace_mark("ble-callback\n");
    ble_callbacks->ble_registered_cb(status);
}

static void *send_delayed(void *unused)
{
    (void)unused;
    if (scenario("discover-async-delay")) {
        sleep_ms(150);
        gatt_callbacks->service_discovered(&connection_token, 0);
        return NULL;
    }
    sleep_ms(60);
    if (scenario("server-down")) {
        mock_ace_mark("server-down\n");
        session_callbacks->session_state_cb(&session_token, ACE_BT_SESSION_SERVER_DOWN);
    } else {
        call_ble_callback(0);
    }
    return NULL;
}

static void start_worker(void)
{
    CHECK(!worker_started && pthread_create(&worker, NULL, send_delayed, NULL) == 0);
    worker_started = true;
}

aceBT_status_t aceBT_openSession(uint32_t type, aceBT_sessionCallbacks_t *callbacks,
                                aceBT_sessionHandle *out)
{
    CHECK(!opened && type == ACE_BT_SESSION_LE_ONLY && callbacks != NULL &&
          callbacks->size == sizeof *callbacks && callbacks->session_state_cb &&
          out != NULL && *out == NULL);
    CHECK(mode("ble-register-check") || mode("scan") || gatt_mode());
    control = pthread_self();
    opened = true;
    session_callbacks = callbacks;
    *out = &session_token;
    mock_ace_mark("open\n");
    return 0;
}

aceBT_status_t aceBT_getRadioState(uint32_t *out)
{
    check_session(&session_token);
    CHECK(out != NULL && radio_calls < 2);
    ++radio_calls;
    mock_ace_mark("radio\n");
    *out = scenario("radio-off") ? 0u :
           (scenario("radio-changed") && radio_calls == 2 ? 0u : 1u);
    return 0;
}

aceBT_status_t aceBT_closeSession(aceBT_sessionHandle session)
{
    check_session(session);
    CHECK(!ble_owned && !beacon_owned && !scan_owned && !gatt_owned &&
          !link_owned && cloned == NULL);
    closed = true;
    mock_ace_mark("close\n");
    if (worker_started)
        CHECK(pthread_join(worker, NULL) == 0);
    if (borrowed_db != NULL) {
        CHECK(munmap(borrowed_db, page_size) == 0);
        borrowed_db = NULL;
    }
    return 0;
}

void mock_ace_check_cleanup(void)
{
    CHECK(!opened || closed);
}

aceBT_status_t aceBT_bleRegister(aceBT_sessionHandle session, aceBT_bleCallbacks_t *callbacks)
{
    check_session(session);
    CHECK(!ble_owned && callbacks && callbacks->size == sizeof *callbacks &&
          callbacks->common_cbs_size == 16 && callbacks->ble_registered_cb &&
          callbacks->adapter_state_cb == NULL && callbacks->bond_state_cb == NULL &&
          callbacks->reserved == NULL);
    CHECK((callbacks->connection_state_change_cb != NULL) == gatt_mode());
    CHECK((callbacks->mtu_updated_cb != NULL) == gatt_mode());
    CHECK((callbacks->conn_priority_cb != NULL) == gatt_mode());
    ble_callbacks = callbacks;
    mock_ace_mark("ble-register\n");
    if (scenario("hang")) {
        for (;;)
            pause();
    }
    if (scenario("sync-fail") || scenario("inline-sync-fail")) {
        if (scenario("inline-sync-fail"))
            call_ble_callback(0);
        return -11;
    }
    ble_owned = true;
    if (scenario("delayed")) {
        start_worker();
    } else if (!scenario("missing") && !scenario("late-cleanup")) {
        call_ble_callback(scenario("async-fail") ? -4 : 0);
        if (scenario("duplicate") || scenario("conflict"))
            call_ble_callback(scenario("conflict") ? -4 : 0);
        if (scenario("server-down"))
            start_worker();
    }
    return 0;
}

aceBT_status_t aceBT_bleDeRegister(aceBT_sessionHandle session)
{
    check_session(session);
    CHECK(ble_owned && !beacon_owned && !gatt_owned && !scan_owned && !link_owned);
    ble_owned = false;
    mock_ace_mark("ble-deregister\n");
    if (scenario("late-cleanup"))
        call_ble_callback(0);
    return scenario("deregister-fail") ? -7 : 0;
}

aceBT_status_t aceBT_RegisterBeaconClient(aceBT_sessionHandle session,
                                         aceBT_beaconCallbacks_t *callbacks)
{
    check_session(session);
    CHECK(!mode("ble-register-check") && ble_owned && !beacon_owned &&
          callbacks != NULL && callbacks->size == sizeof *callbacks &&
          callbacks->adv_state_changed_cb == NULL && callbacks->scan_state_changed_cb &&
          callbacks->scan_results_cb && callbacks->beacon_client_registered_cb);
    beacon_callbacks = callbacks;
    beacon_owned = true;
    mock_ace_mark("beacon-register\n");
    callbacks->beacon_client_registered_cb(0);
    return 0;
}

aceBT_status_t aceBT_deregisterBeaconClient(aceBT_sessionHandle session)
{
    check_session(session);
    CHECK(beacon_owned && !scan_owned && !gatt_owned);
    beacon_owned = false;
    mock_ace_mark("beacon-deregister\n");
    return 0;
}

static void send_scan_results(void)
{
    aceBT_BeaconScanResult_t packet = {
        .bdaddr = {0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6},
        .addr_type = 1, .payload_len = 4, .payload = {3, 3, 0x0d, 0x18}, .rssi = -70,
    };
    beacon_callbacks->scan_results_cb(&scan_token, &packet);
    if (scenario("scan-other"))
        return;
    if (scenario("scan-cap")) {
        for (unsigned i = 0; i < 70; ++i) {
            packet.bdaddr[5] = (uint8_t)i;
            beacon_callbacks->scan_results_cb(&scan_token, &packet);
        }
    }

    memcpy(packet.bdaddr, address.bytes, sizeof packet.bdaddr);
    packet.rssi = -63;
    packet.payload_len = 39;
    packet.payload[0] = 17;
    packet.payload[1] = 7;
    packet.payload[18] = 20;
    packet.payload[19] = 0x21;
    static const uint8_t advertised_service[] = {
        0x10, 0x30, 0x5c, 0xe4, 0x4b, 0x3b, 0x52, 0x9f,
        0x35, 0x4d, 0xb7, 0x77, 0x00, 0xf1, 0xe4, 0xb6,
    };
    memcpy(&packet.payload[2], advertised_service, sizeof advertised_service);
    memcpy(&packet.payload[20], advertised_service, sizeof advertised_service);
    packet.payload[36] = 0xca;
    packet.payload[37] = 0xfe;
    packet.payload[38] = 0x01;
    if (scenario("ipc-d1")) {
        static const uint8_t android_d1[] = {
            0xe9, 0x55, 0x7c, 0x10, 0xb2, 0x4a, 0x73, 0x81,
            0x1f, 0xd1, 0x52, 0x94, 0x91, 0x7a, 0x6f, 0xd3,
        };
        memcpy(service_uuid.uu, android_d1, 16);
        memcpy(packet.payload + 2, android_d1, 16);
        packet.payload_len = 18;
    }
    beacon_callbacks->scan_results_cb(&scan_token, &packet);
    packet.rssi = -51;
    beacon_callbacks->scan_results_cb(&scan_token, &packet);

    packet.payload_len = UINT16_MAX;
    beacon_callbacks->scan_results_cb(&scan_token, &packet);
    beacon_callbacks->scan_results_cb(&unrelated_token, &packet);
    if (scenario("scan-overflow"))
        for (unsigned i = 0; i < 500; ++i)
            beacon_callbacks->scan_results_cb(&scan_token, &packet);
}

aceBT_status_t aceBT_startBeaconScanWithDefaultParams(aceBT_sessionHandle session,
                                                      uint16_t scan_mode,
                                                      aceBT_scanInstanceHandle *out)
{
    check_session(session);
    CHECK(beacon_owned && !scan_owned && !link_owned && out != NULL &&
          *out == NULL && scan_mode == ACE_BT_SCAN_MODE_DEFAULT);
    scan_owned = true;
    *out = &scan_token;
    mock_ace_mark("scan-start\n");
    beacon_callbacks->scan_state_changed_cb(&scan_token, ACE_BT_SCAN_STARTED, 60, 30);
    send_scan_results();
    return 0;
}

aceBT_status_t aceBT_stopBeaconScan(aceBT_scanInstanceHandle scan)
{
    check_thread();
    CHECK(scan_owned && scan == &scan_token);
    mock_ace_mark("scan-stop\n");
    scan_owned = false;
    if (scenario("scan-stop-fail"))
        return -4;
    if (!scenario("scan-stop-missing"))
        beacon_callbacks->scan_state_changed_cb(scan, ACE_BT_SCAN_STOPPED, 60, 30);
    return 0;
}

aceBT_status_t aceBT_bleRegisterGattClient(aceBT_sessionHandle session,
                                          aceBT_bleGattClientCallbacks_t *callbacks)
{
    check_session(session);
    CHECK(gatt_mode() && ble_owned && !gatt_owned &&
          callbacks != NULL && callbacks->size == sizeof *callbacks &&
          callbacks->service_discovered && callbacks->write_char &&
          callbacks->notify_char && callbacks->write_desc && callbacks->get_gatt_db &&
          !callbacks->read_char && !callbacks->read_desc && !callbacks->execute_write);
    mock_ace_mark("gatt-register\n");
    if (scenario("gatt-register-fail"))
        return -11;
    gatt_callbacks = callbacks;
    gatt_owned = true;
    if (callbacks->registered)
        callbacks->registered(0);
    return 0;
}

aceBT_status_t aceBT_bleDeRegisterGattClient(aceBT_sessionHandle session)
{
    check_session(session);
    CHECK(gatt_owned && !link_owned && cloned == NULL);
    gatt_owned = false;
    mock_ace_mark("gatt-deregister\n");
    return 0;
}

static void report_late_connection(void)
{
    link_owned = true;
    mock_ace_mark("late-connection\n");
    ble_callbacks->connection_state_change_cb(ACE_BT_CONNECTION_CONNECTED, 0,
                                              &connection_token, &address);
}

static void *send_late_connection(void *unused)
{
    (void)unused;
    sleep_ms(scenario("connect-retry-live") ? 60 :
             scenario("connect-retry-late") ? 500 : 400);
    report_late_connection();
    return NULL;
}

static void *send_delayed_connect_failure(void *unused)
{
    (void)unused;
    sleep_ms(60);
    mock_ace_mark("delayed-connect-failure\n");
    ble_callbacks->connection_state_change_cb(ACE_BT_CONNECTION_DISCONNECTED, -6,
                                              NULL, &address);
    return NULL;
}

aceBT_status_t aceBt_bleConnect(aceBT_sessionHandle session, aceBT_bdAddr_t *target,
                               uint32_t parameter, uint32_t role, bool automatic,
                               uint32_t priority)
{
    check_session(session);
    CHECK(gatt_owned && !link_owned && !scan_owned && cloned == NULL &&
          target && memcmp(target, &address, sizeof address) == 0 &&
          parameter == 0 && role == 0 && !automatic && priority == 10);
    ++connect_calls;
    mock_ace_mark("connect\n");
    if (scenario("connect-fail"))
        return -11;
    if (scenario("connect-inline-sync-fail")) {
        ble_callbacks->connection_state_change_cb(ACE_BT_CONNECTION_DISCONNECTED, -4,
                                                  NULL, target);
        return -11;
    }
    if (scenario("connect-missing"))
        return 0;
    if (scenario("connect-status10-exhausted") ||
        (scenario("connect-status10-transient") && connect_calls == 1)) {
        ble_callbacks->connection_state_change_cb(ACE_BT_CONNECTION_DISCONNECTED, 10,
                                                  NULL, target);
        mock_ace_mark("connect-failure\n");
        return 0;
    }
    if (scenario("connect-null-handle")) {
        ble_callbacks->connection_state_change_cb(ACE_BT_CONNECTION_CONNECTED, 0, NULL, target);
        return 0;
    }
    if (scenario("connect-retry-sync-fail") && connect_calls == 2)
        return -11;
    if (scenario("connect-late") || (scenario("connect-retry-late") && connect_calls == 2)) {
        CHECK(!worker_started && pthread_create(&worker, NULL, send_late_connection, NULL) == 0);
        worker_started = true;
        return 0;
    }
    if (scenario("connect-async-fail")) {
        const uint32_t failure_states[] = {ACE_BT_CONNECTION_DISCONNECTED,
                                           ACE_BT_CONNECTION_DISCONNECTED,
                                           ACE_BT_CONNECTION_CONNECTED};
        CHECK(connect_calls <= sizeof failure_states / sizeof *failure_states);
        ble_callbacks->connection_state_change_cb(failure_states[connect_calls - 1],
                                                  -3 - (aceBT_status_t)connect_calls, NULL, target);
        return 0;
    }
    if (connect_calls == 1 && (scenario("connect-retry-success") ||
                               scenario("connect-retry-stale") ||
                               scenario("connect-retry-live") ||
                               scenario("connect-retry-closed") ||
                               scenario("connect-retry-sync-fail") ||
                               scenario("connect-retry-late"))) {
        ble_callbacks->connection_state_change_cb(ACE_BT_CONNECTION_DISCONNECTED, 0,
                                                  NULL, target);
        mock_ace_mark("connect-failure\n");
        if (scenario("connect-retry-stale")) {
            ble_callbacks->connection_state_change_cb(ACE_BT_CONNECTION_DISCONNECTED, -5,
                                                      NULL, target);
            mock_ace_mark("queued-connect-failure\n");
            CHECK(!worker_started &&
                  pthread_create(&worker, NULL, send_delayed_connect_failure, NULL) == 0);
            worker_started = true;
        }
        if (scenario("connect-retry-live")) {
            CHECK(!worker_started &&
                  pthread_create(&worker, NULL, send_late_connection, NULL) == 0);
            worker_started = true;
        }
        if (scenario("connect-retry-closed")) {
            report_late_connection();
            link_owned = false;
            mock_ace_mark("late-disconnection\n");
            ble_callbacks->connection_state_change_cb(ACE_BT_CONNECTION_DISCONNECTED, 0,
                                                      &connection_token, target);
        }
        return 0;
    }
    link_owned = true;
    subscribed = false;
    mtu_configured = false;
    write_index = 0;
    ++round_count;
    ble_callbacks->connection_state_change_cb(ACE_BT_CONNECTION_CONNECTED,
                                              scenario("connect-fail-with-handle") ? -4 : 0,
                                              &connection_token, target);
    return 0;
}

aceBT_status_t aceBT_bleDisconnect(aceBT_bleConnHandle conn)
{
    check_conn(conn);
    CHECK(!subscribed);
    link_owned = false;
    mock_ace_mark("disconnect\n");
    ble_callbacks->connection_state_change_cb(ACE_BT_CONNECTION_DISCONNECTED, 0, conn, &address);
    return 0;
}

#if defined(MOCK_ACE_CONN_PARAM_DATA)
int aceBt_bleSetConnParam = 1;
#elif !defined(MOCK_ACE_NO_CONN_PARAM)
aceBT_status_t aceBt_bleSetConnParam(aceBT_sessionHandle session, aceBT_bdAddr_t *target,
                                    uint32_t param)
{
    check_session(session);
    CHECK(gatt_owned && link_owned && !cloned && !subscribed && !mtu_configured &&
          target && memcmp(target, &address, sizeof address) == 0);
    CHECK(param == (scenario("conn-param-fast") || scenario("conn-param-sync-fail") ? 0u : 1u));
    const char *test = getenv("MOCK_ACE_SCENARIO");
    if (mode("ipc") || (test && strncmp(test, "conn-param-", strlen("conn-param-")) == 0))
        mock_ace_mark("conn-param\n");
    if (scenario("conn-param-sync-fail"))
        return -11;
    if (scenario("conn-param-cancel"))
        sleep_ms(60);
    if (scenario("conn-param-missing") || scenario("conn-param-cancel"))
        return 0;
    if (scenario("conn-param-late-return"))
        sleep_ms(45);
    aceBT_bdAddr_t wrong_peer = {{0}};
    ble_callbacks->conn_priority_cb(-6, &wrong_peer, (int32_t)param);
    ble_callbacks->conn_priority_cb(scenario("conn-param-callback-fail") ? -4 : 0,
                                    target, (int32_t)param);
    return 0;
}
#endif

static int32_t mock_mtu(void)
{
    const char *value = getenv("MOCK_ACE_MTU");
    return value ? (int32_t)strtol(value, NULL, 10) : (mode("ipc") ? 247 : 23);
}

static void *send_delayed_mtu(void *unused)
{
    (void)unused;
    sleep_ms(1250);
    mock_ace_mark("mtu-callback\n");
    ble_callbacks->mtu_updated_cb(0, &connection_token, mock_mtu());
    return NULL;
}

aceBT_status_t aceBT_bleRequestMtu(aceBT_bleConnHandle conn, int32_t mtu)
{
    check_conn(conn);
    CHECK(cloned != NULL && !subscribed && !mtu_configured &&
          mtu == (mode("ipc") ? 247 : mock_mtu()));
    mock_ace_mark("request-mtu\n");
    if (scenario("mtu-fallback"))
        return -4;
    if (scenario("mtu-missing"))
        return 0;
    if (scenario("mtu-late")) {
        ble_callbacks->mtu_updated_cb(-4, &unrelated_token, 23);
        CHECK(!worker_started && pthread_create(&worker, NULL, send_delayed_mtu, NULL) == 0);
        worker_started = true;
        mtu_configured = true;
        return 0;
    }
    if (scenario("mtu-callback-fail") || (scenario("round-reset") && round_count == 1)) {
        ble_callbacks->mtu_updated_cb(-4, conn, 23);
        return 0;
    }
    ble_callbacks->mtu_updated_cb(0, conn, mock_mtu());
    mtu_configured = true;
    return 0;
}

aceBT_status_t aceBT_getMtu(aceBT_sessionHandle session, aceBT_bleConnHandle conn,
                          int32_t *out)
{
    check_session(session);
    check_conn(conn);
    CHECK(cloned != NULL && !subscribed && !mtu_configured && out != NULL);
    mock_ace_mark("get-mtu\n");
    *out = mock_mtu();
    mtu_configured = true;
    if (scenario("mtu-get-fail"))
        return -11;
    return 0;
}


static aceBT_status_t discover_services(aceBT_bleConnHandle conn)
{
    if (scenario("discover-fail")) {
        sleep_ms(50);
        return -4;
    }
    if (scenario("discover-missing"))
        return 0;
    if (scenario("discover-async-delay")) {
        start_worker();
        return 0;
    }
    if (scenario("discover-delay"))
        sleep_ms(150);
    gatt_callbacks->service_discovered(conn, 0);
    return 0;
}

aceBT_status_t aceBT_bleDiscoverPrimaryServicesByUuid(aceBT_bleConnHandle conn,
                                                      aceBT_uuid_t uuid)
{
    check_conn(conn);
    CHECK(memcmp(&uuid, &service_uuid, sizeof uuid) == 0);
    mock_ace_mark("discover\n");
    return discover_services(conn);
}

#if defined(MOCK_ACE_DISCOVER_ALL_DATA)
int aceBT_bleDiscoverAllServices = 1;
#elif !defined(MOCK_ACE_NO_DISCOVER_ALL)
aceBT_status_t aceBT_bleDiscoverAllServices(aceBT_sessionHandle session,
                                           aceBT_bleConnHandle conn)
{
    check_session(session);
    check_conn(conn);
    mock_ace_mark("discover-all\n");
    return discover_services(conn);
}
#endif

struct mock_database {
    aceBT_bleGattService_t services[17];
    aceBT_bleGattsCharRec_t chars[2];
    aceBT_bleGattDescriptor_t descs[2];
    aceBT_bleGattIncludedService_t included;
    uint8_t bytes[3];
};

static void reverse_uuid(aceBT_uuid_t *uuid)
{
    for (size_t i = 0; i < sizeof uuid->uu / 2; ++i) {
        size_t other = sizeof uuid->uu - 1 - i;
        uint8_t byte = uuid->uu[i];
        uuid->uu[i] = uuid->uu[other];
        uuid->uu[other] = byte;
    }
}

aceBT_status_t aceBT_bleGetServiceByUuid(aceBT_bleConnHandle conn, aceBT_uuid_t uuid)
{
    check_conn(conn);
    CHECK(memcmp(&uuid, &service_uuid, sizeof uuid) == 0);
    mock_ace_mark("get-service\n");
    if (scenario("db-fail")) {
        sleep_ms(50);
        return -4;
    }
    if (scenario("db-missing"))
        return 0;
    if (scenario("db-delay"))
        sleep_ms(150);
    if (scenario("db-null")) {
        gatt_callbacks->get_gatt_db(conn, NULL, 1);
        return 0;
    }
    if (scenario("missing-service")) {
        gatt_callbacks->get_gatt_db(conn, NULL, 0);
        return 0;
    }
    if (scenario("db-zero-count")) {
        aceBT_bleGattService_t unused = {0};
        gatt_callbacks->get_gatt_db(conn, &unused, 0);
        return 0;
    }
    if (borrowed_db != NULL)
        CHECK(munmap(borrowed_db, page_size) == 0);
    page_size = (size_t)sysconf(_SC_PAGESIZE);
    CHECK(page_size >= sizeof(struct mock_database));
    borrowed_db = mmap(NULL, page_size, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(borrowed_db != MAP_FAILED);
    struct mock_database *db = borrowed_db;
    const uint16_t ordinary_uuids[] = {0x1800, 0x1801, 0x180a, 0x180f, 0x1812, 0x1816, 0xfff0};
    uint32_t count = 1;
    size_t ordinary_count = 0;
    if (scenario("db-seven-services")) {
        ordinary_count = sizeof ordinary_uuids / sizeof ordinary_uuids[0];
        count = ordinary_count;
    }
    if (scenario("db-target-after-summary")) {
        count = sizeof db->services / sizeof db->services[0];
        ordinary_count = count - 1;
    }
    for (size_t i = 0; i < ordinary_count; ++i) {
        const uint16_t uuid = i < sizeof ordinary_uuids / sizeof ordinary_uuids[0]
                                  ? ordinary_uuids[i] : (uint16_t)(0xff00 + i);
        aceBT_bleGattService_t *entry = &db->services[i];
        entry->uuid = (aceBT_uuid_t){{(uint8_t)(uuid >> 8), (uint8_t)uuid}, ACE_BT_UUID_16};
        entry->chars.last = &entry->chars.first;
        entry->included_services.last = &entry->included_services.first;
    }
    if (ordinary_count == count) {
        gatt_callbacks->get_gatt_db(conn, db->services, count);
        CHECK(mprotect(borrowed_db, page_size, PROT_NONE) == 0);
        return 0;
    }
    aceBT_bleGattService_t *service = &db->services[ordinary_count];
    db->bytes[0] = 0xc3;
    service->uuid = service_uuid;
    service->no_characteristics = 2;
    service->chars.first = &db->chars[0];
    service->chars.last = &db->chars[1].next;
    service->included_services.last = &service->included_services.first;
    db->chars[0].next = &db->chars[1];
    db->chars[0].value.uuid = (aceBT_uuid_t){{0x2a, 0x00}, ACE_BT_UUID_16};
    db->chars[0].value.descs.last = &db->chars[0].value.descs.first;
    aceBT_bleGattCharacteristicsValue_t *value = &db->chars[1].value;
    value->uuid = control_uuid;
    value->blob_size = 1;
    value->blob_data = db->bytes;
    value->is_notify = 1;
    if (inline_db()) {
        value->has_inline_desc = 1;
        value->inline_desc = (aceBT_bleGattInlineDescriptor_t){
            .uuid = cccd_uuid, .blob_size = 2, .blob_data = &db->bytes[1]
        };
        value->descs.last = &value->descs.first;
    } else {
        value->no_descriptors = 2;
        value->descs.first = &db->descs[0];
        value->descs.last = &db->descs[1].next;
        db->descs[0].next = &db->descs[1];
        db->descs[0].uuid = (aceBT_uuid_t){{0x29, 0x01}, ACE_BT_UUID_16};
        db->descs[1].uuid = cccd_uuid;
        db->descs[1].is_notify = 1;
        db->descs[1].blob_size = 2;
        db->descs[1].blob_data = &db->bytes[1];
    }
    if (scenario("db-cycle"))
        db->chars[1].next = &db->chars[0];
    if (scenario("db-service-type"))
        service->uuid.type = ACE_BT_UUID_16;
    if (scenario("db-service-order"))
        reverse_uuid(&service->uuid);
    if (scenario("db-control-type"))
        value->uuid.type = ACE_BT_UUID_16;
    if (scenario("db-control-order"))
        reverse_uuid(&value->uuid);
    if (scenario("db-control-type") || scenario("db-control-order")) {
        service->no_characteristics = 1;
        service->chars.first = &db->chars[1];
    }
    if (scenario("db-chars-short"))
        service->no_characteristics = 3;
    if (scenario("db-chars-limit"))
        service->no_characteristics = UINT16_MAX;
    if (scenario("db-included-count"))
        service->no_included_services = 1;
    if (scenario("db-included-list"))
        service->included_services.first = &db->included;
    if (scenario("db-descs-short"))
        value->no_descriptors = 3;
    if (scenario("db-descs-long"))
        value->no_descriptors = 1;
    if (scenario("db-descs-limit"))
        value->no_descriptors = UINT8_MAX;
    if (scenario("db-cccd-flag-missing"))
        db->descs[1].is_notify = 0;
    if (scenario("db-desc-notify-flag"))
        db->descs[0].is_notify = 2;
    if (scenario("db-cccd-uuid"))
        db->descs[1].uuid.uu[1] = 0x03;
    if (scenario("db-cccd-expanded") || scenario("db-cccd-false-expanded") ||
        scenario("db-cccd-expanded-order"))
        db->descs[1].uuid = cccd_expanded;
    if (scenario("db-cccd-false-expanded"))
        db->descs[1].uuid.type = ACE_BT_UUID_16;
    if (scenario("db-cccd-expanded-order"))
        reverse_uuid(&db->descs[1].uuid);
    if (scenario("db-cccd-type32"))
        db->descs[1].uuid = cccd_uuid32;
    if (scenario("db-inline-uuid"))
        value->inline_desc.uuid.uu[1] = 0x03;
    if (scenario("db-inline-expanded") || scenario("db-inline-false-expanded") ||
        scenario("db-inline-expanded-order"))
        value->inline_desc.uuid = cccd_expanded;
    if (scenario("db-inline-false-expanded"))
        value->inline_desc.uuid.type = ACE_BT_UUID_16;
    if (scenario("db-inline-expanded-order"))
        reverse_uuid(&value->inline_desc.uuid);
    if (scenario("db-inline-missing")) {
        value->has_inline_desc = 0;
        value->inline_desc = (aceBT_bleGattInlineDescriptor_t){0};
    }
    gatt_callbacks->get_gatt_db(conn, db->services, count);
    CHECK(mprotect(borrowed_db, page_size, PROT_NONE) == 0);
    return 0;
}


/* Stock clones the nodes and preserves the blob pointers. */
aceBT_status_t aceBT_bleCloneGattService(void **out, void *source, uint32_t count)
{
    check_thread();
    CHECK(link_owned && out != NULL && *out == NULL && cloned == NULL &&
          count == 1 && source != NULL && source != borrowed_db);
    mock_ace_mark("clone-service\n");
    if (scenario("clone-fail"))
        return -4;

    const aceBT_bleGattService_t *service = source;
    CHECK(service->no_characteristics == 1 && service->no_included_services == 0 &&
          memcmp(&service->uuid, &service_uuid, sizeof service_uuid) == 0);
    const aceBT_bleGattsCharRec_t *node = service->chars.first;
    CHECK(node != NULL && service->chars.last == &node->next && node->next == NULL &&
          memcmp(&node->value.uuid, &control_uuid, sizeof control_uuid) == 0);
    cloned = malloc(sizeof *cloned);
    aceBT_bleGattsCharRec_t *copy = malloc(sizeof *copy);
    CHECK(cloned != NULL && copy != NULL);
    *cloned = *service;
    *copy = *node;
    cloned->chars.first = copy;
    cloned->chars.last = &copy->next;

    CHECK(copy->value.no_descriptors == 0 && copy->value.descs.first == NULL);
    *out = cloned;
    return 0;
}

aceBT_status_t aceBT_bleCleanupGattService(void *service, uint32_t count)
{
    check_thread();
    CHECK(!link_owned && cloned != NULL && service == cloned && count == 1);
    mock_ace_mark("cleanup-service\n");
    aceBT_bleGattsCharRec_t *node = cloned->chars.first;
    CHECK(node->value.no_descriptors == 0 && node->value.descs.first == NULL);
    free(node);
    free(cloned);
    cloned = NULL;
    return 0;
}

static void *send_delayed_unsubscribe(void *unused)
{
    (void)unused;
    sleep_ms(150);
    mock_ace_mark("unsubscribe-callback\n");
    gatt_callbacks->write_desc(&connection_token, pending_unsubscribe, 0);
    return NULL;
}

aceBT_status_t aceBT_bleSetNotification(aceBT_sessionHandle session, aceBT_bleConnHandle conn,
                                       aceBT_bleGattCharacteristicsValue_t value, bool enable)
{
    check_session(session);
    check_conn(conn);
    CHECK(cloned != NULL && mtu_configured && subscribed != enable &&
          memcmp(&value.uuid, &control_uuid, sizeof value.uuid) == 0 &&
          value.blob_size == 0 && value.blob_data == NULL);
    mock_ace_mark(enable ? "subscribe\n" : "unsubscribe\n");

    static uint8_t cccd_data[] = {1, 0};
    aceBT_bleGattCharacteristicsValue_t completion = {0};
    if (inline_db()) {
        const aceBT_uuid_t *expected = scenario("db-inline-expanded") ? &cccd_expanded : &cccd_uuid;
        CHECK(value.has_inline_desc && value.no_descriptors == 0 &&
              memcmp(&value.inline_desc.uuid, expected, sizeof *expected) == 0 &&
              value.inline_desc.blob_size == 0 && value.inline_desc.blob_data == NULL);
        completion.uuid = value.inline_desc.uuid;
    } else {
        const aceBT_uuid_t *expected = scenario("db-cccd-expanded") ? &cccd_expanded : &cccd_uuid;
        if (scenario("db-cccd-type32"))
            expected = &cccd_uuid32;
        CHECK(value.no_descriptors == 2 &&
              value.descs.first != NULL && cloned->chars.first->value.descs.first == NULL);
        aceBT_bleGattDescriptor_t *cccd = value.descs.first->next;
        CHECK(value.descs.last == &cccd->next && cccd->next == NULL &&
              !value.descs.first->is_notify && cccd->is_notify &&
              memcmp(&cccd->uuid, expected, sizeof *expected) == 0 &&
              cccd->blob_size == 0 && cccd->blob_data == NULL);
        cccd->blob_data = cccd_data;
        completion.uuid = cccd->uuid;
    }
    if (!enable) {
        subscribed = false;
        if (scenario("unsubscribe-sync-fail"))
            return -11;
        if (scenario("unsubscribe-link-lost")) {
            link_owned = false;
            mock_ace_mark("link-lost\n");
            ble_callbacks->connection_state_change_cb(ACE_BT_CONNECTION_DISCONNECTED, 0,
                                                      conn, &address);
            return 0;
        }
        aceBT_bleGattCharacteristicsValue_t unrelated = {.uuid = service_uuid};
        gatt_callbacks->write_desc(conn, unrelated, -4);
        gatt_callbacks->write_desc(&unrelated_token, completion, -4);
        if (scenario("unsubscribe-missing") || (scenario("round-reset") && round_count == 1))
            return 0;
        if (scenario("cancel-echo")) {
            pending_unsubscribe = completion;
            CHECK(!worker_started &&
                  pthread_create(&worker, NULL, send_delayed_unsubscribe, NULL) == 0);
            worker_started = true;
            return 0;
        }
    } else if (scenario("ipc-subscribe-link-lost")) {
        link_owned = false;
        mock_ace_mark("link-lost\n");
        ble_callbacks->connection_state_change_cb(ACE_BT_CONNECTION_DISCONNECTED, 0,
                                                  conn, &address);
        return 0;
    } else if (scenario("cccd-fail")) {
        gatt_callbacks->write_desc(conn, completion, -4);
        return 0;
    } else {
        subscribed = true;
    }
    if (completion.uuid.type == ACE_BT_UUID_128) {
        aceBT_bleGattCharacteristicsValue_t wrong_order = completion;
        reverse_uuid(&wrong_order.uuid);
        gatt_callbacks->write_desc(conn, wrong_order, -4);
    }
    gatt_callbacks->write_desc(conn, completion, !enable && scenario("unsubscribe-callback-fail") ? -4 : 0);
    return 0;
}


enum { CHALLENGE_BYTES = 196, CHALLENGE_BODY = CHALLENGE_BYTES + 2, FRAME_HEADER = 6 };
static uint8_t challenge[CHALLENGE_BODY], previous_challenge[CHALLENGE_BODY];

static unsigned challenge_stride(void)
{
    unsigned limit = (unsigned)mock_mtu() - 3;
    return (limit > 512 ? 512 : limit) - FRAME_HEADER;
}

static size_t fragment_size(unsigned index, unsigned stride)
{
    size_t remaining = CHALLENGE_BODY - index * stride;
    return remaining < stride ? remaining : stride;
}

static void echo_challenge(aceBT_bleConnHandle conn, unsigned count, unsigned stride)
{
    mock_ace_mark("echo\n");
    uint8_t *wire = mmap(NULL, page_size, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(wire != MAP_FAILED);
    if (scenario("callback-uuid-order")) {
        aceBT_bleGattCharacteristicsValue_t wrong_order = {.uuid = control_uuid};
        reverse_uuid(&wrong_order.uuid);
        gatt_callbacks->notify_char(conn, wrong_order);
    }
    unsigned iterations = scenario("echo-overflow") ? 128 : count;
    for (unsigned i = 0; i < iterations; ++i) {
        unsigned index = (i + (scenario("wrong-order") ? 1 : 0)) % count;
        size_t bytes = fragment_size(index, stride);
        wire[0] = 0x10;
        wire[1] = 2;
        wire[2] = 0;
        wire[3] = scenario("wrong-order") && count == 1 ? 2 : 1;
        wire[4] = (uint8_t)index;
        wire[5] = (uint8_t)count;
        memcpy(wire + FRAME_HEADER, challenge + index * stride, bytes);
        if (scenario("tamper") && i + 1 == count)
            wire[FRAME_HEADER + bytes - 1] ^= 0x80;
        aceBT_bleGattCharacteristicsValue_t notification = {
            .uuid = control_uuid, .blob_size = (uint16_t)(FRAME_HEADER + bytes), .blob_data = wire
        };
        gatt_callbacks->notify_char(conn, notification);
    }
    CHECK(munmap(wire, page_size) == 0);
}

static aceBT_status_t write_ipc(aceBT_bleConnHandle conn,
                               aceBT_bleGattCharacteristicsValue_t *value, uint32_t request)
{
    CHECK(value->blob_size > 0 && value->blob_size <= 512 && request == ACE_BT_WRITE_RESPONSE);
    mock_ace_mark("ipc-write\n");
    if (scenario("ipc-write-timeout"))
        return 0;
    if (scenario("ipc-link-lost")) {
        link_owned = false;
        subscribed = false;
        mock_ace_mark("link-lost\n");
        ble_callbacks->connection_state_change_cb(ACE_BT_CONNECTION_DISCONNECTED, 0, conn, &address);
        return 0;
    }
    if (scenario("ipc-mtu-change"))
        ble_callbacks->mtu_updated_cb(0, conn, 64);

    aceBT_bleGattCharacteristicsValue_t notification = *value;
    unsigned int iterations = 1;
    uint8_t bytes[512];
    memcpy(bytes, value->blob_data, value->blob_size);
    notification.blob_data = bytes;
    if (scenario("ipc-notify-overflow"))
        iterations = 65;
    if (scenario("ipc-byte-overflow")) {
        notification.blob_size = 244;
        memset(bytes, 0xab, notification.blob_size);
        iterations = 34;
    }
#ifdef MOCK_ACE_IPC_B4
    CHECK(value->blob_size >= FRAME_HEADER && bytes[0] == 0x10 &&
          (bytes[1] == 1 || bytes[1] == 3));
    if (bytes[1] == 1)
        bytes[1] = 2;
    else
        iterations = 0;
#endif
    for (unsigned int i = 0; i < iterations; ++i)
        gatt_callbacks->notify_char(conn, notification);
    memset(bytes, 0, sizeof bytes);
    gatt_callbacks->write_char(conn, *value, 0);
    return 0;
}

aceBT_status_t aceBT_bleWriteCharacteristics(aceBT_sessionHandle session, aceBT_bleConnHandle conn,
                                             aceBT_bleGattCharacteristicsValue_t *value,
                                             uint32_t request)
{
    check_session(session);
    check_conn(conn);
    CHECK(subscribed && cloned != NULL && value != NULL &&
          memcmp(&value->uuid, &control_uuid, sizeof value->uuid) == 0 &&
          value->blob_data != NULL);
    if (mode("ipc"))
        return write_ipc(conn, value, request);
    CHECK(value->blob_size >= FRAME_HEADER + 2 &&
          request == (env_is("MOCK_ACE_WRITE", "no-resp") ?
                      ACE_BT_WRITE_NO_RESPONSE : ACE_BT_WRITE_RESPONSE));
    if (!inline_db()) {
        CHECK(value->no_descriptors == 2 && value->descs.first != NULL);
        const aceBT_bleGattDescriptor_t *cccd = value->descs.first->next;
        CHECK(cccd && value->descs.last == &cccd->next && cccd->blob_size == 0 &&
              cccd->blob_data == NULL && cccd->is_notify);
    }
    unsigned stride = challenge_stride();
    unsigned count = (CHALLENGE_BODY + stride - 1) / stride;
    const uint8_t *wire = value->blob_data;

    if (write_index == count) {
        static const uint8_t ack[] = {0x10, 3, 0, 2, 0, 1, 0, 0};
        CHECK(!scenario("tamper") && !scenario("wrong-order") &&
              !scenario("echo-timeout") && !scenario("link-lost"));
        CHECK(value->blob_size == sizeof ack && memcmp(wire, ack, sizeof ack) == 0);
        ++write_index;
        mock_ace_mark("ack\n");
        if (request == ACE_BT_WRITE_RESPONSE)
            gatt_callbacks->write_char(conn, *value, 0);
        if (scenario("ack-link-lost")) {
            link_owned = false;
            mock_ace_mark("link-lost\n");
            ble_callbacks->connection_state_change_cb(ACE_BT_CONNECTION_DISCONNECTED, 0,
                                                      conn, &address);
        }
        return 0;
    }

    CHECK(write_index < count && wire[0] == 0x10 && wire[1] == 1 && wire[2] == 0 &&
          wire[3] == 1 && wire[4] == write_index && wire[5] == count);
    size_t bytes = fragment_size(write_index, stride);
    CHECK(value->blob_size == FRAME_HEADER + bytes);
    memcpy(challenge + write_index * stride, wire + FRAME_HEADER, bytes);
    ++write_index;
    mock_ace_mark("write\n");

    if (scenario("write-fail"))
        return -11;
    if (scenario("early-echo") && write_index == count)
        echo_challenge(conn, count, stride);
    if (scenario("callback-uuid-order") && request == ACE_BT_WRITE_RESPONSE) {
        aceBT_bleGattCharacteristicsValue_t wrong_order = *value;
        reverse_uuid(&wrong_order.uuid);
        gatt_callbacks->write_char(conn, wrong_order, -4);
    }
    if (request == ACE_BT_WRITE_RESPONSE)
        gatt_callbacks->write_char(conn, *value, scenario("write-async-fail") ? -4 : 0);

    if (write_index == count) {
        CHECK(challenge[0] == 0 && challenge[1] == CHALLENGE_BYTES);
        CHECK(round_count == 1 || memcmp(challenge, previous_challenge, sizeof challenge) != 0);
        memcpy(previous_challenge, challenge, sizeof challenge);
        if (scenario("link-lost")) {
            link_owned = false;
            mock_ace_mark("link-lost\n");
            ble_callbacks->connection_state_change_cb(ACE_BT_CONNECTION_DISCONNECTED, 0,
                                                      conn, &address);
        } else if (!scenario("echo-timeout") && !scenario("cancel-echo") && !scenario("early-echo")) {
            echo_challenge(conn, count, stride);
        }
    }
    return 0;
}

aceBT_status_t aceBT_enableRadio(void);
aceBT_status_t aceBT_enableRadio(void)
{
    abort();
}
aceBT_status_t aceBT_disableRadio(void);
aceBT_status_t aceBT_disableRadio(void)
{
    abort();
}
