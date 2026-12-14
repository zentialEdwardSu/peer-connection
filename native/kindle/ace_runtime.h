#ifndef KINDLE_ACE_RUNTIME_H
#define KINDLE_ACE_RUNTIME_H

#include "ace_bt_abi.h"
#include "beacon.h"

#include <stdbool.h>

struct ace_api {
    ace_bt_get_radio_state_fn get_radio_state;
    ace_bt_open_session_fn open;
    ace_bt_close_session_fn close;
    ace_bt_ble_register_fn ble_register;
    ace_bt_ble_deregister_fn ble_deregister;
    ace_bt_beacon_register_fn beacon_register;
    ace_bt_beacon_deregister_fn beacon_deregister;
    ace_bt_start_scan_fn scan_start;
    ace_bt_stop_scan_fn scan_stop;
    ace_bt_gatt_register_fn gatt_register;
    ace_bt_gatt_deregister_fn gatt_deregister;
    ace_bt_connect_fn connect;
    ace_bt_disconnect_fn disconnect;
    ace_bt_set_conn_param_fn set_conn_param;
    ace_bt_request_mtu_fn request_mtu;
    ace_bt_get_mtu_fn get_mtu;
    ace_bt_discover_uuid_fn discover;
    ace_bt_get_service_fn get_service;
    ace_bt_clone_service_fn clone_service;
    ace_bt_cleanup_service_fn cleanup_service;
    ace_bt_set_notification_fn set_notification;
    ace_bt_write_characteristics_fn write_characteristics;
};

struct ace_runtime {
    const struct ace_api *api;
    aceBT_sessionHandle session;
    const char *error;
    bool (*stop_check)(void *);
    void *stop_context;
};

struct ace_scan_result;

struct ace_scan_options {
    const uint8_t *target_uuid; /* Optional RFC 4122 bytes. */
    bool dynamic_d1;
    bool (*on_progress)(const struct ace_scan_result *, void *);
    void *progress_context;
};

enum { ACE_SCAN_CANDIDATE_CAP = 64 };

struct ace_scan_candidate {
    kindle_beacon_result_t packet;
    unsigned int seen_count;
};

struct ace_scan_result {
    bool start_accepted;
    bool stopped;
    bool overflowed;
    size_t candidate_count;
    struct ace_scan_candidate candidates[ACE_SCAN_CANDIDATE_CAP];
};

#define ACE_ASYNC_TIMEOUT_MS 5000u

double ace_now_ms(void);
void ace_fail(struct ace_runtime *, const char *error);
bool ace_stop_requested(struct ace_runtime *);
bool ace_poll(struct ace_runtime *, double deadline, bool cleanup);

bool ace_ble_register(struct ace_runtime *, bool *owned);
void ace_ble_deregister(struct ace_runtime *, bool owned);
bool ace_beacon_register(struct ace_runtime *, bool *owned);
void ace_beacon_deregister(struct ace_runtime *, bool owned);
bool ace_registration_duplicate(void);
bool ace_scan(struct ace_runtime *, const struct ace_scan_options *,
              double overall_deadline, struct ace_scan_result *);

#endif
