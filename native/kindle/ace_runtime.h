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
    ace_bt_discover_all_fn discover_all;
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

struct ace_call {
    bool attempted;
    int32_t status;
    double ms;
};

struct ace_registration {
    struct ace_call reg;
    bool accepted;
    unsigned int callback_count;
    bool callback_received;
    int32_t callback_status;
    bool callback_before_return;
    double callback_wait_ms;
    bool confirmed;
    struct ace_call dereg;
};

struct ace_scan_result;

struct ace_scan_options {
    const uint8_t *target_uuid; /* Optional RFC 4122 bytes. */
    const aceBT_bdAddr_t *target_address;
    unsigned int duration_ms;
    bool stop_on_match;
    bool require_match;
    bool only_matches;
    bool dynamic_d1;
    bool (*on_progress)(const struct ace_scan_result *, void *);
    void *progress_context;
};

enum { ACE_SCAN_CANDIDATE_CAP = 64 };

struct ace_scan_candidate {
    kindle_beacon_result_t packet;
    double first_seen_ms;
    unsigned int seen_count;
    bool matched;
};

struct ace_scan_result {
    struct ace_call start;
    struct ace_call stop;
    bool start_accepted;
    bool started;
    bool stopped;
    double start_wait_ms;
    double stop_wait_ms;
    double collect_ms;
    unsigned int start_count;
    unsigned int stop_count;
    unsigned int callback_count;
    unsigned int malformed_count;
    unsigned int dedup_count;
    unsigned int ignored_handle_count;
    unsigned int overflow_count;
    unsigned int queue_dropped;
    bool has_match;
    aceBT_bdAddr_t matched_address;
    size_t candidate_count;
    struct ace_scan_candidate candidates[ACE_SCAN_CANDIDATE_CAP];
};

#define ACE_ASYNC_TIMEOUT_MS 5000u

double ace_now_ms(void);
double ace_elapsed_ms(struct ace_runtime *, double start);
void ace_fail(struct ace_runtime *, const char *error);
bool ace_stop_requested(struct ace_runtime *);
bool ace_poll(struct ace_runtime *, double deadline, bool cleanup);

bool ace_ble_register(struct ace_runtime *, bool use_gatt, struct ace_registration *);
void ace_ble_deregister(struct ace_runtime *, struct ace_registration *);
bool ace_beacon_register(struct ace_runtime *, struct ace_registration *);
void ace_beacon_deregister(struct ace_runtime *, struct ace_registration *);
bool ace_registration_duplicate(void);
void ace_registration_snapshot(struct ace_runtime *, struct ace_registration *,
                               struct ace_registration *);
bool ace_scan(struct ace_runtime *, const struct ace_scan_options *,
              double overall_deadline, struct ace_scan_result *);
bool ace_parse_address(const char *, aceBT_bdAddr_t *);
void ace_format_address(const uint8_t address[6], char text[18]);

#endif
