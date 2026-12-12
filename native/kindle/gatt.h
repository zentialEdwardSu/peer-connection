#ifndef KINDLE_GATT_H
#define KINDLE_GATT_H

#include "ace_bt_abi.h"

#include <stdio.h>

struct ace_runtime;
struct ace_call;

struct ace_gatt_options {
    uint16_t mtu;
    bool request_mtu;
    bool write_with_response;
    bool discover_all;
};

enum { ACE_GATT_SERVICE_SUMMARY_CAP = 16 };

struct ace_gatt_service_summary {
    bool present;
    aceBT_uuid_t uuid;
    uint32_t service_type;
    uint16_t no_chars;
    uint16_t no_included;
    uint16_t no_descriptors;
};

struct ace_gatt_char_summary {
    bool present;
    aceBT_uuid_t uuid;
    aceBT_uuid_t inline_uuid;
    uint8_t has_inline_desc;
    uint8_t is_notify;
    uint8_t no_descriptors;
};

struct ace_gatt_desc_summary {
    bool present;
    aceBT_uuid_t uuid;
    uint8_t is_notify;
};

struct ace_gatt_db_summary {
    bool present;
    uint32_t count;
    struct ace_gatt_service_summary services[ACE_GATT_SERVICE_SUMMARY_CAP];
    struct ace_gatt_service_summary matched_service;
    /* The characteristic and descriptor lists belong to the matched parents. */
    struct ace_gatt_char_summary first_char;
    struct ace_gatt_char_summary matched_char;
    struct ace_gatt_desc_summary first_desc;
    struct ace_gatt_desc_summary matched_desc;
    struct ace_gatt_desc_summary offending_desc;
};

struct ace_gatt_connect_callback {
    bool received;
    aceBT_status_t status;
    uint32_t state;
};

struct ace_gatt_round {
    double scan_ms;
    double connect_ms;
    double mtu_ms;
    double discover_ms;
    double discover_svc_ms;
    double discover_svc_call_ms;
    double get_db_ms;
    double get_db_call_ms;
    double subscribe_ms;
    double echo_ms;
    double unsubscribe_ms;
    double disconnect_ms;
    unsigned int connect_attempts;
    struct ace_gatt_connect_callback connect_callback;
    struct ace_gatt_connect_callback first_connect_error;
    uint16_t negotiated_mtu;
    uint16_t software_mtu;
    bool mtu_requested;
    aceBT_status_t mtu_request_status;
    bool mtu_callback_received;
    aceBT_status_t mtu_callback_status;
    int32_t mtu_callback_value;
    bool get_mtu_attempted;
    aceBT_status_t get_mtu_status;
    int32_t get_mtu_value;
    bool unsubscribe_attempted;
    aceBT_status_t unsubscribe_status;
    bool unsubscribe_callback_received;
    aceBT_status_t unsubscribe_callback_status;
    const char *unsubscribe_error;
    size_t challenge_fragments;
    size_t echo_fragments;
    size_t ack_fragments;
    bool discover_all;
    const char *db_reject_reason;
    struct ace_gatt_db_summary db_summary;
    const char *cleanup_error;
};

void ace_gatt_on_connection(uint32_t state, aceBT_status_t status,
                            aceBT_bleConnHandle conn, aceBT_bdAddr_t *address);
void ace_gatt_on_mtu(aceBT_status_t status, aceBT_bleConnHandle conn, int32_t mtu);
bool ace_gatt_register(struct ace_runtime *, struct ace_call *);
void ace_gatt_deregister(struct ace_runtime *, struct ace_call *);
int ace_gatt_run(struct ace_runtime *, const aceBT_bdAddr_t *,
                 const struct ace_gatt_options *, struct ace_gatt_round *, double deadline);
void ace_gatt_print_round(FILE *, const struct ace_gatt_round *);

#endif
