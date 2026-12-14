#ifndef KINDLE_GATT_H
#define KINDLE_GATT_H

#include "ace_bt_abi.h"

/* Single-generation IPC helper only. Set before registering any GATT callbacks. */
void ace_gatt_select_d1(const uint8_t uuid[16]);

struct ace_runtime;

struct ace_gatt_round {
    uint16_t software_mtu;
    bool peer_closed_before_disconnect;
    const char *unsubscribe_error;
    const char *cleanup_error;
};

void ace_gatt_on_connection(uint32_t state, aceBT_status_t status,
                            aceBT_bleConnHandle conn, aceBT_bdAddr_t *address);
void ace_gatt_on_mtu(aceBT_status_t status, aceBT_bleConnHandle conn, int32_t mtu);
void ace_gatt_on_conn_priority(aceBT_status_t status, aceBT_bdAddr_t *address, int32_t priority);
bool ace_gatt_register(struct ace_runtime *);
void ace_gatt_deregister(struct ace_runtime *);
enum ace_gatt_att_event {
    ACE_GATT_ATT_NONE,
    ACE_GATT_ATT_NOTIFY,
    ACE_GATT_ATT_MTU,
    ACE_GATT_ATT_DISCONNECTED,
    ACE_GATT_ATT_FAILED
};

/* One active link. Close after every open attempt, including failures. */
bool ace_gatt_open_link(struct ace_runtime *, const aceBT_bdAddr_t *,
                        struct ace_gatt_round *, double deadline);
bool ace_gatt_write_att(const uint8_t *, size_t, bool response, aceBT_status_t *status,
                        double deadline);
enum ace_gatt_att_event ace_gatt_next_att(uint8_t bytes[512], size_t *size, uint16_t *mtu);
void ace_gatt_close_link(void);

#endif
