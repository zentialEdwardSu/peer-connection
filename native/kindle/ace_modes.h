#ifndef KINDLE_ACE_MODES_H
#define KINDLE_ACE_MODES_H

#include "ace_runtime.h"
#include "gatt.h"

#define ACE_ROUND_CAP 30u

enum active_mode {
    MODE_BLE_REGISTER_CHECK,
    MODE_SCAN,
    MODE_GATT_ECHO,
};

struct round_result {
    struct ace_gatt_round gatt;
    struct ace_call scan_start;
    struct ace_call scan_stop;
    aceBT_bdAddr_t target;
    bool scan_started;
    bool scan_stopped;
    bool selected;
    const char *error;
};

struct active_mode_result {
    enum active_mode mode;
    struct ace_registration ble;
    struct ace_registration beacon;
    struct ace_call radio_after;
    struct ace_call gatt_register;
    struct ace_call gatt_deregister;
    uint32_t radio_state_after;
    uint8_t target_uuid[16];
    aceBT_bdAddr_t target_address;
    struct ace_scan_options scan_options;
    struct ace_scan_result scan;
    struct ace_gatt_options gatt_options;
    unsigned int scan_timeout_ms;
    unsigned int round_timeout_ms;
    unsigned int round_delay_ms;
    bool skip_scan;
    unsigned int requested_rounds;
    unsigned int attempted_rounds;
    unsigned int successful_rounds;
    struct round_result rounds[ACE_ROUND_CAP];
};

const char *ace_mode_name(enum active_mode);
bool ace_mode_options(struct active_mode_result *, int argc, char **argv,
                      const char **library, unsigned int *hold_ms);
void ace_mode_usage(const char *program, enum active_mode);
void ace_run_gatt_rounds(struct ace_runtime *, struct active_mode_result *);
void ace_print_mode(FILE *, const struct active_mode_result *,
                    bool radio_before_known, uint32_t radio_before);

const char *json_bool(bool);
void json_ms(FILE *, double);
void json_status(FILE *, bool attempted, int32_t status);
void json_string(FILE *, const char *);

#endif
