#include "ace_modes.h"

#include <inttypes.h>
#include <string.h>

enum option_id {
    OPT_LIBRARY, OPT_HOLD, OPT_DURATION, OPT_TARGET_UUID, OPT_STOP_ON_MATCH,
    OPT_ROUNDS, OPT_MTU, OPT_REQUEST_MTU, OPT_SCAN_TIMEOUT, OPT_ROUND_TIMEOUT,
    OPT_WRITE_TYPE, OPT_TARGET_ADDRESS, OPT_SKIP_SCAN, OPT_DISCOVER, OPT_ROUND_DELAY,
    OPT_CONN_PARAM, OPT_SKIP_DISCOVER,
};

const char *ace_mode_name(enum active_mode mode)
{
    static const char *const names[] = {
        [MODE_BLE_REGISTER_CHECK] = "ble-register-check",
        [MODE_SCAN] = "scan",
        [MODE_GATT_ECHO] = "gatt-echo",
    };
    return names[mode];
}

void ace_mode_usage(const char *program, enum active_mode mode)
{
    static const char *const options[] = {
        [MODE_BLE_REGISTER_CHECK] = "[--hold-ms N]",
        [MODE_SCAN] = "[--duration-ms N] [--target-uuid UUID] [--stop-on-match]",
        [MODE_GATT_ECHO] = "[--rounds N] [--round-delay-ms N] [--mtu 23|negotiated] [--request-mtu N] "
            "[--scan-timeout-ms N] [--round-timeout-ms N] [--write-type resp|no-resp] "
            "[--target-bdaddr XX:XX:XX:XX:XX:XX] [--skip-scan] "
            "[--conn-param fast|balanced|off] [--discover uuid|all | --skip-discover]",
    };
    fprintf(stderr, "Usage: %s --mode %s %s [--lib PATH]\n",
            program, ace_mode_name(mode), options[mode]);
}

static bool parse_number(const char *text, unsigned int min, unsigned int max, unsigned int *out)
{
    if (*text == '\0')
        return false;
    unsigned int parsed = 0;
    for (const char *digit = text; *digit; ++digit) {
        if (*digit < '0' || *digit > '9')
            return false;
        parsed = parsed * 10 + (unsigned int)(*digit - '0');
        if (parsed > max)
            return false;
    }
    if (parsed < min)
        return false;
    *out = parsed;
    return true;
}

static bool parse_option(struct active_mode_result *active, enum option_id id, const char *value,
                         const char **library, unsigned int *hold_ms)
{
    switch (id) {
    case OPT_LIBRARY:
        *library = value;
        return value[0] != '\0';
    case OPT_HOLD:
        return parse_number(value, 0, 5000, hold_ms);
    case OPT_DURATION:
        return parse_number(value, 100, 30000, &active->scan_options.duration_ms);
    case OPT_TARGET_UUID:
        active->scan_options.target_uuid = active->target_uuid;
        return kindle_uuid_parse(value, active->target_uuid);
    case OPT_STOP_ON_MATCH:
        active->scan_options.stop_on_match = true;
        return true;
    case OPT_ROUNDS:
        return parse_number(value, 1, ACE_ROUND_CAP, &active->requested_rounds);
    case OPT_MTU:
        active->gatt_options.request_mtu = strcmp(value, "negotiated") == 0;
        return active->gatt_options.request_mtu || strcmp(value, "23") == 0;
    case OPT_REQUEST_MTU: {
        unsigned int mtu;
        if (!parse_number(value, 23, 517, &mtu))
            return false;
        active->gatt_options.mtu = (uint16_t)mtu;
        return true;
    }
    case OPT_SCAN_TIMEOUT:
        return parse_number(value, 1, 30000, &active->scan_timeout_ms);
    case OPT_ROUND_TIMEOUT:
        return parse_number(value, 1, 120000, &active->round_timeout_ms);
    case OPT_ROUND_DELAY:
        return parse_number(value, 0, 5000, &active->round_delay_ms);
    case OPT_WRITE_TYPE:
        active->gatt_options.write_with_response = strcmp(value, "resp") == 0;
        return active->gatt_options.write_with_response || strcmp(value, "no-resp") == 0;
    case OPT_TARGET_ADDRESS:
        active->scan_options.target_address = &active->target_address;
        return ace_parse_address(value, &active->target_address);
    case OPT_SKIP_SCAN:
        active->skip_scan = true;
        return true;
    case OPT_DISCOVER:
        active->gatt_options.discover_all = strcmp(value, "all") == 0;
        return active->gatt_options.discover_all || strcmp(value, "uuid") == 0;
    case OPT_CONN_PARAM:
        if (strcmp(value, "fast") == 0)
            active->gatt_options.conn_param = ACE_GATT_CONN_PARAM_FAST;
        else if (strcmp(value, "balanced") == 0)
            active->gatt_options.conn_param = ACE_GATT_CONN_PARAM_BALANCED;
        else if (strcmp(value, "off") == 0)
            active->gatt_options.conn_param = ACE_GATT_CONN_PARAM_OFF;
        else
            return false;
        return true;
    case OPT_SKIP_DISCOVER:
        active->gatt_options.skip_discover = true;
        return true;
    }
    return false;
}

bool ace_mode_options(struct active_mode_result *active, int argc, char **argv,
                      const char **library, unsigned int *hold_ms)
{
    static const char *const flags[] = {
        [OPT_LIBRARY] = "--lib", [OPT_HOLD] = "--hold-ms",
        [OPT_DURATION] = "--duration-ms", [OPT_TARGET_UUID] = "--target-uuid",
        [OPT_STOP_ON_MATCH] = "--stop-on-match", [OPT_ROUNDS] = "--rounds",
        [OPT_MTU] = "--mtu", [OPT_REQUEST_MTU] = "--request-mtu",
        [OPT_SCAN_TIMEOUT] = "--scan-timeout-ms", [OPT_ROUND_TIMEOUT] = "--round-timeout-ms",
        [OPT_WRITE_TYPE] = "--write-type", [OPT_TARGET_ADDRESS] = "--target-bdaddr",
        [OPT_SKIP_SCAN] = "--skip-scan", [OPT_DISCOVER] = "--discover",
        [OPT_ROUND_DELAY] = "--round-delay-ms",
        [OPT_CONN_PARAM] = "--conn-param", [OPT_SKIP_DISCOVER] = "--skip-discover",
    };
    active->requested_rounds = 1;
    active->gatt_options = (struct ace_gatt_options){
        .mtu = 247, .request_mtu = true, .write_with_response = true,
        .conn_param = ACE_GATT_CONN_PARAM_BALANCED,
    };
    active->scan_timeout_ms = 10000;
    active->round_timeout_ms = 15000;
    active->round_delay_ms = 1500;
    active->scan_options.duration_ms = 5000;
    unsigned int seen = 0;
    for (int i = 3; i < argc; ++i) {
        size_t flag = 0;
        while (flag < sizeof flags / sizeof *flags && strcmp(argv[i], flags[flag]) != 0)
            ++flag;
        if (flag == sizeof flags / sizeof *flags || (seen & (1u << flag)) != 0)
            return false;
        if (flag != OPT_LIBRARY) {
            enum active_mode allowed = flag == OPT_HOLD ? MODE_BLE_REGISTER_CHECK :
                                       flag <= OPT_STOP_ON_MATCH ? MODE_SCAN : MODE_GATT_ECHO;
            if (active->mode != allowed)
                return false;
        }
        seen |= 1u << flag;
        bool has_value = flag != OPT_STOP_ON_MATCH && flag != OPT_SKIP_SCAN &&
                         flag != OPT_SKIP_DISCOVER;
        if (has_value && i + 1 == argc)
            return false;
        if (!parse_option(active, (enum option_id)flag, has_value ? argv[++i] : NULL,
                          library, hold_ms))
            return false;
    }
    if (active->skip_scan && active->scan_options.target_address == NULL)
        return false;
    if (active->gatt_options.skip_discover && (seen & (1u << OPT_DISCOVER)) != 0)
        return false;
    if (active->mode == MODE_GATT_ECHO) {
        active->scan_options.target_uuid = kindle_bootstrap_service_uuid;
        active->scan_options.duration_ms = active->scan_timeout_ms;
        active->scan_options.stop_on_match = true;
        active->scan_options.require_match = true;
    }
    return !active->scan_options.stop_on_match || active->scan_options.target_uuid != NULL;
}

void ace_run_gatt_rounds(struct ace_runtime *runtime, struct active_mode_result *active)
{
    bool registered = ace_gatt_register(runtime, &active->gatt_register);
    for (unsigned int i = 0; registered && i < active->requested_rounds; ++i) {
        if (ace_stop_requested(runtime) || runtime->error != NULL)
            break;
        struct round_result *round = &active->rounds[active->attempted_rounds++];
        round->gatt.discover_all = active->gatt_options.discover_all;
        double started = ace_now_ms();
        if (started < 0) {
            ace_fail(runtime, "cannot read monotonic clock");
            round->error = runtime->error;
            break;
        }
        double deadline = started + active->round_timeout_ms;
        if (active->skip_scan) {
            round->target = active->target_address;
            round->selected = true;
        } else {
            double scan_deadline = started + active->scan_timeout_ms;
            if (scan_deadline > deadline)
                scan_deadline = deadline;
            bool scanned = ace_scan(runtime, &active->scan_options, scan_deadline, &active->scan);
            round->gatt.scan_ms = ace_elapsed_ms(runtime, started);
            round->scan_start = active->scan.start;
            round->scan_stop = active->scan.stop;
            round->scan_started = active->scan.started;
            round->scan_stopped = active->scan.stopped;
            if (scanned) {
                round->target = active->scan.matched_address;
                round->selected = true;
            }
        }
        if (round->selected && runtime->error == NULL && !ace_stop_requested(runtime)) {
            double now = ace_now_ms();
            if (now < 0 || now >= deadline)
                ace_fail(runtime, "GATT round deadline reached before connect");
            else if (ace_gatt_run(runtime, &round->target, &active->gatt_options,
                                  &round->gatt, started, deadline) != 0)
                ace_fail(runtime, "GATT echo round failed");
        }
        round->error = runtime->error;
        if (round->error != NULL)
            break;
        ++active->successful_rounds;
        if (i + 1 < active->requested_rounds && active->round_delay_ms > 0) {
            double finished = ace_now_ms();
            if (finished < 0) {
                ace_fail(runtime, "cannot read monotonic clock");
                break;
            }
            while (ace_poll(runtime, finished + active->round_delay_ms, false))
                ;
        }
    }
    ace_gatt_deregister(runtime, &active->gatt_deregister);
}

static void print_call(FILE *output, const char *name, const struct ace_call *call)
{
    fprintf(output, ",\"%s_attempted\":%s,\"%s_status\":",
            name, json_bool(call->attempted), name);
    json_status(output, call->attempted, call->status);
    fprintf(output, ",\"%s_ms\":", name);
    json_ms(output, call->attempted ? call->ms : -1);
}

static void print_registration(FILE *output, const char *prefix, const struct ace_registration *reg)
{
    char name[32];
    snprintf(name, sizeof name, "%sregister", prefix);
    print_call(output, name, &reg->reg);
    fprintf(output, ",\"%s_accepted\":%s,\"%s_callback_count\":%u,\"%s_callback_status\":",
            name, json_bool(reg->accepted), name, reg->callback_count, name);
    json_status(output, reg->callback_received, reg->callback_status);
    fprintf(output, ",\"%s_callback_before_return\":%s,\"%s_callback_wait_ms\":",
            name, json_bool(reg->callback_before_return), name);
    json_ms(output, reg->accepted ? reg->callback_wait_ms : -1);
    fprintf(output, ",\"%s_confirmed\":%s", name, json_bool(reg->confirmed));
    snprintf(name, sizeof name, "%sderegister", prefix);
    print_call(output, name, &reg->dereg);
}

static void print_candidate(FILE *output, const struct ace_scan_candidate *candidate,
                            const uint8_t *target_uuid)
{
    const kindle_beacon_result_t *packet = &candidate->packet;
    char address[18];
    ace_format_address(packet->address, address);
    fprintf(output, "{\"bdaddr\":\"%s\",\"addr_type\":%" PRIu32 ",\"rssi\":%" PRId32
                    ",\"matched_target\":%s,\"seen_count\":%u,\"first_seen_ms\":",
            address, packet->address_type, packet->rssi, json_bool(candidate->matched),
            candidate->seen_count);
    json_ms(output, candidate->first_seen_ms);
    struct kindle_beacon_ad ad;
    kindle_beacon_describe(packet, target_uuid, &ad);
    fputs(",\"service_data_hex\":", output);
    if (ad.service_data == NULL) {
        fputs("null", output);
    } else {
        fputc('"', output);
        for (size_t i = 0; i < ad.service_data_len; ++i)
            fprintf(output, "%02x", (unsigned int)ad.service_data[i]);
        fputc('"', output);
    }
    fputs(",\"uuids\":[", output);
    for (size_t i = 0; i < ad.uuid_count; ++i) {
        char uuid[37];
        kindle_uuid_format(ad.uuids[i], uuid);
        if (i != 0)
            fputc(',', output);
        json_string(output, uuid);
    }
    fputs("]}", output);
}

static void print_scan(FILE *output, const struct active_mode_result *active)
{
    const struct ace_scan_result *scan = &active->scan;
    print_call(output, "scan_start", &scan->start);
    fprintf(output, ",\"scan_start_accepted\":%s,\"scan_start_callback_count\":%u,"
                    "\"scan_start_confirmed\":%s,\"scan_start_wait_ms\":",
            json_bool(scan->start_accepted), scan->start_count, json_bool(scan->started));
    json_ms(output, scan->start.attempted && scan->start.status == 0 ? scan->start_wait_ms : -1);
    print_call(output, "scan_stop", &scan->stop);
    fprintf(output, ",\"scan_stop_callback_count\":%u,\"scan_stop_confirmed\":%s,"
                    "\"scan_stop_wait_ms\":",
            scan->stop_count, json_bool(scan->stopped));
    json_ms(output, scan->stop.attempted && scan->stop.status == 0 ? scan->stop_wait_ms : -1);
    fputs(",\"scan_collect_ms\":", output);
    json_ms(output, scan->started ? scan->collect_ms : -1);
    fprintf(output, ",\"scan_callback_count\":%u,\"malformed_count\":%u,\"dedup_count\":%u,"
                    "\"ignored_handle_count\":%u,\"candidate_overflow_count\":%u,"
                    "\"scan_queue_dropped\":%u,\"matched_target\":%s,\"candidates\":[",
            scan->callback_count, scan->malformed_count, scan->dedup_count, scan->ignored_handle_count,
            scan->overflow_count, scan->queue_dropped, json_bool(scan->has_match));
    bool first = true;
    for (size_t i = 0; i < scan->candidate_count; ++i) {
        const struct ace_scan_candidate *candidate = &scan->candidates[i];
        if (active->scan_options.target_uuid != NULL && !candidate->matched)
            continue;
        if (!first)
            fputc(',', output);
        print_candidate(output, candidate, active->scan_options.target_uuid);
        first = false;
    }
    fputc(']', output);
}

static void print_rounds(FILE *output, const struct active_mode_result *active)
{
    print_call(output, "gatt_register", &active->gatt_register);
    print_call(output, "gatt_deregister", &active->gatt_deregister);
    fprintf(output, ",\"requested_rounds\":%u,\"attempted_rounds\":%u,\"successful_rounds\":%u,"
                    "\"round_delay_ms\":%u,\"skip_scan\":%s,\"rounds\":[",
            active->requested_rounds, active->attempted_rounds, active->successful_rounds,
            active->round_delay_ms, json_bool(active->skip_scan));
    for (unsigned int i = 0; i < active->attempted_rounds; ++i) {
        const struct round_result *round = &active->rounds[i];
        if (i != 0)
            fputc(',', output);
        bool passed = round->error == NULL;
        fprintf(output, "{\"round\":%u,\"status\":\"%s\",\"passed\":%s,\"bdaddr\":",
                i + 1, passed ? "ok" : "error", json_bool(passed));
        char address[18];
        ace_format_address(round->target.bytes, address);
        json_string(output, round->selected ? address : NULL);
        print_call(output, "scan_start", &round->scan_start);
        print_call(output, "scan_stop", &round->scan_stop);
        fprintf(output, ",\"scan_start_confirmed\":%s,\"scan_stop_confirmed\":%s",
                json_bool(round->scan_started), json_bool(round->scan_stopped));
        ace_gatt_print_round(output, &round->gatt);
        fputs(",\"error\":", output);
        json_string(output, round->error);
        fputc('}', output);
    }
    fputc(']', output);
}

static void print_radio_state(FILE *output, const char *field, bool known, uint32_t state)
{
    fprintf(output, ",\"%s\":", field);
    if (known)
        fprintf(output, "%" PRIu32, state);
    else
        fputs("null", output);
}

void ace_print_mode(FILE *output, const struct active_mode_result *active,
                    bool radio_before_known, uint32_t radio_before)
{
    print_radio_state(output, "radio_state_before", radio_before_known, radio_before);
    print_radio_state(output, "radio_state_after",
                      active->radio_after.attempted && active->radio_after.status == 0,
                      active->radio_state_after);
    print_call(output, "radio_after", &active->radio_after);
    print_registration(output, "", &active->ble);
    if (active->mode != MODE_BLE_REGISTER_CHECK)
        print_registration(output, "beacon_", &active->beacon);
    if (active->mode == MODE_SCAN)
        print_scan(output, active);
    else if (active->mode == MODE_GATT_ECHO)
        print_rounds(output, active);
}
