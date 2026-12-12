#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64

#include "ace_bt_abi.h"
#include "ace_modes.h"
#include "ipc.h"
#include "sha256.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <link.h>
#include <limits.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define DEFAULT_LIBRARY "/usr/lib/libace_bt.so.1"
#define MAX_HOLD_MS 5000u
#define HOLD_POLL_MS 10u

#ifdef ACE_LOAD_CHECK_TEST_SHA256
static const char allowed_sha256[] = ACE_LOAD_CHECK_TEST_SHA256;
#else
static const char allowed_sha256[] =
    "65e75206d9dc9e062ab7abba686df4851f1d86155bee47a9c7b86f040e8e43ca";
#endif
_Static_assert(sizeof allowed_sha256 == 65, "expected a hexadecimal SHA-256");

#define ACE_SYMBOLS(X) \
    X(get_radio_state, aceBT_getRadioState, ace_bt_get_radio_state_fn) \
    X(open, aceBT_openSession, ace_bt_open_session_fn) \
    X(close, aceBT_closeSession, ace_bt_close_session_fn) \
    X(ble_register, aceBT_bleRegister, ace_bt_ble_register_fn) \
    X(ble_deregister, aceBT_bleDeRegister, ace_bt_ble_deregister_fn) \
    X(beacon_register, aceBT_RegisterBeaconClient, ace_bt_beacon_register_fn) \
    X(beacon_deregister, aceBT_deregisterBeaconClient, ace_bt_beacon_deregister_fn) \
    X(scan_start, aceBT_startBeaconScanWithDefaultParams, ace_bt_start_scan_fn) \
    X(scan_stop, aceBT_stopBeaconScan, ace_bt_stop_scan_fn) \
    X(gatt_register, aceBT_bleRegisterGattClient, ace_bt_gatt_register_fn) \
    X(gatt_deregister, aceBT_bleDeRegisterGattClient, ace_bt_gatt_deregister_fn) \
    X(connect, aceBt_bleConnect, ace_bt_connect_fn) \
    X(disconnect, aceBT_bleDisconnect, ace_bt_disconnect_fn) \
    X(request_mtu, aceBT_bleRequestMtu, ace_bt_request_mtu_fn) \
    X(get_mtu, aceBT_getMtu, ace_bt_get_mtu_fn) \
    X(discover, aceBT_bleDiscoverPrimaryServicesByUuid, ace_bt_discover_uuid_fn) \
    X(get_service, aceBT_bleGetServiceByUuid, ace_bt_get_service_fn) \
    X(clone_service, aceBT_bleCloneGattService, ace_bt_clone_service_fn) \
    X(cleanup_service, aceBT_bleCleanupGattService, ace_bt_cleanup_service_fn) \
    X(set_notification, aceBT_bleSetNotification, ace_bt_set_notification_fn) \
    X(write_characteristics, aceBT_bleWriteCharacteristics, ace_bt_write_characteristics_fn)

#define SYMBOL_NAME(field, symbol, type) #symbol,
static const char *const required_symbols[] = {ACE_SYMBOLS(SYMBOL_NAME)};
#undef SYMBOL_NAME

struct result {
    char *canonical_path;
    char sha256[65];
    char error[512];
    size_t resolved_symbols;
    long rss;
    long hwm;
    bool did_dlclose;
    int dlclose_rc;
    double elapsed_ms;
};

struct session_result {
    FILE *json;
    unsigned int requested_hold_ms;
    bool open_attempted;
    bool session_opened;
    bool radio_attempted;
    bool close_attempted;
    bool dlclose_skipped;
    uintptr_t opened_handle;
    int32_t open_status;
    int32_t radio_status;
    int32_t close_status;
    uint32_t radio_state;
    double open_ms;
    double radio_ms;
    double hold_ms;
    double close_ms;
    unsigned int callback_count;
    uint32_t last_callback_state;
    bool callback_handle_mismatch;
    bool server_down_seen;
    bool server_up_seen;
    bool cancelled;
};

_Static_assert(ATOMIC_BOOL_LOCK_FREE == 2 && ATOMIC_INT_LOCK_FREE == 2 &&
                   __atomic_always_lock_free(sizeof(uintptr_t), 0),
               "session callbacks and cancellation require lock-free atomics");

/* The address of this private marker distinguishes the first callback from a null handle. */
static char no_callback_handle;
static struct {
    atomic_uintptr_t first_handle;
    atomic_bool differing_handles;
    atomic_uint count;
    atomic_uint last_state;
    atomic_bool server_down_seen;
    atomic_bool server_up_seen;
} callback;
static atomic_bool cancelled;

static void on_session_state(aceBT_sessionHandle handle, uint32_t state)
{
    uintptr_t value = (uintptr_t)handle;
    uintptr_t first = (uintptr_t)&no_callback_handle;
    if (!atomic_compare_exchange_strong_explicit(&callback.first_handle, &first, value,
                                                 memory_order_relaxed, memory_order_relaxed) &&
        first != value)
        atomic_store_explicit(&callback.differing_handles, true, memory_order_relaxed);
    if (state == ACE_BT_SESSION_SERVER_DOWN)
        atomic_store_explicit(&callback.server_down_seen, true, memory_order_relaxed);
    if (state == ACE_BT_SESSION_SERVER_UP)
        atomic_store_explicit(&callback.server_up_seen, true, memory_order_relaxed);
    atomic_store_explicit(&callback.last_state, state, memory_order_relaxed);
    atomic_fetch_add_explicit(&callback.count, 1, memory_order_release);
}

static aceBT_sessionCallbacks_t session_callbacks = {
    .size = sizeof session_callbacks,
    .session_state_cb = on_session_state,
};

static void on_signal(int signal_number)
{
    (void)signal_number;
    atomic_store_explicit(&cancelled, true, memory_order_relaxed);
}

static void set_session_error(struct result *result, const char *error)
{
    if (result->error[0] == '\0')
        snprintf(result->error, sizeof result->error, "%s", error);
}

static bool session_stop_requested(struct result *result)
{
    if (atomic_load_explicit(&cancelled, memory_order_relaxed)) {
        set_session_error(result, "session cancelled");
        return true;
    }
    if (atomic_load_explicit(&callback.count, memory_order_acquire) != 0) {
        set_session_error(result, "session state callback received");
        return true;
    }
    return false;
}

bool ace_stop_requested(struct ace_runtime *runtime)
{
    if (atomic_load_explicit(&cancelled, memory_order_relaxed)) {
        ace_fail(runtime, "session cancelled");
        return true;
    }
    if (atomic_load_explicit(&callback.count, memory_order_acquire) != 0) {
        if (atomic_load_explicit(&callback.server_down_seen, memory_order_relaxed))
            ace_fail(runtime, "ACE session server-down callback received");
        else if (atomic_load_explicit(&callback.server_up_seen, memory_order_relaxed))
            ace_fail(runtime, "ACE session server-up callback received");
        else
            ace_fail(runtime, "session state callback received");
        return true;
    }
    if (ace_registration_duplicate()) {
        ace_fail(runtime, "duplicate ACE registration callback");
        return true;
    }
    return runtime->stop_check != NULL && runtime->stop_check(runtime->stop_context);
}

static double monotonic_ms(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return -1;
    return now.tv_sec * 1000.0 + now.tv_nsec / 1000000.0;
}

static double end_timer(double start, struct result *result)
{
    double end = monotonic_ms();
    if (start < 0 || end < 0) {
        set_session_error(result, "cannot measure monotonic elapsed time");
        return -1;
    }
    return end - start;
}

static double hold_session(unsigned int requested_ms, struct result *result)
{
    if (requested_ms == 0)
        return 0;

    double start = monotonic_ms();
    double elapsed = 0;
    if (start < 0) {
        set_session_error(result, "cannot measure monotonic elapsed time");
        return -1;
    }
    while (!session_stop_requested(result) && elapsed < requested_ms) {
        double remaining = requested_ms - elapsed;
        struct timespec slice = {
            .tv_nsec = (long)((remaining < HOLD_POLL_MS ? remaining : HOLD_POLL_MS) * 1000000.0),
        };
        if (nanosleep(&slice, NULL) != 0 && errno != EINTR) {
            set_session_error(result, "cannot sleep during session hold");
            return end_timer(start, result);
        }
        elapsed = end_timer(start, result);
        if (elapsed < 0)
            break;
    }
    return elapsed;
}

static void run_session(const struct ace_api *api, struct session_result *session,
                        struct result *result)
{
    double start = monotonic_ms();
    if (session_stop_requested(result))
        return;

    aceBT_sessionHandle handle = NULL;
    session->open_attempted = true;
    session->open_status = api->open(ACE_BT_SESSION_LE_ONLY, &session_callbacks, &handle);
    session->open_ms = end_timer(start, result);
    if (session->open_status != 0) {
        set_session_error(result, "aceBT_openSession failed");
        return;
    }
    if (handle == NULL) {
        set_session_error(result, "aceBT_openSession returned a null handle");
        return;
    }
    session->session_opened = true;
    session->opened_handle = (uintptr_t)handle;

    start = monotonic_ms();
    if (result->error[0] == '\0' && !session_stop_requested(result)) {
        session->radio_attempted = true;
        session->radio_status = api->get_radio_state(&session->radio_state);
        session->radio_ms = end_timer(start, result);
        if (session->radio_status != 0)
            set_session_error(result, "aceBT_getRadioState failed");
    }
    if (result->error[0] == '\0' && !session_stop_requested(result))
        session->hold_ms = hold_session(session->requested_hold_ms, result);

    start = monotonic_ms();
    session->close_attempted = true;
    session->close_status = api->close(handle);
    session->close_ms = end_timer(start, result);
    if (session->close_status != 0)
        set_session_error(result, "aceBT_closeSession failed");
}

static void run_active(const struct ace_api *api, struct session_result *session,
                       struct active_mode_result *active, struct result *result)
{
    struct ace_runtime runtime = {.api = api};
    if (ace_stop_requested(&runtime))
        goto finish;
    double started = ace_now_ms();
    session->open_attempted = true;
    session->open_status = api->open(ACE_BT_SESSION_LE_ONLY, &session_callbacks, &runtime.session);
    session->open_ms = ace_elapsed_ms(&runtime, started);
    if (session->open_status != 0) {
        ace_fail(&runtime, "aceBT_openSession failed");
        goto finish;
    }
    if (runtime.session == NULL) {
        ace_fail(&runtime, "aceBT_openSession returned a null handle");
        goto finish;
    }
    session->session_opened = true;
    session->opened_handle = (uintptr_t)runtime.session;
    if (ace_stop_requested(&runtime))
        goto close_session;

    started = ace_now_ms();
    session->radio_attempted = true;
    session->radio_status = api->get_radio_state(&session->radio_state);
    session->radio_ms = ace_elapsed_ms(&runtime, started);
    if (session->radio_status != 0)
        ace_fail(&runtime, "aceBT_getRadioState before operations failed");
    else if (session->radio_state != 1)
        ace_fail(&runtime, "ACE radio is not in the enabled state");

    bool gatt = active->mode == MODE_GATT_ECHO;
    if (runtime.error == NULL && ace_ble_register(&runtime, gatt, &active->ble)) {
        if (active->mode == MODE_BLE_REGISTER_CHECK) {
            started = ace_now_ms();
            double hold_until = started + session->requested_hold_ms;
            if (session->requested_hold_ms == 0) {
                session->hold_ms = 0;
            } else {
                while (ace_poll(&runtime, hold_until, false)) {
                }
                session->hold_ms = ace_elapsed_ms(&runtime, started);
            }
        } else if ((gatt && active->skip_scan) || ace_beacon_register(&runtime, &active->beacon)) {
            if (gatt) {
                ace_run_gatt_rounds(&runtime, active);
            } else {
                double deadline = ace_now_ms() + active->scan_options.duration_ms +
                                  ACE_ASYNC_TIMEOUT_MS;
                ace_scan(&runtime, &active->scan_options, deadline, &active->scan);
            }
        }
    }

    ace_beacon_deregister(&runtime, &active->beacon);
    ace_ble_deregister(&runtime, &active->ble);

    if (!atomic_load_explicit(&callback.server_down_seen, memory_order_acquire)) {
        started = ace_now_ms();
        active->radio_after.attempted = true;
        active->radio_after.status = api->get_radio_state(&active->radio_state_after);
        active->radio_after.ms = ace_elapsed_ms(&runtime, started);
        if (active->radio_after.status != 0)
            ace_fail(&runtime, "aceBT_getRadioState after operations failed");
        else if (session->radio_status == 0 && session->radio_state != active->radio_state_after)
            ace_fail(&runtime, "ACE radio state changed during operations");
    }

close_session:
    started = ace_now_ms();
    session->close_attempted = true;
    session->close_status = api->close(runtime.session);
    session->close_ms = ace_elapsed_ms(&runtime, started);
    if (session->close_status != 0)
        ace_fail(&runtime, "aceBT_closeSession failed");

finish:
    ace_registration_snapshot(&runtime, &active->ble, &active->beacon);
    ace_stop_requested(&runtime);
    if (runtime.error != NULL)
        set_session_error(result, runtime.error);
}

static void collect_session_events(struct session_result *session, struct result *result)
{
    session->cancelled = atomic_load_explicit(&cancelled, memory_order_relaxed);
    session->callback_count = atomic_load_explicit(&callback.count, memory_order_acquire);
    if (session->callback_count != 0) {
        uintptr_t first = atomic_load_explicit(&callback.first_handle, memory_order_relaxed);
        session->callback_handle_mismatch = !session->session_opened ||
            first != session->opened_handle ||
            atomic_load_explicit(&callback.differing_handles, memory_order_relaxed);
        session->last_callback_state = atomic_load_explicit(&callback.last_state,
                                                            memory_order_relaxed);
        session->server_down_seen = atomic_load_explicit(&callback.server_down_seen,
                                                         memory_order_relaxed);
        session->server_up_seen = atomic_load_explicit(&callback.server_up_seen,
                                                       memory_order_relaxed);
    }
    if (session->cancelled)
        set_session_error(result, "session cancelled");
    if (session->callback_count != 0)
        set_session_error(result, "session state callback received");
}

static size_t json_unicode(FILE *output, const unsigned char *byte)
{
    /* Linux pathnames can contain invalid UTF-8. Escape those bytes individually. */
    static const unsigned int minimum[] = {0, 0, 0x80, 0x800, 0x10000};
    size_t count = *byte < 0xe0 ? 2 : *byte < 0xf0 ? 3 : 4;
    unsigned int codepoint = *byte & (0x7f >> count);
    for (size_t i = 1; i < count; ++i) {
        if ((byte[i] & 0xc0) != 0x80)
            return 0;
        codepoint = codepoint << 6 | (byte[i] & 0x3f);
    }
    if (*byte < 0xc2 || *byte > 0xf4 || codepoint < minimum[count] ||
        codepoint > 0x10ffff || (codepoint >= 0xd800 && codepoint <= 0xdfff))
        return 0;

    if (codepoint <= 0xffff)
        fprintf(output, "\\u%04x", codepoint);
    else {
        codepoint -= 0x10000;
        fprintf(output, "\\u%04x\\u%04x", 0xd800 + (codepoint >> 10),
                0xdc00 + (codepoint & 0x3ff));
    }
    return count;
}

void json_string(FILE *output, const char *value)
{
    if (value == NULL) {
        fputs("null", output);
        return;
    }
    fputc('"', output);
    for (const unsigned char *byte = (const unsigned char *)value; *byte; ++byte) {
        if (*byte == '"' || *byte == '\\')
            fprintf(output, "\\%c", *byte);
        else if (*byte < 0x20 || *byte == 0x7f)
            fprintf(output, "\\u%04x", (unsigned int)*byte);
        else if (*byte < 0x80)
            fputc(*byte, output);
        else {
            size_t count = json_unicode(output, byte);
            if (count == 0)
                fprintf(output, "\\u%04x", (unsigned int)*byte);
            else
                byte += count - 1;
        }
    }
    fputc('"', output);
}

const char *json_bool(bool value)
{
    return value ? "true" : "false";
}

void json_ms(FILE *output, double value)
{
    if (value >= 0)
        fprintf(output, "%.3f", value);
    else
        fputs("null", output);
}

void json_status(FILE *output, bool attempted, int32_t status)
{
    if (attempted)
        fprintf(output, "%" PRId32, status);
    else
        fputs("null", output);
}

static void print_prefix(FILE *output, const struct result *result, const char *mode)
{
    fprintf(output, "{\"mode\":\"%s\",\"status\":\"%s\",\"library_path\":",
            mode, result->error[0] == '\0' ? "ok" : "error");
    json_string(output, result->canonical_path);
    fputs(",\"sha256\":", output);
    json_string(output, result->sha256[0] ? result->sha256 : NULL);
    fprintf(output, ",\"resolved_symbols\":%zu,\"required_symbols\":%zu",
            result->resolved_symbols, sizeof required_symbols / sizeof *required_symbols);
}

static void print_metrics(FILE *output, const struct result *result)
{
    fputs(",\"vmrss_kib\":", output);
    if (result->rss >= 0)
        fprintf(output, "%ld", result->rss);
    else
        fputs("null", output);
    fputs(",\"vmhwm_kib\":", output);
    if (result->hwm >= 0)
        fprintf(output, "%ld", result->hwm);
    else
        fputs("null", output);
    fputs(",\"elapsed_ms\":", output);
    json_ms(output, result->elapsed_ms);
}

static void print_suffix(FILE *output, const struct result *result)
{
    fputs(",\"error\":", output);
    json_string(output, result->error[0] == '\0' ? NULL : result->error);
    fputs("}\n", output);
}

static int print_result(const struct result *result)
{
    print_prefix(stdout, result, "load-check");
    print_metrics(stdout, result);
    fputs(",\"dlclose_rc\":", stdout);
    if (result->did_dlclose)
        printf("%d", result->dlclose_rc);
    else
        fputs("null", stdout);
    print_suffix(stdout, result);
    return result->error[0] == '\0' && fflush(stdout) == 0 && !ferror(stdout)
               ? EXIT_SUCCESS : EXIT_FAILURE;
}

static int print_session_result(const struct result *result, const struct session_result *session,
                                const struct active_mode_result *active)
{
    FILE *output = session->json != NULL ? session->json : stdout;
    print_prefix(output, result, active == NULL ? "session-check" : ace_mode_name(active->mode));
    fputs(",\"session_type\":\"LE_ONLY\",\"open_status\":", output);
    json_status(output, session->open_attempted, session->open_status);
    fprintf(output, ",\"session_opened\":%s,\"open_ms\":", json_bool(session->session_opened));
    json_ms(output, session->open_ms);
    fputs(",\"radio_status\":", output);
    json_status(output, session->radio_attempted, session->radio_status);
    fputs(",\"radio_state_raw\":", output);
    if (session->radio_attempted && session->radio_status == 0)
        fprintf(output, "%" PRIu32, session->radio_state);
    else
        fputs("null", output);
    fputs(",\"radio_ms\":", output);
    json_ms(output, session->radio_ms);
    fputs(",\"hold_ms\":", output);
    json_ms(output, session->hold_ms);
    fprintf(output, ",\"callback_count\":%u,\"last_callback_state\":", session->callback_count);
    if (session->callback_count != 0)
        fprintf(output, "%" PRIu32, session->last_callback_state);
    else
        fputs("null", output);
    fprintf(output, ",\"callback_handle_mismatch\":%s,\"server_down_seen\":%s,"
                    "\"server_up_seen\":%s,\"cancelled\":%s,\"close_attempted\":%s,"
                    "\"close_status\":",
            json_bool(session->callback_handle_mismatch), json_bool(session->server_down_seen),
            json_bool(session->server_up_seen), json_bool(session->cancelled),
            json_bool(session->close_attempted));
    json_status(output, session->close_attempted, session->close_status);
    fputs(",\"close_ms\":", output);
    json_ms(output, session->close_ms);
    fprintf(output, ",\"dlclose_skipped\":%s", json_bool(session->dlclose_skipped));
    if (active != NULL)
        ace_print_mode(output, active, session->radio_attempted && session->radio_status == 0,
                       session->radio_state);
    print_metrics(output, result);
    print_suffix(output, result);
    bool written = fflush(output) == 0 && !ferror(output);
    if (session->json != NULL && fclose(output) != 0)
        written = false;
    return result->error[0] == '\0' && written ? EXIT_SUCCESS : EXIT_FAILURE;
}

static bool trusted_mode(const struct stat *metadata)
{
#ifdef ACE_LOAD_CHECK_TEST_SHA256
    (void)metadata;
    return true;
#else
    return metadata->st_uid == 0 && (metadata->st_mode & (S_IWGRP | S_IWOTH)) == 0;
#endif
}

static int check_mode(int fd, bool directory, struct stat *metadata)
{
    if (fstat(fd, metadata) != 0)
        return -1;
    if (!(directory ? S_ISDIR(metadata->st_mode) : S_ISREG(metadata->st_mode))) {
        errno = EINVAL;
        return -1;
    }
    if (!trusted_mode(metadata)) {
        errno = EPERM;
        return -1;
    }
    return 0;
}

static int check_library_entry(int directory, const char *name)
{
    struct stat metadata;
    if (fstatat(directory, name, &metadata, AT_SYMLINK_NOFOLLOW) != 0)
        return -1;
    if (!S_ISREG(metadata.st_mode)) {
        errno = EINVAL;
        return -1;
    }
    if (!trusted_mode(&metadata)) {
        errno = EPERM;
        return -1;
    }
    return 0;
}

/*
 * The canonical pathname must stay protected through dlopen so the loader can
 * use the original directory for $ORIGIN. Walk from the root using openat and
 * reject symlinks and untrusted components. This assumes trusted root and OS.
 */
static int open_library(const char *canonical_path, struct stat *metadata)
{
    char *path = strdup(canonical_path);
    if (path == NULL)
        return -1;
    char *position = NULL;
    char *component = strtok_r(path, "/", &position);
    int fd = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
    while (fd >= 0) {
        if (check_mode(fd, component != NULL, metadata) != 0) {
            int saved_errno = errno;
            close(fd);
            free(path);
            errno = saved_errno;
            return -1;
        }
        if (component == NULL)
            break;
        char *next = strtok_r(NULL, "/", &position);
        int flags = next ? O_PATH | O_DIRECTORY : O_RDONLY | O_NONBLOCK;
        int child = -1;
        if (next != NULL || check_library_entry(fd, component) == 0)
            child = openat(fd, component, flags | O_NOFOLLOW | O_CLOEXEC);
        int saved_errno = errno;
        close(fd);
        errno = saved_errno;
        fd = child;
        component = next;
    }
    int saved_errno = errno;
    free(path);
    errno = saved_errno;
    return fd;
}

static int hash_library(int fd, char hex_digest[65])
{
    struct sha256 hash;
    unsigned char digest[32];
    unsigned char buffer[16384];
    sha256_init(&hash);
    for (;;) {
        ssize_t count = read(fd, buffer, sizeof buffer);
        if (count == 0)
            break;
        if (count < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        sha256_update(&hash, buffer, (size_t)count);
    }
    sha256_final(&hash, digest);
    for (size_t i = 0; i < sizeof digest; ++i) {
        static const char hex[] = "0123456789abcdef";
        hex_digest[2 * i] = hex[digest[i] >> 4];
        hex_digest[2 * i + 1] = hex[digest[i] & 15];
    }
    hex_digest[64] = '\0';
    return 0;
}

static bool same_file(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
           a->st_mode == b->st_mode && a->st_uid == b->st_uid &&
           a->st_gid == b->st_gid && a->st_size == b->st_size &&
           a->st_mtim.tv_sec == b->st_mtim.tv_sec &&
           a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
           a->st_ctim.tv_sec == b->st_ctim.tv_sec &&
           a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}

static bool verify_library(const char *canonical_path, int fd,
                           const struct stat *before)
{
    struct stat after, path;
    return fstat(fd, &after) == 0 && lstat(canonical_path, &path) == 0 &&
           same_file(before, &after) && same_file(&after, &path);
}

static void *checked_symbol(void *library, struct link_map *library_map,
                            const char *name, struct result *result)
{
    dlerror();
    void *address = dlsym(library, name);
    const char *error = dlerror();
    if (error != NULL || address == NULL) {
        snprintf(result->error, sizeof result->error, "missing symbol %s", name);
        return NULL;
    }
    Dl_info info;
    void *owner = NULL;
    if (dladdr1(address, &info, &owner, RTLD_DL_LINKMAP) == 0 || owner != library_map) {
        snprintf(result->error, sizeof result->error,
                 "symbol %s does not belong to selected library", name);
        return NULL;
    }
    void *definition = NULL;
    if (dladdr1(address, &info, &definition, RTLD_DL_SYMENT) == 0 ||
        definition == NULL ||
        ELF32_ST_TYPE(((const ElfW(Sym) *)definition)->st_info) != STT_FUNC) {
        snprintf(result->error, sizeof result->error, "symbol %s is not an ELF function", name);
        return NULL;
    }
    return address;
}

static void check_symbols(void *library, struct result *result, struct ace_api *api,
                          bool discover_all, bool conn_param)
{
    struct link_map *library_map = NULL;
    if (dlinfo(library, RTLD_DI_LINKMAP, &library_map) != 0 || library_map == NULL) {
        snprintf(result->error, sizeof result->error, "cannot identify loaded library");
        return;
    }
    void *addresses[sizeof required_symbols / sizeof *required_symbols];
    for (size_t i = 0; i < sizeof required_symbols / sizeof *required_symbols; ++i) {
        addresses[i] = checked_symbol(library, library_map, required_symbols[i], result);
        if (addresses[i] == NULL)
            return;
        ++result->resolved_symbols;
    }
    if (api != NULL) {
        size_t index = 0;
#define BIND_SYMBOL(field, symbol, type) api->field = (type)addresses[index++];
        ACE_SYMBOLS(BIND_SYMBOL)
#undef BIND_SYMBOL
        if (discover_all)
            api->discover_all = (ace_bt_discover_all_fn)checked_symbol(
                library, library_map, "aceBT_bleDiscoverAllServices", result);
        if (conn_param && result->error[0] == '\0')
            api->set_conn_param = (ace_bt_set_conn_param_fn)checked_symbol(
                library, library_map, "aceBt_bleSetConnParam", result);
    }
}

static void sample_memory(struct result *result)
{
    FILE *status = fopen("/proc/self/status", "r");
    if (status != NULL) {
        char line[256];
        while (fgets(line, sizeof line, status) != NULL) {
            long value;
            if (sscanf(line, "VmRSS: %ld kB", &value) == 1)
                result->rss = value;
            else if (sscanf(line, "VmHWM: %ld kB", &value) == 1)
                result->hwm = value;
        }
        fclose(status);
    }
    if (result->error[0] == '\0' && (result->rss < 0 || result->hwm < 0))
        snprintf(result->error, sizeof result->error, "cannot read VmRSS or VmHWM");
}

static void *verified_dlopen(const char *canonical_path, int fd,
                             const struct stat *before, struct result *result)
{
    if (!verify_library(canonical_path, fd, before)) {
        snprintf(result->error, sizeof result->error, "library changed before load");
        return NULL;
    }

    void *library = dlopen(canonical_path, RTLD_NOW | RTLD_LOCAL);
    if (library == NULL) {
        const char *error = dlerror();
        snprintf(result->error, sizeof result->error,
                 "dlopen: %s", error != NULL ? error : "unknown error");
    }
    return library;
}

static void load_verified_library(const char *canonical_path, int fd,
                                  const struct stat *before, struct result *result)
{
    /* Constructors and destructors can write to stdout. Reserve it for JSON. */
    int output = fcntl(STDOUT_FILENO, F_DUPFD_CLOEXEC, 3);
    if (output < 0 || dup2(STDERR_FILENO, STDOUT_FILENO) < 0) {
        snprintf(result->error, sizeof result->error,
                 "cannot redirect library stdout: %s", strerror(errno));
        if (output >= 0)
            close(output);
        return;
    }

    void *library = verified_dlopen(canonical_path, fd, before, result);
    if (library != NULL) {
        check_symbols(library, result, NULL, false, false);
        sample_memory(result);
        result->did_dlclose = true;
        result->dlclose_rc = dlclose(library);
        if (result->dlclose_rc != 0 && result->error[0] == '\0')
            snprintf(result->error, sizeof result->error, "dlclose failed");
    }
    fflush(stdout);
    if (dup2(output, STDOUT_FILENO) < 0 && result->error[0] == '\0')
        snprintf(result->error, sizeof result->error, "cannot restore stdout: %s", strerror(errno));
    clearerr(stdout);
    close(output);
}

static void load_session_library(const char *canonical_path, int fd, const struct stat *before,
                                 struct session_result *session, struct active_mode_result *active,
                                 struct result *result)
{
    if (session_stop_requested(result))
        return;

    /* Keep fd 1 pointed at stderr through process exit, including library destructors. */
    int saved = fcntl(STDOUT_FILENO, F_DUPFD_CLOEXEC, 3);
    FILE *json = saved >= 0 ? fdopen(saved, "w") : NULL;
    if (json == NULL || dup2(STDERR_FILENO, STDOUT_FILENO) < 0) {
        snprintf(result->error, sizeof result->error,
                 "cannot redirect library stdout: %s", strerror(errno));
        if (json != NULL)
            fclose(json);
        else if (saved >= 0)
            close(saved);
        return;
    }
    session->json = json;

    void *library = verified_dlopen(canonical_path, fd, before, result);
    if (library != NULL) {
        session->dlclose_skipped = true;
        struct ace_api api = {0};
        bool discover_all = active != NULL && active->mode == MODE_GATT_ECHO &&
            active->gatt_options.discover_all;
        bool conn_param = active != NULL && active->mode == MODE_GATT_ECHO;
        check_symbols(library, result, &api, discover_all, conn_param);
        if (result->error[0] == '\0') {
            if (active != NULL)
                run_active(&api, session, active, result);
            else
                run_session(&api, session, result);
        }
        sample_memory(result);
    }
}

static int open_approved_library(const char *path, struct stat *before, struct result *result)
{
    result->canonical_path = realpath(path, NULL);
    if (result->canonical_path == NULL) {
        snprintf(result->error, sizeof result->error, "realpath: %s", strerror(errno));
        return -1;
    }
    const char *canonical_path = result->canonical_path;
    int fd = open_library(canonical_path, before);
    if (fd < 0) {
        snprintf(result->error, sizeof result->error,
                 "cannot open trusted regular library: %s", strerror(errno));
        return -1;
    }
    if (hash_library(fd, result->sha256) != 0) {
        snprintf(result->error, sizeof result->error, "read library: %s", strerror(errno));
    } else if (strcmp(result->sha256, allowed_sha256) != 0) {
        snprintf(result->error, sizeof result->error, "SHA-256 is outside whitelist");
    } else {
        return fd;
    }
    close(fd);
    return -1;
}

static void load_check(const char *path, struct result *result, struct session_result *session,
                       struct active_mode_result *active)
{
    struct stat before;
    int fd = open_approved_library(path, &before, result);
    if (fd < 0)
        return;
    if (session != NULL)
        load_session_library(result->canonical_path, fd, &before, session, active, result);
    else
        load_verified_library(result->canonical_path, fd, &before, result);
    close(fd);
}

static bool parse_hold_ms(const char *text, unsigned int *hold_ms)
{
    unsigned int value = 0;
    if (*text == '\0')
        return false;
    for (const char *digit = text; *digit; ++digit) {
        if (*digit < '0' || *digit > '9')
            return false;
        value = value * 10 + (unsigned int)(*digit - '0');
        if (value > MAX_HOLD_MS)
            return false;
    }
    *hold_ms = value;
    return true;
}

static int run_session_main(const char *path, struct session_result *session,
                            struct active_mode_result *active)
{
    struct result result = {.rss = -1, .hwm = -1, .elapsed_ms = -1};
    double start = monotonic_ms();
    atomic_init(&callback.first_handle, (uintptr_t)&no_callback_handle);
    struct sigaction action = {.sa_handler = on_signal};
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGINT, &action, NULL) != 0 || sigaction(SIGTERM, &action, NULL) != 0) {
        snprintf(result.error, sizeof result.error,
                 "cannot install signal handlers: %s", strerror(errno));
    } else {
        load_check(path != NULL ? path : DEFAULT_LIBRARY, &result, session, active);
    }
    result.elapsed_ms = end_timer(start, &result);
    collect_session_events(session, &result);
    int exit_code = print_session_result(&result, session, active);
    free(result.canonical_path);
    return exit_code;
}

static int session_check_main(int argc, char **argv)
{
    const char *path = NULL;
    bool has_hold_ms = false;
    struct session_result session = {.open_ms = -1, .radio_ms = -1, .hold_ms = -1, .close_ms = -1};
    for (int i = 3; i < argc; i += 2) {
        if (i + 1 == argc)
            goto usage;
        if (strcmp(argv[i], "--lib") == 0 && path == NULL) {
            path = argv[i + 1];
        } else if (strcmp(argv[i], "--hold-ms") == 0 && !has_hold_ms &&
                   parse_hold_ms(argv[i + 1], &session.requested_hold_ms)) {
            has_hold_ms = true;
        } else {
            goto usage;
        }
    }

    return run_session_main(path, &session, NULL);

usage:
    fprintf(stderr, "Usage: %s --mode session-check [--hold-ms N] [--lib PATH]\n", argv[0]);
    return EXIT_FAILURE;
}

static int active_main(enum active_mode mode, int argc, char **argv)
{
    const char *path = NULL;
    static struct active_mode_result active;
    active.mode = mode;
    struct session_result session = {.open_ms = -1, .radio_ms = -1, .hold_ms = -1, .close_ms = -1};
    if (!ace_mode_options(&active, argc, argv, &path, &session.requested_hold_ms)) {
        ace_mode_usage(argv[0], mode);
        return EXIT_FAILURE;
    }
    return run_session_main(path, &session, &active);
}

struct ipc_session {
    const char *path;
    struct ace_api api;
    struct result result;
};

static enum ace_ipc_failure ipc_open_session(struct ace_runtime *runtime, void *context)
{
    struct ipc_session *session = context;
    struct result *result = &session->result;
    struct stat before;
    int fd = open_approved_library(session->path, &before, result);
    if (fd < 0) {
        ace_fail(runtime, result->error);
        if (strstr(result->error, "whitelist") != NULL || errno == EPERM || errno == EACCES)
            return ACE_IPC_PERMISSION;
        return ACE_IPC_UNAVAILABLE;
    }
    void *library = verified_dlopen(result->canonical_path, fd, &before, result);
    close(fd);
    if (library != NULL)
        check_symbols(library, result, &session->api, false, true);
    if (result->error[0] != '\0') {
        ace_fail(runtime, result->error);
        return ACE_IPC_UNAVAILABLE;
    }

    runtime->api = &session->api;
    if (ace_stop_requested(runtime))
        return ACE_IPC_PLATFORM;
    aceBT_sessionHandle handle = NULL;
    if (runtime->api->open(ACE_BT_SESSION_LE_ONLY, &session_callbacks, &handle) != 0 || !handle) {
        ace_fail(runtime, "ACE IPC session open failed");
        return ACE_IPC_PLATFORM;
    }
    runtime->session = handle;
    if (ace_stop_requested(runtime))
        return ACE_IPC_PLATFORM;
    uint32_t radio = 0;
    if (runtime->api->get_radio_state(&radio) != 0) {
        ace_fail(runtime, "ACE IPC radio state query failed");
        return ACE_IPC_PLATFORM;
    }
    if (radio != 1) {
        ace_fail(runtime, "ACE radio is not in the enabled state");
        return ACE_IPC_UNAVAILABLE;
    }
    return 0;
}

static void ipc_close_session(struct ace_runtime *runtime, void *context)
{
    (void)context;
    if (runtime->session != NULL && runtime->api->close(runtime->session) != 0)
        ace_fail(runtime, "aceBT_closeSession failed");
}

static bool parse_ipc_fd(const char *text, int *fd)
{
    if (*text == '\0')
        return false;
    int value = 0;
    for (const char *digit = text; *digit; ++digit) {
        if (*digit < '0' || *digit > '9' || value > (INT_MAX - (*digit - '0')) / 10)
            return false;
        value = value * 10 + (*digit - '0');
    }
    if (value == STDOUT_FILENO || value == STDERR_FILENO)
        return false;
    *fd = value;
    return true;
}

static int ipc_main(int argc, char **argv)
{
    int fd = -1;
    struct ipc_session session = {0};
    for (int i = 3; i + 1 < argc; i += 2) {
        if (strcmp(argv[i], "--ipc-fd") == 0 && fd < 0 && parse_ipc_fd(argv[i + 1], &fd))
            continue;
#ifdef ACE_LOAD_CHECK_TEST_SHA256
        if (strcmp(argv[i], "--lib") == 0 && session.path == NULL && argv[i + 1][0] != '\0') {
            session.path = argv[i + 1];
            continue;
        }
#endif
        goto usage;
    }
    if ((argc - 3) % 2 != 0 || fd < 0)
        goto usage;
    if (session.path == NULL) {
#if defined(ACE_LOAD_CHECK_TEST_SHA256) && defined(ACE_LOAD_CHECK_TEST_LIB)
        session.path = ACE_LOAD_CHECK_TEST_LIB;
#else
        session.path = DEFAULT_LIBRARY;
#endif
    }

    atomic_init(&callback.first_handle, (uintptr_t)&no_callback_handle);
    struct sigaction action = {.sa_handler = on_signal};
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGINT, &action, NULL) != 0 || sigaction(SIGTERM, &action, NULL) != 0 ||
        dup2(STDERR_FILENO, STDOUT_FILENO) < 0) {
        fprintf(stderr, "cannot configure IPC process: %s\n", strerror(errno));
        return EXIT_FAILURE;
    }
    int status = ace_ipc_run(fd, ipc_open_session, ipc_close_session, &session);
    free(session.result.canonical_path);
    return status;

usage:
    fprintf(stderr, "Usage: %s --mode ipc --ipc-fd FD\n", argv[0]);
    return EXIT_FAILURE;
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "--mode") == 0) {
        if (strcmp(argv[2], "session-check") == 0)
            return session_check_main(argc, argv);
        if (strcmp(argv[2], "ipc") == 0)
            return ipc_main(argc, argv);
        for (enum active_mode mode = MODE_BLE_REGISTER_CHECK; mode <= MODE_GATT_ECHO; ++mode) {
            if (strcmp(argv[2], ace_mode_name(mode)) == 0)
                return active_main(mode, argc, argv);
        }
    }
    if ((argc != 3 && argc != 5) || strcmp(argv[1], "--mode") != 0 ||
        strcmp(argv[2], "load-check") != 0 || (argc == 5 && strcmp(argv[3], "--lib") != 0)) {
        fprintf(stderr, "Usage: %s --mode load-check [--lib PATH]\n", argv[0]);
        return EXIT_FAILURE;
    }
    struct result result = {.rss = -1, .hwm = -1, .elapsed_ms = -1};
    struct timespec start, end;
    bool started = clock_gettime(CLOCK_MONOTONIC, &start) == 0;
    load_check(argc == 5 ? argv[4] : DEFAULT_LIBRARY, &result, NULL, NULL);
    if (started && clock_gettime(CLOCK_MONOTONIC, &end) == 0) {
        result.elapsed_ms = (end.tv_sec - start.tv_sec) * 1000.0 +
                            (end.tv_nsec - start.tv_nsec) / 1000000.0;
    } else if (result.error[0] == '\0') {
        snprintf(result.error, sizeof result.error, "cannot measure monotonic elapsed time");
    }
    int exit_code = print_result(&result);
    free(result.canonical_path);
    return exit_code;
}
