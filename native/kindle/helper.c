#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64

#include "ace_bt_abi.h"
#include "ipc.h"
#include "sha256.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <limits.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define DEFAULT_LIBRARY "/usr/lib/libace_bt.so.1"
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
    X(set_conn_param, aceBt_bleSetConnParam, ace_bt_set_conn_param_fn) \
    X(request_mtu, aceBT_bleRequestMtu, ace_bt_request_mtu_fn) \
    X(get_mtu, aceBT_getMtu, ace_bt_get_mtu_fn) \
    X(discover, aceBT_bleDiscoverPrimaryServicesByUuid, ace_bt_discover_uuid_fn) \
    X(get_service, aceBT_bleGetServiceByUuid, ace_bt_get_service_fn) \
    X(clone_service, aceBT_bleCloneGattService, ace_bt_clone_service_fn) \
    X(cleanup_service, aceBT_bleCleanupGattService, ace_bt_cleanup_service_fn) \
    X(set_notification, aceBT_bleSetNotification, ace_bt_set_notification_fn) \
    X(write_characteristics, aceBT_bleWriteCharacteristics, ace_bt_write_characteristics_fn)

struct result {
    char *canonical_path;
    char sha256[65];
    char error[512];
};

enum {
    SESSION_STATE_RECEIVED = 1,
    SESSION_SERVER_DOWN = 2,
    SESSION_SERVER_UP = 4
};

_Static_assert(ATOMIC_BOOL_LOCK_FREE == 2 && ATOMIC_INT_LOCK_FREE == 2,
               "session callbacks and cancellation require lock-free atomics");

static atomic_uint session_state;
static atomic_bool cancelled;

static void on_session_state(aceBT_sessionHandle handle, uint32_t state)
{
    (void)handle;
    unsigned flags = SESSION_STATE_RECEIVED;
    if (state == ACE_BT_SESSION_SERVER_DOWN)
        flags |= SESSION_SERVER_DOWN;
    if (state == ACE_BT_SESSION_SERVER_UP)
        flags |= SESSION_SERVER_UP;
    atomic_fetch_or_explicit(&session_state, flags, memory_order_release);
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

bool ace_stop_requested(struct ace_runtime *runtime)
{
    if (atomic_load_explicit(&cancelled, memory_order_relaxed)) {
        ace_fail(runtime, "session cancelled");
        return true;
    }
    unsigned state = atomic_load_explicit(&session_state, memory_order_acquire);
    if (state & SESSION_STATE_RECEIVED) {
        if (state & SESSION_SERVER_DOWN)
            ace_fail(runtime, "ACE session server-down callback received");
        else if (state & SESSION_SERVER_UP)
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

static void check_symbols(void *library, struct result *result, struct ace_api *api)
{
    struct link_map *library_map = NULL;
    if (dlinfo(library, RTLD_DI_LINKMAP, &library_map) != 0 || library_map == NULL) {
        snprintf(result->error, sizeof result->error, "cannot identify loaded library");
        return;
    }
#define BIND_SYMBOL(field, symbol, type) \
    api->field = (type)checked_symbol(library, library_map, #symbol, result); \
    if (api->field == NULL) \
        return;
    ACE_SYMBOLS(BIND_SYMBOL)
#undef BIND_SYMBOL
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
        check_symbols(library, result, &session->api);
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

int main(int argc, char **argv)
{
    if (argc < 3 || strcmp(argv[1], "--mode") != 0 || strcmp(argv[2], "ipc") != 0)
        goto usage;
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
