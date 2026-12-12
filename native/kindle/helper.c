#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64

#include "sha256.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define DEFAULT_LIBRARY "/usr/lib/libace_bt.so.1"

#ifdef ACE_LOAD_CHECK_TEST_SHA256
static const char allowed_sha256[] = ACE_LOAD_CHECK_TEST_SHA256;
#else
static const char allowed_sha256[] =
    "65e75206d9dc9e062ab7abba686df4851f1d86155bee47a9c7b86f040e8e43ca";
#endif
_Static_assert(sizeof allowed_sha256 == 65, "expected a hexadecimal SHA-256");

static const char *const required_symbols[] = {
    "aceBT_getRadioState",
    "aceBT_openSession",
    "aceBT_closeSession",
    "aceBT_bleRegister",
    "aceBT_bleDeRegister",
    "aceBT_RegisterBeaconClient",
    "aceBT_deregisterBeaconClient",
    "aceBT_startBeaconScanWithDefaultParams",
    "aceBT_stopBeaconScan",
    "aceBT_bleRegisterGattClient",
    "aceBT_bleDeRegisterGattClient",
    "aceBt_bleConnect",
    "aceBT_bleDisconnect",
    "aceBT_bleRequestMtu",
    "aceBT_getMtu",
    "aceBT_bleDiscoverPrimaryServicesByUuid",
    "aceBT_bleGetServiceByUuid",
    "aceBT_bleCloneGattService",
    "aceBT_bleCleanupGattService",
    "aceBT_bleSetNotification",
    "aceBT_bleWriteCharacteristics",
};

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

static size_t json_unicode(const unsigned char *byte)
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
        printf("\\u%04x", codepoint);
    else {
        codepoint -= 0x10000;
        printf("\\u%04x\\u%04x", 0xd800 + (codepoint >> 10),
               0xdc00 + (codepoint & 0x3ff));
    }
    return count;
}

static void json_string(const char *value)
{
    if (value == NULL) {
        fputs("null", stdout);
        return;
    }
    putchar('"');
    for (const unsigned char *byte = (const unsigned char *)value; *byte; ++byte) {
        if (*byte == '"' || *byte == '\\')
            printf("\\%c", *byte);
        else if (*byte < 0x20 || *byte == 0x7f)
            printf("\\u%04x", (unsigned int)*byte);
        else if (*byte < 0x80)
            putchar(*byte);
        else {
            size_t count = json_unicode(byte);
            if (count == 0)
                printf("\\u%04x", (unsigned int)*byte);
            else
                byte += count - 1;
        }
    }
    putchar('"');
}

static int print_result(const struct result *result)
{
    bool ok = result->error[0] == '\0';
    printf("{\"mode\":\"load-check\",\"status\":\"%s\",\"library_path\":",
           ok ? "ok" : "error");
    json_string(result->canonical_path);
    fputs(",\"sha256\":", stdout);
    json_string(result->sha256[0] ? result->sha256 : NULL);
    printf(",\"resolved_symbols\":%zu,\"required_symbols\":%zu,\"vmrss_kib\":",
           result->resolved_symbols, sizeof required_symbols / sizeof *required_symbols);
    if (result->rss >= 0)
        printf("%ld", result->rss);
    else
        fputs("null", stdout);
    fputs(",\"vmhwm_kib\":", stdout);
    if (result->hwm >= 0)
        printf("%ld", result->hwm);
    else
        fputs("null", stdout);
    fputs(",\"elapsed_ms\":", stdout);
    if (result->elapsed_ms >= 0)
        printf("%.3f", result->elapsed_ms);
    else
        fputs("null", stdout);
    fputs(",\"dlclose_rc\":", stdout);
    if (result->did_dlclose)
        printf("%d", result->dlclose_rc);
    else
        fputs("null", stdout);
    fputs(",\"error\":", stdout);
    json_string(ok ? NULL : result->error);
    puts("}");
    return ok && fflush(stdout) == 0 && !ferror(stdout) ? EXIT_SUCCESS : EXIT_FAILURE;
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

static void check_symbols(void *library, struct result *result)
{
    struct link_map *library_map = NULL;
    if (dlinfo(library, RTLD_DI_LINKMAP, &library_map) != 0 || library_map == NULL) {
        snprintf(result->error, sizeof result->error, "cannot identify loaded library");
        return;
    }
    for (size_t i = 0; i < sizeof required_symbols / sizeof *required_symbols; ++i) {
        const char *name = required_symbols[i];
        dlerror();
        void *address = dlsym(library, name);
        const char *error = dlerror();
        if (error != NULL || address == NULL) {
            snprintf(result->error, sizeof result->error, "missing symbol %s", name);
            return;
        }
        Dl_info info;
        void *owner = NULL;
        if (dladdr1(address, &info, &owner, RTLD_DL_LINKMAP) == 0 || owner != library_map) {
            snprintf(result->error, sizeof result->error,
                     "symbol %s does not belong to selected library", name);
            return;
        }
        void *definition = NULL;
        if (dladdr1(address, &info, &definition, RTLD_DL_SYMENT) == 0 ||
            definition == NULL ||
            ELF32_ST_TYPE(((const ElfW(Sym) *)definition)->st_info) != STT_FUNC) {
            snprintf(result->error, sizeof result->error, "symbol %s is not an ELF function", name);
            return;
        }
        ++result->resolved_symbols;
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

    if (!verify_library(canonical_path, fd, before)) {
        snprintf(result->error, sizeof result->error, "library changed before load");
    } else {
        void *library = dlopen(canonical_path, RTLD_NOW | RTLD_LOCAL);
        if (library == NULL) {
            const char *error = dlerror();
            snprintf(result->error, sizeof result->error,
                     "dlopen: %s", error != NULL ? error : "unknown error");
        } else {
            check_symbols(library, result);
            sample_memory(result);
            result->did_dlclose = true;
            result->dlclose_rc = dlclose(library);
            if (result->dlclose_rc != 0 && result->error[0] == '\0')
                snprintf(result->error, sizeof result->error, "dlclose failed");
        }
    }
    fflush(stdout);
    if (dup2(output, STDOUT_FILENO) < 0 && result->error[0] == '\0')
        snprintf(result->error, sizeof result->error, "cannot restore stdout: %s", strerror(errno));
    clearerr(stdout);
    close(output);
}

static void load_check(const char *path, struct result *result)
{
    result->canonical_path = realpath(path, NULL);
    if (result->canonical_path == NULL) {
        snprintf(result->error, sizeof result->error, "realpath: %s", strerror(errno));
        return;
    }
    const char *canonical_path = result->canonical_path;
    struct stat before;
    int fd = open_library(canonical_path, &before);
    if (fd < 0) {
        snprintf(result->error, sizeof result->error,
                 "cannot open trusted regular library: %s", strerror(errno));
        return;
    }
    if (hash_library(fd, result->sha256) != 0) {
        snprintf(result->error, sizeof result->error, "read library: %s", strerror(errno));
    } else if (strcmp(result->sha256, allowed_sha256) != 0) {
        snprintf(result->error, sizeof result->error, "SHA-256 is outside whitelist");
    } else {
        load_verified_library(canonical_path, fd, &before, result);
    }
    close(fd);
}

int main(int argc, char **argv)
{
    if ((argc != 3 && argc != 5) || strcmp(argv[1], "--mode") != 0 ||
        strcmp(argv[2], "load-check") != 0 || (argc == 5 && strcmp(argv[3], "--lib") != 0)) {
        fprintf(stderr, "Usage: %s --mode load-check [--lib PATH]\n", argv[0]);
        return EXIT_FAILURE;
    }
    struct result result = {.rss = -1, .hwm = -1, .elapsed_ms = -1};
    struct timespec start, end;
    bool started = clock_gettime(CLOCK_MONOTONIC, &start) == 0;
    load_check(argc == 5 ? argv[4] : DEFAULT_LIBRARY, &result);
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
