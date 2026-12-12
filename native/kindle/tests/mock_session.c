#define _POSIX_C_SOURCE 200809L

#include "../ace_bt_abi.h"

#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

void mock_ace_mark(const char *event);

static int session_token;
static int other_token;
static aceBT_sessionCallbacks_t *callback_table;
static bool open_called;
static bool radio_called;
static bool owns_session;
static bool worker_started;
static pthread_t worker;

static bool scenario_is(const char *name)
{
    const char *scenario = getenv("MOCK_ACE_SCENARIO");
    return scenario != NULL && strcmp(scenario, name) == 0;
}

static void sleep_ms(long milliseconds)
{
    struct timespec delay = {
        .tv_sec = milliseconds / 1000,
        .tv_nsec = milliseconds % 1000 * 1000000,
    };
    while (nanosleep(&delay, &delay) != 0) {
        if (errno != EINTR)
            abort();
    }
}

static void send_callback(void)
{
    const char *state = getenv("MOCK_ACE_SESSION_STATE");
    uint32_t payload = state == NULL ? 1 : (uint32_t)strtoul(state, NULL, 10);
    void *token = getenv("MOCK_ACE_WRONG_HANDLE") == NULL
                  ? &session_token : &other_token;
    mock_ace_mark("callback\n");
    callback_table->session_state_cb(token, payload);
}

static void *send_delayed_callback(void *unused)
{
    (void)unused;
    sleep_ms(50);
    send_callback();
    return NULL;
}

int32_t aceBT_openSession(uint32_t session_type, aceBT_sessionCallbacks_t *callbacks,
                          aceBT_sessionHandle *out_handle)
{
    if (session_type != 0 || callbacks == NULL || callbacks->size != sizeof *callbacks ||
        callbacks->session_state_cb == NULL || out_handle == NULL || *out_handle != NULL ||
        open_called)
        abort();
    open_called = true;
    callback_table = callbacks;
    mock_ace_mark("open\n");
    puts("open noise");
    if (scenario_is("hang-open")) {
        for (;;)
            pause();
    }
    if (scenario_is("open-failure"))
        return -11;
    if (scenario_is("null-handle"))
        return 0;

    *out_handle = &session_token;
    owns_session = true;
    if (scenario_is("callback-in-open"))
        send_callback();
    if (scenario_is("signal-in-open") && raise(SIGINT) != 0)
        abort();
    return 0;
}

int32_t aceBT_getRadioState(uint32_t *out)
{
    if (!owns_session || out == NULL || radio_called)
        abort();
    radio_called = true;
    mock_ace_mark("radio\n");
    puts("radio noise");
    *out = 42;
    if (scenario_is("callback-in-hold")) {
        if (pthread_create(&worker, NULL, send_delayed_callback, NULL) != 0)
            abort();
        worker_started = true;
    }
    return scenario_is("radio-failure") ? -3 : 0;
}

int32_t aceBT_closeSession(aceBT_sessionHandle handle)
{
    if (!owns_session || handle != &session_token)
        abort();
    owns_session = false;
    mock_ace_mark("close\n");
    puts("close noise");
    if (worker_started && pthread_join(worker, NULL) != 0)
        abort();
    return scenario_is("close-failure") ? -7 : 0;
}

/* The harness releases the destructor after observing the flushed JSON result. */
void mock_session_wait_for_json(void)
{
    const char *release = getenv("MOCK_ACE_RELEASE_DESTRUCTOR");
    if (release == NULL)
        return;
    for (unsigned i = 0; i < 200; ++i) {
        if (access(release, F_OK) == 0)
            return;
        sleep_ms(50);
    }
    abort();
}
