#define _POSIX_C_SOURCE 200809L

#include "ipc.h"
#include "gatt.h"

#include <errno.h>
#include <fcntl.h>
#include <float.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

enum {
    IPC_VERSION = 1,
    IPC_HEADER = 26,
    IPC_MAX_BODY = 1024,
    IPC_MAX_PACKET = IPC_HEADER + IPC_MAX_BODY,
    IPC_ATT_MAX = 512,
    IPC_SCAN_MS = 30000,
    IPC_CONNECT_MS = 15000,
    IPC_WRITE_MS = 5000,
};

enum ipc_type {
    START_SCAN = 1, CONNECT, SEND, DISCONNECT, STOP, START_D1,
    STARTED = 0x81, CANDIDATE_FOUND, LINK_READY, MTU_CHANGED, RECORD_RECEIVED,
    LINK_CLOSED, STOPPED, FAILED, SENT, ROUND_ENDED,
};

enum ipc_phase {
    WAIT_START, SCANNING, CONNECTING, LINKED, DISCONNECTING, CLOSED,
};

struct ipc_request {
    enum ipc_type type;
    uint32_t id;
    uint64_t object;
    size_t size;
    uint8_t body[IPC_ATT_MAX];
};

struct ipc_state {
    int fd;
    bool stream;
    bool eof;
    bool output_broken;
    enum ipc_phase phase;
    uint64_t generation;
    uint32_t last_request;
    uint32_t start_request;
    uint32_t active_request;
    uint32_t stop_request;
    enum ace_ipc_failure failure;
    uint32_t failed_request;
    struct ace_failure_detail failure_detail;
    struct ipc_request pending;
    uint8_t input[4 + IPC_MAX_PACKET];
    size_t input_size;
    bool started;
    bool dynamic_d1;
    uint8_t services[ACE_SCAN_CANDIDATE_CAP][16];
    double reported_ms[ACE_SCAN_CANDIDATE_CAP];
    unsigned int reported_count[ACE_SCAN_CANDIDATE_CAP];
    size_t candidate_count;
    aceBT_bdAddr_t candidates[ACE_SCAN_CANDIDATE_CAP];
    uint16_t mtu;
};

/* The link identifier is scoped to one helper generation. */
static const uint64_t link_id = 1;

static uint64_t get_be(const uint8_t *bytes, size_t size)
{
    uint64_t value = 0;
    for (size_t i = 0; i < size; ++i)
        value = (value << 8) | bytes[i];
    return value;
}

static void put_be(uint8_t *bytes, size_t size, uint64_t value)
{
    for (size_t i = size; i != 0; --i) {
        bytes[i - 1] = (uint8_t)value;
        value >>= 8;
    }
}

static void fail_ipc(struct ipc_state *ipc, enum ace_ipc_failure reason, uint32_t request)
{
    if (ipc->failure == 0) {
        ipc->failure = reason;
        ipc->failed_request = request;
    }
}

static void fail_ipc_with_detail(struct ipc_state *ipc, enum ace_ipc_failure reason,
                                 uint32_t request, struct ace_failure_detail detail)
{
    if (ipc->failure == 0) {
        ipc->failure_detail = detail;
        fail_ipc(ipc, reason, request);
    }
}

static struct ace_failure_detail session_failure(aceBT_status_t status)
{
    return (struct ace_failure_detail) {ACE_FAILURE_SESSION, status, ACE_FAILURE_NO_STATE};
}

static uint32_t operation_request(const struct ipc_state *ipc)
{
    if (ipc->active_request != 0)
        return ipc->active_request;
    return ipc->pending.type != 0 ? ipc->pending.id : 0;
}

static bool emit(struct ipc_state *ipc, enum ipc_type type, uint32_t request, uint64_t object,
                 const uint8_t *body, size_t size)
{
    if (ipc->eof || ipc->output_broken)
        return false;
    uint8_t packet[4 + IPC_MAX_PACKET];
    size_t prefix = ipc->stream ? 4 : 0;
    uint8_t *header = packet + prefix;
    if (ipc->stream)
        put_be(packet, 4, IPC_HEADER + size);
    header[0] = IPC_VERSION;
    header[1] = (uint8_t)type;
    put_be(header + 2, 2, 0);
    put_be(header + 4, 4, request);
    put_be(header + 8, 8, ipc->generation);
    put_be(header + 16, 8, object);
    put_be(header + 24, 2, size);
    if (size != 0)
        memcpy(header + IPC_HEADER, body, size);

    size_t total = prefix + IPC_HEADER + size;
    size_t sent = 0;
    while (sent < total) {
        ssize_t count = send(ipc->fd, packet + sent, total - sent, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0 || (!ipc->stream && (size_t)count != total)) {
            bool full = count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK);
            ipc->output_broken = sent != 0 || !full;
            fail_ipc(ipc, full ? ACE_IPC_OVERFLOW : ACE_IPC_PLATFORM, ipc->active_request);
            return false;
        }
        sent += (size_t)count;
    }
    return true;
}

static void receive_request(struct ipc_state *ipc, const uint8_t *packet, size_t size)
{
    if (size < IPC_HEADER) {
        fail_ipc(ipc, ACE_IPC_UNSUPPORTED, 0);
        return;
    }
    uint64_t generation = get_be(packet + 8, 8);
    uint32_t request = (uint32_t)get_be(packet + 4, 4);
    if (packet[0] != IPC_VERSION || get_be(packet + 2, 2) != 0 || generation == 0 ||
        (ipc->generation != 0 && generation != ipc->generation) || request <= ipc->last_request) {
        fail_ipc(ipc, ACE_IPC_UNSUPPORTED, 0);
        return;
    }
    enum ipc_type type = packet[1];
    uint64_t object = get_be(packet + 16, 8);
    size_t body_size = (size_t)get_be(packet + 24, 2);
    ipc->generation = generation;
    ipc->last_request = request;
    if (body_size != size - IPC_HEADER || body_size > IPC_ATT_MAX ||
        (type == SEND ? body_size == 0 :
         body_size != (type == CONNECT && ipc->dynamic_d1 ? 10u : 0u)))
        goto invalid;
    if (type == STOP && object == 0 && ipc->phase != WAIT_START) {
        ipc->stop_request = request;
        return;
    }
    if (ipc->pending.type != 0)
        goto invalid;
    switch (type) {
    case START_SCAN:
    case START_D1:
        if (ipc->phase != WAIT_START || object != 0)
            goto invalid;
        break;
    case CONNECT:
        if (ipc->phase != SCANNING || object == 0 || object > ipc->candidate_count)
            goto invalid;
        if (ipc->dynamic_d1 && memcmp(packet + IPC_HEADER, ipc->services[object - 1] + 6, 10))
            goto invalid;
        break;
    case SEND:
    case DISCONNECT:
        /* An unsolicited close can cross the final Disconnect on the socket. */
        if (type == DISCONNECT && object == link_id && ipc->phase == CLOSED &&
            ipc->active_request == 0)
            return;
        if (ipc->phase != LINKED || object != link_id || ipc->active_request != 0)
            goto invalid;
        break;
    default:
        goto invalid;
    }
    ipc->pending = (struct ipc_request){.type = type, .id = request, .object = object,
                                        .size = body_size};
    if (body_size != 0)
        memcpy(ipc->pending.body, packet + IPC_HEADER, body_size);
    return;

invalid:
    fail_ipc(ipc, ACE_IPC_UNSUPPORTED, request);
}

static void ipc_receive(struct ipc_state *ipc)
{
    if (ipc->eof || ipc->stop_request != 0 || ipc->failure != 0)
        return;
    if (!ipc->stream) {
        ssize_t count = recv(ipc->fd, ipc->input, IPC_MAX_PACKET, MSG_DONTWAIT | MSG_TRUNC);
        if (count > IPC_MAX_PACKET)
            fail_ipc(ipc, ACE_IPC_UNSUPPORTED, 0);
        else if (count > 0)
            receive_request(ipc, ipc->input, (size_t)count);
        else if (count == 0)
            ipc->eof = true;
        else if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)
            fail_ipc(ipc, ACE_IPC_PLATFORM, 0);
        return;
    }

    size_t total = 4;
    for (;;) {
        if (ipc->input_size >= 4) {
            size_t packet_size = (size_t)get_be(ipc->input, 4);
            if (packet_size < IPC_HEADER || packet_size > IPC_MAX_PACKET) {
                fail_ipc(ipc, ACE_IPC_UNSUPPORTED, 0);
                return;
            }
            total = 4 + packet_size;
            if (ipc->input_size == total) {
                receive_request(ipc, ipc->input + 4, packet_size);
                ipc->input_size = 0;
                return;
            }
        }
        ssize_t count = recv(ipc->fd, ipc->input + ipc->input_size, total - ipc->input_size,
                             MSG_DONTWAIT);
        if (count > 0) {
            ipc->input_size += (size_t)count;
        } else {
            if (count == 0) {
                ipc->eof = true;
                if (ipc->input_size != 0)
                    fail_ipc(ipc, ACE_IPC_UNSUPPORTED, 0);
            } else if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) {
                fail_ipc(ipc, ACE_IPC_PLATFORM, 0);
            }
            return;
        }
    }
}

static bool ipc_stop(void *context)
{
    struct ipc_state *ipc = context;
    ipc_receive(ipc);
    return ipc->eof || ipc->stop_request != 0 || ipc->failure != 0;
}

static bool on_scan_progress(const struct ace_scan_result *scan, void *context)
{
    struct ipc_state *ipc = context;
    if (!ipc->started) {
        if (!emit(ipc, STARTED, ipc->start_request, 0, NULL, 0))
            return false;
        ipc->started = true;
        ipc->active_request = 0;
    }
    if (scan->overflow_count != 0) {
        fail_ipc(ipc, ACE_IPC_OVERFLOW, 0);
        return false;
    }
    double now = ace_now_ms();
    for (size_t i = ipc->dynamic_d1 ? 0 : ipc->candidate_count; i < scan->candidate_count; ++i) {
        const struct ace_scan_candidate *candidate = &scan->candidates[i];
        if (ipc->dynamic_d1 && i < ipc->candidate_count &&
            ipc->reported_count[i] == candidate->seen_count)
            continue;
        const kindle_beacon_result_t *packet = &candidate->packet;
        struct kindle_beacon_ad ad;
        kindle_beacon_describe(packet, kindle_bootstrap_service_uuid, &ad);
        uint8_t data[2 + KINDLE_BEACON_PAYLOAD_CAP];
        int32_t rssi = packet->rssi;
        if (rssi < INT16_MIN)
            rssi = INT16_MIN;
        if (rssi > INT16_MAX)
            rssi = INT16_MAX;
        put_be(data, 2, (uint16_t)(int16_t)rssi);
        size_t service_size = ad.service_data_matches ? ad.service_data_len : 0;
        if (ipc->dynamic_d1) {
            ipc->reported_count[i] = candidate->seen_count;
            if (i < ipc->candidate_count && !memcmp(ipc->services[i], ad.d1_uuid, 16) &&
                now - ipc->reported_ms[i] < 2000)
                continue;
            ipc->reported_ms[i] = now;
            memcpy(ipc->services[i], ad.d1_uuid, 16);
            service_size = 10;
            memcpy(data + 2, ad.d1_uuid + 6, 10);
        } else if (service_size != 0)
            memcpy(data + 2, ad.service_data, service_size);
        memcpy(ipc->candidates[i].bytes, packet->address, sizeof packet->address);
        if (i == ipc->candidate_count)
            ++ipc->candidate_count;
        if (!emit(ipc, CANDIDATE_FOUND, ipc->start_request, i + 1,
                  data, 2 + service_size))
            return false;
    }
    return !ipc_stop(ipc) && ipc->pending.type != CONNECT;
}

static bool emit_link_ready(struct ipc_state *ipc, const struct ace_gatt_round *round)
{
    double times[] = {round->scan_ms, round->connect_ms, round->conn_param_ms,
                      round->discover_ms, round->mtu_ms, round->subscribe_ms};
    uint8_t data[2 + 4 * (sizeof times / sizeof *times)];
    put_be(data, 2, ipc->mtu);
    for (size_t i = 0; i < sizeof times / sizeof *times; ++i) {
        double ms = times[i];
        put_be(data + 2 + 4 * i, 4, ms >= 0 && ms <= UINT32_MAX ? (uint32_t)ms : 0);
    }
    return emit(ipc, LINK_READY, ipc->active_request, link_id, data, sizeof data);
}

static bool poll_link(struct ipc_state *ipc, struct ace_gatt_round *round, bool *link_open)
{
    uint8_t data[IPC_ATT_MAX];
    size_t size;
    uint16_t mtu;
    for (size_t i = 0; i < 64; ++i) {
        switch (ace_gatt_next_att(data, &size, &mtu)) {
        case ACE_GATT_ATT_NONE:
            return true;
        case ACE_GATT_ATT_NOTIFY:
            if (!emit(ipc, RECORD_RECEIVED, 0, link_id, data, size))
                return false;
            break;
        case ACE_GATT_ATT_MTU:
            if (mtu != ipc->mtu) {
                ipc->mtu = mtu;
                put_be(data, 2, mtu);
                if (!emit(ipc, MTU_CHANGED, 0, link_id, data, 2))
                    return false;
            }
            break;
        case ACE_GATT_ATT_DISCONNECTED:
            ace_gatt_close_link();
            *link_open = false;
            ipc->phase = CLOSED;
            if (round->cleanup_error != NULL)
                return false;
            uint32_t request = 0;
            if (ipc->pending.type == DISCONNECT) {
                request = ipc->pending.id;
                ipc->pending.type = 0;
            }
            return emit(ipc, LINK_CLOSED, request, link_id, NULL, 0);
        case ACE_GATT_ATT_FAILED:
            return false;
        }
    }
    return true;
}

static bool anonymous_socket(int fd, bool *stream)
{
    int type;
    socklen_t type_len = sizeof type;
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &type_len) != 0 ||
        (type != SOCK_SEQPACKET && type != SOCK_STREAM))
        return false;
    struct sockaddr_un address;
    socklen_t length = sizeof address;
    if (getsockname(fd, (struct sockaddr *)&address, &length) != 0 ||
        length != offsetof(struct sockaddr_un, sun_path) || address.sun_family != AF_UNIX)
        return false;
    length = sizeof address;
    if (getpeername(fd, (struct sockaddr *)&address, &length) != 0 ||
        length != offsetof(struct sockaddr_un, sun_path) || address.sun_family != AF_UNIX)
        return false;
    *stream = type == SOCK_STREAM;
    return fcntl(fd, F_SETFD, FD_CLOEXEC) == 0;
}

static enum ace_ipc_failure operation_failure(const char *error)
{
    if (error != NULL && strstr(error, "overflow") != NULL)
        return ACE_IPC_OVERFLOW;
    return ACE_IPC_PLATFORM;
}

int ace_ipc_run(int fd, ace_ipc_open_fn open_session, ace_ipc_close_fn close_session, void *context)
{
    struct ipc_state ipc = {.fd = fd};
    if (!anonymous_socket(fd, &ipc.stream)) {
        fputs("IPC requires an inherited anonymous Unix socketpair endpoint\n", stderr);
        return EXIT_FAILURE;
    }
    struct ace_runtime runtime = {.stop_check = ipc_stop, .stop_context = &ipc};
    struct ace_registration ble = {0}, beacon = {0};
    struct ace_call gatt_reg = {0}, gatt_dereg = {0};
    struct ace_gatt_round round = {0};
    bool link_open = false;
    while (ipc.pending.type == 0 && ace_poll(&runtime, DBL_MAX, false)) {
    }
    ipc.dynamic_d1 = ipc.pending.type == START_D1;
    if (!ipc.dynamic_d1 && ipc.pending.type != START_SCAN)
        goto cleanup;
    ipc.phase = SCANNING;
    ipc.start_request = ipc.active_request = ipc.pending.id;
    ipc.pending.type = 0;
    if (ace_stop_requested(&runtime))
        goto cleanup;
    enum ace_ipc_failure open_failure = open_session(&runtime, context);
    if (open_failure != 0) {
        if (!ipc_stop(&ipc))
            fail_ipc(&ipc, open_failure, ipc.active_request);
        goto cleanup;
    }
    if (!ace_ble_register(&runtime, true, &ble) || !ace_beacon_register(&runtime, &beacon))
        goto cleanup;

    double scan_started = ace_now_ms();
    struct ace_scan_result scan;
    const struct ace_scan_options scan_options = {
        .target_uuid = kindle_bootstrap_service_uuid,
        .dynamic_d1 = ipc.dynamic_d1,
        .duration_ms = IPC_SCAN_MS,
        .only_matches = true,
        .on_progress = on_scan_progress,
        .progress_context = &ipc,
    };
    bool scanned = ace_scan(&runtime, &scan_options, scan_started + IPC_SCAN_MS, &scan);
    round.scan_ms = ace_elapsed_ms(&runtime, scan_started);
    if (scan.start_accepted && !scan.stopped) {
        uint32_t request = ipc.pending.type == CONNECT ? ipc.pending.id : ipc.active_request;
        fail_ipc(&ipc, ACE_IPC_PLATFORM, ipc.stop_request != 0 ? ipc.stop_request : request);
    }
    if (!scanned || ace_stop_requested(&runtime))
        goto cleanup;
    ipc.active_request = 0;
    if (ipc.dynamic_d1 && ipc.pending.type == 0) {
        ipc.phase = CLOSED;
        if (emit(&ipc, ROUND_ENDED, ipc.start_request, 0, NULL, 0)) {
            while (ace_poll(&runtime, DBL_MAX, false)) {
            }
        }
        goto cleanup;
    }
    if (ipc.candidate_count == 0) {
        fail_ipc(&ipc, ACE_IPC_UNAVAILABLE, 0);
        goto cleanup;
    }
    while (ipc.pending.type == 0 && ace_poll(&runtime, DBL_MAX, false)) {
    }
    if (ipc.pending.type != CONNECT)
        goto cleanup;

    ipc.phase = CONNECTING;
    ipc.active_request = ipc.pending.id;
    aceBT_bdAddr_t *target = &ipc.candidates[ipc.pending.object - 1];
    if (ipc.dynamic_d1) {
        const uint8_t *uuid = ipc.services[ipc.pending.object - 1];
        if (memcmp(ipc.pending.body, uuid + 6, 10)) {
            fail_ipc(&ipc, ACE_IPC_UNAVAILABLE, ipc.active_request);
            goto cleanup;
        }
        ace_gatt_select_d1(uuid);
    }
    ipc.pending.type = 0;
    if (!ace_gatt_register(&runtime, &gatt_reg)) {
        if (gatt_reg.attempted && gatt_reg.status != 0)
            fail_ipc_with_detail(&ipc, ACE_IPC_PLATFORM, ipc.active_request,
                                 session_failure(gatt_reg.status));
        goto cleanup;
    }
    const struct ace_gatt_options options = {
        .mtu = 247, .request_mtu = true, .write_with_response = true,
        .conn_param = ACE_GATT_CONN_PARAM_BALANCED,
    };
    link_open = true;
    if (!ace_gatt_open_link(&runtime, target, &options, &round, scan_started,
                            ace_now_ms() + IPC_CONNECT_MS)) {
        if (ipc.stop_request == 0 && !ipc.eof) {
            struct ace_failure_detail detail = round.failure;
            if (!detail.phase)
                detail = (struct ace_failure_detail) {ACE_FAILURE_LINK_SETUP,
                    ACE_FAILURE_NO_STATUS, ACE_FAILURE_NO_STATE};
            fail_ipc_with_detail(&ipc, operation_failure(runtime.error),
                                 ipc.active_request, detail);
        }
        goto cleanup;
    }
    if (ace_stop_requested(&runtime))
        goto cleanup;
    ipc.mtu = round.software_mtu;
    ipc.phase = LINKED;
    if (!emit_link_ready(&ipc, &round))
        goto cleanup;
    ipc.active_request = 0;

    while (!ace_stop_requested(&runtime) && runtime.error == NULL) {
        if (ipc.phase == LINKED && !poll_link(&ipc, &round, &link_open))
            break;
        struct ipc_request request = ipc.pending;
        ipc.pending.type = 0;
        ipc.active_request = request.id;
        if (request.type == SEND && ipc.phase == LINKED) {
            if (ipc.mtu < 23 || request.size > (size_t)(ipc.mtu - 3)) {
                fail_ipc(&ipc, ACE_IPC_UNSUPPORTED, request.id);
                break;
            }
            aceBT_status_t status = ACE_FAILURE_NO_STATUS;
            bool written = ace_gatt_write_att(request.body, request.size, true, &status,
                                              ace_now_ms() + IPC_WRITE_MS);
            if (ace_stop_requested(&runtime) || !poll_link(&ipc, &round, &link_open))
                break;
            if (ipc.phase == LINKED) {
                if (!written || status != 0) {
                    fail_ipc_with_detail(&ipc, operation_failure(runtime.error), request.id,
                                         session_failure(status));
                    break;
                }
                if (!emit(&ipc, SENT, request.id, link_id, NULL, 0))
                    break;
            }
        } else if (request.type == DISCONNECT) {
            ipc.phase = DISCONNECTING;
            if (link_open) {
                ace_gatt_close_link();
                link_open = false;
            }
            ipc.phase = CLOSED;
            if (round.cleanup_error != NULL ||
                (round.unsubscribe_error != NULL && !round.peer_closed_before_disconnect) ||
                !emit(&ipc, LINK_CLOSED, request.id, link_id, NULL, 0))
                break;
        }
        ipc.active_request = 0;
        if (!ace_poll(&runtime, DBL_MAX, false))
            break;
    }

cleanup:
    if (runtime.error != NULL && ipc.stop_request == 0 && !ipc.eof) {
        struct ace_failure_detail detail = round.failure;
        if (!detail.phase && ipc.phase == CONNECTING)
            detail = session_failure(ACE_FAILURE_NO_STATUS);
        fail_ipc_with_detail(&ipc, operation_failure(runtime.error), operation_request(&ipc),
                             detail);
    }
    const char *operation_error = runtime.error;
    runtime.error = NULL;
    if (link_open)
        ace_gatt_close_link();
    if (runtime.api != NULL) {
        ace_gatt_deregister(&runtime, &gatt_dereg);
        ace_beacon_deregister(&runtime, &beacon);
        ace_ble_deregister(&runtime, &ble);
        close_session(&runtime, context);
    }
    if (round.cleanup_error != NULL)
        ace_fail(&runtime, round.cleanup_error);
    if (round.unsubscribe_error != NULL && !round.peer_closed_before_disconnect)
        ace_fail(&runtime, round.unsubscribe_error);
    if (runtime.error != NULL) {
        struct ace_failure_detail detail = round.failure;
        if (!detail.phase && round.unsubscribe_error != NULL &&
            !round.peer_closed_before_disconnect) {
            aceBT_status_t status = round.unsubscribe_callback_received
                ? round.unsubscribe_callback_status : round.unsubscribe_status;
            detail = session_failure(status != 0 ? status : ACE_FAILURE_NO_STATUS);
        }
        if (!detail.phase && gatt_dereg.attempted && gatt_dereg.status != 0)
            detail = session_failure(gatt_dereg.status);
        fail_ipc_with_detail(&ipc, operation_failure(runtime.error),
                             ipc.stop_request != 0 ? ipc.stop_request : operation_request(&ipc),
                             detail);
    }

    if (ipc.failure != 0 && ipc.generation != 0) {
        uint8_t body[11] = {(uint8_t)ipc.failure};
        size_t size = 1;
        if (ipc.failure_detail.phase) {
            body[1] = (uint8_t)ipc.failure_detail.phase;
            put_be(body + 2, 4, (uint32_t)ipc.failure_detail.status);
            put_be(body + 6, 4, ipc.failure_detail.state);
            body[10] = (uint8_t)round.connect_attempts;
            size = sizeof body;
        }
        emit(&ipc, FAILED, ipc.failed_request, 0, body, size);
    } else if (ipc.stop_request != 0) {
        emit(&ipc, STOPPED, ipc.stop_request, 0, NULL, 0);
    }
    if (runtime.error != NULL)
        fprintf(stderr, "ACE IPC cleanup: %s\n", runtime.error);
    if (operation_error != NULL && !ipc.eof && ipc.stop_request == 0)
        fprintf(stderr, "ACE IPC: %s\n", operation_error);
    close(fd);
    return ipc.failure == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
