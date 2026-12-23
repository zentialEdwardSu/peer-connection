#include "peer_connection.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SPAN(text) (const uint8_t *)(text), sizeof(text) - 1
#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expr); \
        exit(EXIT_FAILURE); \
    } \
} while (0)

static pc_v5_event completion(pc_v5_runtime *runtime, pc_v5_request id, int status, unsigned kind)
{
    pc_v5_event event;
    CHECK(pc_v5_poll(runtime, 3000, &event) == PC_V5_OK);
    if (event.status != status || event.kind != kind || event.request_id != id) {
        fprintf(stderr, "completion %llu: status=%d kind=%u; expected %llu: status=%d kind=%u\n",
                (unsigned long long)event.request_id, event.status, event.kind,
                (unsigned long long)id, status, kind);
        exit(EXIT_FAILURE);
    }
    return event;
}

static void done(pc_v5_runtime *runtime, pc_v5_request id)
{
    pc_v5_event event = completion(runtime, id, PC_V5_OK, PC_V5_DONE);
    CHECK(pc_v5_event_dispose(&event) == PC_V5_OK);
}

static void bytes(const pc_v5_event *event, const uint8_t *expected, size_t len)
{
    CHECK(event->len == len);
    CHECK(memcmp(event->data, expected, len) == 0);
}

static void verify_pipe_rejection(pc_v5_runtime *host, pc_v5_runtime *client,
                                  pc_v5_handle server_peer, pc_v5_handle client_peer, int tcp_only)
{
    const uint16_t code = 4319;
    uint8_t message[] = "pipe declined";
    const uint8_t invalid_utf8[] = {0xff};
    uint8_t oversized[257] = {0};
    CHECK(pc_v5_receive(host, 40, server_peer) == PC_V5_OK);
    CHECK(pc_v5_open_pipe(client, 40, client_peer, SPAN("declined")) == PC_V5_OK);
    pc_v5_event offer = completion(host, 40, PC_V5_OK, PC_V5_PIPE_OFFER);
    CHECK(pc_v5_reject_pipe(host, 41, offer.handle, 0, message, sizeof(message) - 1) == PC_V5_INVALID);
    CHECK(pc_v5_reject_pipe(host, 41, offer.handle, code, oversized, sizeof(oversized)) == PC_V5_LIMIT);
    CHECK(pc_v5_reject_pipe(host, 41, offer.handle, code, invalid_utf8, sizeof(invalid_utf8)) == PC_V5_INVALID);
    CHECK(pc_v5_reject_pipe(host, 41, offer.handle, code, message, sizeof(message) - 1) == PC_V5_OK);
    memset(message, 0, sizeof(message));
    done(host, 41);
    CHECK(pc_v5_accept_pipe(host, 42, offer.handle) == PC_V5_OK);
    pc_v5_event consumed = completion(host, 42, PC_V5_INVALID, PC_V5_DONE);
    CHECK(pc_v5_event_dispose(&consumed) == PC_V5_OK);
    CHECK(pc_v5_release(host, offer.handle) == PC_V5_OK);
    CHECK(pc_v5_event_dispose(&offer) == PC_V5_OK);

    pc_v5_event rejected = completion(client, 40, PC_V5_REJECTED, PC_V5_DONE);
    CHECK(rejected.detail == code);
    if (tcp_only || rejected.len != 0) {
        bytes(&rejected, SPAN("pipe declined"));
    } else {
        CHECK(rejected.data == NULL);
    }
    CHECK(rejected.handle == 0);
    CHECK(pc_v5_event_dispose(&rejected) == PC_V5_OK);
}

static void open_pair_of_pipes(pc_v5_runtime *host, pc_v5_runtime *client,
                               pc_v5_handle server_peer, pc_v5_handle client_peer,
                               pc_v5_handle *server_pipe, pc_v5_handle *client_pipe)
{
    CHECK(pc_v5_receive(host, 50, server_peer) == PC_V5_OK);
    CHECK(pc_v5_open_pipe(client, 50, client_peer, SPAN("named-byte-stream")) == PC_V5_OK);
    pc_v5_event offer = completion(host, 50, PC_V5_OK, PC_V5_PIPE_OFFER);
    bytes(&offer, SPAN("named-byte-stream"));
    CHECK(pc_v5_accept_pipe(host, 51, offer.handle) == PC_V5_OK);
    pc_v5_event server_open = completion(host, 51, PC_V5_OK, PC_V5_PIPE);
    pc_v5_event client_open = completion(client, 50, PC_V5_OK, PC_V5_PIPE);
    *server_pipe = server_open.handle;
    *client_pipe = client_open.handle;
    CHECK(pc_v5_release(host, offer.handle) == PC_V5_OK);
    CHECK(pc_v5_event_dispose(&offer) == PC_V5_OK);
    CHECK(pc_v5_event_dispose(&server_open) == PC_V5_OK);
    CHECK(pc_v5_event_dispose(&client_open) == PC_V5_OK);
}

static uint8_t pattern(size_t index)
{
    return (uint8_t)(index * 31u + index / 256u);
}

static void verify_batched_read(pc_v5_runtime *host, pc_v5_runtime *client,
                                pc_v5_handle server_pipe, pc_v5_handle client_pipe)
{
    const size_t size = 384u * 1024u + 31u;
    uint8_t input[32u * 1024u];
    for (size_t sent = 0; sent < size;) {
        const size_t count = size - sent < sizeof(input) ? size - sent : sizeof(input);
        for (size_t i = 0; i < count; ++i) {
            input[i] = pattern(sent + i);
        }
        CHECK(pc_v5_pipe_write(client, 65, client_pipe, input, count) == PC_V5_OK);
        memset(input, 0, count);
        done(client, 65);
        sent += count;
    }

    pc_v5_event first = {0};
    size_t total = 0;
    while (total < size) {
        CHECK(pc_v5_pipe_read(host, 65, server_pipe) == PC_V5_OK);
        pc_v5_event data = completion(host, 65, PC_V5_OK, PC_V5_PIPE_DATA);
        CHECK(data.len > 0 && data.len <= 128u * 1024u && data.len <= size - total);
        for (size_t i = 0; i < data.len; ++i) {
            CHECK(data.data[i] == pattern(total + i));
        }
        total += data.len;
        if (first.data == NULL) {
            first = pc_v5_event_take(&data);
        } else {
            CHECK(pc_v5_event_dispose(&data) == PC_V5_OK);
        }
    }
    CHECK(pc_v5_pipe_finish(client, 66, client_pipe) == PC_V5_OK);
    done(client, 66);
    CHECK(pc_v5_pipe_read(host, 66, server_pipe) == PC_V5_OK);
    pc_v5_event eof = completion(host, 66, PC_V5_OK, PC_V5_EOF);
    CHECK(eof.data == NULL && eof.len == 0);
    CHECK(pc_v5_event_dispose(&eof) == PC_V5_OK);
    for (size_t i = 0; i < first.len; ++i) {
        CHECK(first.data[i] == pattern(i));
    }
    CHECK(pc_v5_event_dispose(&first) == PC_V5_OK);
}

int main(int argc, char **argv)
{
    CHECK(argc == 3 || argc == 4);
    CHECK(pc_v5_abi_version() == PC_V5_ABI_VERSION);
    pc_v5_runtime *host = NULL;
    pc_v5_runtime *client = NULL;
    CHECK(pc_v5_runtime_open((const uint8_t *)argv[1], strlen(argv[1]), &host) == PC_V5_OK);
    CHECK(pc_v5_runtime_open((const uint8_t *)argv[2], strlen(argv[2]), &client) == PC_V5_OK);
    CHECK(pc_v5_event_take(NULL).data == NULL);
    CHECK(pc_v5_peer_id(client, 90) == PC_V5_OK);
    pc_v5_event id_event = completion(client, 90, PC_V5_OK, PC_V5_DONE);
    pc_v5_event client_id = pc_v5_event_take(&id_event);
    CHECK(client_id.len == 32 && id_event.len == 0 && id_event.data == NULL);
    CHECK(pc_v5_event_dispose(&id_event) == PC_V5_OK);
    CHECK(pc_v5_listen(host, 1, SPAN("127.0.0.1:0")) == PC_V5_OK);
    pc_v5_event listener = completion(host, 1, PC_V5_OK, PC_V5_LISTENING);
    CHECK(listener.handle != 0);
    CHECK(pc_v5_enable_discovery(host, 5, listener.handle, SPAN("127.0.0.1:0")) == PC_V5_OK);
    pc_v5_event discovery_listener = completion(host, 5, PC_V5_OK, PC_V5_DISCOVERY_LISTENING);
    CHECK(discovery_listener.handle == 0);
    CHECK(pc_v5_discover(client, 5, discovery_listener.data, discovery_listener.len, 250) == PC_V5_OK);
    CHECK(pc_v5_event_dispose(&discovery_listener) == PC_V5_OK);
    pc_v5_event discovered = completion(client, 5, PC_V5_OK, PC_V5_DISCOVERED);
    bytes(&discovered, listener.data, listener.len);
    CHECK(pc_v5_event_dispose(&discovered) == PC_V5_OK);
    CHECK(pc_v5_host_accept(host, 3, listener.handle) == PC_V5_OK);
    CHECK(pc_v5_invite(host, 2, listener.handle) == PC_V5_OK);
    pc_v5_event invite = completion(host, 2, PC_V5_OK, PC_V5_INVITATION);
    CHECK(invite.len == 6);
    CHECK(pc_v5_pair(client, 1, listener.data, listener.len, invite.data, invite.len) == PC_V5_OK);
    CHECK(pc_v5_event_dispose(&invite) == PC_V5_OK);
    pc_v5_event paired_client = completion(client, 1, PC_V5_OK, PC_V5_CONNECTED);
    pc_v5_event paired_host = completion(host, 3, PC_V5_OK, PC_V5_CONNECTED);
    CHECK(paired_client.len == 32 && paired_host.len == 32);
    CHECK(memcmp(paired_client.data, paired_host.data, 32) != 0);
    bytes(&client_id, paired_host.data, paired_host.len);
    CHECK(pc_v5_peer_close(host, listener.handle) == PC_V5_INVALID);
    CHECK(pc_v5_wait_closed(host, 6, listener.handle) == PC_V5_INVALID);
    CHECK(pc_v5_wait_closed(client, 6, paired_client.handle) == PC_V5_OK);
    CHECK(pc_v5_cancel(client, 6) == PC_V5_OK);
    pc_v5_event canceled_close = completion(client, 6, PC_V5_CANCELED, PC_V5_DONE);
    CHECK(pc_v5_event_dispose(&canceled_close) == PC_V5_OK);
    CHECK(pc_v5_wait_closed(client, 6, paired_client.handle) == PC_V5_OK);
    CHECK(pc_v5_wait_closed(host, 6, paired_host.handle) == PC_V5_OK);
    CHECK(pc_v5_peer_close(client, paired_client.handle) == PC_V5_OK);
    pc_v5_event closed = completion(client, 6, PC_V5_OK, PC_V5_PEER_CLOSED);
    CHECK(closed.detail == PC_V5_CLOSE_LOCAL && closed.handle == 0 && closed.len == 0);
    CHECK(pc_v5_event_dispose(&closed) == PC_V5_OK);
    CHECK(pc_v5_peer_close(client, paired_client.handle) == PC_V5_OK);
    CHECK(pc_v5_wait_closed(client, 6, paired_client.handle) == PC_V5_OK);
    closed = completion(client, 6, PC_V5_OK, PC_V5_PEER_CLOSED);
    CHECK(closed.detail == PC_V5_CLOSE_LOCAL);
    CHECK(pc_v5_event_dispose(&closed) == PC_V5_OK);
    closed = completion(host, 6, PC_V5_OK, PC_V5_PEER_CLOSED);
    CHECK(closed.detail == PC_V5_CLOSE_END_OF_STREAM || closed.detail == PC_V5_CLOSE_FAILED);
    CHECK((closed.len != 0) == (closed.detail == PC_V5_CLOSE_FAILED));
    CHECK(pc_v5_event_dispose(&closed) == PC_V5_OK);
    CHECK(pc_v5_release(client, paired_client.handle) == PC_V5_OK);
    CHECK(pc_v5_release(host, paired_host.handle) == PC_V5_OK);
    CHECK(pc_v5_runtime_close(client) == PC_V5_OK);
    CHECK(pc_v5_runtime_open((const uint8_t *)argv[2], strlen(argv[2]), &client) == PC_V5_OK);
    CHECK(pc_v5_host_accept(host, 4, listener.handle) == PC_V5_OK);
    CHECK(pc_v5_connect_with_transport(client, 2, listener.data, listener.len,
        paired_client.data, paired_client.len, UINT32_MAX) == PC_V5_INVALID);
    if (argc == 4) {
        CHECK(strcmp(argv[3], "tcp") == 0);
        CHECK(pc_v5_connect_with_transport(client, 2, listener.data, listener.len,
            paired_client.data, paired_client.len, PC_V5_TRANSPORT_TCP_ONLY) == PC_V5_OK);
    } else {
        CHECK(pc_v5_connect(client, 2, listener.data, listener.len, paired_client.data, paired_client.len) == PC_V5_OK);
    }
    pc_v5_event connected_client = completion(client, 2, PC_V5_OK, PC_V5_CONNECTED);
    pc_v5_event connected_host = completion(host, 4, PC_V5_OK, PC_V5_CONNECTED);
    bytes(&connected_client, paired_client.data, paired_client.len);
    bytes(&connected_host, paired_host.data, paired_host.len);
    pc_v5_handle server_peer = connected_host.handle;
    pc_v5_handle client_peer = connected_client.handle;
    CHECK(pc_v5_event_dispose(&paired_client) == PC_V5_OK);
    CHECK(pc_v5_event_dispose(&paired_host) == PC_V5_OK);
    CHECK(pc_v5_event_dispose(&connected_client) == PC_V5_OK);
    CHECK(pc_v5_event_dispose(&connected_host) == PC_V5_OK);

    CHECK(pc_v5_receive(host, 10, server_peer) == PC_V5_OK);
    CHECK(pc_v5_cancel(host, 10) == PC_V5_OK);
    pc_v5_event canceled = completion(host, 10, PC_V5_CANCELED, PC_V5_DONE);
    CHECK(pc_v5_event_dispose(&canceled) == PC_V5_OK);
    CHECK(pc_v5_poll(host, 0, &canceled) == PC_V5_TIMEOUT);
    CHECK(pc_v5_receive(host, 11, server_peer) == PC_V5_OK);
    CHECK(pc_v5_receive(host, 11, server_peer) == PC_V5_INVALID);
    uint8_t borrowed[] = "greeting";
    CHECK(pc_v5_call(client, 11, client_peer, borrowed, sizeof(borrowed) - 1) == PC_V5_OK);
    memset(borrowed, 0, sizeof(borrowed));
    pc_v5_event call = completion(host, 11, PC_V5_OK, PC_V5_CALL);
    bytes(&call, SPAN("greeting"));
    CHECK(pc_v5_reply(host, 12, call.handle, SPAN("reply")) == PC_V5_OK);
    done(host, 12);
    CHECK(pc_v5_release(host, call.handle) == PC_V5_OK);
    CHECK(pc_v5_event_dispose(&call) == PC_V5_OK);
    pc_v5_event reply = completion(client, 11, PC_V5_OK, PC_V5_REPLY);
    bytes(&reply, SPAN("reply"));
    CHECK(pc_v5_event_dispose(&reply) == PC_V5_OK);

    CHECK(pc_v5_receive(host, 13, server_peer) == PC_V5_OK);
    CHECK(pc_v5_notify(client, 12, client_peer, SPAN("news")) == PC_V5_OK);
    done(client, 12);
    pc_v5_event notification = completion(host, 13, PC_V5_OK, PC_V5_NOTIFICATION);
    bytes(&notification, SPAN("news"));
    CHECK(pc_v5_event_dispose(&notification) == PC_V5_OK);

    verify_pipe_rejection(host, client, server_peer, client_peer, argc == 4);

    pc_v5_handle server_pipe, client_pipe;
    open_pair_of_pipes(host, client, server_peer, client_peer, &server_pipe, &client_pipe);
    CHECK(pc_v5_pipe_read(host, 60, server_pipe) == PC_V5_OK);
    CHECK(pc_v5_pipe_write(client, 60, client_pipe, SPAN("stream")) == PC_V5_OK);
    done(client, 60);
    pc_v5_event data = completion(host, 60, PC_V5_OK, PC_V5_PIPE_DATA);
    bytes(&data, SPAN("stream"));
    CHECK(pc_v5_event_dispose(&data) == PC_V5_OK);
    CHECK(pc_v5_pipe_read(host, 61, server_pipe) == PC_V5_OK);
    CHECK(pc_v5_pipe_finish(client, 61, client_pipe) == PC_V5_OK);
    done(client, 61);
    pc_v5_event eof = completion(host, 61, PC_V5_OK, PC_V5_EOF);
    CHECK(pc_v5_event_dispose(&eof) == PC_V5_OK);
    CHECK(pc_v5_pipe_read(client, 62, client_pipe) == PC_V5_OK);
    CHECK(pc_v5_pipe_write(host, 62, server_pipe, SPAN("still duplex")) == PC_V5_OK);
    done(host, 62);
    data = completion(client, 62, PC_V5_OK, PC_V5_PIPE_DATA);
    bytes(&data, SPAN("still duplex"));
    CHECK(pc_v5_event_dispose(&data) == PC_V5_OK);
    CHECK(pc_v5_pipe_finish(host, 63, server_pipe) == PC_V5_OK);
    done(host, 63);
    CHECK(pc_v5_pipe_read(client, 63, client_pipe) == PC_V5_OK);
    eof = completion(client, 63, PC_V5_OK, PC_V5_EOF);
    CHECK(pc_v5_event_dispose(&eof) == PC_V5_OK);
    CHECK(pc_v5_release(host, server_pipe) == PC_V5_OK);
    CHECK(pc_v5_release(client, client_pipe) == PC_V5_OK);

    open_pair_of_pipes(host, client, server_peer, client_peer, &server_pipe, &client_pipe);
    CHECK(pc_v5_pipe_read(client, 64, client_pipe) == PC_V5_OK);
    CHECK(pc_v5_pipe_read(host, 64, server_pipe) == PC_V5_OK);
    CHECK(pc_v5_pipe_reset(client, client_pipe) == PC_V5_OK);
    CHECK(pc_v5_pipe_reset(client, client_pipe) == PC_V5_INVALID);
    pc_v5_event local_closed = completion(client, 64, PC_V5_CLOSED, PC_V5_DONE);
    CHECK(pc_v5_event_dispose(&local_closed) == PC_V5_OK);
    CHECK(pc_v5_poll(client, 0, &local_closed) == PC_V5_TIMEOUT);
    pc_v5_event reset = completion(host, 64, PC_V5_REJECTED, PC_V5_DONE);
    CHECK(reset.detail == PC_V5_RESET_ABANDONED);
    CHECK(pc_v5_event_dispose(&reset) == PC_V5_OK);
    CHECK(pc_v5_release(host, server_pipe) == PC_V5_OK);

    open_pair_of_pipes(host, client, server_peer, client_peer, &server_pipe, &client_pipe);
    verify_batched_read(host, client, server_pipe, client_pipe);
    CHECK(pc_v5_release(host, server_pipe) == PC_V5_OK);
    CHECK(pc_v5_release(client, client_pipe) == PC_V5_OK);

    for (pc_v5_request id = 100; id < 100 + PC_V5_REQUEST_LIMIT; ++id) {
        CHECK(pc_v5_receive(host, id, server_peer) == PC_V5_OK);
    }
    CHECK(pc_v5_receive(host, 200, server_peer) == PC_V5_LIMIT);
    CHECK(pc_v5_runtime_shutdown(host) == PC_V5_OK);
    CHECK(pc_v5_poll(host, 3000, &canceled) == PC_V5_CLOSED);
    CHECK(pc_v5_runtime_close(host) == PC_V5_OK);
    CHECK(pc_v5_runtime_close(client) == PC_V5_OK);

    CHECK(pc_v5_runtime_open((const uint8_t *)argv[1], strlen(argv[1]), &host) == PC_V5_OK);
    CHECK(pc_v5_listen(host, 1, listener.data, listener.len) == PC_V5_OK);
    pc_v5_event rebound = completion(host, 1, PC_V5_OK, PC_V5_LISTENING);
    bytes(&rebound, listener.data, listener.len);
    CHECK(pc_v5_invite(host, 91, rebound.handle) == PC_V5_OK);
    pc_v5_event first_invite = completion(host, 91, PC_V5_OK, PC_V5_INVITATION);
    CHECK(pc_v5_event_dispose(&first_invite) == PC_V5_OK);
    CHECK(pc_v5_close_invitation(host, 92, rebound.handle) == PC_V5_OK);
    pc_v5_event closed_invite = completion(host, 92, PC_V5_OK, PC_V5_DONE);
    CHECK(pc_v5_event_dispose(&closed_invite) == PC_V5_OK);
    CHECK(pc_v5_event_dispose(&rebound) == PC_V5_OK);
    for (int removed = 1; removed >= 0; --removed) {
        CHECK(pc_v5_revoke(host, 93, client_id.data, client_id.len) == PC_V5_OK);
        pc_v5_event revoked = completion(host, 93, PC_V5_OK, PC_V5_DONE);
        CHECK(revoked.len == 1 && revoked.data[0] == removed);
        CHECK(pc_v5_event_dispose(&revoked) == PC_V5_OK);
    }
    CHECK(pc_v5_event_dispose(&client_id) == PC_V5_OK);
    CHECK(pc_v5_event_dispose(&listener) == PC_V5_OK);
    CHECK(pc_v5_runtime_close(host) == PC_V5_OK);
    return EXIT_SUCCESS;
}
