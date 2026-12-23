#ifndef PEER_CONNECTION_H
#define PEER_CONNECTION_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct pc_v5_runtime pc_v5_runtime;
typedef uint64_t pc_v5_handle;
typedef uint64_t pc_v5_request;

#define PC_V5_ABI_VERSION 5u
#define PC_V5_REQUEST_LIMIT 64u
#define PC_V5_HANDLE_LIMIT 128u
#define PC_V5_RESET_ABANDONED 1u

/* All functions returning status use these int32_t values. */
enum pc_v5_status {
    PC_V5_OK = 0,
    PC_V5_INVALID = 1,
    PC_V5_LIMIT = 2,
    PC_V5_TIMEOUT = 3,
    PC_V5_CANCELED = 4,
    PC_V5_CLOSED = 5,
    PC_V5_REJECTED = 6,
    PC_V5_UNTRUSTED = 7,
    PC_V5_FAILED = 8,
    PC_V5_PANIC = 9,
    PC_V5_BUSY = 10,
    PC_V5_INVITATION_UNAVAILABLE = 11
};

enum pc_v5_event_kind {
    PC_V5_DONE = 0,
    PC_V5_LISTENING = 1,    /* Host handle, bound numeric address. */
    PC_V5_INVITATION = 2,   /* Six ASCII digits. Transfer out of band. */
    PC_V5_CONNECTED = 3,    /* Peer handle, authenticated 32-byte identity. */
    PC_V5_NOTIFICATION = 4,
    PC_V5_CALL = 5,         /* Call handle, request bytes. */
    PC_V5_PIPE_OFFER = 6,   /* Offer handle, UTF-8 pipe name. */
    PC_V5_REPLY = 7,
    PC_V5_PIPE = 8,         /* Pipe handle. */
    PC_V5_PIPE_DATA = 9,
    PC_V5_EOF = 10,
    PC_V5_PEER_CLOSED = 11, /* Close reason in detail. */
    PC_V5_DISCOVERY_LISTENING = 12, /* Bound numeric UDP address. */
    PC_V5_DISCOVERED = 13   /* Unverified endpoints, separated by LF. */
};

enum pc_v5_close_reason {
    PC_V5_CLOSE_LOCAL = 1,         /* This endpoint requested shutdown. */
    PC_V5_CLOSE_REVOKED = 2,       /* Authorization or route was withdrawn. */
    PC_V5_CLOSE_END_OF_STREAM = 3, /* The transport ended between complete frames. */
    PC_V5_CLOSE_FAILED = 4         /* Session, wire decoder, or transport error. */
};

typedef struct pc_v5_event {
    pc_v5_request request_id;
    pc_v5_handle handle;
    int32_t status;
    uint32_t kind;
    uint16_t detail;        /* Remote code on PC_V5_REJECTED or pc_v5_close_reason on PC_V5_PEER_CLOSED. */
    const uint8_t *data;    /* Owned bytes or NULL, including diagnostics on rejection, close, PC_V5_FAILED and PC_V5_INVITATION_UNAVAILABLE. */
    size_t len;
} pc_v5_event;

/* Transfer sole ownership into empty storage. Never dispose a shallow copy. */
static inline pc_v5_event pc_v5_event_take(pc_v5_event *source) {
    if (source == NULL) {
        pc_v5_event empty = {0};
        return empty;
    }
    pc_v5_event result = *source;
    source->data = NULL;
    source->len = 0;
    source->handle = 0;
    return result;
}

/*
 * All input spans are copied before return. Supply a readable pointer for a
 * nonempty span. Text spans use UTF-8 without a terminating NUL. Socket
 * addresses are numeric IPv4:port or [IPv6]:port. Listening on port 0 asks
 * the OS for a port. A directory stores the local identity and peer pins.
 *
 * A successful async submission reserves one completion slot until polled.
 * Request IDs must be nonzero and unique across all outstanding requests on
 * that runtime. Completion order follows readiness. Status from submission
 * covers admission; status in the event covers the operation. Each successful
 * submission yields one event unless the runtime closes first. Error events
 * have kind PC_V5_DONE. Borrowed inputs can be changed immediately after
 * submission returns. Input spans are limited to the V5 frame payload size.
 *
 * Calls may run on multiple threads, including concurrent pollers. The
 * caller must join all threads using a runtime before closing it. Close is
 * synchronous and releases the runtime, workers, queued events and handles.
 * It accepts NULL. First call runtime_shutdown to cancel operations, discard
 * outstanding completions and wake all pollers with PC_V5_CLOSED. Join all
 * callers before runtime_close. Shutdown is idempotent and never frees the token.
 * Poll needs writable, suitably aligned event storage. It only writes on
 * success. Dispose delivered events before reusing their storage. An event
 * owns its allocation even after runtime close. Keep its pointer and length
 * unchanged, do not dispose copies, and synchronize access to event storage.
 * Disposal zeros data and len, and can be repeated on that same event.
 *
 * Release every nonzero event handle on its originating runtime, or close
 * that runtime. Dispose only frees event bytes. Releasing a call or offer
 * without replying, accepting, or rejecting abandons it. After a reply or
 * pipe decision completes, release the consumed call or offer. Releasing a
 * peer closes its session.
 * Releasing a handle signals its pending operations to stop.
 *
 * Cancellation yields PC_V5_CANCELED if the request is still pending.
 * Effects already sent or committed can survive cancellation, including
 * pairing pins, delivered messages, and a prefix of pipe bytes.
 */
uint32_t pc_v5_abi_version(void);
int32_t pc_v5_runtime_open(const uint8_t *directory, size_t len, pc_v5_runtime **out);
int32_t pc_v5_runtime_shutdown(const pc_v5_runtime *runtime);
/* DONE payloads are the 32-byte local ID and one byte (1 if removed), respectively. */
int32_t pc_v5_peer_id(const pc_v5_runtime *runtime, pc_v5_request request);
int32_t pc_v5_revoke(const pc_v5_runtime *runtime, pc_v5_request request, const uint8_t *peer_id, size_t len);
int32_t pc_v5_close_invitation(const pc_v5_runtime *runtime, pc_v5_request request, pc_v5_handle host);
int32_t pc_v5_runtime_close(pc_v5_runtime *runtime);
int32_t pc_v5_poll(const pc_v5_runtime *runtime, uint32_t timeout_ms, pc_v5_event *out);
int32_t pc_v5_event_dispose(pc_v5_event *event);
int32_t pc_v5_cancel(const pc_v5_runtime *runtime, pc_v5_request request);
int32_t pc_v5_release(const pc_v5_runtime *runtime, pc_v5_handle handle);

int32_t pc_v5_listen(const pc_v5_runtime *runtime, pc_v5_request request,
                     const uint8_t *address, size_t len);
/* Start or replace the host's UDP discovery responder. Port 0 asks the OS
 * for a port. Submit before host_accept, which can hold the host busy.
 * Releasing the host stops its responder. */
int32_t pc_v5_enable_discovery(const pc_v5_runtime *runtime, pc_v5_request request,
                               pc_v5_handle host, const uint8_t *address, size_t len);
/* Probe the supplied numeric UDP address and collect candidates for up to
 * window_ms. One PC_V5_DISCOVERED event contains numeric TCP endpoints, with
 * no trailing LF or NUL. An empty result has len 0. Pair or use an existing
 * pin to authenticate a candidate before trusting it. */
int32_t pc_v5_discover(const pc_v5_runtime *runtime, pc_v5_request request,
                        const uint8_t *target, size_t len, uint32_t window_ms);
/* The invitation issuer is independent of host_accept. Invitations may be
 * opened and closed while a pending accept waits for a connection. */
int32_t pc_v5_invite(const pc_v5_runtime *runtime, pc_v5_request request, pc_v5_handle host);
int32_t pc_v5_host_accept(const pc_v5_runtime *runtime, pc_v5_request request, pc_v5_handle host);
int32_t pc_v5_pair(const pc_v5_runtime *runtime, pc_v5_request request,
                   const uint8_t *address, size_t address_len, const uint8_t *code, size_t code_len);
/* Automatic transport selection prefers QUIC when enabled and uses pinned TCP
 * if UDP is unavailable. Authentication failures terminate the request. */
int32_t pc_v5_connect(const pc_v5_runtime *runtime, pc_v5_request request,
                      const uint8_t *address, size_t address_len,
                      const uint8_t *peer_id, size_t peer_id_len);
/* Explicit carrier choice for a paired connection. Unknown values return
 * PC_V5_INVALID before a request is submitted. */
enum pc_v5_transport {
    PC_V5_TRANSPORT_AUTO = 0,
    PC_V5_TRANSPORT_TCP_ONLY = 1,
    PC_V5_TRANSPORT_QUIC_ONLY = 2
};

int32_t pc_v5_connect_with_transport(
    const pc_v5_runtime *runtime, pc_v5_request request,
    const uint8_t *address, size_t address_len,
    const uint8_t *peer_id, size_t peer_id_len, uint32_t transport);


/* Request session shutdown while retaining the peer handle. The request is
 * idempotent. Release the handle separately after observing closure. */
int32_t pc_v5_peer_close(const pc_v5_runtime *runtime, pc_v5_handle peer);
/* Observe a peer's first terminal condition, including if it closed before
 * submission. Completion is PC_V5_OK / PC_V5_PEER_CLOSED. PC_V5_CLOSE_FAILED
 * carries a UTF-8 diagnostic. Releasing the handle stops pending waits. */
int32_t pc_v5_wait_closed(const pc_v5_runtime *runtime, pc_v5_request request, pc_v5_handle peer);
/* Receive explicitly pulls one notification, incoming call, or pipe offer. */
int32_t pc_v5_receive(const pc_v5_runtime *runtime, pc_v5_request request, pc_v5_handle peer);
int32_t pc_v5_call(const pc_v5_runtime *runtime, pc_v5_request request, pc_v5_handle peer,
                   const uint8_t *payload, size_t len);
int32_t pc_v5_reply(const pc_v5_runtime *runtime, pc_v5_request request, pc_v5_handle call,
                    const uint8_t *payload, size_t len);
int32_t pc_v5_notify(const pc_v5_runtime *runtime, pc_v5_request request, pc_v5_handle peer,
                     const uint8_t *payload, size_t len);
int32_t pc_v5_open_pipe(const pc_v5_runtime *runtime, pc_v5_request request, pc_v5_handle peer,
                        const uint8_t *name, size_t len);
int32_t pc_v5_accept_pipe(const pc_v5_runtime *runtime, pc_v5_request request, pc_v5_handle offer);
/* Reject an offer with a nonzero code and an optional UTF-8 message of up
 * to 256 bytes. TCP delivers the code and message. A native QUIC pipe
 * delivers the code in its reset. Release the offer after completion. */
int32_t pc_v5_reject_pipe(const pc_v5_runtime *runtime, pc_v5_request request, pc_v5_handle offer,
                          uint16_t code, const uint8_t *message, size_t len);
/* Allow one outstanding reader and one outstanding writer/finish per pipe.
 * Overlapping operations on the same half can complete with PC_V5_BUSY.
 * Reads yield owned PC_V5_PIPE_DATA events of 1 to 131072 bytes, or
 * PC_V5_EOF with no data after the peer finishes and all bytes have been
 * read. Read sizes need not match the caller's write sizes. */
int32_t pc_v5_pipe_read(const pc_v5_runtime *runtime, pc_v5_request request, pc_v5_handle pipe);
int32_t pc_v5_pipe_write(const pc_v5_runtime *runtime, pc_v5_request request, pc_v5_handle pipe,
                         const uint8_t *payload, size_t len);
/* After queued writes complete, send FIN while keeping the read half open. */
int32_t pc_v5_pipe_finish(const pc_v5_runtime *runtime, pc_v5_request request, pc_v5_handle pipe);
/* Consume a pipe handle and stop its pending operations. Abandoning a live
 * stream sends a protocol RESET with PC_V5_RESET_ABANDONED. */
int32_t pc_v5_pipe_reset(const pc_v5_runtime *runtime, pc_v5_handle pipe);

#ifdef __cplusplus
}
#endif

#endif
