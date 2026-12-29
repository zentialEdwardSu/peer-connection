# V5 wire protocol

The [nearby protocol](multi-medium.md) supports PCD6, legacy BLE D2/D3/D4 and Classic inquiry with SDP. A D4 selection uses a GATT bootstrap followed by an authenticated RFCOMM byte stream. Classic inquiry can skip BLE entirely. RFCOMM carries the ordinary pinned and invitation handshakes (modes 0 and 1), or a dedicated first-pair handoff (mode 2). BLE carries no application data. Nearby connections can negotiate [session mobility](session-mobility.md) on the selected physical route.

System RFCOMM preserves the original wire format. Application pairing reserves service `c3a52106-0991-40d1-9e4c-0c049e7c7d35` and requires mutual opt-in. The encrypted GATT offer must match the locally selected service. For direct invitation and pinned socket opens, including recovery, the caller writes the 16 service UUID octets in network order before V5. The listener rejects a mismatched preface. GATT first-pair mode 2 uses the authenticated handoff instead of the direct preface. The UUID is public and confers no trust. After TLS, Application mode binds the authenticated service into the session exporter with HMAC-SHA-256, keyed by the exporter over the 16 UUID bytes. Both policies still require the invitation or the pinned identity. See [Bluetooth pairing policy and recovery](session-mobility.md#choose-the-bluetooth-pairing-mode).

V5 peers discover candidate TCP addresses over UDP and authenticate over TCP
or QUIC. A TCP client writes the five bytes `50 43 56 35 mode`. A listener
accepts only the modes enabled for its purpose. Unknown modes close the connection.

| Mode | Listener | Operation |
|---|---|---|
| 0 | Ordinary | Start TLS immediately with existing pins. |
| 1 | Ordinary, invitation enabled | Validate PairHelloA, then consume one invitation and continue pairing. |
| 2 | Dedicated first-pair handoff | After BLE SPAKE2, use mutual TLS and the exporter proof bound to that handoff before committing trust. |
| 3 | Explicitly armed BLE provisioning | Use pinned mutual TLS to provision a BLE resumption key for one previously pinned peer. |

Modes 2 and 3 use separate listeners. Never retry a failed authenticated
exchange with a weaker mode. See [first pair](../crates/peer-runtime/src/transport/first_pair.rs)
and [provisioning](../crates/peer-runtime/src/transport/provisioning.rs).
Application frames travel only inside an authenticated channel.

All multibyte integers are unsigned and big-endian.

| Byte offset | Size | Field | Encoding |
| --- | ---: | --- | --- |
| 0 | 4 | Length | Number of bytes following this prefix, including the 12 remaining header bytes and the payload. |
| 4 | 1 | Version | `0x05`. |
| 5 | 2 | Reserved | All bits must be zero. |
| 7 | 1 | Message type | One of the discriminants below. |
| 8 | 8 | ID | Request or pipe identifier, or zero as specified below. |
| 16 | Variable | Payload | Its length is the length field minus 12. |

The length field must be between 12 and 65,532 inclusive. The maximum total
frame size is 65,536 bytes (64 KiB), including the prefix. The payload can be
empty and is at most 65,520 bytes. A `Pong` echoes the request ID and payload of
its `Ping`. Receiving a `Pong` produces no response.

The decoder checks the length as soon as the four prefix bytes arrive, then
checks the version, reserved bits, and message type as soon as the fixed header
arrives, before consuming any payload bytes. Every type is mandatory to
understand. An unknown type, unsupported version, nonzero reserved bits,
or out-of-range length is a terminal error for the stream. The decoder accepts
arbitrary input fragmentation and grows its bounded staging buffer as bytes arrive. It
allocates the returned payload only after receiving a complete valid frame.
EOF with any partial prefix, header, or payload is a terminal truncation error.
EOF between frames is valid.

| Type (hex) | ID | Payload and meaning |
|---|---|---|
| 01 Ping / 02 Pong | any | Opaque echo. A normal TLS server first sends empty Pong(0) to confirm acceptance of client authentication. |
| 03 Call / 04 Reply | nonzero | Opaque application request or result. Exactly one Reply or Error terminates a call. |
| 05 Notify | zero | One-way application payload. |
| 10 PipeOpen | nonzero | UTF-8 service name, 1 through 128 bytes. |
| 11 PipeAccept | pipe | Empty. Both endpoints start with 524,288 bytes (512 KiB) of send credit. |
| 12 PipeReject | pipe | Nonzero BE u16 error code, then zero through 256 bytes of UTF-8 diagnostics. |
| 13 PipeData | pipe | Nonempty bytes within remaining send credit. |
| 14 PipeCredit | pipe | Positive BE u32 count of bytes consumed. Cannot increase the window beyond its initial size. |
| 15 PipeFin | pipe | Empty. Half-close after previously queued data. The reverse direction may continue. |
| 16 PipeReset | pipe | Same payload as PipeReject. Abort both directions. |
| 20 Pair | zero | One-byte phase and its exact body below. Valid only on the dedicated pairing path. |
| 21 Error | request or zero | Same encoding as PipeReject. ID zero denotes a connection error. |
| 22 | reserved | Retired. A decoder rejects this type. |

Connection initiators allocate odd IDs for Call and PipeOpen, responders even.
New IDs increase within each direction and are never recycled in that connection.
A reply echoes its call ID. Pipe messages use the opener's ID in both directions.
Userspace delivery of pipe bytes begins after local admission. Returning credit
on application consumption, bounding open pipes and pending calls, and reserving
outbound capacity for control make progress possible when one reader stalls.
The TCP implementation admits 32 outstanding calls per direction and 16 pipes
per connection (including pending opens). The compact profile admits four
pipes on either carrier. The core queues up to 64 controls. Automatic quota
rejections (code 2) bypass this queue and use the bounded reply path. Code 1
denotes an abandoned offer. A full application event queue pauses delivery of
subsequent frames until the consumer drains it.
When both controls and pipe output are eligible, it emits up to eight queued
controls before selecting a ready pipe in round-robin order. Accept precedes
the first data frame. Credit is counted in payload bytes, independently in
each direction. FIN closes only that sender's direction. Unread bytes still
belong to the receiver until consumed or reset.

The TCP receiver returns credit after consuming 32 KiB or when it drains the
receive buffer, whichever occurs first. After receiving FIN, it accounts for
remaining consumption locally. Reset discards buffered data and pending credit.
The TCP window is implicit in PipeAccept. Upgrading it from 128 KiB to 512 KiB
requires updating both TCP endpoints together. Mixing those versions can fail
flow-control validation. QUIC native streams use their own flow-control limits.

Each accepted TCP pipe can buffer up to 512 KiB of unread payload, or up to
8 MiB across 16 pipes per connection. Send credit likewise bounds pending and
in-flight credited payload to 8 MiB in aggregate per direction. The runtime
copies at most four frame payloads (just under 256 KiB) into one pending write
request per pipe. These request buffers add up to just under 4 MiB across 16
pipes, in addition to control, frame and transport overhead. The TCP writer
batches up to 128 KiB of encoded frames. Any frame other than PipeData ends
its batch and triggers a flush.

Disconnect fails outstanding operations. A fresh connection does not replay calls.
Resumable applications agree on the transfer ID, expected total size and final
SHA-256 explicitly. A receiver verifies the stored prefix before accepting the
next offset and checks the full digest before reporting completion.
The transfer ID is 16 application-selected bytes. Offsets count bytes from the
start. The receiver publishes a checkpoint after syncing the data file. On
restart it validates the manifest, rehashes the committed prefix and discards
any extra tail. The application exchanges the receiver's verified offset on
an authenticated pipe and sends only the remaining bytes. Service-specific
manifest and resume messages are application payloads.

## Pairing and transport authentication

The host explicitly opens a two-minute invitation for one attempt. Its six ASCII
decimal digits reach the client out of band. A mode preamble alone does not
consume the invitation. Once a complete valid client hello is admitted,
even a failed attempt consumes it. A connection using mode 1 sends these
Pair frames, in order, over the same TCP socket:

| Phase | Sender | Body after phase byte |
|---|---|---|
| 01 / 02 | client A / server B | Fresh 32-byte random nonce followed by 32-byte SHA-256 of DER Ed25519 SPKI. |
| 03 / 04 | A / B | 65-byte uncompressed SEC1 P-256 SPAKE2 share. |
| 05 / 06 | A / B | 32-byte confirmation MAC. B verifies A before sending its confirmation. |
| TLS handshake | both | TLS 1.3 with mutual raw public key authentication for the two pending pins. |
| 07 / 08 | A / B, inside TLS | Empty body. A signals readiness; B commits its local pin before sending its confirmation. A then commits its local pin. |

The V5 pairing suite is RFC 9382 SPAKE2-P256-SHA256-HKDF-HMAC. Its AAD is
ASCII `peer-connection`, bytes `00 05 01 01`, the 64-byte client hello,
byte `02`, then the 64-byte server hello. The first 01 identifies the suite;
the second identifies A. Identities A and B in the RFC transcript are the
corresponding 32-byte SPKI digests. Derive 64 bytes with PBKDF2-HMAC-SHA512,
100,000 iterations, using the digits as password and the AAD as salt; reduce
the big-endian result modulo the P-256 group order for w. Each run uses fresh
ephemeral scalars. Reflected hellos, invalid points, and failed confirmations
terminate the exchange. No PAKE key is stored. [RFC 9382](https://www.rfc-editor.org/rfc/rfc9382.html)

Both TLS roles require Ed25519 proof of possession, ALPN `peer-connection/5`
and a full TLS 1.3 handshake. RFC 7250 raw public keys carry DER SPKI directly.
The pin is SHA-256 over the entire canonical DER SPKI. In mode 0 the client
requires its designated peer and the server requires membership in its current
pin store. In mode 1 only the exact confirmed pending pin is eligible. Resumption,
early data and 0-RTT are disabled. Association to a Wi-Fi network and a discovery
announcement confer no application permissions. A durable commit is local to a
device: interruption between commits can leave one pin installed; a fresh explicit
pairing can reconcile both sides. [RFC 7250](https://www.rfc-editor.org/rfc/rfc7250.html)

## QUIC control and pipes

QUIC uses mutual TLS 1.3 with ALPN `peer-connection/5` and the same Ed25519
raw public key authentication and pin checks as the TCP business connection.
The client requires the selected server's pin and the server requires a
pinned client. QUIC does not carry the TCP mode preamble or pairing messages.

The QUIC initiator opens exactly one bidirectional control stream. The first
byte of every bidirectional stream is a kind. These are the recognized kinds
and the complete prefaces.

| Kind (hex) | Preface size | Remaining preface fields |
|---|---:|---|
| 01 Direct control | 1 | None. |
| 02 Reserved | - | Retired. A receiver rejects this kind. |
| 03 Pipe | 1 | None. Either endpoint can open these streams after control acceptance. |

After authenticating the peer and validating the control preface, the server
sends an empty V5 Pong with ID zero on the control stream. The initiator waits
for acknowledgement before starting application traffic. Both peers exchange
Ping, Pong, Call, Reply, Notify, and Error as V5 frames on this stream.
Loss of the control stream ends the physical session and its native pipes.
For a negotiated [mobile session](session-mobility.md), the logical connection
and application pipes can outlive that physical session.

A native pipe occupies one bidirectional QUIC stream. Following the Pipe
preface, the opener sends one V5 PipeOpen frame. Its name is 1 through 128
UTF-8 bytes, so the entire request frame fits in 144 bytes. The other endpoint
admits the pipe with a PipeAccept frame (16 bytes total), echoing the opener's
nonzero ID. The ID must equal twice the zero-based bidirectional stream index
plus 1 for a client opener or 2 for a server opener. The client Control stream
occupies index 0. A receiver that stops reading uses application code `0x020000`.
A dropped unfinished writer uses `0x020001`. After admission the runtime
reports writer abandonment as code 1. An unopened offer dropped by the receiver
uses `0x010001` and a full admission table uses `0x010002`.
A native rejection sends RESET_STREAM and STOP_SENDING with
application error code `0x010000 + code`, where `code` is a nonzero u16. The
native rejection carries the numeric code. The diagnostic string stays local.
A receiver can also understand a V5 PipeReject frame (18 through 274 bytes
total) carrying the matching ID and normal framed rejection payload. Admission
and subsequent traffic apply only to this physical stream.
Unrecognized kinds, truncated prefaces, wrong frame types or IDs, and malformed
metadata fail the affected stream or connection without admitting a pipe.

The opener waits for PipeAccept before sending application bytes. The receiver
rejects early bytes it observes before acceptance, and exposes only the bounded
open metadata to the application before admission. After acceptance, each
direction carries raw application bytes. QUIC flow control, FIN, and reset
provide credit, half-close, and abort.

## Pinned reconnection

After pairing, the default IP dial policy tries Direct QUIC at the discovered
or previously authenticated address and port. A dual-carrier host binds UDP
and TCP on the same port. When QUIC transport is unavailable before peer
authentication, the dialer may open a fresh pinned TCP session within the
original deadline. Authentication errors, malformed admission, revocation,
lease loss and user cancellation terminate the attempt. The explicit QUIC-only
and TCP-only policies each use one carrier.

A new independent connection has its own IDs, admission decisions and lifetime.
A terminal disconnect ends in-flight operations. During negotiated recovery,
the existing logical session retains those operations and their IDs. Concurrent
dials sharing identity, route,
profile, endpoint and policy share their result. During simultaneous dials the
lower peer ID keeps its outbound connection.

## UDP candidate discovery

Both datagrams are exactly 24 bytes: ASCII `PCD5`, one-byte type, one zero
reserved byte, BE u16 port, and a 16-byte nonce. A Probe (01) has port zero.
An Announce (02) echoes the fresh probe nonce and advertises a nonzero TCP port.
Use the datagram's source IP and advertised port, including its IPv6 scope
when present. Ignore malformed or unmatched datagrams. The result is only
a candidate for pairing or a connection to a separately selected peer ID.

## Hex test vectors

Both frames use request ID `0x0102030405060708` and payload `CA FE 42`.
The prefix value `0x0000000F` counts 12 header bytes and 3 payload bytes.
The groups below follow the table's field order.

```text
Ping  00 00 00 0F | 05 | 00 00 | 01 | 01 02 03 04 05 06 07 08 | CA FE 42
Pong  00 00 00 0F | 05 | 00 00 | 02 | 01 02 03 04 05 06 07 08 | CA FE 42
Open  00 00 00 10 | 05 | 00 00 | 10 | 00 00 00 00 00 00 00 03 | 65 63 68 6F
Credit 00 00 00 10 | 05 | 00 00 | 14 | 00 00 00 00 00 00 00 03 | 00 00 00 01
Ready 00 00 00 0D | 05 | 00 00 | 20 | 00 00 00 00 00 00 00 00 | 07
Probe 50 43 44 35 | 01 00 | 00 00 | 00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F
Announce 50 43 44 35 | 02 00 | 12 34 | 00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F

Direct control 01
Pipe preface   03
```
