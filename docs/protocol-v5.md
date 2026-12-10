# V5 wire protocol

V5 peers discover candidate TCP addresses over UDP and authenticate over TCP
or QUIC. A TCP client writes the five bytes `50 43 56 35 mode`. Mode 0 starts TLS
immediately. Mode 1 consumes one locally enabled pairing invitation and
starts the pairing exchange below. Unknown modes close the connection.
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

The length field must be between 12 and 16,380 inclusive. The maximum total
frame size is 16,384 bytes (16 KiB), including the prefix. The payload can be
empty and is at most 16,368 bytes. A `Pong` echoes the request ID and payload of
its `Ping`. Receiving a `Pong` produces no response.

The decoder checks the length as soon as the four prefix bytes arrive, then
checks the version, reserved bits, and message type as soon as the fixed header
arrives, before consuming any payload bytes. Every type is mandatory to
understand. An unknown type, unsupported version, nonzero reserved bits,
or out-of-range length is a terminal error for the stream. The decoder accepts
arbitrary input fragmentation and uses a fixed-capacity staging buffer. It
allocates the returned payload only after receiving a complete valid frame.
EOF with any partial prefix, header, or payload is a terminal truncation error.
EOF between frames is valid.

| Type (hex) | ID | Payload and meaning |
|---|---|---|
| 01 Ping / 02 Pong | any | Opaque echo. A normal TLS server first sends empty Pong(0) to confirm acceptance of client authentication. |
| 03 Call / 04 Reply | nonzero | Opaque application request or result. Exactly one Reply or Error terminates a call. |
| 05 Notify | zero | One-way application payload. |
| 10 PipeOpen | nonzero | UTF-8 service name, 1 through 128 bytes. |
| 11 PipeAccept | pipe | Empty. Both endpoints start with 65,536 bytes of send credit. |
| 12 PipeReject | pipe | Nonzero BE u16 error code, then zero through 256 bytes of UTF-8 diagnostics. |
| 13 PipeData | pipe | Nonempty bytes within remaining send credit. |
| 14 PipeCredit | pipe | Positive BE u32 count of bytes consumed. Cannot increase the window beyond its initial size. |
| 15 PipeFin | pipe | Empty. Half-close after previously queued data. The reverse direction may continue. |
| 16 PipeReset | pipe | Same payload as PipeReject. Abort both directions. |
| 20 Pair | zero | One-byte phase and its exact body below. Valid only on the dedicated pairing path. |
| 21 Error | request or zero | Same encoding as PipeReject. ID zero denotes a connection error. |
| 22 Upgrade | nonzero | TCP control only. Request (`00`), Unavailable (`01`), or Grant (`02`) as defined below. |

Connection initiators allocate odd IDs for Call and PipeOpen, responders even.
New IDs increase within each direction and are never recycled in that connection.
A reply echoes its call ID. Pipe messages use the opener's ID in both directions.
Userspace delivery of pipe bytes begins after local admission. Returning credit
on application consumption, bounding open pipes and pending calls, and reserving
outbound capacity for control make progress possible when one reader stalls.
The TCP implementation admits 32 outstanding calls per direction and 16 pipes
per connection (including pending opens). Its core queues up to 64 controls.
When both controls and pipe output are eligible, it emits up to eight queued
controls before selecting a ready pipe in round-robin order. Accept precedes
the first data frame. Credit is counted in payload bytes, independently in
each direction. FIN closes only that sender's direction. Unread bytes still
belong to the receiver until consumed or reset.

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
decimal digits reach the client out of band. A failed attempt consumes the
invitation. A connection using mode 1 sends these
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
| 02 Attached control | 57 | 16-byte session ID, nonzero u64 generation, 32-byte attach token. |
| 03 Pipe | 1 | None. Either endpoint can open these streams after control acceptance. |

After authenticating the peer and validating the control preface, the server
sends an empty V5 Pong with ID zero on the control stream. For attached control
it must also consume a valid grant before acknowledging. The initiator waits
for this acknowledgement before starting application traffic. A direct QUIC
connection exchanges Ping, Pong, Call, Reply, Notify, and Error as V5 frames
on its control stream. An attached connection keeps application control on
its TCP session and leaves the QUIC control stream open after acknowledgement.
Loss of the QUIC control stream ends that QUIC connection.

A native pipe occupies one bidirectional QUIC stream. Following the Pipe
preface, the opener sends one V5 PipeOpen frame. Its name is 1 through 128
UTF-8 bytes, so the entire request frame fits in 144 bytes. The other endpoint
admits the pipe with a PipeAccept frame (16 bytes total), echoing the opener's
nonzero ID. A native rejection sends RESET_STREAM and STOP_SENDING with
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

## TCP to QUIC upgrade

The TCP initiator can send a Request on its authenticated TCP control
connection. Upgrade request IDs are scoped to Upgrade messages. The server
echoes the request ID in exactly one response. The Request implicitly targets
QUIC. A server with QUIC unavailable returns Unavailable, including TCP-only
implementations.

| Payload offset | Size | Grant field |
|---|---:|---|
| 0 | 1 | Opcode `02`. |
| 1 | 1 | Target carrier `01` (QUIC). |
| 2 | 2 | Nonzero UDP port. Use the TCP peer's address with this port. |
| 4 | 4 | Lifetime from issuance, 1 through 10,000 milliseconds. |
| 8 | 16 | Random TCP session ID. |
| 24 | 8 | Nonzero generation for this upgrade attempt. |
| 32 | 32 | Fresh random secret attach token. |

The Grant payload is exactly 64 bytes. The QUIC dialer authenticates the
same server and sends the grant's session ID, generation, and token in the
attached control preface. The server accepts the token only once, before its
monotonic deadline, for the exact live TCP session and the same authenticated
client identity. The TCP connection must remain live for the attachment.

Calls, replies, notifications, and existing TCP pipes continue on TCP. New
pipes prefer the accepted QUIC attachment. If negotiation or attachment fails
or the QUIC connection later closes, new attempts can use TCP. Failure ends
the affected QUIC pipes, and an open with an uncertain outcome is never
automatically repeated on TCP.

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
Attached control
  02
  00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F
  11 22 33 44 55 66 77 88
  20 21 22 23 24 25 26 27 28 29 2A 2B 2C 2D 2E 2F
  30 31 32 33 34 35 36 37 38 39 3A 3B 3C 3D 3E 3F
Upgrade grant
  00 00 00 4C | 05 | 00 00 | 22 | 01 02 03 04 05 06 07 08
  02 01 | 12 34 | 00 00 27 10
  00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F
  11 22 33 44 55 66 77 88
  20 21 22 23 24 25 26 27 28 29 2A 2B 2C 2D 2E 2F
  30 31 32 33 34 35 36 37 38 39 3A 3B 3C 3D 3E 3F
```
