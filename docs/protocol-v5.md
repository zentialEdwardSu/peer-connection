# V5 wire protocol

WP0 defines the first V5 wire format and the `Ping` and `Pong` control frames.
Each frame starts with the same fixed header, including the first frame on a
stream. The transport carries this byte stream inside TLS in the V5 production
design. The WP0 TCP integration test carries it over plaintext loopback.

All multibyte integers are unsigned and big-endian.

| Byte offset | Size | Field | Encoding |
| --- | ---: | --- | --- |
| 0 | 4 | Length | Number of bytes following this prefix, including the 12 remaining header bytes and the payload. |
| 4 | 1 | Version | `0x05`. |
| 5 | 2 | Reserved | All bits must be zero. |
| 7 | 1 | Message type | `0x01` for `Ping`, `0x02` for `Pong`. |
| 8 | 8 | Request / stream ID | Request ID for both WP0 types. All `u64` values are valid, including zero. |
| 16 | Variable | Payload | Opaque bytes. Its length is the length field minus 12. |

The length field must be between 12 and 16,380 inclusive. The maximum total
frame size is 16,384 bytes (16 KiB), including the prefix. The payload can be
empty and is at most 16,368 bytes. A `Pong` echoes the request ID and payload of
its `Ping`. Receiving a `Pong` produces no response.

The decoder checks the length as soon as the four prefix bytes arrive, then
checks the version, reserved bits, and message type as soon as the fixed header
arrives, before consuming any payload bytes. Every type is mandatory to
understand in WP0. An unknown type, unsupported version, nonzero reserved bits,
or out-of-range length is a terminal error for the stream. The decoder accepts
arbitrary input fragmentation and uses a fixed-capacity staging buffer. It
allocates the returned payload only after receiving a complete valid frame.
EOF with any partial prefix, header, or payload is a terminal truncation error.
EOF between frames is valid.

## Hex test vectors

Both frames use request ID `0x0102030405060708` and payload `CA FE 42`.
The prefix value `0x0000000F` counts 12 header bytes and 3 payload bytes.
The groups below follow the table's field order.

```text
Ping  00 00 00 0F | 05 | 00 00 | 01 | 01 02 03 04 05 06 07 08 | CA FE 42
Pong  00 00 00 0F | 05 | 00 00 | 02 | 01 02 03 04 05 06 07 08 | CA FE 42
```
