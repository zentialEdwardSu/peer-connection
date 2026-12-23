# Mercury file protocol v2

Use the authenticated [V5 session](../../docs/protocol-v5.md) returned by the live handoff. Discovery hints are provisional. Authority to transfer comes from the authenticated session, the initial handshake and the recipient's decision or permission for that authenticated device.

## Control objects

Each call, reply or notification carries a single UTF-8 JSON object, at most 32,768 encoded bytes. Reject a BOM, duplicate or unknown fields, invalid UTF-8, trailing values, arrays, nested objects and incorrect scalar types. Sizes and counters are unsigned integers. All requests carry `v:2` and `op`. Every operation except `mercury.hello` and `idle` also carries `id`, the task's random 16 bytes as 32 lowercase hex characters. Keep the same ID for that file's entire lifetime. SDK request IDs are separate.

| V5 operation | Additional fields | Meaning |
| --- | --- | --- |
| call `mercury.hello` | `platform`, `network` | Both clients send `network:"auto"` and their platform, then acknowledge the remote call with their own platform and `network:"auto"`. Both remote platform claims must agree. The SDK binds selection to its discovery round. |
| call `file.offer` | `name`, `kind`, `size`, `sha256` | Match the negotiated route below and a lowercase 64-digit digest. Reserve the slot, ask the user and prepare exclusive staging before accepting. |
| notify `file.progress` | `bytes` | Receiver's cumulative progress, monotone within the offer size. Advisory and coalescible. |
| call `file.status` | — | Query the receiver for the current or cached state. |
| call `file.cancel` | — | Either side may cancel. A completed publication wins the race and stays saved. |
| notify `idle` | — | Automatic peers can both send keepalives every 10 seconds. Does not count as user activity. |

Replies carry `v:2`, boolean `ok` and the task ID where applicable. A failed call carries `error`. A successful status or cancel reply carries `state`. The states are `receiving`, `verifying`, `saved` (also `size` and `sha256`), `cancelled` and `failed` (also `error`). A successful status query can therefore report a failed transfer. The complete error vocabulary is in [wire.rs](../core/src/wire.rs).

The automatic exchange omits `seen`. Explicit diagnostic sessions (`lan` or `p2p`) retain the one-way initiator hello with the four-byte peripheral nonce in `seen`. Mixing the two exchanges fails. All graphical clients must be upgraded together.

## File policy

The application handshake rejects v1. A session that includes a Kindle requires the lowercase extension as the file kind and a length of 1 through 1,073,741,824 bytes. The reader validates the container before publication. Current candidates are PDF, TXT, MOBI, PRC, AZW, AZW1, AZW3, AZW4, AZW8, KFX, TPZ, POBI, KDF and YJ. An extension alone does not establish that a specific item is readable on stock firmware. No EPUB import into Kindle is negotiated.

For all other routes the wire kind is always "file". Permit zero through 2^63−1 bytes, subject to storage limits. Validate the basename on both ends. Verify the digest and byte count before publishing without overwriting. The 128-record session ledger below serves protocol retries. It is independent of permanent, manually cleared local transfer history.

## Transfer and teardown

1. Hold one file slot across both directions from preparation or offer through verification. Reserve a new ID per task. Keep up to 128 recent records for 10 minutes in the session. A repeated active offer cannot open a second stream. After an offer ends, reusing its ID returns `conflict`, including after rejection. Use `file.status` to retrieve its result.
2. After acceptance open exactly one `mercury.file.v2/<id>` pipe. Only the matching receiver accepts it. Send raw bytes in buffers of at most 65,536 bytes, rechecking length and digest. No application framing or compression is added.
3. Sender finishes its write half. Receiver requires EOF, validates bytes, verifies the staged file independently and commits it to the local inbox. It records the terminal result and finishes the reverse direction without sending data.
4. Report sender success only after empty reverse EOF and a matching saved receipt. Progress and EOF alone are insufficient. If teardown fails, inspect the receiving inbox before retrying. A late cancel never removes a published file.

Normal limits include 60 seconds for a decision, 15 seconds to open the stream and 30 seconds per stalled I/O step. Ordinary idle sessions expire after five minutes, reduced to two during an uplink change. An established, undisrupted Kindle session stays available after the window closes. The data path has no 15-minute total deadline. Close the application session and release the handoff so the platform can restore its network.

Run `python demo/protocol/generate.py` at the repository root to regenerate [request cases](messages.json) and the book corpus. Rust and Kotlin read the same files. The TCP and QUIC [loopback tests](../core/tests/loopback.rs) enroll two real runtime instances and exercise acceptance, rejection, cancellation, duplicate IDs, collisions and malformed streams.
