# Kindle local IPC v1

The UI launches the installed agent as `peer-demo-kindle 3` with an anonymous `AF_UNIX/SOCK_SEQPACKET` socket on FD 3. Each packet is one flat UTF-8 JSON object of at most 32,768 bytes. Both ends close unused descriptors and detect truncated packets. There is no socket pathname. All IDs are local to this connection.

The UI starts with `{"v":1,"gen":0,"id":1,"op":"hello"}`. Each later request uses the latest `gen` received from the agent and a strictly increasing positive `id`. The agent confirms valid requests with `event:"ack"` and that `id`, then publishes state events without `id`. An accepted request can subsequently fail with an `error` event. The agent advances `gen` on a new scan and clears the previous state's handles. Unsolicited events always carry `v:1` and the generation that produced them. Ignore earlier generations. On every new `scanning`, `files` or `peers` event replace that page's previous rows. Candidate events within a scan update their stable row rather than append duplicates.

| Request `op` | Additional fields |
| --- | --- |
| `hello` | First request only |
| `discover` | `network` is `lan` or `p2p`. Also refreshes the selected network. |
| `select` | `row` is a current candidate handle |
| `pin` | `code` is exactly six ASCII digits, preserving leading zeros |
| `text` | `text` contains the message |
| `browse` | `page` is a zero-based index for the current document directory |
| `open_dir` | `row` is a directory handle from the current page |
| `up` | Go to the containing directory |
| `send_book` | `row` is a book handle from the current page |
| `accept`, `reject` | `transfer` is the string supplied by `file_offer` |
| `cancel` | Cancel pairing, discovery, or the active transfer |
| `disconnect` | Close the live connection and return to network selection |
| `paired` | `page` is a zero-based paired-device page |
| `rename` | `peer` is the full peer ID, `name` is a local display name |
| `forget` | `peer` is the full peer ID |
| `shutdown` | Stop work, release resources, and exit |

| Agent `event` | Additional fields |
| --- | --- |
| `hello`, `idle`, `closed` | None |
| `ack` | `id` echoes the accepted request |
| `scanning` | `network`, `address` (original WLAN IPv4), `prefix` (integer) |
| `candidate` | `row`, `platform`, `mark` (public nonce suffix), `name`, `rssi` (integer or null), `paired`, `enabled` |
| `candidate_lost` | `row` |
| `pin` | `seconds` (remaining entry time) |
| `stage` | `name` (stable stage name) |
| `session` | `peer`, `name`, `network`, `carrier` (`tcp` or `quic`), `frequency` (MHz or null) |
| `text` | `text` (received plain text) |
| `text_sent` | `text` (peer-confirmed outgoing plain text) |
| `file_offer` | `transfer`, `name`, `size` (bytes) |
| `file_progress` | `transfer`, `bytes`, `size` |
| `file_saved` | `name` (the published basename) |
| `file_sent` | `name` (transmitted basename) |
| `file_error` | `message` (the file operation ended unsuccessfully) |
| `files` | `name` (current directory basename), `page`, `more` |
| `file_row` | `row`, `name`, `directory` |
| `peers` | `page`, `more` |
| `peer` | `peer`, `name`, `resume` |
| `error` | `message` (local display text) |

The UI passes only current page handles and never supplies a filesystem path. Agent opens the selected file relative to its own document directory FD. The `pin` request is for the current pairing only. Neither side logs or persists the PIN. A UI closes its socket only after `closed`, or when its own process can no longer service IPC. The agent also starts cleanup on EOF or signal.
