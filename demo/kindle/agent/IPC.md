# Kindle local IPC v1

The KPM launcher starts one persistent agent with --service. The UI connects to /pdata/peer-transfer-demo/mercury.sock, a mode 0600 AF_UNIX/SOCK_SEQPACKET socket inside the private state directory. The service holds an exclusive lock and checks the client's effective UID. Each packet is a flat UTF-8 JSON object of at most 32,768 bytes. This local protocol remains version 1. Network transfers use [Mercury v2](../../protocol/README.md).

The UI starts with `{"v":1,"gen":0,"id":1,"op":"hello"}`. Each later request uses the latest `gen` received from the agent and a strictly increasing positive `id`. The agent confirms valid requests with `event:"ack"` and that `id`, then publishes state events without `id`. An accepted request can subsequently fail with an `error` event. The agent advances `gen` on a new scan and clears the previous state's handles. Unsolicited events always carry `v:1` and the generation that produced them. Ignore earlier generations. On every new `scanning`, `files` or `peers` event replace that page's previous rows. Candidate events within a scan update their stable row rather than append duplicates.

| Request `op` | Additional fields |
| --- | --- |
| `hello` | First request only |
| `overlay` | Boolean `enabled` controls the share button and saves the preference locally. |
| `discover` | None. Start or refresh the automatic nearby picker. |
| `select` | `row` is an enabled handle for a particular device and medium in the current scan |
| `pin` | `code` is exactly six ASCII digits, preserving leading zeros |
| history | Zero-based page of eight local transfers |
| clear_history | Erase only local transfer rows |
| auto_receive | Verified peer ID in peer and boolean enabled |
| send_export | No paths. For a reflowable publication, mode must be book or summary |
| confirm_export | Boolean allow for the current warning and authenticated recipient |
| `browse` | `page` is a zero-based index for the current document directory |
| `open_dir` | `row` is a directory handle from the current page |
| `up` | Go to the containing directory |
| `send_book` | `row` is a book handle from the current page |
| `accept`, `reject` | `transfer` is the string supplied by `file_offer` |
| `cancel` | Cancel pairing, discovery, or the active transfer |
| `disconnect` | Close the live connection and return to nearby devices |
| `paired` | `page` is a zero-based paired-device page |
| `rename` | `peer` is the full peer ID, `name` is a local display name |
| `forget` | `peer` is the full peer ID |
| `shutdown` | Stop work, release resources, and exit |

| Agent `event` | Additional fields |
| --- | --- |
| `hello`, `idle`, `closed` | None |
| `exporting` | `name` of the document being converted, also supplied on reconnect |
| `export_queued` | `name` of the PDF. Clear the selection. Transfer outcome still requires a saved receipt. |
| `ack` | `id` echoes the accepted request |
| `overlay` | `enabled` is true only after the watcher is ready. `starting` marks startup. `message` is null or a displayable failure. |
| `scanning` | `discovery_only` disables selection when no usable WLAN is available. Clear stale rows and retain the current tab. |
| `candidate` | `row`, `mark` (public short code), `name`, `rssi`, `paired`, `peer` (pinned hint or null), `incoming`, `enabled`, `route` (localized medium or reason for unavailability). Each route has its own handle. |
| `candidate_lost` | `row` |
| `pin` | `seconds` (remaining entry time) |
| `display_pin` | `code`, `seconds`. Display without enabling entry. Clear on cancel, expiry or exit. |
| `recent` | `total`, `free` (document volume bytes), `available` (history read succeeded). Reset recent rows. |
| `recent_row` | Same fields as `history_row`. Up to three on UI attach, clear or terminal result. |
| `stage` | `name` (stable stage name) |
| `session` | `peer`, `name`, `network`, `carrier` (`tcp` or `quic`), `frequency` (actual group MHz or null), `peer_uplink_mhz` (unverified D3 station hint in MHz or null) |
| `file_offer` | `transfer`, `name`, `size` (bytes) |
| `file_progress` | `name`, `bytes`, `size`, plus `transfer` on live updates |
| `file_saved` | `name` (the published basename) |
| `file_sent` | `name` (transmitted basename) |
| `file_error` | `message` (the file operation ended unsuccessfully) |
| `files` | `name` (current directory basename), `page`, `more` |
| `file_row` | `row`, `name`, `directory` |
| `peers` | `page`, `more` |
| `peer` | `peer`, `name`, `resume` |
| `error` | `message` (local display text) |

The UI passes only current page handles and never supplies a filesystem path. Agent opens the selected file relative to its own document directory FD. The `pin` request is for the current pairing only. Neither side logs or persists the PIN. Closing a window drops the socket and stops public discovery. The agent keeps any established session, approved transfer and pending export decision. The next hello returns a fresh snapshot. A service shutdown or termination signal releases radio resources.

On each UI attachment the agent restores the saved share button preference (default on) and publishes its actual state. The watcher signals readiness only after subscribing to X11. Startup has a four-second timeout and runs independently of discovery. Detaching the UI leaves the watcher active. Disabling the button or shutting down the service stops the child.

The history event includes page and more, followed by history_row events with name, size, peer, time (Unix seconds), received and result. A peer row includes auto. Export events carry name, pages and mode. A book supplies the final page count only after reflow. An export_warning includes the damaged pages and unlocated canvas count. A request remains unsent until an explicit confirmation. A reset flag on export_error invalidates the previous selection.
