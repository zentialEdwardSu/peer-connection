# Kindle document policy for Mercury v2

The historical `book-v1` directory name identifies the shared fixture set. Use the [v2 protocol](../README.md) for current wire limits. Both sides check the basename. On a Kindle route only, require a regular, nonempty file through 1 GiB inclusive and check the declared extension and content before publishing.

| Container | Checks |
| --- | --- |
| PDF | Header, startxref, offset and EOF |
| TXT | Text prefix or recognized byte-order mark |
| KFX, YJ, KDF | CONT or SQLite signature as appropriate |
| AZW1, TPZ | TPZ0 signature |
| MOBI, PRC, AZW, AZW3, AZW4, AZW8, POBI | BOOKMOBI signature and applicable Palm record checks |

EPUB is only available for transfers between general-purpose devices. `vectors.json` also includes historical inputs. Current route-specific expectations are exercised in the Rust and Kotlin tests. A successful container check cannot guarantee that an individual title is usable on a particular device.

Only one filename component of 1–180 UTF-8 bytes is allowed. Check the supplied spelling and NFC and NFKC forms. Reject device names, hidden names, separators, traversal, reserved punctuation, invisible control characters and leading or trailing whitespace. Reject dangerous secondary suffixes such as `x.sh.pdf` on a Kindle route. An unsafe name yields `unsafe_name`, a disallowed kind or structure yields `unsupported_file_type` and excess size yields `too_large`.

Use a local destination and a canonical extension. Keep existing files on collision. Windows uses no-clobber publication. Android verifies a pending Downloads row before making it visible. Kindle verifies a private .part, exclusively creates the final file, copies and syncs it, checks close and removes the temporary file. On Kindle the final name can be visible during that copy. A power loss can leave a partial file.

These are container checks. They do not validate every PDF object, inflate ZIP members, interpret book markup or guarantee that a reader can safely render a document. Accept books only from a trusted sender.
