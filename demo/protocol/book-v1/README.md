# Book profile v1

A book must be a regular nonempty file of at most 104,857,600 bytes. Derive its kind from the last ASCII extension, case-insensitively. Validate structure before offering and again on the receiving device before publishing. MIME types and picker filters are hints. Never open a received file automatically.

| Extension and kind | Required structure |
| --- | --- |
| `.pdf` / `pdf` | PDF 1.0–1.7 or 2.0 header at byte zero and line ending. The last 4 KiB must end with separate startxref, in-range decimal offset and %%EOF lines, allowing trailing whitespace. |
| `.epub` / `epub` | Single-disk ZIP with the first local record an uncompressed, exact EPUB mimetype and no local extras. Require nonempty META-INF/container.xml and an .opf entry. Check end record, central directory, local headers, contiguous disjoint ranges, safe UTF-8 member paths and allowed attributes. |
| `.mobi` / `mobi` | Standalone BOOKMOBI Palm database, increasing record offsets, bounded PalmDOC and MOBI header, version 6. |
| `.azw3` / `azw3` | Same checks with standalone KF8 version 8. |

The ZIP profile accepts store and deflate, 3–4096 entries, a directory of at most 4 MiB and a declared expanded total of at most 512 MiB. Reject encrypted records, data descriptors, ZIP64, links, conflicting path metadata and unsafe member names. Palm checks reject encryption, chained tables, invalid text extents, malformed EXTH records, KF8 boundary pointers and hybrid boundary records. Some otherwise readable books fall outside this subset.

Only one filename component of 1–180 UTF-8 bytes is allowed. Check the supplied spelling and NFC and NFKC forms. Reject device names, hidden names, separators, traversal, reserved punctuation, invisible control characters and leading or trailing whitespace. Reject dangerous secondary suffixes such as `x.sh.pdf`, other book suffixes embedded as extensions, and all unlisted final extensions, including `.txt`, `.kfx`, `.apk` and `.bin`. An unsafe name yields `unsafe_name`, a disallowed kind or structure yields `unsupported_file_type` and excess size yields `too_large`.

Use a local destination and a canonical extension. Keep existing files on collision. Windows uses no-clobber publication. Android verifies a pending Downloads row before making it visible. Kindle verifies a private .part, exclusively creates the final file, copies and syncs it, checks close and removes the temporary file. On Kindle the final name can be visible during that copy. A power loss can leave a partial file.

These are container checks. They do not validate every PDF object, inflate ZIP members, interpret book markup or guarantee that a reader can safely render a document. Accept books only from a trusted sender.

[vectors.json](vectors.json) maps each test filename to a binary fixture and an expected result. The .bin suffix exists only in this corpus. Inputs include synthetic containers intended for parser tests. Use real readable books for hardware testing.
