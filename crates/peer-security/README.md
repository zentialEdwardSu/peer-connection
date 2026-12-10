# V5 peer security

Pairing uses Pakery 0.6.2 for RFC 9382 SPAKE2 with P-256, SHA-256, HKDF-SHA256, and HMAC-SHA256. The runtime authorizes one fresh attempt per invitation and closes the connection on any pairing error. A pairing code is exactly six ASCII decimal digits, including any leading zeroes.

Each side first sends a 64-byte hello consisting of a fresh 32-byte nonce and its 32-byte peer ID. The initiator is SPAKE2 party A and the responder is party B. The confirmation AAD is the following concatenation, with single-byte version, suite, and role fields.

    ASCII("peer-connection") || 00 || 05 || 01 || 01 || hello_A || 02 || hello_B

Suite 1 maps the code to a password scalar with PBKDF2-HMAC-SHA512 (100,000 iterations, 64-byte output, the AAD bytes as salt), interpreting the output as a big-endian integer reduced modulo the P-256 group order. SPAKE2 receives each ordered peer ID as its RFC 9382 identity string and the same AAD for deriving the confirmation keys. Key shares are 65-byte uncompressed SEC1 points. Confirmation tags are 32 bytes. The initiator sends its tag first and the responder sends its tag only after verifying the initiator. The PAKE secrets and password scalar have attempt-local lifetimes.

Both transports use the same rustls ring TLS 1.3 configuration and the ALPN peer-connection/5. TLS presents the Ed25519 DER SubjectPublicKeyInfo directly as an RFC 7250 raw public key. The verifier checks the pin and verifies each TLS CertificateVerify signature using that key. The server rejects clients that do not offer the V5 ALPN. TCP clients must check the negotiated ALPN before application I/O. The client disables resumption and early data, and the server disables tickets, session storage, early data and half-RTT data.

Only a fresh pending mTLS proof with the PAKE-confirmed peer ID yields a grant for PinStore::commit. Outbound persisted connections require the caller's expected peer ID. Inbound authentication consults the live store. The runtime closes active connections during revocation.

Keep the identity and pin files inside a directory private to the operating-system user. The identity store writes PKCS#8, with private file permissions on Unix and inherited directory ACLs on Windows. The pin store uses a single writer lock and publishes an entire replacement atomically. Each replacement file is flushed before publication. Unix also flushes the containing directory after publication. If that last flush fails, the store reports CommittedNotSynced and its in-memory state reflects the newly visible file.

The tests cover all four Appendix B known-answer vectors, altered confirmation inputs, invalid key shares, persistence and revocation, mutually authenticated TCP and QUIC TLS handshakes, and two TLS attempts that advertise the pinned public key while signing with an unrelated Ed25519 private key.
