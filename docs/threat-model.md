# CipherKeep — Threat Model (v1)

**Status:** Draft for milestone M1. Revised at every milestone PR.

This document names the adversaries CipherKeep is built to resist, the guarantees it makes against them, and — with equal care — what it does *not* claim to protect. The second list is deliberately long; honest limits are the foundation of a credible security story.

## 1. System boundary

The system consists of three mutually distrustful components:

1. **Browser client.** TypeScript SPA. Holds the user's master key in memory for the duration of a session and performs all encryption, decryption, signing, and audit-log verification.
2. **API server.** Go service accepting authenticated HTTPS requests. Persists metadata in Postgres and opaque ciphertext blobs in S3/MinIO. Publishes a signed Merkle audit log. Never decrypts.
3. **Object storage.** S3-compatible blob store. Holds only AEAD ciphertexts keyed on fresh random keys.

All components communicate over TLS. The client identifies the server via a pinned Ed25519 audit-log signing key delivered out-of-band on first connect (first-use trust; see §6).

## 2. Assets

| Asset | Held by | Sensitivity |
|-------|---------|-------------|
| File plaintext | Client only | Highest |
| Filename, size, MIME, upload time | Client only (encrypted metadata blob) | High |
| User password | Client only (never transmitted, never stored) | Highest |
| Master key `MK` | Client in memory; encrypted copy on server | Highest |
| Long-term signing private key `sk_sig` | Client in memory; encrypted copy on server | Highest |
| Long-term encryption private key `sk_enc` | Client in memory; encrypted copy on server | Highest |
| User public keys `(pk_sig, pk_enc)` | Server (cleartext), published in audit log | Low (public) |
| Sharing graph (who shared what with whom) | Server (by necessity; entries are public within the log) | Medium |
| Audit log | Server; any user can download and verify | Integrity-critical |

## 3. Adversaries

Adversaries are cumulative: later rows imply strictly more capability than earlier rows.

- **A0 — Network observer.** Can read, block, and replay traffic between client and server. Cannot compromise TLS itself.
- **A1 — Honest-but-curious server.** Runs the server honestly but logs everything it sees and tries to learn from state it legitimately holds.
- **A2 — Actively malicious server.** May serve arbitrary responses, forge entries, omit entries, reorder entries, and attempt to MitM clients.
- **A3 — Adversary who compromises the object-storage backend.** Has full read access to all blobs.
- **A4 — Adversary who compromises a single user's client device.** Has RAM and disk access for that user only.
- **A5 — Quantum adversary.** Explicitly out of scope for this project; noted so a reviewer knows we thought about it.

## 4. Guarantees

| Property | Against | Mechanism | Milestone |
|----------|---------|-----------|-----------|
| IND-CCA2 file confidentiality | A0, A1, A2, A3 | XChaCha20-Poly1305 `secretstream` with 256-bit keys from `crypto.getRandomValues`; 192-bit random nonces make collisions infeasible. | M4 |
| Password confidentiality | A0, A1, A2 | OPAQUE aPAKE. Password never leaves the client. Server stores only the OPAQUE envelope. | M3 |
| Sharing unforgeability | A2 | Every share carries an Ed25519 signature over the canonical JSON of the share record, under the sharer's `sk_sig`. | M5 |
| Audit-log append-only | A2 | RFC-6962-style Merkle tree; server signs every tree head (`STH`); clients request consistency proofs before trusting a new `STH`. | M6 |
| Audit-log inclusion | A2 | Inclusion proofs verified client-side against a pinned, signed `STH`. Any discrepancy triggers a tamper banner. | M7 |
| Offline-guessing resistance | A0, A1, A2 (with DB dump) | OPAQUE + Argon2id ensure offline guessing costs `Argon2id` work per attempt; no password hashes leak. | M3 |
| Tamper-evident key rotation | A2 | Transitions signed by old key, audit-log-anchored, clients reject signatures made with revoked keys after rotation timestamp. | M8 |

## 5. Non-goals

These are enumerated deliberately. A reviewer should know we considered them and chose not to address them in this scope.

- **Malicious JavaScript served to the client.** A compromised web server can ship tampered client code that exfiltrates keys. This is the canonical limitation of every browser-based E2EE system. Mitigations implemented: strict Content-Security-Policy, Subresource Integrity for third-party scripts, a single static entry point. Mitigations *not* implemented: reproducible static hosting with third-party publication of asset hashes (Code Transparency Service / binary transparency); a native client; a browser extension pinning a specific asset bundle.
- **Metadata leakage over the wire.** Request timing, blob sizes, and login cadence reveal information. A determined traffic analyst can infer activity patterns and likely file sizes. We do not pad or chunk uniformly.
- **Sharing-graph privacy.** The server (and anyone who downloads the audit log) can see who shared what with whom. This is a deliberate transparency-over-privacy trade: the audit log's value derives from its being public.
- **Pre-revocation leak un-doing.** If Alice shares a file with Bob and Bob copies the plaintext, revoking Bob's access does not erase Bob's copy. We document this; we do not claim DRM.
- **User-chosen weak passwords.** Argon2id raises the per-guess cost, but `password123` still loses. We surface a zxcvbn-style strength indicator during registration; we do not enforce a policy.
- **Device compromise (A4).** A compromised client device is game over for that user's data. Other users are unaffected because each file key is wrapped under the recipient's public key, not a shared secret.
- **Post-quantum confidentiality.** X25519 and Ed25519 are not PQ-safe. A sufficiently advanced quantum adversary could break long-term confidentiality retroactively by harvesting ciphertexts. We note this and do not claim PQ security.
- **Side channels on the client host.** Browser side channels (Spectre-class, cache-timing on the host) are out of scope. We use libsodium's constant-time primitives; we cannot defend against flaws in the underlying JS engine or OS.
- **Denial of service.** A malicious server can refuse to serve files or audit proofs. Clients detect this (proofs will not verify) but cannot compel service.

## 6. Trust-on-first-use and pubkey pinning

On first connect, the client fetches the server's audit-log signing public key from `/audit/pubkey` and pins it in `localStorage`. All subsequent STHs and inclusion proofs are verified against the pinned key. A pubkey mismatch on subsequent connects produces a hard error, not a warning.

Weakness: an attacker who MitMs the first connection can substitute their own key and remain undetected. Mitigations: we publish the key's SHA-256 fingerprint in the README, in the deployed HTML page (as a CSP-reportable meta tag), and in the `cipherkeep-audit` CLI's default-embedded keys list. A determined user can compare.

## 7. What a post-incident reviewer should look at

If an incident is reported, the first questions to ask, in order:

1. **Is the audit-log root hash consistent with the previous STH?** The `cipherkeep-audit` CLI answers this in one command. Any inconsistency implicates the server.
2. **Did any client see a different STH than others?** This implicates server equivocation; the client's last-seen STH is kept in local storage for post-hoc comparison.
3. **Was the served JavaScript bundle's SRI hash the expected one?** If the page was tampered, SRI or a missing CSP will have produced browser errors captured in our (non-identifying) telemetry.
4. **Are the user's signed registration and key-rotation entries still present and verifiable under their pinned `pk_sig`?**

## 8. Open questions (to be resolved by milestone)

- **M3:** Do we implement rate-limiting on OPAQUE login attempts server-side? Online guessing is already bounded by Argon2id cost, but naive clients may retry forever.
- **M5:** How do we handle revocation of a share without a full file re-key? Current answer: we do not; revocation requires re-key. This may be revisited.
- **M6:** STH publication cadence. Initial target: every 10 minutes or every 128 new entries, whichever comes first.
- **M12:** Third-party audit-log gossip. Stretch goal: mirror STHs to a public append-only log (e.g., a GitHub-gist-backed timestamp service) to strengthen the tamper-evidence story.
