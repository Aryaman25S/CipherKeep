# CipherKeep — Threat Model (v2)

**Status:** Final at M12. Revised at every milestone PR; this version reflects the shipped system end-to-end.

This document names the adversaries CipherKeep is built to resist, the guarantees it makes against them, and — with equal care — what it does *not* claim to protect. The second list is deliberately long; honest limits are the foundation of a credible security story.

## 1. System boundary

```
┌───────────────────┐        ┌────────────────────┐         ┌────────────────────┐
│  Browser client   │  TLS   │   Go API server    │         │ Filesystem-backed  │
│  (React + Vite)   │ ────▶  │   (net/http)       │  ────▶  │ blob store         │
│                   │        │                    │         │ (S3/R2 in prod)    │
│ libsodium.js,     │        │ In-memory store    │         │                    │
│ @noble/hashes,    │        │  - users           │         │ Opaque ciphertext  │
│ @noble/ciphers    │        │  - files+shares    │         │ blobs only         │
│                   │        │  - audit log       │         └────────────────────┘
│ src/crypto/ ←──── lab firewall enforced in CI ──→ src/lab/ (intentionally broken)
└───────────────────┘        └────────────────────┘
```

Three components:

1. **Browser client.** TypeScript SPA. Holds master key + private keys in memory for the duration of an unlocked session and performs all encryption, decryption, signing, and audit-log verification. A separate `src/lab/` module ships intentionally-broken cryptography for the educational lab; an ESLint `no-restricted-imports` rule enforced in CI bans any path back into `src/crypto/`, `src/vault/`, `src/auth/`, `src/audit/`, or `src/api/` from `src/lab/`.
2. **API server.** Go service accepting authenticated HTTPS requests. Persists metadata in memory (Postgres-backed in a follow-up) and AEAD-encrypted blobs in an S3-compatible object store. Publishes a signed Merkle audit log over HTTP. Never decrypts.
3. **Object storage.** Holds only AEAD ciphertexts keyed on fresh random keys.

All components communicate over TLS. The client identifies the server's audit-log signing key via a pinned Ed25519 pubkey delivered out-of-band on first connect (TOFU; see §6).

## 2. Assets

| Asset | Held by | Sensitivity |
|-------|---------|-------------|
| File plaintext | Client only | Highest |
| Filename, size, MIME, upload time | Client only (encrypted-metadata blob, AEAD under per-file FK) | High |
| User password | Client only (never transmitted, never stored) | Highest |
| Master key `MK` | Client in memory; `AEAD(KEK, MK)` on server | Highest |
| Long-term signing private key `sk_sig` | Client in memory; `AEAD(MK, sk_sig)` on server | Highest |
| Long-term encryption private key `sk_enc` | Client in memory; `AEAD(MK, sk_enc)` on server | Highest |
| User public keys `(pk_sig, pk_enc)` | Server (cleartext); pinned in audit-log `user_registered` and `key_rotated` leaves | Low (public) |
| Auth key `AK = Argon2id(password, salt)[:32]` | Client in memory at login; `SHA-256(AK)` on server | High (password-equivalent — see §5) |
| Per-file key `FK` | Client in memory; `crypto_box_seal(FK, pk_enc)` on server | Highest |
| Sharing graph | Server (by necessity; entries published in the audit log) | Medium |
| Audit log | Server; any third party can download and verify | Integrity-critical |

## 3. Adversaries

Adversaries are cumulative — later rows imply strictly more capability than earlier rows.

- **A0 — Network observer.** Can read, block, replay, reorder traffic. Cannot compromise TLS itself.
- **A1 — Honest-but-curious server.** Runs the server honestly but logs everything it sees and tries to learn from state it legitimately holds.
- **A2 — Actively malicious server.** May serve arbitrary responses, forge entries, omit entries, reorder entries, and attempt to MitM clients.
- **A3 — Object-storage compromise.** Full read access to all blobs.
- **A4 — Single-user device compromise.** RAM and disk access for that user only.
- **A5 — Long-term private-key exfiltration.** Attacker has obtained one user's `sk_sig` and `sk_enc` (e.g., via a transient device compromise that was subsequently remediated). Distinct from A4 in that the attacker no longer controls the device.
- **A6 — Quantum adversary.** Out of scope; noted so a reviewer knows we considered it.

## 4. Guarantees

| Property | Against | Mechanism | Milestone |
|----------|---------|-----------|-----------|
| IND-CCA2 file confidentiality + integrity | A0–A3 | XChaCha20-Poly1305 `secretstream`, 256-bit keys from `crypto.getRandomValues`, 192-bit random nonces (collision probability negligible). | M4 |
| Password confidentiality on the wire | A0, A1 | Client derives `AK = Argon2id(password, salt)[:32]` and sends only `AK`; the password itself never leaves the client. | M3 |
| Offline-guessing resistance | A1 with DB read | Server stores `SHA-256(AK)` over an Argon2id-stretched value (m=9216 KiB, t=3, p=1; OWASP second tier). One Argon2id evaluation per guess per user. | M3 |
| Sharing unforgeability | A2 | Every share envelope is signed under the granter's `sk_sig`. Recipient verifies under the granter's pinned `pk_sig`. | M5 |
| Per-file integrity on download | A2, A3 | Owner downloads verify their own envelope signature; recipients verify the granter's. Body bytes are SHA-256-checked against the signed envelope's `ciphertext_hash`. The AEAD tag inside the wrapped FK gates integrity of the wrapping itself. | M4, M5 |
| Audit-log append-only | A2 | RFC-6962 Merkle tree, server-signed STHs (`tree_size, root_hash, timestamp`). Clients request consistency proofs before trusting a new STH. | M6 |
| Audit-log inclusion | A2 | Inclusion proofs verified client-side against a pinned, signed STH. Mismatch → tamper banner across the SPA. | M7 |
| Tamper-evident key rotation | A2, A5 | Compromise rotation issues a new `(pk_sig, pk_enc)` signed by the OLD `sk_sig` (transition signature), recorded in a `key_rotated` audit leaf with old + new pubkeys. Server invalidates all sessions for the user. | M8 |
| Password change without re-keying files | A1 | Re-derives only `KEK` from the new password; `MK` unchanged, so every wrappedFK / wrappedSigningKey / wrappedEncKey remains valid. Server-side `password_changed` audit leaf. | M8 |
| Lab module isolation | All | ESLint `no-restricted-imports` blocks `src/lab/**` from being imported by data-path modules. Verified by a CI test. | M9–M11 |

## 5. Non-goals

These are deliberately enumerated. A reviewer should know we considered them and chose not to address them in this scope.

- **Malicious JavaScript served to the client.** A compromised web server can ship tampered client code that exfiltrates keys. This is the canonical limitation of every browser-based E2EE system. We mitigate with a strict CSP and a single static entry point. We do *not* implement Subresource Integrity for first-party assets, browser-extension pinning, or third-party publication of asset hashes.
- **AK as password-equivalent on the wire.** Our auth scheme (Argon2id-derived AK; ADR-0002) sends a password-equivalent value to the server during legitimate login. A malicious server (A2) observing a single login can replay the AK as that user forever after, until rotation. OPAQUE-3DH would close this; we tried, hit cross-library interop failure between `bytemare/opaque` and `@serenity-kit/opaque`, and accepted the regression rather than split the server across two languages. The full reasoning is in [ADR-0002](adr/0002-opaque-for-auth.md).
- **Rate-limited online guessing.** Argon2id makes each guess slow but not impossible; we do not currently limit attempts per IP or per username. A naive client retry loop could plausibly exhaust a low-entropy password.
- **Login timing-side channel.** Unknown-username and wrong-password paths share an error code and a dummy `VerifyAuthKey` call, but the timing is not strictly equalized across all error branches.
- **Metadata leakage over the wire.** Request timing, blob sizes, and login cadence reveal information. We do not pad uniformly.
- **Sharing-graph privacy.** The server (and anyone who downloads the audit log) sees who shared what with whom. This is a deliberate transparency-over-privacy trade: the audit log's value derives from its being public.
- **Pre-revocation leak un-doing.** If Alice shares a file with Bob and Bob copies the plaintext, revoking access does not erase Bob's copy. We document this; we do not claim DRM.
- **Pre-rotation key compromise.** Compromise rotation is forward-looking. If `sk_enc` was exfiltrated and the attacker captured pre-rotation wrapped FKs from the wire / a backup, those plaintexts are gone. Rotation prevents *future* damage; it cannot revoke past disclosures.
- **User-chosen weak passwords.** `password123` still loses despite Argon2id. We surface a strength indicator at registration; we do not enforce a policy.
- **Device compromise (A4).** A compromised client device is game over for that user's data. Other users are unaffected because each file key is wrapped under the recipient's public key, not a shared secret.
- **Post-quantum confidentiality.** X25519 and Ed25519 are not PQ-safe. A sufficiently advanced quantum adversary could break long-term confidentiality retroactively by harvesting ciphertexts. We note this and do not claim PQ security.
- **Side channels on the client host.** Browser side channels (Spectre-class, cache-timing on the host) are out of scope. The lab demo on timing attacks (`/lab/timing-attack`) explicitly demonstrates the attack against a modeled cycle counter rather than browser wall-clock; production code uses libsodium's constant-time primitives.
- **Denial of service.** A malicious server can refuse to serve files or audit proofs. Clients detect this (proofs will not verify) but cannot compel service.

## 6. Trust-on-first-use and pubkey pinning

On first connect, the client fetches the server's audit-log signing public key from `/audit/pubkey` and pins it in `localStorage`. All subsequent STHs and inclusion proofs are verified against the pinned key. A pubkey mismatch on subsequent connects produces a hard error, not a warning.

Weakness: an attacker who MitMs the first connection can substitute their own key and remain undetected. Mitigations (planned, not all shipped): publish the key's SHA-256 fingerprint in the README, in the deployed HTML page, and in the `cipherkeep-audit` CLI's default-embedded keys list. A determined user can compare.

User-to-user TOFU operates the same way: each user's `pk_sig` is pinned at first observation in the audit log's `user_registered` leaf. Subsequent verifications check against the pinned key. After a `key_rotated` leaf, verifiers update the pinned key and refuse to re-verify pre-rotation signatures under the new key.

## 7. What a post-incident reviewer should look at

If an incident is reported, the first questions to ask, in order:

1. **Is the audit-log root hash consistent with the previous STH?** The `cipherkeep-audit` CLI answers this in one command. Any inconsistency implicates the server.
2. **Did any client see a different STH than others?** This implicates server equivocation; the client's last-seen STH lives in `localStorage` for post-hoc comparison.
3. **Was the served JavaScript bundle's hash the expected one?** If the page was tampered, browser CSP violations should have surfaced in the console.
4. **Are the user's signed registration and key-rotation entries still present and verifiable under their pinned `pk_sig`?** Past-pubkey lookup uses the audit log's timestamps.

## 8. Known weaknesses and follow-up work

- **Online guessing rate-limit** (M3 open question): not implemented. A backstop on registered usernames would shrink the attack surface; see threat-model §5.
- **Login timing equalization**: best-effort dummy compare on unknown-user; not constant-time across all error branches.
- **Single-language server, in-memory store**: durability and crash recovery are non-goals at M8. Postgres-backed implementation is a clean swap (`UserStore`/`FileStore` are interfaces).
- **No third-party gossip on STHs**: a single honest client comparing two STHs detects equivocation only if it happens to see both. Stretch goal: mirror STHs to a public timestamp service.
- **Append-only ≠ erasable**: deletion records leave the original ciphertext addressable by hash. True crypto-deletion requires per-file FK destruction, which we document but do not guarantee against a forensic server-side adversary.
