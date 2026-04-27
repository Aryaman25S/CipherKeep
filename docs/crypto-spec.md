# CipherKeep — Cryptography Specification

**Status:** Final at M12. Reviewed end-to-end against the shipped code.

All binary values are octet strings. Concatenation is `||`. Canonical JSON is [RFC 8785 JCS](https://datatracker.ietf.org/doc/html/rfc8785). Domain-separation tags are ASCII strings prefixed with `cipherkeep/v1/`.

## 1. Primitives

| Primitive | Algorithm | Parameters | Library |
|-----------|-----------|------------|---------|
| AEAD | XChaCha20-Poly1305 | 256-bit key, 192-bit random nonce, 128-bit tag | libsodium `crypto_aead_xchacha20poly1305_ietf_*` |
| Streaming AEAD | XChaCha20-Poly1305 `secretstream` | 256-bit key, 192-bit header, 64 KiB plaintext chunks, 17-byte ABYTES per chunk, TAG_MESSAGE / TAG_FINAL | libsodium `crypto_secretstream_*` |
| KDF (export-key derivation) | HKDF-SHA-256 | Domain-separated `info` strings | libsodium HKDF |
| Password hash | Argon2id | m=9216 KiB, t=3, p=1 (OWASP second tier), output 64 bytes | `@noble/hashes/argon2` |
| Hash | SHA-256 | — | libsodium / `@noble/hashes` (cross-checked) |
| Signature | Ed25519 | RFC 8032 | libsodium `crypto_sign_*` |
| Key wrapping (asymmetric) | X25519 + XSalsa20-Poly1305 sealed box | Ephemeral sender key | libsodium `crypto_box_seal` |
| Merkle tree | RFC 6962 | Leaf = `H(0x00 \|\| entry)`, Node = `H(0x01 \|\| L \|\| R)` | Hand-rolled in [`server/internal/audit/merkle.go`](../server/internal/audit/merkle.go) |
| Auth key on the wire | `AK = Argon2id(password, salt)[:32]` | See ADR-0002 for OPAQUE → Argon2id pivot | `@noble/hashes/argon2` |

## 2. Key hierarchy

```
password ─┐
          └─ Argon2id(password, salt, 64) ──▶ passKey
                                               │
                              ┌────────────────┴───────────────┐
                              │                                │
                AK = passKey[:32]                  KEK = passKey[32:]
                (sent to server;                    (stays client-side)
                 server stores SHA-256(AK))                │
                                                            │
                                                AEAD_decrypt(WrappedMK, KEK) ──▶ MK
                                                                                  │
                                ┌─────────────────────────────────────────────────┴─────────────────────┐
                                │                                                                       │
                AEAD_decrypt(WrappedSigningKey, MK) ──▶ sk_sig          AEAD_decrypt(WrappedEncKey, MK) ──▶ sk_enc
                                │                                                                       │
                  signs envelopes, share records, transitions                       unwraps per-file FKs (sealed_box)
```

Per-file pathway:

```
upload time:      FK = getRandomBytes(32)
                  ciphertext      = secretstream(FK, plaintext, chunked)
                  encryptedMeta   = AEAD(FK, JCS(metadata))
                  wrappedFKOwner  = crypto_box_seal(FK, owner.pk_enc)

share time:       FK              = crypto_box_seal_open(wrappedFKOwner, owner.sk_enc)
                  wrappedFKRecip  = crypto_box_seal(FK, recipient.pk_enc)
```

The same `crypto_box_seal` pathway serves owner-self and share-recipient — there is no second code path for "my own files" vs "files others shared with me."

## 3. Protocols

### 3.1 Registration

Client:

1. `salt = HMAC-SHA-256(serverSecret, "cipherkeep/v1/salt/" || username)[:16]` — fetched from the server. Deterministic per username, not an enumeration oracle (unknown usernames return the same shape).
2. `passKey = Argon2id(password, salt, 64); AK = passKey[:32]; KEK = passKey[32:]`
3. `MK = getRandomBytes(32)`
4. `(sk_sig, pk_sig) = Ed25519 keypair`; `(sk_enc, pk_enc) = X25519 keypair`
5. `wrappedMK = AEAD(KEK, MK)` (nonce prefixed)
6. `wrappedSigningKey = AEAD(MK, sk_sig)`; `wrappedEncKey = AEAD(MK, sk_enc)`
7. `pubkeyBindingSignature = Ed25519_sign(sk_sig, pk_sig || pk_enc)` — binds the two pubkeys so a malicious server cannot pair Alice's `pk_sig` with someone else's `pk_enc`.
8. POST `/api/auth/register` with `(username, AK, wrappedMK, wrappedSigningKey, wrappedEncKey, pk_sig, pk_enc, pubkeyBindingSignature)`.

Server stores `SHA-256(AK)`, the wrapped blobs (opaque), and the cleartext pubkeys + binding sig. Appends a `user_registered` audit leaf.

### 3.2 Login

1. Client fetches the user's salt (same endpoint as registration).
2. Re-derives `(AK, KEK)` from the typed password.
3. POSTs `(username, AK)` to `/api/auth/login`. Server checks `SHA-256(AK)` against the stored hash in constant time.
4. Server returns `(session_token, wrappedMK, wrappedSigningKey, wrappedEncKey)`.
5. Client unwraps `MK` with `KEK`; unwraps `(sk_sig, sk_enc)` with `MK`; recovers `pk_sig` from `sk_sig` (the last 32 bytes of libsodium's Ed25519 private encoding) and `pk_enc` via `crypto_scalarmult_base`.

Session tokens are random 32-byte values; the server stores `SHA-256(token)`. Tokens expire after 24 hours; logout deletes the row.

### 3.3 File upload

1. Client generates `FK = getRandomBytes(32)`.
2. Body is encrypted via libsodium `secretstream_init_push` keyed on `FK`, chunked at 64 KiB plaintext per chunk with the final chunk tagged `TAG_FINAL`. The on-the-wire format is `header(24) || chunks` where each chunk is `len(17 + 64 KiB) plaintext-and-tag`.
3. Metadata `{v:1, filename, size, mime, uploaded_at}` is JCS-canonicalized and AEAD-encrypted under `FK` to produce `encryptedMetadata = nonce || AEAD(FK, JCS(meta))`.
4. `wrappedFKForOwner = crypto_box_seal(FK, owner.pk_enc)`.
5. Envelope:
   ```
   {v:1, type:"upload", file_id, owner,
    encrypted_metadata, wrapped_fk_for_owner,
    ciphertext_hash (SHA-256 of the wire body), ciphertext_size}
   ```
   JCS-canonicalized, signed under `sk_sig` to produce `signature`.
6. POST `/api/files` with the envelope + signature in headers and the wire body in the request body.
7. Server: parses + validates envelope, verifies signature under owner's `pk_sig`, hashes the body as it streams to the blob store, rejects on hash mismatch. On success appends a `file_uploaded` audit leaf and returns the leaf info for the client to verify inclusion.

### 3.4 File download

1. GET `/api/files/{id}` with session bearer.
2. Server returns body bytes as the response, with the signed envelope + signature in `X-CipherKeep-Envelope` and `X-CipherKeep-Signature` headers. For a file the requester owns, the envelope is the original upload envelope; for a file shared with the requester, the envelope is the share grant signed by the granter (§3.5).
3. Client verifies the signature against the appropriate `pk_sig` (own for owned, granter's via `/api/users/by-id/{granter}` for shared). The verification step is the architectural backstop against an actively-malicious server.
4. Client SHA-256s the body and checks against the envelope's `ciphertext_hash`.
5. Client unwraps `FK` from the envelope's `wrapped_fk_for_owner` (or `wrapped_fk_for_recipient`) using `sk_enc`, decrypts the metadata blob, and `secretstream`-decrypts the body.

### 3.5 File sharing

1. Client fetches the recipient's `(pk_sig, pk_enc, pubkey_binding_signature)` from `/api/users/by-name/{username}` or `/by-id/{id}`. Verifies the binding signature so the server cannot pair `pk_enc` with the wrong `pk_sig`.
2. Decrypts owner's `wrappedFKForOwner` to recover `FK`.
3. `wrappedFKForRecipient = crypto_box_seal(FK, recipient.pk_enc)`.
4. Builds and signs a share envelope:
   ```
   {v:1, type:"share", file_id, granter, recipient,
    encrypted_metadata, wrapped_fk_for_recipient,
    ciphertext_hash, ciphertext_size, granted_at}
   ```
5. POST `/api/files/{id}/share` with the envelope + signature.
6. Server verifies the signature under granter's `pk_sig`, validates that the granter owns the file and the recipient exists, stores the share grant, appends a `file_shared` audit leaf.

Revocation is not a separate API call. Compromise rotation (§3.6) is the sledgehammer; finer-grained per-share revocation is documented but not implemented.

### 3.6 Key rotation

#### Password change

`POST /api/auth/change-password`. Client derives `(AK_old, AK_new, KEK_new)` from `(old_password, new_password)` against the same per-user salt. Re-wraps the in-memory `MK` under `KEK_new` to produce `wrappedMK_new`. Sends `(AK_old, AK_new, wrappedMK_new)`. Server verifies `AK_old` against the stored hash, replaces the hash with `SHA-256(AK_new)` and the wrappedMK with `wrappedMK_new`. Sessions are NOT invalidated. `MK` itself does not change, so every wrappedFK / wrappedSigningKey / wrappedEncKey remains valid.

#### Compromise rotation

`POST /api/auth/rotate-keys`. Used when `sk_sig` and/or `sk_enc` are believed compromised. Client:

1. Generates fresh `(sk_sig', pk_sig')` and `(sk_enc', pk_enc')`.
2. `transitionSig = Ed25519_sign(sk_sig_OLD, pk_sig' || pk_enc')` — proves the legitimate holder of the current key authorized the rotation.
3. `bindingSig' = Ed25519_sign(sk_sig', pk_sig' || pk_enc')` — same binding shape as registration.
4. `wrappedSigningKey' = AEAD(MK, sk_sig')`; `wrappedEncKey' = AEAD(MK, sk_enc')`.
5. For each owned file: unwraps `FK` with old `sk_enc`, re-wraps to new `pk_enc'`, rebuilds the upload envelope JSON with the new `wrapped_fk_for_owner`, signs the new envelope with `sk_sig'`.
6. For each incoming share: unwraps `FK` with old `sk_enc`, re-wraps to new `pk_enc'`. The granter's signed share envelope on the server is left unchanged; only the `WrappedFKForRecipient` column is rewritten (the granter signed for a specific recipient, that binding still holds; the AEAD tag inside the new sealed_box is the integrity gate).
7. POSTs the lot.

Server verifies (a) `transitionSig` under the user's CURRENT `pk_sig`, (b) `bindingSig'` under `pk_sig'` over the same transcript, (c) every owned-file's new envelope signature under `pk_sig'`, (d) caller owns each owned-file update + receives each share-recipient update. Atomically applies all updates, deletes every session for the user, appends a `key_rotated` audit leaf with old + new pubkeys + the transition signature. The user must log in again.

`MK` and `KEK` are unchanged across rotation. The user's password still works.

### 3.7 Audit log

RFC-6962 Merkle tree, hand-rolled in `server/internal/audit/`. See [`audit-log.md`](audit-log.md) for the construction; below is the integration with the rest of the system.

Every state-changing handler (`register`, `postFile`, `postShare`, `changePassword`, `rotateKeys`) appends a leaf inline with the request. The leaf bytes are the canonical-JSON marshal of an `AuditPayload<Type>` struct. The server returns `{leaf_index, entry}` in the response so the client can:

1. Fetch a fresh STH from `/api/audit/sth`.
2. Fetch an inclusion proof for the leaf at the new tree size from `/api/audit/proof/inclusion`.
3. Recompute the root hash from leaf + proof and compare against the STH's signed root.
4. Verify the STH signature under the pinned audit-log Ed25519 pubkey.

Mismatch at any step flips a global "tamper" status that the SPA surfaces as a banner. The verification logic lives in `client/src/audit/` and reuses `client/src/crypto/merkle.ts` (which is itself reused by the lab demo on Merkle tampering — production correctness is the same code path the demo's "fix" section calls).

## 4. Canonical JSON and domain separation

All signed and hashed structures are serialized via [RFC 8785 JCS](https://datatracker.ietf.org/doc/html/rfc8785). An identical JCS implementation ships in the Go server and the TS client, with a cross-language test that asserts byte-identical output for a fixed set of fixtures.

Every hash invocation in CipherKeep that could otherwise collide with another use carries a domain-separation prefix:

| Purpose | Tag |
|---------|-----|
| Audit-log leaf | `0x00` (RFC 6962) |
| Audit-log internal node | `0x01` (RFC 6962) |
| STH signing payload | `cipherkeep/v1/sth` |
| Per-user salt derivation | `cipherkeep/v1/salt/{username}` |
| Lab DH MitM transcript demo | `cipherkeep/lab/dh-mitm/v1` (lab-only — not security-bearing) |

The Ed25519 signatures in upload envelopes, share envelopes, and rotation transitions are over the canonical-JSON bytes of a typed struct (per protocol section in §3); the struct's `type` field provides domain separation across signature contexts.

## 5. Known-answer test vectors

`@noble/hashes` and libsodium are both audited and self-test against the RFC vectors at build time. We do not maintain a separate KAT runner; the underlying libraries' published test suites are the canonical reference.

## 6. Parameter provenance

| Parameter | Value | Defined in |
|-----------|-------|------------|
| `MK_BYTES` | 32 | [`client/src/auth/keys.ts`](../client/src/auth/keys.ts) |
| `AUTH_KEY_BYTES`, `KEK_BYTES`, `SALT_BYTES` | 32, 32, 16 | [`client/src/auth/kdf.ts`](../client/src/auth/kdf.ts) |
| Argon2id params (m, t, p, dkLen) | 9216 KiB, 3, 1, 64 | [`client/src/auth/kdf.ts`](../client/src/auth/kdf.ts) |
| AEAD nonce / tag bytes | 24 / 16 | [`client/src/crypto/aead.ts`](../client/src/crypto/aead.ts) |
| Stream chunk size | 64 KiB | [`client/src/crypto/stream.ts`](../client/src/crypto/stream.ts) |
| Sealed-box overhead | 48 bytes | [`client/src/crypto/keywrap.ts`](../client/src/crypto/keywrap.ts) |
| Server salt secret + HMAC | server-generated 32 bytes; `SaltBytes` = 16 | [`server/internal/auth/`](../server/internal/auth/) |
| File ID | 32 random bytes hex-encoded | [`server/internal/api/handlers.go`](../server/internal/api/handlers.go) `fileIDHexLen` |
