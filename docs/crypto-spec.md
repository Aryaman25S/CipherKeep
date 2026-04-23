# CipherKeep — Cryptography Specification

**Status:** Skeleton for M1. Each section is expanded as its corresponding milestone lands. The invariant: this document and the code in `client/src/crypto/` + `server/internal/` must agree, and a reviewer is expected to check that.

All binary values are octet strings. Concatenation is `||`. Canonical JSON is [RFC 8785 JCS](https://datatracker.ietf.org/doc/html/rfc8785). Domain-separation tags are ASCII strings prefixed with `cipherkeep/v1/`.

## 1. Primitives

| Primitive | Algorithm | Parameters | Library |
|-----------|-----------|------------|---------|
| AEAD | XChaCha20-Poly1305 | 256-bit key, 192-bit random nonce, 128-bit tag | libsodium `crypto_aead_xchacha20poly1305_ietf_*` |
| Streaming AEAD | XChaCha20-Poly1305 `secretstream` | 256-bit key, 192-bit header, chunk tags TAG_MESSAGE / TAG_FINAL | libsodium `crypto_secretstream_xchacha20poly1305_*` |
| KDF | HKDF-SHA-256 | Domain-separated `info` strings | libsodium `crypto_kdf_hkdf_sha256_*` |
| Password hash | Argon2id | `OPSLIMIT_INTERACTIVE`, `MEMLIMIT_INTERACTIVE` for v1 (revisited M3) | libsodium `crypto_pwhash` |
| Hash | SHA-256 | — | libsodium `crypto_hash_sha256_*` |
| Signature | Ed25519 | — | libsodium `crypto_sign_*` |
| Public-key encryption (key wrapping) | X25519 + XSalsa20-Poly1305 via sealed box | Ephemeral sender key | libsodium `crypto_box_seal` |
| PAKE | OPAQUE-3DH | RistrettoSha512 suite | `github.com/bytemare/opaque` (server), `@serenity-kit/opaque` (client) |
| Merkle tree | RFC 6962 node hashing | Leaf = `H(0x00 || entry)`, Node = `H(0x01 || L || R)` | Hand-rolled; see [`server/internal/audit/merkle.go`](../server/internal/audit/merkle.go) |

**Rationale (one line per row) and misuse demo links will be added at each milestone.**

## 2. Key hierarchy

```
password ─┐
          └─ OPAQUE-3DH ──▶ export key EK
                                │
                  ┌─────────────┴──────────────┐
         SK_auth = HKDF(EK, "cipherkeep/v1/auth")    KEK = HKDF(EK, "cipherkeep/v1/kek")
                  │                                          │
            session bearer token                       MK = AEAD_decrypt(Enc_KEK(MK))
                                                             │
                              ┌──────────────────────────────┴──────────────────────────────┐
                      sk_sig = AEAD_decrypt(Enc_MK(sk_sig))               sk_enc = AEAD_decrypt(Enc_MK(sk_enc))
                              │                                                              │
                   signs audit-bearing records                               unwraps per-file keys (FK)
```

Each file's `FK` is wrapped to `pk_enc` with a sealed box, so the same pathway handles owner access and shared access uniformly.

## 3. Protocols

Each subsection lands at its milestone. Currently stubbed.

### 3.1 Registration and login — M3

See [ADR-0002](adr/0002-opaque-for-auth.md) for rationale. Spec expanded at milestone M3.

### 3.2 File upload — M4
### 3.3 File download — M4
### 3.4 File sharing — M5
### 3.5 Key rotation — M8
### 3.6 Audit log — M6 and M7

## 4. Canonical JSON and domain separation

All signed and hashed structures are serialized via [RFC 8785 JCS](https://datatracker.ietf.org/doc/html/rfc8785). An identical JCS implementation ships in the Go server and the TS client, with a cross-language test that asserts byte-identical output for a fixed set of fixtures (`scripts/test-vectors/jcs-fixtures.json`).

Every hash invocation in CipherKeep uses a domain-separation prefix of the form `"cipherkeep/v1/<purpose>"`, enumerated here to prevent collisions across protocols:

| Purpose | Tag |
|---------|-----|
| Audit-log leaf | `cipherkeep/v1/audit-leaf` |
| Audit-log internal node | `cipherkeep/v1/audit-node` |
| STH signing payload | `cipherkeep/v1/sth` |
| Signed share record | `cipherkeep/v1/share` |
| Signed upload metadata | `cipherkeep/v1/upload-meta` |
| Key-rotation transition | `cipherkeep/v1/rotation` |

New tags require a spec-level PR and the `v1` prefix is only bumped on a breaking protocol change.

## 5. Known-answer test vectors

RFC test vectors live in `scripts/test-vectors/`. Each crypto primitive has a test that parses the RFC file and asserts byte-equality. Currently scheduled for M2.

- **HKDF-SHA-256:** RFC 5869 appendix A.
- **Ed25519:** RFC 8032 §7.1.
- **XChaCha20-Poly1305:** IRTF draft test vectors.
- **Argon2id:** RFC 9106 §5.

## 6. Parameter provenance

Any parameter (key length, nonce length, Argon2 cost, HKDF info string, Merkle domain byte) named in this document has exactly one definition in code. The list of code locations lives at the bottom of this file and is updated as sections are filled in.

_(This section will grow.)_
