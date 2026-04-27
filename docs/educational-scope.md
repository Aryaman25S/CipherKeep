# CipherKeep — Educational Scope Matrix

**Audience:** the grading professor of the Applied Cryptography and Network Security course, and any future reader who wants to see how a real system hits the course's theoretical topics.

Each row pairs a course topic with (a) the production CipherKeep component that demonstrates correct use, and (b) the lab demo that demonstrates what goes wrong when the same topic is mishandled. Every demo has a meta-test that asserts the attack actually succeeds against the broken primitive AND fails against the production one — refactors cannot silently neutralize the lesson.

| Course topic | Correct use in CipherKeep | Lab demo of misuse | Code |
|--------------|---------------------------|--------------------|------|
| Pseudorandom generators | `crypto.getRandomValues` for every key, nonce, and salt. | **Lab 9 — Predicting Math.random():** state-recover MT19937 from 624 outputs and predict every subsequent value byte-for-byte. | [`crypto/random.ts`](../client/src/crypto/random.ts) · [`lab/weak-prg/`](../client/src/lab/weak-prg/) |
| Pseudorandom functions | HKDF-SHA-256 for key derivation; Poly1305 as MAC inside AEAD. | **Lab 5 — Hash length extension:** forge `H(k\|\|m\|\|m')` from `H(k\|\|m)` against a vulnerable MAC; HMAC blocks the same attack. | [`crypto/kdf.ts`](../client/src/crypto/kdf.ts) · [`lab/length-extension/`](../client/src/lab/length-extension/) |
| Block ciphers and modes | Stream-based AEAD only. ECB / CBC / GCM-without-padding never appear in production. | **Lab 1 — ECB pattern leakage:** encrypt an image pixel-by-pixel under AES-ECB vs CBC; the Tux demo, generalized. | [`crypto/aead.ts`](../client/src/crypto/aead.ts) · [`lab/ecb-leak/`](../client/src/lab/ecb-leak/) |
| Stream ciphers | XChaCha20 inside `secretstream` for files; per-chunk auth tags + ordering. | **Lab 2 — Nonce reuse:** XOR of two same-(key,nonce) ciphertexts reveals the XOR of the plaintexts. Recover one with knowledge of the other. | [`crypto/stream.ts`](../client/src/crypto/stream.ts) · [`lab/nonce-reuse/`](../client/src/lab/nonce-reuse/) |
| Authenticated encryption (IND-CCA2) | XChaCha20-Poly1305 (encrypt-then-MAC) everywhere. | **Lab 3 — Padding oracle:** Vaudenay-style byte-by-byte plaintext recovery against AES-CBC + PKCS7. AEAD toggle (AES-GCM) collapses the leak to zero signal. **Lab 6 — CTR bit-flipping:** rewrite plaintext to attacker's choice without a key. | [`crypto/aead.ts`](../client/src/crypto/aead.ts) · [`lab/padding-oracle/`](../client/src/lab/padding-oracle/) · [`lab/ctr-bitflip/`](../client/src/lab/ctr-bitflip/) |
| Public-key encryption | X25519 sealed box (`crypto_box_seal`) wraps each per-file `FK` to recipients. | **Lab 4 — Textbook RSA:** deterministic ciphertexts + multiplicative malleability `E(a)·E(b) = E(ab)`. Random padding (sketch of OAEP) closes both. | [`crypto/keywrap.ts`](../client/src/crypto/keywrap.ts) · [`lab/textbook-rsa/`](../client/src/lab/textbook-rsa/) |
| Digital signatures | Ed25519 on every upload envelope, share record, audit-log STH, and rotation transition. | Lab 4's malleability result also illustrates why textbook RSA signatures are unsafe. | [`crypto/signing.ts`](../client/src/crypto/signing.ts) · [`server/internal/audit/`](../server/internal/audit/) |
| Hash functions and MACs | SHA-256 throughout; Poly1305 as MAC inside AEAD. | **Lab 5** (length extension) and **Lab 7 — Timing attacks:** byte-by-byte recovery of a secret tag against a `==` comparator under a modeled cycle counter; constant-time compare gives the same attack zero signal. | [`crypto/hash.ts`](../client/src/crypto/hash.ts) · [`lab/timing-attack/`](../client/src/lab/timing-attack/) |
| Merkle trees | RFC-6962 append-only audit log, hand-rolled, verified by external CLI + browser. | **Lab 10 — Merkle tamper visualizer:** edit a leaf in CipherKeep's own tree shape, watch the root shift and the inclusion proof fail. The demo imports the production verifier from `crypto/merkle.ts`. | [`server/internal/audit/merkle.go`](../server/internal/audit/merkle.go) · [`crypto/merkle.ts`](../client/src/crypto/merkle.ts) · [`lab/merkle-tamper/`](../client/src/lab/merkle-tamper/) |
| Key exchange | X25519 for per-file key wrapping. Long-term `pk_sig` pinned in the audit log on registration. | **Lab 8 — Unauthenticated DH ⇒ MitM:** Eve substitutes both DH pubkeys mid-flight and reads + relays. Adding an Ed25519 signature on the DH share kills the attack. | [`crypto/keywrap.ts`](../client/src/crypto/keywrap.ts) · [`lab/dh-mitm/`](../client/src/lab/dh-mitm/) |
| Password-based KDFs | Argon2id (m=9216 KiB, t=3, p=1) producing both AK and KEK from one stretched output. | Implicit in lab 9 (weak-PRG-derived "passwords" are guessable; strong KDF + good entropy required). | [`auth/kdf.ts`](../client/src/auth/kdf.ts) · [ADR-0002](adr/0002-opaque-for-auth.md) |
| Post-compromise security | Compromise rotation: new `(pk_sig, pk_enc)`, transition signature under OLD `sk_sig`, every owned envelope re-signed and every wrapped FK re-keyed atomically. Server invalidates all sessions and appends a `key_rotated` audit leaf. | (No lab demo for rotation itself — the production flow IS the demo. See [ADR-0004](adr/0004-key-rotation.md).) | [`auth/rotate.ts`](../client/src/auth/rotate.ts) · [`server/internal/api/handlers.go`](../server/internal/api/handlers.go) (`rotateKeys`) |
| Threat modeling (CPA, CCA, MitM) | Per-component guarantees explicit in [`threat-model.md`](threat-model.md). Each attack class maps to a mitigation or a named non-goal. | Lab 2 demonstrates CPA distinguishability. Lab 3 is a concrete CCA. Lab 8 is the MitM canonical example. | [`threat-model.md`](threat-model.md) |

## How to navigate this project as the grader

1. Read [`threat-model.md`](threat-model.md) first — the security posture and what we deliberately do not defend against.
2. Skim [`crypto-spec.md`](crypto-spec.md) — the protocols.
3. Read this file alongside the running app at `/lab` — the demos make the topics concrete, and each demo's "in CipherKeep" footer links to the production file that handles the topic correctly.
4. For the Merkle tree specifically: read [`server/internal/audit/merkle.go`](../server/internal/audit/merkle.go) and verify with `cipherkeep-audit` (README has the one-liner).
5. The ADRs in [`docs/adr/`](adr/) explain every non-obvious judgment call — including the OPAQUE → Argon2id pivot, why we hand-rolled the Merkle tree, why the lab module is firewalled in CI, and the design of compromise rotation.

## Lab firewall

`src/lab/` ships intentionally-broken cryptography. A CI-enforced ESLint rule (`no-restricted-imports`, scoped to data-path modules) prevents any path from `lab/` back into `crypto/`, `vault/`, `auth/`, `audit/`, or `api/`. The reverse direction is explicitly allowed: lab demos reuse production primitives where the production primitive IS the educational point (e.g., the Merkle-tamper demo imports `verifyInclusionProof` from `crypto/merkle.ts` and shows that breaking the tree breaks production verification too).

## What is deliberately not here

- **No "IND-CPA vs IND-CCA" demo.** CCA-security of our AEAD is negative space: there's no demo of breaking it because we are not trying to break it. Lab 3 (padding oracle) is the closest concrete CCA against the broken primitive.
- **No forward-secrecy demo for long-term user keys.** Forward secrecy on the file-storage threat model is out of scope: a leaked `MK` compromises past ciphertexts by design, since those files still exist on disk. We discuss this trade-off in the threat model.
- **No quantum-resistance discussion in the lab.** PQ is named in the threat model's non-goals and not separately demonstrated.
