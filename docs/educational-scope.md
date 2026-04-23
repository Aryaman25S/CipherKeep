# CipherKeep — Educational Scope Matrix

**Audience:** the grading professor of the Applied Cryptography and Network Security course, and any future reader who wants to see how a real system hits the course's theoretical topics.

Each row below pairs a course topic with (a) the production CipherKeep component that demonstrates correct use, and (b) the lab demo that demonstrates what goes wrong when the same topic is mishandled. "Where in the code" paths are stable even before the code lands — they are the canonical home the implementation will occupy.

| Course topic | Correct use in CipherKeep | Lab demo of misuse | Code location |
|--------------|---------------------------|--------------------|---------------|
| Pseudorandom generators | `crypto.getRandomValues` for every key, nonce, and salt. | **Lab 9:** predict `Math.random()` output from a handful of observations; contrast with `getRandomValues`. | [`client/src/crypto/random.ts`](../client/src/crypto/random.ts), [`client/src/lab/weak-prg/`](../client/src/lab/weak-prg/) |
| Pseudorandom functions | HKDF-SHA-256 for key derivation; Poly1305 as MAC inside the AEAD. | **Lab 5:** length-extension attack on `H(k \|\| m)` with SHA-256; contrast with HMAC. | [`client/src/crypto/kdf.ts`](../client/src/crypto/kdf.ts), [`client/src/lab/length-extension/`](../client/src/lab/length-extension/) |
| Block ciphers and modes | Stream-based AEAD only (XChaCha20-Poly1305). Block modes (ECB, CBC) never appear in production code. | **Lab 1:** ECB-on-an-image pattern leakage; contrast with CBC and AEAD. | [`client/src/crypto/aead.ts`](../client/src/crypto/aead.ts), [`client/src/lab/ecb-leak/`](../client/src/lab/ecb-leak/) |
| Stream ciphers | XChaCha20 inside secretstream for file encryption; per-chunk tags give ordering + integrity. | **Lab 2:** nonce reuse under CTR/ChaCha20 reveals XOR of plaintexts; Forbidden Attack on GCM. | [`client/src/crypto/stream.ts`](../client/src/crypto/stream.ts), [`client/src/lab/nonce-reuse/`](../client/src/lab/nonce-reuse/) |
| Authenticated encryption (IND-CCA2) | XChaCha20-Poly1305 everywhere. Encrypt-then-MAC construction under the hood. | **Lab 3:** simulated padding-oracle on MAC-then-encrypt CBC; **Lab 6:** CTR bit-flipping without a MAC. | [`client/src/crypto/aead.ts`](../client/src/crypto/aead.ts), [`client/src/lab/padding-oracle/`](../client/src/lab/padding-oracle/), [`client/src/lab/ctr-bitflip/`](../client/src/lab/ctr-bitflip/) |
| Public-key encryption | X25519 sealed box (`crypto_box_seal`) to wrap file keys to recipients. | **Lab 4:** textbook RSA — deterministic ciphertext, multiplicative malleability; contrast with OAEP. | [`client/src/crypto/keywrap.ts`](../client/src/crypto/keywrap.ts), [`client/src/lab/textbook-rsa/`](../client/src/lab/textbook-rsa/) |
| Digital signatures | Ed25519 on every audit-log leaf, every share record, every key rotation. STHs signed by the server. | Lab 4's malleability result also illustrates why textbook RSA signatures are unsafe without padding. | [`client/src/crypto/signing.ts`](../client/src/crypto/signing.ts), [`server/internal/audit/sign.go`](../server/internal/audit/sign.go) |
| Hash functions and MACs | SHA-256 for all hashing; Poly1305 as MAC via AEAD. | **Lab 5** (length extension) and **Lab 7** (timing-attack on tag comparison). | [`client/src/crypto/hash.ts`](../client/src/crypto/hash.ts), [`client/src/lab/timing-attack/`](../client/src/lab/timing-attack/) |
| Merkle trees | RFC-6962 append-only audit log, hand-rolled, verified by external CLI. | **Lab 10:** edit a leaf, watch the root hash shift and the inclusion proof fail. | [`server/internal/audit/merkle.go`](../server/internal/audit/merkle.go), [`client/src/lab/merkle-tamper/`](../client/src/lab/merkle-tamper/) |
| Key exchange and PAKE | OPAQUE-3DH for login; X25519 for per-file key wrapping. | **Lab 8:** unauthenticated DH succumbs to MitM; adding a signature fixes it. | [`server/internal/auth/opaque.go`](../server/internal/auth/opaque.go), [`client/src/lab/dh-mitm/`](../client/src/lab/dh-mitm/) |
| Password hashing / KDFs | Argon2id (via libsodium) wrapped inside OPAQUE's envelope. | Lab 9's reliance on `Math.random()` also illustrates "password derived from weak RNG" failure modes. | (inside OPAQUE) |
| Threat modeling (CPA, CCA, MitM, chosen-ciphertext) | Per-component guarantees explicit in `docs/threat-model.md`. Each attack class maps to a mitigation or a named non-goal. | Lab 2 demonstrates CPA distinguishability. Lab 3 is a concrete CCA. Lab 8 is the MitM canonical example. | [`docs/threat-model.md`](threat-model.md) |

## How to navigate this project as the grader

1. Read [`threat-model.md`](threat-model.md) first — that's the security posture.
2. Skim [`crypto-spec.md`](crypto-spec.md) — that's the protocol.
3. Read this file alongside the running app at `/lab` — the demos make the topics concrete, and each demo links to the production file that handles the topic correctly.
4. For the Merkle tree specifically: read [`server/internal/audit/merkle.go`](../server/internal/audit/merkle.go) and verify with `cipherkeep-audit` (README has the one-liner).
5. The ADRs in `docs/adr/` explain every non-obvious judgment call.

## What is deliberately *not* here

- We do not have a dedicated "IND-CPA vs IND-CCA" demo because CCA-security of our AEAD is already a negative space — there is no demo of breaking it because we are not trying to break it. Lab 3 (padding oracle on CBC MAC-then-encrypt) is the closest thing, and it is a *decryption-oracle* CCA, which is the textbook form.
- We do not have a dedicated "forward secrecy" demo. Forward secrecy for long-term user keys is out of scope for the file-storage threat model (a leaked MK compromises past ciphertexts by design, since those files still exist). We discuss this trade-off in the threat model.
