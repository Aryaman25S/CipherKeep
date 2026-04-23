# `src/lab/` — the cryptography-misuse lab

**Code in this directory is intentionally broken.** It exists to demonstrate what goes wrong when cryptographic primitives are misused, so that users of the CipherKeep vault can see *why* the production choices matter. This module is the mirror image of `src/crypto/`.

## Rules

1. **Nothing outside `src/lab/` may import from this directory.** Enforced by the `cipherkeep/lab-boundary` rule in [`client/eslint.config.js`](../../eslint.config.js). A violation fails CI.
2. **Everything here must stay obviously broken.** Each demo's misuse is the entire point; do not "harden" a demo to make it less startling. Instead, the demo page explains what happens and links to the production file in `src/crypto/` that fixes it.
3. **Every demo has a meta-test.** The attack must *actually succeed* against the broken primitive, and *actually fail* against the corresponding production primitive. Both assertions live in `src/lab/*/demo.test.ts`. If either breaks, CI breaks.

## Planned demos

| # | Demo | Module | Lands |
|---|------|--------|-------|
| 1 | ECB pattern leakage | `ecb-leak/` | M9 |
| 2 | Nonce reuse (CTR / GCM) | `nonce-reuse/` | M9 |
| 3 | MAC-then-Encrypt padding oracle | `padding-oracle/` | M10 |
| 4 | Textbook RSA malleability | `textbook-rsa/` | M10 |
| 5 | Hash length extension | `length-extension/` | M10 |
| 6 | CTR bit-flipping | `ctr-bitflip/` | M9 |
| 7 | Timing attack on tag comparison | `timing-attack/` | M10 |
| 8 | Unauthenticated DH → MitM | `dh-mitm/` | M11 |
| 9 | Weak PRG prediction | `weak-prg/` | M9 |
| 10 | Merkle-log tamper visualizer | `merkle-tamper/` | M11 |

See [`docs/educational-scope.md`](../../../docs/educational-scope.md) for the mapping of each demo to course topics.
