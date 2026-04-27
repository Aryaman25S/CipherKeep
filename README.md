# CipherKeep

End-to-end encrypted file vault with a tamper-evident Merkle audit log — and an interactive cryptography lab that demonstrates ten classes of crypto misuse, in the browser, with meta-tests asserting each attack succeeds against the broken primitive and fails against the production one.

> **Status:** Feature-complete through M11 (all ten lab demos shipped, full vault flow, audit log with browser-side proof verification, password change and compromise key rotation). M12 polish — docs reviewed end-to-end, deploy artifacts in [`deploy/`](deploy/).

---

## Why this project

CipherKeep is a capstone for a graduate Applied Cryptography course and a portfolio piece for security-engineering work. Two goals shape every decision:

1. **Academic rigor.** Every course topic — AEAD, PRFs/PRGs, stream vs block ciphers, PKE, signatures, hashes/MACs, Merkle trees, key exchange, CPA/CCA/MitM — maps to a concrete implemented component AND a misuse demo. The matrix is in [`docs/educational-scope.md`](docs/educational-scope.md).
2. **Industry readability.** A senior engineer should open the repo and understand the security reasoning behind every decision within twenty minutes. Threat model, crypto spec, and architecture-decision records sit at the top of [`docs/`](docs/).

## Core invariants

- The server never sees plaintext, filenames, or passwords. A database dump reveals only public keys, ciphertexts, wrapped file keys, signed metadata, and audit-log entries.
- Sharing is asymmetric key wrapping (X25519 `crypto_box_seal`), never shared passwords.
- Every state-changing action (registration, upload, share, password change, key rotation) is appended to a CT-style Merkle log with signed tree heads. The browser verifies every appended leaf against a fresh STH before treating the action as confirmed.
- A `src/lab/` module ships intentionally-broken cryptography for the educational mode. An ESLint `no-restricted-imports` rule (CI-enforced, regression-tested) blocks any import path from `lab/` back into the data-path code. See [ADR-0005](docs/adr/0005-lab-firewall.md).

## Lab mode

A separate `/lab` route runs interactive, in-browser demos of cryptographic *misuse*:

| # | Demo | What it shows |
|---|------|---------------|
| 1 | ECB pattern leakage | Encrypt an image pixel-by-pixel under AES-ECB vs CBC. The Tux demo, generalized. |
| 2 | Nonce reuse on stream ciphers | Two ChaCha20 plaintexts under the same key+nonce → XOR of ciphertexts reveals XOR of plaintexts. |
| 3 | MAC-then-encrypt padding oracle | Vaudenay byte-by-byte plaintext recovery against AES-CBC + PKCS7. AEAD toggle (AES-GCM) gives the attacker zero signal. |
| 4 | Textbook RSA | Determinism + multiplicative malleability `E(a)·E(b) = E(ab)`. Random-padding sketch (OAEP-shaped) closes both. |
| 5 | Hash length extension | Forge `H(k\|\|m\|\|m')` from `H(k\|\|m)` against a vulnerable MAC. HMAC blocks the same attack. |
| 6 | CTR bit-flipping | Rewrite plaintext to attacker's choice without a key, against unauthenticated CTR. AEAD rejects forgery. |
| 7 | Timing attack on tag compare | Recover a 16-byte secret tag byte-by-byte from a `==` comparator under a modeled cycle counter. Constant-time compare gives zero signal. |
| 8 | Predicting `Math.random()` | State-recover MT19937 from 624 outputs and predict every subsequent value byte-for-byte. |
| 9 | Unauthenticated DH ⇒ MitM | Eve substitutes both DH pubkeys mid-flight and reads + relays. Ed25519 signature on the DH share kills the attack. |
| 10 | Audit-log tamper visualizer | Edit a leaf in CipherKeep's own Merkle shape, watch the root shift and the inclusion proof fail. The demo imports the production verifier. |

Each demo's "in CipherKeep" footer links to the production file that handles the topic correctly.

## Stack

| Layer | Choice | Why |
|-------|--------|-----|
| Backend | Go 1.22+, stdlib `net/http` (Go 1.22 ServeMux method-scoped patterns) | Small, readable server surface; excellent crypto stdlib; fast CI; zero web-framework dependency. |
| Client | TypeScript, React, Vite | Industry standard. |
| Crypto (client) | `libsodium-wrappers-sumo`, `@noble/hashes`, `@noble/ciphers` | Ed25519, X25519, XChaCha20-Poly1305, secretstream from libsodium; Argon2id and SHA-256 cross-checked against noble; AES primitives in the lab from noble. |
| Auth | Argon2id-derived AK + KEK | Single 64-byte Argon2id output split into AK (sent to server) and KEK (stays client-side, unwraps MK). [ADR-0002](docs/adr/0002-opaque-for-auth.md) documents the OPAQUE → Argon2id pivot. |
| Storage | Filesystem-backed blob store (S3/R2 in prod) + in-memory metadata store | Postgres-backed metadata is a clean swap (`UserStore`/`FileStore` are interfaces). |
| Audit log | Hand-rolled RFC-6962-style Merkle tree (Go), browser verifier in TS | Demonstrates understanding rather than library use. Cross-checked: client and server independently compute the same root. |
| Deploy | Docker + Fly.io | See [`deploy/`](deploy/). |

## Repository layout

```
cipherkeep/
├── README.md
├── docs/
│   ├── threat-model.md         # STRIDE-style; what we defend, what we deliberately don't
│   ├── crypto-spec.md          # every algorithm, every parameter, every domain tag
│   ├── audit-log.md            # RFC-6962 construction + integration
│   ├── educational-scope.md    # course topic → production code → lab demo matrix
│   └── adr/
│       ├── 0001-go-over-rust.md
│       ├── 0002-opaque-for-auth.md
│       ├── 0003-secretstream-for-files.md
│       ├── 0004-key-rotation.md
│       └── 0005-lab-firewall.md
├── server/                     # Go module
│   ├── cmd/server              # main HTTP service
│   ├── cmd/audit               # cipherkeep-audit CLI
│   └── internal/
│       ├── api/                # net/http handlers + tests
│       ├── auth/               # Argon2id-derived AK + session minting
│       ├── audit/              # RFC-6962 Merkle tree + STH signer
│       ├── blob/               # filesystem-backed blob store
│       ├── store/              # in-memory user + file + share state
│       └── model/              # shared types (envelopes, audit payloads)
├── client/                     # Vite + React + TS
│   └── src/
│       ├── crypto/             # production primitives — every other module imports from here
│       ├── auth/               # registration, login, password change, key rotation
│       ├── vault/              # upload, download, list, share
│       ├── audit/              # STH pinning + browser-side proof verification
│       ├── lab/                # 10 misuse demos, firewalled in CI
│       ├── api/                # typed HTTP client
│       └── ui/                 # SPA shell
└── deploy/                     # Dockerfile, fly.toml, runbook
```

## Quick start (local)

```bash
# One-time
corepack enable
(cd client && pnpm install)
(cd server && go mod tidy)

# Run the stack
(cd server && go run ./cmd/server)     # :8080
(cd client && pnpm dev)                 # :5173 (Vite proxies /api → :8080)
```

Open [http://localhost:5173](http://localhost:5173). Register, log in, upload a file, share it with another user (register a second account in another tab), download it back, watch the audit-log proof verify after every action.

## Verification & testing

```bash
# Server
(cd server && go test ./... -count=1)

# Client (vitest unit + integration)
(cd client && pnpm test)

# Typecheck + lint
(cd client && pnpm typecheck && pnpm lint)
```

The client test suite includes 170+ tests across crypto primitives, vault wire formats, lab misuse meta-tests (each demo asserts the attack succeeds against the broken primitive), and the lab-firewall regression test that the ESLint rule actually blocks `lab/*` imports from data-path code.

## Audit verification

```bash
# Build the auditor CLI once
(cd server && go build -o cipherkeep-audit ./cmd/audit)

# Pin the running server's audit pubkey
./cipherkeep-audit pubkey print --remote http://localhost:8080 > pub.bin

# Capture an STH and verify
./cipherkeep-audit sth fetch --remote http://localhost:8080 --out sth.json
./cipherkeep-audit sth verify --sth sth.json --pubkey pub.bin

# Verify the log hasn't been rewritten between two STHs
./cipherkeep-audit consistency verify --from sth-old.json --to sth-new.json --proof proof.json
```

The browser does the same checks automatically after every state-changing action; mismatch flips a global tamper banner.

## Non-goals (read the threat model before opening an issue)

- We do not defend against a malicious server serving malicious JavaScript. This is the canonical limitation of every browser-based E2EE system.
- We do not defend against user device compromise.
- The auth scheme transmits a password-equivalent value (the AK) to the server. A malicious server could replay it. OPAQUE-3DH would close this; we tried, hit cross-library interop failure, and accepted the regression rather than split the server. See [ADR-0002](docs/adr/0002-opaque-for-auth.md).
- Pre-revocation leaked plaintext cannot be un-shared.
- Pre-rotation key compromise: rotation is forward-looking. If `sk_enc` was exfiltrated and the attacker captured pre-rotation wrapped FKs, those plaintexts are gone.

The full STRIDE matrix and "we do not defend" table are in [`docs/threat-model.md`](docs/threat-model.md).

## License

MIT. See [`LICENSE`](LICENSE).
