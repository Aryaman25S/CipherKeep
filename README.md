# CipherKeep

End-to-end encrypted file vault with a tamper-evident Merkle audit log — and an interactive cryptography lab that demonstrates what goes wrong when primitives are misused.

> **Status:** Week 1 of 12 (bootstrap). Protocols documented, directory scaffolded, CI green. Vault, sharing, audit log, and lab mode land in subsequent milestones. See [`docs/`](docs/) for the design and [`~/.claude/plans/i-m-building-a-portfolio-jolly-diffie.md`] for the roadmap.

---

## Why this project

CipherKeep is a capstone for a graduate Applied Cryptography course and a portfolio piece for security-engineering work. Two goals shape every decision:

1. **Academic rigor.** Every course topic — AEAD, PRFs/PRGs, stream vs block ciphers, PKE, signatures, hashes/MACs, Merkle trees, key exchange, CPA/CCA/MitM — maps to a concrete implemented component and a misuse demo.
2. **Industry readability.** A senior engineer should open the repo and understand the security reasoning behind every decision within twenty minutes. Threat model, cryptography spec, and architecture-decision records sit at the top of [`docs/`](docs/).

## Core invariants

- The server never sees plaintext, filenames, or passwords. A database dump reveals only public keys, ciphertexts, wrapped file keys, signed metadata, and audit-log entries.
- Sharing is asymmetric key wrapping (X25519 `crypto_box_seal`), never shared passwords.
- Every action (upload, share, rotation, deletion) is appended to a CT-style Merkle log with signed tree heads. A standalone CLI (`cipherkeep-audit`) verifies inclusion and append-only consistency proofs.

## Lab mode — what makes this more than encrypted Dropbox

A separate `/lab` route runs interactive, in-browser demos of cryptographic *misuse* — ECB pattern leakage, nonce reuse under CTR/GCM, textbook-RSA malleability, padding oracles, hash length extension, CTR bit-flipping, DH MitM, weak PRGs — each paired with a meta-test that fails loudly if the attack ever stops working. Each demo ends with a link to the specific file in `src/crypto/` that shows the production choice.

## Stack

| Layer | Choice | Why |
|-------|--------|-----|
| Backend | Go 1.22+, stdlib `net/http` | Small, readable server surface; excellent crypto stdlib; fast CI; zero web-framework dependency. |
| Client | TypeScript, React, Vite | Industry standard; libsodium.js gives us audited primitives. |
| Crypto (client) | `libsodium-wrappers-sumo` | Ed25519, X25519, XChaCha20-Poly1305, secretstream, Argon2id. |
| Auth | OPAQUE aPAKE | Server never sees the password, even during login. Covers the course's PAKE material. |
| Storage | Postgres + S3/MinIO | Metadata in Postgres; opaque ciphertext blobs in object storage. |
| Audit log | Hand-rolled RFC-6962-style Merkle tree (Go) | Demonstrates understanding rather than library use. |
| Deploy | Fly.io + Cloudflare R2 | Public demo URL. |

## Repository layout

```
cipherkeep/
├── docs/           # threat model, crypto spec, ADRs, educational-scope matrix
├── server/         # Go + Gin API + cipherkeep-audit CLI
├── client/         # TS + React + Vite + libsodium
├── spec/           # OpenAPI source of truth
├── scripts/        # RFC test-vector loaders, tooling
└── docker-compose.yml
```

## Quick start (local)

```bash
# One-time
corepack enable
(cd client && pnpm install)
(cd server && go mod tidy)

# Run the stack
docker compose up -d postgres minio
(cd server && go run ./cmd/server)     # :8080
(cd client && pnpm dev)                 # :5173
```

## Non-goals (read the threat model before opening an issue)

- We do not defend against a malicious server serving malicious JavaScript to the client. This is the canonical limitation of browser-based E2EE; we mitigate with SRI + CSP + static hosting but do not claim to solve it.
- We do not defend against user device compromise.
- Pre-revocation leaked plaintext cannot be un-shared.

Details and STRIDE matrix: [`docs/threat-model.md`](docs/threat-model.md).

## License

MIT. See [`LICENSE`](LICENSE).
