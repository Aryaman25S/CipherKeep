# ADR 0001 — Go for the backend (stdlib-only HTTP)

**Status:** Accepted. The OPAQUE-as-a-Go-strength bullet below was superseded at M3 — see [ADR-0002](0002-opaque-for-auth.md) for the pivot to Argon2id-derived AK + KEK after a cross-library client/server interop failure. The remaining rationale (compile/test speed, stdlib crypto, single static binary, hand-rolled Merkle tree) is unchanged and is what kept us on Go after the auth scheme changed.
**Date:** 2026-04-22.

## Context

CipherKeep needs a backend that (a) stores opaque ciphertexts, (b) signs and publishes a Merkle audit log, and (c) authenticates users via OPAQUE. The surface is small but security-sensitive. Candidate language stacks considered: Rust (Axum), Go, TypeScript (Node), and Python (FastAPI). Within Go, we also considered Gin and Echo vs the standard library.

## Decision

Go with the `net/http` standard library (Go 1.22+ ServeMux). No web framework.

## Consequences

**What we get:**
- Fast compile, fast test, fast CI. A semester-long project sees this benefit daily.
- Excellent standard-library crypto. `crypto/ed25519`, `crypto/rand`, `crypto/hkdf` (Go 1.24+), and the `golang.org/x/crypto` suite cover everything we need without third-party risk.
- Go 1.22's `ServeMux` supports method-scoped patterns (`"GET /api/health"`), which removes the last reason we would have reached for Gin or Echo. Our server is a handful of routes; a framework would be weight without benefit, and every web-framework dependency is supply-chain surface we avoid.
- First-class OPAQUE implementation: [`github.com/bytemare/opaque`](https://github.com/bytemare/opaque), a well-maintained RFC-draft-tracking library.
- Simple deploys: a single static binary to Fly.io, no cross-compilation gymnastics.
- The audit-log Merkle tree will be implemented from scratch; Go's slice semantics and lack of lifetime-annotation overhead keep that code readable.

**What we give up:**
- Rust would have been a stronger signal for a security-engineering portfolio — rustls, Signal's Rust work, and the general consensus on memory safety make it the "prestige stack" for new crypto infrastructure. We acknowledge this and compensate with rigor in testing, documentation, and code comments.
- Fewer zero-cost abstractions. Our Merkle-tree hot path is unlikely to matter (we are not a CT log operator), so this cost is hypothetical.

## Why not TypeScript/Node on the server?

The client already runs TypeScript and uses libsodium.js. Having a Node server would maximize code sharing — but it would also mean the project's "back" and "front" run the same runtime, which both (a) weakens the portfolio signal and (b) tempts us to share code across the trust boundary in ways we do not want. Every shared symbol is a cognitive hazard: "is this path client-side or server-side?" A language boundary is a useful forcing function.

## Why not Python/FastAPI?

Fastest to write, weakest portfolio signal for a security-engineering role.
