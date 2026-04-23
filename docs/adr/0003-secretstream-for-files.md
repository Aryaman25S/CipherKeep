# ADR 0003 — `secretstream` for file encryption

**Status:** Accepted.
**Date:** 2026-04-22.

## Context

Files in CipherKeep can be large (target: 1 GB). We need authenticated encryption that (a) streams, (b) authenticates per-chunk so a truncation or reordering is detected, and (c) does not require the server to see anything more than ciphertext bytes. Candidate schemes considered:

1. **One-shot AES-GCM or XChaCha20-Poly1305 over the whole file.** Simple, but forces the whole plaintext into memory and provides only whole-file integrity. A resumable upload that happens to drop a chunk would be indistinguishable from a valid prefix — bad for UX, worse for security.
2. **Chunk each file, encrypt each chunk with AEAD under a fresh nonce.** Doable but requires us to design the chunk-format, ordering, and boundary semantics ourselves — and getting any of that wrong is a CVE.
3. **libsodium `secretstream`.** Exactly the scheme in (2), but defined by libsodium and widely vetted. Per-chunk authentication, chunks carry ordering tags, and a final chunk is explicitly marked (so truncation is detected).

## Decision

Use libsodium `crypto_secretstream_xchacha20poly1305` for every file. Chunks are 64 KiB.

## Consequences

**What we get:**
- Streaming upload and download. The client can start encrypting while still reading the file; the server can start storing while still receiving. No large-allocations problem.
- Integrity per chunk: a corrupted, reordered, or truncated upload is detected at the first bad chunk.
- A small, well-tested implementation on both server and client (identical libsodium, so cross-verification is trivial).
- Deterministic chunk framing means the `ciphertext_hash` we put in the audit log is unambiguous.

**What we give up:**
- Files are slightly larger than their plaintext (17 bytes of overhead per chunk). Negligible.
- Chunks must be written in order. Parallel chunk upload requires separate out-of-band orchestration, which we do not implement.

## Why 64 KiB chunks?

- Small enough that a progress bar feels responsive and memory usage is bounded.
- Large enough that per-chunk overhead is under 0.03%.
- A reviewer familiar with Age / rage / magic-wormhole / Signal's attachment encryption will find this unsurprising.

## Cross-reference

Entry file for correct use: [`client/src/crypto/stream.ts`](../client/src/crypto/stream.ts) (lands M2, wired up M4). Misuse demos that illustrate why each property of this choice matters: Lab 2 (nonce reuse under CTR/GCM — secretstream derives per-chunk nonces internally) and Lab 6 (CTR bit-flipping — secretstream authenticates each chunk).
