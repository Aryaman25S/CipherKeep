# ADR 0002 — OPAQUE aPAKE for authentication

**Status:** Accepted.
**Date:** 2026-04-22.

## Context

The server must authenticate users without ever learning their passwords. Options considered:

1. **Send the password over TLS.** Industry-standard; server stores a slow hash. Rejected: our threat model admits an actively malicious server, which would be able to log raw passwords during any login it handles.
2. **Argon2id-derived "authentication key" sent to server; independent KEK stays client-side.** Client derives `AK = Argon2id(password, salt_auth)` and `KEK = Argon2id(password, salt_kek)`, sends `AK` at login, server stores `hash(AK)`. Avoids sending the raw password but *does* transmit a value the server could replay if it wanted to.
3. **SRP-6a.** A classic PAKE, in production since the 1990s. Gets us the "no password on the wire" property. Does not give us precomputation resistance against an adversary that breaches the server.
4. **OPAQUE-3DH.** Modern aPAKE (augmented PAKE). Server never sees the password or a password-equivalent value during login. An attacker who steals the server's database must still mount an offline attack, one password at a time, against the Argon2id envelope — no precomputation possible.

## Decision

OPAQUE-3DH with the Ristretto/SHA-512 cipher suite.

Server library: [`github.com/bytemare/opaque`](https://github.com/bytemare/opaque). Client library: [`@serenity-kit/opaque`](https://github.com/serenity-kit/opaque) (Rust compiled to WASM, TS wrapper).

## Consequences

**What we get:**
- The strongest password-authentication story currently available in a deployed library.
- Direct coverage of the course's PAKE and key-exchange material.
- A shared export key `EK` from the OPAQUE session that we can use to derive `SK_auth` and `KEK` via HKDF with domain-separated info strings. No extra password-derivation work needed client-side.
- A discussion section in the final writeup on precomputation attacks (which OPAQUE specifically prevents) that would be absent in a simpler design.

**What we give up:**
- Two new library dependencies, each with its own supply-chain risk. We pin specific versions and cite their upstream audits.
- A WASM blob in the client bundle. Adds ~200KB gzip to the initial load. Acceptable.
- More code to write in milestone M3 (~1–2 weeks) than option 2 would have taken (~3–4 days).

## What we explicitly do not solve

OPAQUE does not help against:

- A malicious server serving malicious client code (§5 of threat model).
- A weak user-chosen password; Argon2id slows guessing but does not prevent it.
- Pre-registration trust: the user still needs a secure first-contact channel to obtain the correct client code.
