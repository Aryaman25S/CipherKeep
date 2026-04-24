# ADR 0002 — Password authentication: attempted OPAQUE, shipped Argon2id-derived AK

**Status:** Revised at M3. Original decision (OPAQUE) was not delivered; the shipped scheme and its trade-offs are documented below.
**Date:** 2026-04-22 (original), revised 2026-04-24.

## Context

The server must authenticate users without ever learning their passwords. Options considered originally:

1. **Send the password over TLS.** Industry-standard; server stores a slow hash. Rejected: our threat model admits an actively malicious server, which would be able to log raw passwords during any login it handles.
2. **Argon2id-derived "authentication key" sent to server; independent KEK stays client-side.** Client derives `AK = Argon2id(password, salt_auth)` and `KEK = Argon2id(password, salt_kek)`, sends `AK`, server stores `hash(AK)`. Avoids sending the raw password; does transmit a password-equivalent value the server could log.
3. **SRP-6a.** A classic PAKE. Achieves "no password on the wire" but does not resist pre-computation attacks against a breached database.
4. **OPAQUE (RFC 9807).** Modern aPAKE. Server never sees the password or a password-equivalent value during login; an attacker who steals the database must mount an *online-cost-per-guess* attack against each record — no precomputation.

## Original decision

OPAQUE-3DH, Ristretto255/SHA-512 cipher suite.

- Server: [`github.com/bytemare/opaque`](https://github.com/bytemare/opaque) — maintained by one of the RFC 9807 authors.
- Client: [`@serenity-kit/opaque`](https://github.com/serenity-kit/opaque) — Rust (opaque-ke) compiled to WASM, TS surface.

## What actually happened

The server half was implemented and tested end-to-end with `bytemare/opaque`'s own Go client driving our HTTP handlers. 7 integration tests passed covering happy path, wrong password, unknown user, duplicate username, session validation, and username validation.

When we wired `@serenity-kit/opaque` as the browser client and ran a cross-library interop probe, **OPAQUE registration interoperated but login did not**. The client's verification of the server's KE2 MAC failed consistently, with every combination of identity-binding (`identifiers` object set, omitted, set to pubkey bytes, set to string) and despite both libraries claiming RFC 9807 compliance.

The failure is almost certainly in the KE2 AKE transcript — either a hidden "context" byte string that diverges between the two implementations, a draft-revision difference not reflected in the libraries' public compliance claims, or an encoding subtlety in one of the transcript inputs. Confirming and fixing would have required either patching `@serenity-kit/opaque`'s WASM build, maintaining a Go-to-WASM compilation of `bytemare/opaque`, or running a Node.js auth sidecar (`@serenity-kit/opaque-server`) alongside the Go service. None of these were a good fit for this project's "single Go server" story.

## Revised decision

Ship **option 2** from the original list: Argon2id-derived AK + KEK.

```
salt     = HMAC-SHA-256(serverSecret, "cipherkeep/v1/salt/" || username)[:16]
passKey  = Argon2id(password, salt, 64 bytes)
authKey  = passKey[:32]      // sent to server
KEK      = passKey[32:]      // stays client-side, unwraps MK
```

- `/api/auth/salt` returns the deterministic HMAC-derived salt. It is not an enumeration oracle: the salt for a non-registered username is the same HMAC output as for a registered one.
- `/api/auth/register` and `/api/auth/login` exchange the AK. Server stores `SHA-256(AK)`.
- Rate-limiting online guessing and timing-equalization for unknown-vs-wrong-password are both left to follow-up work (noted in threat-model §8).

## Trade-offs versus OPAQUE

| Property | OPAQUE | Shipped (Argon2id AK) |
|---|---|---|
| Password leaves the client | No | No (only AK does) |
| Online login: server learns a password-equivalent value | No | **Yes** (the AK; see below) |
| Offline guess cost after DB breach | Argon2id per guess per user, **no precomputation possible** | Argon2id per guess per user, **precomputation possible**: an attacker who exfiltrates both `serverSecret` and `users` can compute salts offline and mount a dictionary attack. |
| PQ post-compromise | Both vulnerable. Out of scope. | Same. |

"Server learns a password-equivalent value": on a legitimate login, the server observes the AK in memory. A malicious server would see this and could, for that user, use it as a password-equivalent forever after (until the user rotates). OPAQUE's export key avoids this specific weakness. We accept it and name it in the threat model as a known weakness introduced by this ADR's revision.

## Why we did not fall back to Node sidecar + `@serenity-kit/opaque-server`

Would have preserved OPAQUE. Would have split the server across two languages, two binaries, two deploy artifacts, and required a cross-service trust boundary for session minting. For a portfolio project whose narrative rests on "a small, auditable Go server," splitting it for auth would do more harm to the overall story than the Argon2id downgrade does. We record this as a judgment call rather than a principle.

## What future work would restore OPAQUE

- Isolate the KE2 transcript discrepancy between the two libraries, or find a third TS OPAQUE library that interops with `bytemare/opaque`.
- Or: compile `bytemare/opaque` to WASM for browser use, matching client and server on identical code. Go WASM bundles are large (~2 MB+); not attractive at M3 but acceptable if OPAQUE is the priority later.
- Or: switch server to `@serenity-kit/opaque-server` as a Node process, revisiting the "single Go server" story.

The code change to re-enable OPAQUE is contained: replace `internal/auth/simple.go`, update the handler shapes, and restore the 4-step /register/init, /register/finish, /login/init, /login/finish endpoints. The rest of the system — MK wrapping, long-term keypairs, session tokens — is unaffected.
