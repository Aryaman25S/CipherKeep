# ADR 0004 — Two flavors of key rotation: password change vs compromise rotation

**Status:** Accepted.
**Date:** 2026-04-27.

## Context

A vault that lets users change anything about their credentials needs to be precise about what is changing and what isn't. Two common ask-shapes from a typical user:

1. "I want to change my password." — Usability event. Maybe they typed it on a shoulder-surfed laptop, maybe they just want a stronger one. They're not necessarily worried about an attacker holding their long-term keys.
2. "I think someone may have my keys." — Security incident. Their `sk_sig` or `sk_enc` may have been exfiltrated. They want anything signed by the old key going forward to be rejected, and they want every wrapped FK they own re-keyed so a held-`sk_enc` can't decrypt new shares.

These are different threat models. Conflating them produces either too much friction (every password change re-encrypts every file) or too little security (a "password change" leaves the attacker's stolen keys still working). We split them into two endpoints with different scopes.

## Decision

Ship both, separately.

### Password change (`POST /api/auth/change-password`)

- Re-derives `(AK_new, KEK_new)` from the new password against the same per-user salt.
- Re-wraps the in-memory `MK` under `KEK_new`. `MK` is unchanged.
- Server replaces the auth-key hash and the wrappedMK in one atomic update.
- Sessions are NOT invalidated.
- `password_changed` audit-log leaf records the rotation but does not contain the new hash or wrapped MK (would be sensitive).
- Files, signing keys, encryption keys, and per-file FKs are untouched. The user keeps access to everything.

### Compromise rotation (`POST /api/auth/rotate-keys`)

- Generates fresh `(sk_sig', sk_enc')` and the matching pubkeys.
- `transitionSig = Ed25519_sign(sk_sig_old, pk_sig' || pk_enc')` proves the legitimate holder of the current key authorized the rotation. An attacker who has only the auth key (e.g., observed it in flight on a malicious server) cannot mint this without `sk_sig_old`.
- For every owned file: unwrap FK with old `sk_enc`, re-wrap to `pk_enc'`, rebuild + re-sign the upload envelope under `sk_sig'`. Past envelopes (signed by the old key) would no longer verify under the new pubkey, so they get replaced atomically.
- For every incoming share: unwrap FK with old `sk_enc`, re-wrap to `pk_enc'`. The granter's signed share envelope is left immutable on the server — the granter signed for a specific recipient and that binding still holds. Only `WrappedFKForRecipient` is rewritten. The AEAD tag inside the new sealed_box gates integrity against a server swap.
- Server verifies the transition signature, the new binding signature, every owned envelope's new signature under the new pubkey, and ownership/recipient semantics. Applies all updates atomically. Deletes every session for the user. Appends a `key_rotated` audit leaf with old + new pubkeys and the transition signature so external verifiers can stitch the chain across the rotation.
- The user must re-login. `MK` and `KEK` are unchanged — the password still works.

## Consequences

**What we get:**
- Honest scope on the wire. The endpoint name signals the threat model.
- Rotation is forward-looking and auditable. Past entries in the audit log keep their original signatures and remain verifiable against the historical pubkey (looked up by audit-log timestamp).
- The transition signature gives external verifiers a single check that ties old and new identities. A rotation event is not "user disappeared, new user appeared" — it's "this user, here are the new keys, signed by the old keys."
- Re-signing is bounded by the user's vault size. For demo-scale vaults this completes in well under a second in the browser.

**What we give up:**
- Re-signing N envelopes during rotation is O(N) browser work. For very large vaults this would need pagination / batching; not implemented at M8.
- Past share envelopes from a granter who has not rotated keep verifying against their pubkey. If the granter rotated and their old pubkey is now in the audit log as a superseded key, the recipient must look up the historical pubkey to verify pre-rotation share signatures. We do not currently surface this lookup automatically; the share's `WrappedFKForRecipient` (re-keyed at recipient rotation time) decrypting to a working FK is the practical integrity gate.
- Atomicity is per-handler-call with the in-memory store. With Postgres the `UserStore`/`FileStore` interfaces would carry a transaction handle.

## Why not one combined "rotate everything" endpoint?

Because the two scopes have different costs and different threat models, and a user choosing "change password" should not pay the cost of re-signing every file or be forced through a re-login. The educational point is exactly that they ARE different operations, even though they both look like "rotation" from the outside.

## Cross-reference

- Server: [`handlers.go:rotateKeys`](../../server/internal/api/handlers.go), [`handlers.go:changePassword`](../../server/internal/api/handlers.go), tests in [`rotate_test.go`](../../server/internal/api/rotate_test.go) and [`password_test.go`](../../server/internal/api/password_test.go).
- Client: [`auth/rotate.ts`](../../client/src/auth/rotate.ts), [`auth/auth.ts:changePassword`](../../client/src/auth/auth.ts).
- Threat model: see `A5 — Long-term private-key exfiltration` in [`threat-model.md`](../threat-model.md).
