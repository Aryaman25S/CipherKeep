# `src/crypto/` — production cryptography

Every export in this directory is a thin, locked-down wrapper over a vetted primitive (libsodium or WebCrypto). The rules for code that lives here:

1. **No direct primitive use outside this directory.** Vault code imports `aead`, `hash`, `signing`, etc. from here and nowhere else. A reviewer should be able to `grep -r "subtle\." src/` and see only matches inside `src/crypto/`.
2. **Never import from `src/lab/`.** Enforced by ESLint. The lab is intentionally-broken demo code; co-locating it with production primitives would create a catastrophic footgun.
3. **Every export carries a one-line docstring describing the invariant it preserves**, not the mechanics of how it works.
4. **Every export has a known-answer test** against an RFC vector, living in `src/crypto/*.test.ts`.

Contents (lands at M2):

- `random.ts` — `getRandomBytes(n)` backed by `crypto.getRandomValues`.
- `hash.ts` — `sha256(bytes)` with domain-separation helpers.
- `kdf.ts` — `hkdf(key, info, len)`.
- `aead.ts` — one-shot XChaCha20-Poly1305 encrypt/decrypt.
- `stream.ts` — secretstream encrypt/decrypt helpers for files.
- `signing.ts` — Ed25519 keypair/sign/verify.
- `keywrap.ts` — X25519 sealed-box wrap/unwrap.
- `merkle.ts` — RFC-6962 inclusion-proof verifier (server generates; client verifies).
- `jcs.ts` — RFC 8785 canonical JSON.
- `index.ts` — the only entry point.
