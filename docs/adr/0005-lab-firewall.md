# ADR 0005 — Lab module is firewalled in CI

**Status:** Accepted.
**Date:** 2026-04-26.

## Context

CipherKeep ships an interactive cryptography lab at `/lab` that demonstrates ten classes of misuse: ECB pattern leakage, nonce reuse, padding oracles, length extension, CTR bit-flipping, weak PRGs, textbook RSA, timing attacks, unauthenticated DH MitM, Merkle-leaf tampering. Each demo contains intentionally-broken cryptography next to an interactive UI. The demos are pedagogically valuable — they show what production CipherKeep is built to avoid — but the broken primitives must never be reachable from the data-path code.

Risk: a future contributor (or a present one in a hurry) imports `aesEcbEncrypt` from `lab/ecb-leak/aes.ts` into a real handler because it's "right there." Thirty seconds of convenience produces a vulnerability the threat model explicitly doesn't defend against.

## Decision

Enforce the lab boundary in CI via ESLint `no-restricted-imports`.

```js
// client/eslint.config.js
{
  files: [
    "src/crypto/**/*.{ts,tsx}",
    "src/vault/**/*.{ts,tsx}",
    "src/auth/**/*.{ts,tsx}",
    "src/audit/**/*.{ts,tsx}",
    "src/api/**/*.{ts,tsx}",
  ],
  rules: {
    "no-restricted-imports": ["error", {
      patterns: [{ group: ["**/lab/**"], message: "data-path code may not import from lab/" }],
    }],
  },
}
```

The rule is scoped to data-path modules only. The SPA shell (`App.tsx`) and the `src/ui/` layer can mount the `Lab` component because the lab IS a feature surface — the shell doesn't perform crypto, it just renders. Routing to `/lab` is allowed; importing `aesEcbEncrypt` from `auth/login.ts` is not.

A vitest test (`tests/lab-boundary.test.ts`) exercises the rule on a fixture import to assert it actually fires; the rule's mere presence isn't enough — we want a regression test that fails if the rule is ever loosened.

## Consequences

**What we get:**
- A reviewer can grep `lab/` and know nothing in `crypto/` / `vault/` / `auth/` / `audit/` / `api/` reaches into it.
- The "production vs lab" distinction is enforceable, not just a naming convention.
- The reverse direction is allowed and pedagogically valuable: lab demos can import from `crypto/` to show production primitives. The Merkle-tamper demo, for example, uses the SAME `verifyInclusionProof` that production uses — and editing a leaf to break the production verifier is the educational point.

**What we give up:**
- Slightly less ergonomic for refactors that legitimately want to surface a lab utility into production. The right move when this happens is to move the utility into `crypto/` rather than loosen the rule. We have not encountered this in M9–M11.
- The rule is ESLint-level, not type-level. A determined contributor could disable the rule per-line. The CI assert + the test catch obvious holes; auditing for `// eslint-disable` comments is a separate review-time concern.

## Why CI rather than a separate package / monorepo split?

Considered: split `client/lab/` and `client/main/` into separate Vite builds, served from different hosts. Rejected because the lab is meant to feel like part of the product (`/lab` route, same login state, links from production crypto-spec to the demo and vice versa). The educational story IS that the lab and the production code live in the same repo and the lab tests assert "this attack succeeds against the broken primitive AND fails against the production one." Splitting them would require duplicating the production-primitive imports the lab uses, weakening the link.

## Cross-reference

- Rule: [`client/eslint.config.js`](../../client/eslint.config.js).
- Boundary test: [`client/tests/lab-boundary.test.ts`](../../client/tests/lab-boundary.test.ts).
- Lab map: [`docs/educational-scope.md`](../educational-scope.md).
- Lab module: [`client/src/lab/`](../../client/src/lab/).
