# CipherKeep — Audit Log Design

**Status:** Skeleton for M1. Full design lands at M6.

## 1. Goals

- Every state-changing action (registration, upload, share, key rotation, deletion) appears as one leaf in an append-only Merkle tree.
- The tree is tamper-evident: a malicious server cannot silently alter, reorder, or drop entries without clients being able to detect it.
- Anyone — not just CipherKeep users — can download the log and verify it independently via the `cipherkeep-audit` CLI.

## 2. Structure — RFC 6962 in brief

We adopt the Certificate Transparency Merkle-tree construction (RFC 6962 §2) with minimal deltas:

- **Leaf hash:** `H(0x00 || leaf_bytes)` where `leaf_bytes` is the canonical JSON of the entry. The `0x00` prefix is RFC-6962's leaf domain-separation byte.
- **Node hash:** `H(0x01 || left || right)`.
- **Empty tree:** `H("")`.
- **Unbalanced trees** are handled as in RFC 6962 §2.1 — the right subtree is padded to the next power of two; this yields deterministic roots for all `n`.

We deliberately implement this from scratch (`server/internal/audit/merkle.go`) rather than importing `ct-merkle`. The algorithm is ~150 lines and directly in scope for the course.

## 3. Entry types

Every entry is a canonical-JSON object with these common fields:

```json
{
  "v": 1,
  "type": "<one of: user_registered, file_uploaded, file_shared, file_downloaded, key_rotated, file_deleted, access_revoked>",
  "ts": "<RFC 3339 UTC timestamp>",
  "actor": "<user_id>",
  "sig": "<base64 Ed25519 signature over the canonical JSON of this object with `sig` removed, using the actor's pk_sig>"
}
```

Type-specific fields are documented per type in §4 at M6.

## 4. Entry types — deferred to M6

## 5. Signed Tree Heads

An `STH` is:

```json
{
  "tree_size": <n>,
  "root_hash": "<base64 SHA-256>",
  "timestamp": "<RFC 3339 UTC>",
  "v": 1
}
```

The server signs `H("cipherkeep/v1/sth" || canonical_json(STH))` with its Ed25519 audit key. The `v1/sth` prefix prevents STH signatures from being reused as signatures over other structures.

- Publication cadence (M6): every 10 minutes or every 128 new leaves, whichever comes first.
- Long-term fingerprint of the audit key is published in (a) the README, (b) the deployed HTML as a `<meta>` tag, (c) the default embedded-keys list of `cipherkeep-audit`.

## 6. Proofs

- **Inclusion proof** for leaf `i` at tree size `n`: `log2(n)`-sized path of sibling hashes.
- **Consistency proof** between tree sizes `m < n`: the sibling hashes an honest server must produce so that the caller can recompute the old root from the new root.

Both are standard RFC-6962 algorithms. Verifiers live in both `server/internal/audit/` (for self-tests) and `server/cmd/audit/` (the external CLI) and — come M7 — in `client/src/audit/`.

## 7. `cipherkeep-audit` CLI (M6)

Intended interface:

```
cipherkeep-audit pubkey print [--remote URL]
cipherkeep-audit sth fetch [--remote URL] [--out sth.json]
cipherkeep-audit sth verify --sth sth.json --pubkey pub.bin
cipherkeep-audit consistency verify --from sth-old.json --to sth-new.json --proof proof.json
cipherkeep-audit inclusion verify --leaf leaf.json --sth sth.json --proof proof.json
cipherkeep-audit history replay --user <id> --remote URL
```

The last command downloads all leaves attributed to `<id>`, checks each one's Ed25519 signature under the user's pinned `pk_sig`, and prints a readable history. This is the "auditor's tool" that makes the system legible to someone who does not read Go.

## 8. What we do not commit to

- **Gossip / third-party witnesses.** A single honest client comparing two STHs detects equivocation only if it happens to see both. Stretch goal for M12: mirror STHs to a public timestamp service.
- **Erasure.** Append-only means deleted files leave a deletion record; the original ciphertext is still addressable by hash even if the blob is gone. True crypto-deletion requires per-file FK destruction, which we document but do not guarantee against a forensic server-side adversary.
