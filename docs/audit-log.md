# CipherKeep — Audit Log Design

**Status:** Final at M12. Reflects the shipped M6/M7 implementation.

## 1. Goals

- Every state-changing action (registration, upload, share, password change, key rotation) appears as one leaf in an append-only Merkle tree.
- The tree is tamper-evident: a malicious server cannot silently alter, reorder, or drop entries without clients being able to detect it.
- Anyone — not just CipherKeep users — can download the log and verify it independently via the `cipherkeep-audit` CLI or the in-browser verifier.

## 2. Structure — RFC 6962

We adopt the Certificate Transparency Merkle-tree construction (RFC 6962 §2) with no deltas:

- **Leaf hash:** `H(0x00 || leaf_bytes)` where `leaf_bytes` is the canonical-JSON marshal of the entry payload.
- **Node hash:** `H(0x01 || left || right)`.
- **Empty tree:** `H("")`.
- **Unbalanced trees** are handled exactly as in RFC 6962 §2.1 — for a tree of size `n`, the largest power of two not greater than `n` forms the left subtree; the right subtree is the rest.

Implemented from scratch in [`server/internal/audit/merkle.go`](../server/internal/audit/merkle.go) (~150 lines) and in [`client/src/crypto/merkle.ts`](../client/src/crypto/merkle.ts). The two implementations are cross-checked by clients verifying inclusion proofs the server generates: byte-for-byte agreement is required.

## 3. Entry types

Every entry is a JSON object marshalled by Go's `encoding/json` (deterministic field order via struct declaration). Type-specific payloads:

| Type | Payload (beyond `v`, `type`, `timestamp`) | Source |
|------|-------------------------------------------|--------|
| `user_registered` | `user_id, username, public_signing_key, public_enc_key, pubkey_binding_signature` | M3 |
| `file_uploaded` | `owner_user_id, file_id, ciphertext_hash, ciphertext_size, encrypted_metadata, upload_envelope, upload_signature` | M4 |
| `file_shared` | `file_id, granter_user_id, recipient_user_id, share_envelope, share_signature` | M5 |
| `password_changed` | `user_id` (no hash, no wrappedMK — those would be sensitive) | M8 |
| `key_rotated` | `user_id, old/new public_signing_key, old/new public_enc_key, new_pubkey_binding_signature, transition_signature, owned_files_rotated, incoming_shares_rotated` | M8 |

The full payload structs live in [`server/internal/model/model.go`](../server/internal/model/model.go).

## 4. Signed Tree Heads

```json
{
  "tree_size": <n>,
  "root_hash": "<base64url SHA-256>",
  "timestamp": "<RFC 3339 UTC>",
  "v": 1
}
```

Server signs the canonical-JSON bytes of the STH directly with its Ed25519 audit key; the bytes preserved on the wire are the exact bytes signed. The audit pubkey is published at `/api/audit/pubkey` and pinned client-side on first connect (TOFU; see [`threat-model.md`](threat-model.md) §6).

Publication: an STH is generated on demand via `/api/audit/sth`. The server returns the freshest STH each call; there is no fixed cadence.

## 5. Proofs

- **Inclusion proof** for leaf `i` at tree size `n`: `O(log n)` sibling hashes leaf-up.
- **Consistency proof** between tree sizes `m < n`: the sibling hashes an honest server must produce so that the caller can recompute the old root from the new root.

Standard RFC 6962 algorithms. The same code generates them for the Go server, the external CLI, and the in-browser verifier.

API:

```
GET /api/audit/pubkey                                   → { public_key }
GET /api/audit/sth                                      → { sth, signature }
GET /api/audit/proof/inclusion?leaf_hash=...&tree_size  → { leaf_index, tree_size, path }
GET /api/audit/proof/consistency?from=...&to=...        → { from, to, path }
```

All public; no auth required, by design — third parties verify the log without having an account.

## 6. Client verification

After every state-changing action, the response includes `{leaf_index, entry}`. The client:

1. Fetches a fresh STH.
2. Fetches an inclusion proof for the leaf at the new tree size.
3. Recomputes the root from the leaf hash + proof path.
4. Verifies the recomputed root equals the STH's signed root.
5. Verifies the STH signature under the pinned audit pubkey.

Any mismatch flips a global `tamperStatus` that the SPA surfaces as a banner. State lives in [`client/src/audit/`](../client/src/audit/).

## 7. `cipherkeep-audit` CLI

```
cipherkeep-audit pubkey print [--remote URL]
cipherkeep-audit sth fetch [--remote URL] [--out sth.json]
cipherkeep-audit sth verify --sth sth.json --pubkey pub.bin
cipherkeep-audit consistency verify --from sth-old.json --to sth-new.json --proof proof.json
cipherkeep-audit inclusion verify --leaf leaf.json --sth sth.json --proof proof.json
```

The CLI is the "auditor's tool" that makes the system legible to someone who does not read browser code. Source: [`server/cmd/audit/`](../server/cmd/audit/).

## 8. What we do not commit to

- **Gossip / third-party witnesses.** A single honest client comparing two STHs detects equivocation only if it happens to see both. Stretch goal: mirror STHs to a public timestamp service.
- **Erasure.** Append-only means there is no `file_deleted` entry that retroactively redacts history. The original ciphertext blob can be removed by the operator, but the leaves referencing it remain in the tree.
- **Per-leaf privacy.** Audit-log payloads are public. Sharing graphs (who shared what with whom) are inherently visible to anyone who reads the log; this is a deliberate transparency-over-privacy trade.
