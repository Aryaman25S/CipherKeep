import { sha256 } from "./hash";
import { bytesEqual, concatBytes } from "./bytes";

// Client-side verifier for RFC-6962 Certificate-Transparency-style Merkle
// trees. The server produces leaves, proofs, and signed tree heads; the
// client's only job here is to re-compute the claimed root from a leaf and
// an audit path, and compare to the STH's root.
//
// Leaf hash:    H(0x00 || leaf_bytes)
// Node hash:    H(0x01 || left || right)
//
// See docs/audit-log.md §2 and docs/crypto-spec.md §4 for the domain-
// separation discussion. The `0x00` / `0x01` prefixes are RFC 6962's —
// they prevent second-preimage attacks that would otherwise let an
// internal node's hash masquerade as a leaf.

const LEAF_PREFIX = new Uint8Array([0x00]);
const NODE_PREFIX = new Uint8Array([0x01]);

export async function leafHash(entryBytes: Uint8Array): Promise<Uint8Array> {
  return sha256(concatBytes(LEAF_PREFIX, entryBytes));
}

export async function nodeHash(left: Uint8Array, right: Uint8Array): Promise<Uint8Array> {
  return sha256(concatBytes(NODE_PREFIX, left, right));
}

// Verify an RFC 6962 §2.1.1 inclusion proof. Returns true iff the path
// reconstructs `root` from `leaf` at position `leafIndex` in a tree of size
// `treeSize`. Rejects out-of-range indices and malformed (too short/long)
// paths. Uses a constant-time final compare on the root.
export async function verifyInclusionProof(
  leaf: Uint8Array,
  leafIndex: number,
  treeSize: number,
  root: Uint8Array,
  auditPath: Uint8Array[],
): Promise<boolean> {
  if (!Number.isInteger(leafIndex) || leafIndex < 0) return false;
  if (!Number.isInteger(treeSize) || treeSize <= 0) return false;
  if (leafIndex >= treeSize) return false;

  let fn = leafIndex;
  let sn = treeSize - 1;
  let r = leaf;

  for (const p of auditPath) {
    if (sn === 0) return false; // RFC 6962: proof is too long.
    if ((fn & 1) === 1 || fn === sn) {
      r = await nodeHash(p, r);
      if ((fn & 1) === 0) {
        // fn === sn case: propagate up past left children.
        while ((fn & 1) === 0 && fn !== 0) {
          fn >>>= 1;
          sn >>>= 1;
        }
      }
    } else {
      r = await nodeHash(r, p);
    }
    fn >>>= 1;
    sn >>>= 1;
  }

  if (fn !== 0) return false; // Proof was too short for this leaf/tree size.
  return bytesEqual(r, root);
}

// Verify an RFC 6962 §2.1.4 consistency proof. Returns true iff `proof`
// proves that a tree with `oldRoot` and `oldSize` leaves is a strict
// prefix of a tree with `newRoot` and `newSize` leaves. Mirrors the Go
// implementation byte-for-byte; the two MUST agree on every input.
export async function verifyConsistencyProof(
  oldSize: number,
  newSize: number,
  oldRoot: Uint8Array,
  newRoot: Uint8Array,
  proof: Uint8Array[],
): Promise<boolean> {
  if (!Number.isInteger(oldSize) || !Number.isInteger(newSize)) return false;
  if (oldSize < 0 || newSize <= 0 || oldSize > newSize) return false;
  if (oldSize === newSize) {
    return proof.length === 0 && bytesEqual(oldRoot, newRoot);
  }
  // RFC 6962 §2.1.4: when oldSize is a power of two AND less than newSize,
  // the proof omits oldRoot itself. We reconstruct by prepending it.
  const path = isPowerOf2(oldSize) ? [oldRoot, ...proof] : proof;
  if (path.length === 0) return false;

  let fn = oldSize - 1;
  let sn = newSize - 1;
  while ((fn & 1) === 1) {
    fn >>>= 1;
    sn >>>= 1;
  }

  let fr = path[0];
  let sr = path[0];
  for (let i = 1; i < path.length; i++) {
    if (sn === 0) return false;
    const c = path[i];
    if ((fn & 1) === 1 || fn === sn) {
      fr = await nodeHash(c, fr);
      sr = await nodeHash(c, sr);
      while ((fn & 1) === 0 && fn !== 0) {
        fn >>>= 1;
        sn >>>= 1;
      }
    } else {
      sr = await nodeHash(sr, c);
    }
    fn >>>= 1;
    sn >>>= 1;
  }
  return sn === 0 && bytesEqual(fr, oldRoot) && bytesEqual(sr, newRoot);
}

function isPowerOf2(n: number): boolean {
  return n > 0 && (n & (n - 1)) === 0;
}
