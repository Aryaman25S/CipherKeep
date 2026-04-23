import { describe, it, expect } from "vitest";
import { leafHash, nodeHash, verifyInclusionProof } from "./merkle";
import { bytesToHex, utf8Encode } from "./bytes";

// Build a small 4-leaf tree manually to exercise the RFC 6962 hashing rules
// and the inclusion-proof verifier. Deliberately hand-constructed so the
// intermediate structure is reviewable:
//
//              root = H(0x01 || h01 || h23)
//             /                           \
//     h01 = H(0x01 || d0 || d1)    h23 = H(0x01 || d2 || d3)
//      /        \                    /        \
//   d0         d1                  d2         d3
//
// where di = H(0x00 || leaf_i_bytes).
async function buildTree(leaves: Uint8Array[]) {
  const ds = await Promise.all(leaves.map(leafHash));
  const h01 = await nodeHash(ds[0], ds[1]);
  const h23 = await nodeHash(ds[2], ds[3]);
  const root = await nodeHash(h01, h23);
  return { ds, h01, h23, root };
}

describe("Merkle (RFC 6962)", () => {
  const LEAVES = ["apple", "banana", "cherry", "date"].map(utf8Encode);

  it("leafHash disagrees with nodeHash for the same input (domain separation)", async () => {
    const a = await leafHash(utf8Encode("x"));
    const b = await nodeHash(utf8Encode(""), utf8Encode("x"));
    expect(bytesToHex(a)).not.toBe(bytesToHex(b));
  });

  it("verifies an inclusion proof for every leaf in a 4-leaf tree", async () => {
    const { ds, h01, h23, root } = await buildTree(LEAVES);

    // leaf 0 → path [d1, h23]
    expect(await verifyInclusionProof(ds[0], 0, 4, root, [ds[1], h23])).toBe(true);
    // leaf 1 → path [d0, h23]
    expect(await verifyInclusionProof(ds[1], 1, 4, root, [ds[0], h23])).toBe(true);
    // leaf 2 → path [d3, h01]
    expect(await verifyInclusionProof(ds[2], 2, 4, root, [ds[3], h01])).toBe(true);
    // leaf 3 → path [d2, h01]
    expect(await verifyInclusionProof(ds[3], 3, 4, root, [ds[2], h01])).toBe(true);
  });

  it("rejects a tampered root", async () => {
    const { ds, h23, root } = await buildTree(LEAVES);
    const badRoot = new Uint8Array(root);
    badRoot[0] ^= 1;
    expect(await verifyInclusionProof(ds[0], 0, 4, badRoot, [ds[1], h23])).toBe(false);
  });

  it("rejects a tampered leaf", async () => {
    const { ds, h23, root } = await buildTree(LEAVES);
    const badLeaf = new Uint8Array(ds[0]);
    badLeaf[0] ^= 1;
    expect(await verifyInclusionProof(badLeaf, 0, 4, root, [ds[1], h23])).toBe(false);
  });

  it("rejects a proof with a swapped sibling", async () => {
    const { ds, h01, h23, root } = await buildTree(LEAVES);
    // Claiming leaf 0 but providing the wrong right sibling at the top.
    expect(await verifyInclusionProof(ds[0], 0, 4, root, [ds[1], h01])).toBe(false);
    // Claiming leaf 0 with the sibling pair reversed.
    expect(await verifyInclusionProof(ds[0], 0, 4, root, [h23, ds[1]])).toBe(false);
  });

  it("rejects an out-of-range index", async () => {
    const { ds, h23, root } = await buildTree(LEAVES);
    expect(await verifyInclusionProof(ds[0], 4, 4, root, [ds[1], h23])).toBe(false);
    expect(await verifyInclusionProof(ds[0], -1, 4, root, [ds[1], h23])).toBe(false);
  });

  it("rejects an empty proof for a non-trivial tree", async () => {
    const { ds, root } = await buildTree(LEAVES);
    expect(await verifyInclusionProof(ds[0], 0, 4, root, [])).toBe(false);
  });

  it("handles unbalanced trees (tree_size = 3)", async () => {
    const leaves3 = LEAVES.slice(0, 3);
    const ds = await Promise.all(leaves3.map(leafHash));
    // RFC 6962 §2.1: for n=3, root = H(0x01 || H(0x01 || d0 || d1) || d2)
    const h01 = await nodeHash(ds[0], ds[1]);
    const root = await nodeHash(h01, ds[2]);

    // leaf 2 → path [h01]
    expect(await verifyInclusionProof(ds[2], 2, 3, root, [h01])).toBe(true);
    // leaf 0 → path [d1, d2]
    expect(await verifyInclusionProof(ds[0], 0, 3, root, [ds[1], ds[2]])).toBe(true);
    // leaf 1 → path [d0, d2]
    expect(await verifyInclusionProof(ds[1], 1, 3, root, [ds[0], ds[2]])).toBe(true);
  });

  it("verifies a single-leaf tree", async () => {
    const leaf = utf8Encode("only");
    const d = await leafHash(leaf);
    expect(await verifyInclusionProof(d, 0, 1, d, [])).toBe(true);
  });
});
