import { describe, it, expect } from "vitest";
import { leafHash, nodeHash, verifyConsistencyProof, verifyInclusionProof } from "./merkle";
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

describe("Merkle consistency proofs (RFC 6962 §2.1.4)", () => {
  // Construct a 4-leaf tree manually so the proof shapes match the Go
  // server's implementation byte-for-byte:
  //
  //   d_i = leafHash("ix")     for i in 0..3 (LEAVES below)
  //   h01 = nodeHash(d0, d1)
  //   h23 = nodeHash(d2, d3)
  //   r4  = nodeHash(h01, h23)  // root of full tree
  //   r3  = nodeHash(h01, d2)   // root after only first 3 leaves
  //   r2  = h01                 // root after only first 2 leaves
  //   r1  = d0                  // root after only first 1 leaf
  //
  // Consistency proof from oldSize=k to newSize=4 then exercises the
  // power-of-two branch (k=1, k=2, k=4) and the non-power-of-two
  // branch (k=3) covered by the Go tests.
  const LEAVES = ["i0", "i1", "i2", "i3"].map(utf8Encode);

  async function build4() {
    const d = await Promise.all(LEAVES.map(leafHash));
    const h01 = await nodeHash(d[0], d[1]);
    const h23 = await nodeHash(d[2], d[3]);
    const r4 = await nodeHash(h01, h23);
    const r3 = await nodeHash(h01, d[2]);
    const r2 = h01;
    const r1 = d[0];
    return { d, h01, h23, r1, r2, r3, r4 };
  }

  it("3 → 4 (non-power-of-two oldSize): proof = [d2, d3, h01]", async () => {
    const { d, h01, r3, r4 } = await build4();
    const proof = [d[2], d[3], h01];
    expect(await verifyConsistencyProof(3, 4, r3, r4, proof)).toBe(true);
  });

  it("2 → 4 (power-of-two oldSize, prepended in verifier): proof = [h23]", async () => {
    const { h23, r2, r4 } = await build4();
    expect(await verifyConsistencyProof(2, 4, r2, r4, [h23])).toBe(true);
  });

  it("1 → 4 (single-leaf oldSize): proof = [d1, h23]", async () => {
    const { d, h23, r1, r4 } = await build4();
    expect(await verifyConsistencyProof(1, 4, r1, r4, [d[1], h23])).toBe(true);
  });

  it("equal-size proof must be empty and roots must match", async () => {
    const { r4 } = await build4();
    expect(await verifyConsistencyProof(4, 4, r4, r4, [])).toBe(true);
    // Mismatched roots same size → false.
    const fake = new Uint8Array(r4);
    fake[0] ^= 1;
    expect(await verifyConsistencyProof(4, 4, r4, fake, [])).toBe(false);
    // Non-empty proof at equal sizes is rejected.
    expect(await verifyConsistencyProof(4, 4, r4, r4, [r4])).toBe(false);
  });

  it("rejects a tampered new root", async () => {
    const { d, h01, r3, r4 } = await build4();
    const bad = new Uint8Array(r4);
    bad[3] ^= 1;
    expect(await verifyConsistencyProof(3, 4, r3, bad, [d[2], d[3], h01])).toBe(false);
  });

  it("rejects a tampered old root", async () => {
    const { d, h01, r3, r4 } = await build4();
    const bad = new Uint8Array(r3);
    bad[5] ^= 1;
    expect(await verifyConsistencyProof(3, 4, bad, r4, [d[2], d[3], h01])).toBe(false);
  });

  it("rejects a tampered proof element", async () => {
    const { d, h01, r3, r4 } = await build4();
    const tampered = [d[2], new Uint8Array(d[3]), h01];
    tampered[1][0] ^= 1;
    expect(await verifyConsistencyProof(3, 4, r3, r4, tampered)).toBe(false);
  });

  it("rejects oldSize > newSize", async () => {
    const { r3, r4 } = await build4();
    expect(await verifyConsistencyProof(4, 3, r4, r3, [])).toBe(false);
  });
});
