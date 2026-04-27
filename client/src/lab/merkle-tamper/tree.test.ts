import { describe, expect, it } from "vitest";
import { bytesEqual, verifyInclusionProof } from "../../crypto";
import { buildFourLeafTree, inclusionPathFor } from "./tree";

// Meta-test for the Merkle-tamper demo. The pedagogical claim: an
// attacker who edits a single leaf changes the root hash, which
// invalidates every previously-issued inclusion proof — even for
// other, untouched leaves — when those proofs are verified against
// the original (signed) root.

const ORIGINAL = [
  "user_registered: alice",
  "user_registered: bob",
  "file_uploaded: notes.txt by alice",
  "file_shared: notes.txt -> bob",
];

describe("Merkle-tamper", () => {
  it("the original tree's leaves all verify under the original root", async () => {
    const t = await buildFourLeafTree(ORIGINAL);
    for (let i = 0; i < 4; i++) {
      const path = inclusionPathFor(t, i);
      expect(
        await verifyInclusionProof(t.leafHashes[i], i, 4, t.root, path),
      ).toBe(true);
    }
  });

  it("editing a leaf changes the root hash", async () => {
    const original = await buildFourLeafTree(ORIGINAL);
    const tampered = await buildFourLeafTree([
      ORIGINAL[0],
      "user_registered: mallory",
      ORIGINAL[2],
      ORIGINAL[3],
    ]);
    expect(bytesEqual(original.root, tampered.root)).toBe(false);
  });

  it("an inclusion proof issued in the original tree fails to verify against the tampered root", async () => {
    const original = await buildFourLeafTree(ORIGINAL);
    const tampered = await buildFourLeafTree([
      "user_registered: alice",
      "user_registered: mallory", // <-- edited
      "file_uploaded: notes.txt by alice",
      "file_shared: notes.txt -> bob",
    ]);
    // Verify the proof for an UNTOUCHED leaf (leaf 2) — issued in the
    // original tree — against the tampered tree's root. Even though
    // leaf 2 itself wasn't edited, its inclusion proof references
    // siblings whose hashes have changed, so it must fail.
    const path = inclusionPathFor(original, 2);
    expect(
      await verifyInclusionProof(original.leafHashes[2], 2, 4, tampered.root, path),
    ).toBe(false);
  });

  it("editing a leaf still produces a valid tree structure (just with a different root)", async () => {
    const tampered = await buildFourLeafTree([
      ORIGINAL[0],
      "TAMPERED",
      ORIGINAL[2],
      ORIGINAL[3],
    ]);
    // The tampered tree is internally consistent: its leaves verify
    // under its OWN root. The detection mechanism is the SIGNED root,
    // not anything the tree itself can self-detect.
    for (let i = 0; i < 4; i++) {
      const path = inclusionPathFor(tampered, i);
      expect(
        await verifyInclusionProof(tampered.leafHashes[i], i, 4, tampered.root, path),
      ).toBe(true);
    }
  });
});
