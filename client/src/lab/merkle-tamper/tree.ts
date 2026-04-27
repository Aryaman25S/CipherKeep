// Pure helpers for the Merkle-tamper demo. We use the *production*
// merkle module from src/crypto/ — the whole point is to demonstrate
// the same algorithm CipherKeep's audit log runs against, so the demo
// is faithful and any tamper-detection insight transfers directly to
// the real system.
//
// (lab → crypto imports are explicitly allowed; the lab-boundary rule
// only blocks the reverse direction.)

import { leafHash, nodeHash, utf8Encode } from "../../crypto";

export interface FourLeafTree {
  leafBytes: Uint8Array[];   // raw leaf-input bytes (so we can recompute)
  leafHashes: Uint8Array[];  // 4 of them
  internalLeft: Uint8Array;  // n01 = nodeHash(d0, d1)
  internalRight: Uint8Array; // n23 = nodeHash(d2, d3)
  root: Uint8Array;          // nodeHash(n01, n23)
}

/** Build the full 4-leaf tree state from four labelled leaf strings. */
export async function buildFourLeafTree(labels: string[]): Promise<FourLeafTree> {
  if (labels.length !== 4) {
    throw new Error("buildFourLeafTree: need exactly 4 leaves");
  }
  const leafBytes = labels.map(utf8Encode);
  const leafHashes = await Promise.all(leafBytes.map((b) => leafHash(b)));
  const internalLeft = await nodeHash(leafHashes[0], leafHashes[1]);
  const internalRight = await nodeHash(leafHashes[2], leafHashes[3]);
  const root = await nodeHash(internalLeft, internalRight);
  return { leafBytes, leafHashes, internalLeft, internalRight, root };
}

/**
 * RFC-6962 inclusion-proof audit path for a 4-leaf tree, written out
 * by hand because the structure is small enough to read.
 *
 *      root
 *      /  \
 *    n01   n23
 *    /\    /\
 *   d0 d1 d2 d3
 *
 *   leaf 0:  audit path = [d1, n23]
 *   leaf 1:  audit path = [d0, n23]
 *   leaf 2:  audit path = [d3, n01]
 *   leaf 3:  audit path = [d2, n01]
 */
export function inclusionPathFor(t: FourLeafTree, leafIndex: number): Uint8Array[] {
  switch (leafIndex) {
    case 0:
      return [t.leafHashes[1], t.internalRight];
    case 1:
      return [t.leafHashes[0], t.internalRight];
    case 2:
      return [t.leafHashes[3], t.internalLeft];
    case 3:
      return [t.leafHashes[2], t.internalLeft];
    default:
      throw new Error("inclusionPathFor: leafIndex out of range");
  }
}
