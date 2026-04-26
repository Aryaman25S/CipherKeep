// Inclusion-proof verification for a single audit-log entry. Called
// after a write whose response carried `audit: { leaf_index, entry }`.
//
// Steps:
//   1. Re-derive leaf hash from the entry bytes.
//   2. Refresh the STH (which also runs pubkey TOFU + consistency).
//   3. Fetch an inclusion proof for that leaf hash at the fresh tree size.
//   4. Verify the proof reconstructs the STH's root.
// Any failure flips the global audit state to "tamper" and throws.

import { base64urlToBytes, bytesToBase64url, leafHash, verifyInclusionProof } from "../crypto";
import { auditAPI } from "./api";
import { refreshSTH, TamperError } from "./sth";
import { setAuditStatus, type VerifiedSTH } from "./state";

export interface AuditEntryFromServer {
  leaf_index: number;
  entry: string; // base64url
}

/**
 * Verify that a write the server reports it just appended is actually in
 * the latest STH. Returns the verified STH so the UI can timestamp it.
 */
export async function verifyAppendedEntry(
  audit: AuditEntryFromServer,
): Promise<VerifiedSTH> {
  const entryBytes = base64urlToBytes(audit.entry);
  const lh = await leafHash(entryBytes);
  const lhB64 = bytesToBase64url(lh);

  // refreshSTH also pins the pubkey if first connect and runs the
  // consistency check vs any previous STH. It throws TamperError on
  // failure; let it bubble.
  const sth = await refreshSTH();

  if (audit.leaf_index >= sth.treeSize) {
    fail(`server claims leaf_index=${audit.leaf_index} but STH tree_size=${sth.treeSize}`);
  }

  const proof = await auditAPI.inclusion(lhB64, sth.treeSize);
  if (proof.leaf_index !== audit.leaf_index) {
    fail(`inclusion-proof leaf_index=${proof.leaf_index} does not match server-reported ${audit.leaf_index}`);
  }
  const path = proof.path.map(base64urlToBytes);
  const ok = await verifyInclusionProof(lh, proof.leaf_index, sth.treeSize, sth.rootHash, path);
  if (!ok) {
    fail(`inclusion proof for leaf_index=${audit.leaf_index} did NOT verify — server's claim is not in the audit log`);
  }
  return sth;
}

function fail(reason: string): never {
  setAuditStatus({ kind: "tamper", reason, at: Date.now() });
  throw new TamperError(reason);
}
