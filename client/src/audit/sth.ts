// Refresh the audit Signed Tree Head and verify it under the pinned
// pubkey. If a previously-verified STH is on hand, also verify a
// consistency proof so we'd notice if the server tries to roll the log
// back. On any failure, set the global audit status to "tamper" with a
// human-readable reason; on success, persist the new STH and flip to
// "verified".
//
// Public entry points:
//   - refreshSTH() — call after every action that touches the log, plus
//     once on app boot. Returns the verified STH so callers can chain
//     into inclusion-proof verification (verify.ts).
//   - getLastVerifiedSTH() — accessor for the in-memory cache.

import {
  base64urlToBytes,
  bytesToBase64url,
  utf8Decode,
  verify as ed25519Verify,
  verifyConsistencyProof,
} from "../crypto";
import { auditAPI } from "./api";
import { loadPinnedPubkey, reconcilePubkey } from "./pinned";
import { setAuditStatus, type VerifiedSTH } from "./state";

const STORAGE_KEY = "cipherkeep:last_sth";

interface PersistedSTH {
  sth_b64: string;
  signature_b64: string;
}

let cached: VerifiedSTH | null = null;

export function getLastVerifiedSTH(): VerifiedSTH | null {
  if (cached) return cached;
  const s = localStorage.getItem(STORAGE_KEY);
  if (!s) return null;
  try {
    const p = JSON.parse(s) as PersistedSTH;
    cached = parseSTH(base64urlToBytes(p.sth_b64), base64urlToBytes(p.signature_b64));
    return cached;
  } catch {
    return null;
  }
}

function persistSTH(sth: VerifiedSTH): void {
  cached = sth;
  const p: PersistedSTH = {
    sth_b64: bytesToBase64url(sth.bytes),
    signature_b64: bytesToBase64url(sth.signature),
  };
  localStorage.setItem(STORAGE_KEY, JSON.stringify(p));
}

interface STHFields {
  tree_size: number;
  root_hash: string;  // base64url
  timestamp: string;
  v: number;
}

function parseSTH(sthBytes: Uint8Array, signature: Uint8Array): VerifiedSTH {
  const f = JSON.parse(utf8Decode(sthBytes)) as STHFields;
  if (f.v !== 1) throw new Error(`audit: unsupported STH version ${f.v}`);
  return {
    bytes: sthBytes,
    signature,
    treeSize: f.tree_size,
    rootHash: base64urlToBytes(f.root_hash),
    timestamp: f.timestamp,
  };
}

export class TamperError extends Error {
  constructor(public reason: string) {
    super(reason);
    this.name = "TamperError";
  }
}

/**
 * Fetch the latest STH, verify it under the pinned audit pubkey, and
 * — if a previously verified STH exists — also verify a consistency
 * proof from old size to new size. Updates global audit state.
 *
 * Throws TamperError on any check failure. The caller in the UI should
 * catch and let the global state's "tamper" status do the talking; do
 * not silently swallow. Throws plain Error on network / parse failures
 * which are NOT yet tamper events.
 */
export async function refreshSTH(): Promise<VerifiedSTH> {
  // 1) Reconcile pubkey: TOFU on first connect, mismatch is tamper.
  const pkResp = await auditAPI.pubkey();
  const serverPubkey = base64urlToBytes(pkResp.public_key);
  const reconciled = reconcilePubkey(serverPubkey);
  if (reconciled.kind === "mismatch") {
    fail(`audit pubkey changed since first connect (server presented a different key than was pinned)`);
  }

  // 2) Fetch + sig-verify STH.
  const sthResp = await auditAPI.sth();
  const sthBytes = base64urlToBytes(sthResp.sth);
  const signature = base64urlToBytes(sthResp.signature);
  const pinnedPubkey = loadPinnedPubkey();
  if (!pinnedPubkey) {
    // Should be impossible after reconcile above, but guard anyway.
    fail("audit pubkey not pinned");
  }
  const sigOK = await ed25519Verify(signature, sthBytes, pinnedPubkey!);
  if (!sigOK) {
    fail("STH signature does not verify under the pinned audit pubkey");
  }
  const fresh = parseSTH(sthBytes, signature);

  // 3) Consistency proof vs previous STH (if any).
  const previous = getLastVerifiedSTH();
  if (previous && previous.treeSize > 0 && previous.treeSize <= fresh.treeSize) {
    if (previous.treeSize === fresh.treeSize) {
      // Same tree size: roots MUST be byte-equal.
      if (!bytesEq(previous.rootHash, fresh.rootHash)) {
        fail(`tree size unchanged (${fresh.treeSize}) but root hash differs — log was rewritten`);
      }
    } else {
      const proof = await auditAPI.consistency(previous.treeSize, fresh.treeSize);
      const path = proof.path.map(base64urlToBytes);
      const ok = await verifyConsistencyProof(
        previous.treeSize,
        fresh.treeSize,
        previous.rootHash,
        fresh.rootHash,
        path,
      );
      if (!ok) {
        fail(`consistency proof from size ${previous.treeSize} to ${fresh.treeSize} did NOT verify — log is not append-only`);
      }
    }
  }

  // 4) Persist + report.
  persistSTH(fresh);
  setAuditStatus({ kind: "verified", sth: fresh, at: Date.now() });
  return fresh;
}

function fail(reason: string): never {
  setAuditStatus({ kind: "tamper", reason, at: Date.now() });
  throw new TamperError(reason);
}

function bytesEq(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}
