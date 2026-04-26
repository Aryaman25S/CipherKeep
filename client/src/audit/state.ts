// Global state for the client-side audit-log verifier. The UI subscribes
// via `subscribeAuditStatus` and re-renders when verification flips
// between verified / tamper / unknown. Updates are pushed by the audit
// orchestration (sth.ts, verify.ts) — UI components are read-only.

export interface VerifiedSTH {
  bytes: Uint8Array;     // raw signed bytes (used for further verification)
  signature: Uint8Array; // Ed25519 sig over `bytes`
  treeSize: number;
  rootHash: Uint8Array;  // 32-byte root, decoded from STH bytes
  timestamp: string;     // RFC 3339 from STH bytes
}

export type AuditStatus =
  | { kind: "unknown" }
  | { kind: "verified"; sth: VerifiedSTH; at: number }
  | { kind: "tamper"; reason: string; at: number };

let current: AuditStatus = { kind: "unknown" };
const listeners = new Set<() => void>();

export function getAuditStatus(): AuditStatus {
  return current;
}

export function setAuditStatus(s: AuditStatus): void {
  current = s;
  for (const l of listeners) l();
}

export function subscribeAuditStatus(l: () => void): () => void {
  listeners.add(l);
  return () => listeners.delete(l);
}
