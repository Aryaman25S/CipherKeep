// Pubkey pinning for the audit log. First-use trust:
//   - on first connect, the client takes whatever pubkey /api/audit/pubkey
//     returns and stores it in localStorage as the pinned value.
//   - on every subsequent visit, the client compares the server-returned
//     pubkey to the pinned value. A mismatch is a hard error (no silent
//     "trust the new one"); the user must clear the pin manually if they
//     intentionally rotated keys. This is what makes a malicious-server
//     post-pinning swap detectable.
//
// Same pattern as the last-seen STH in sth.ts.

import { base64urlToBytes, bytesEqual, bytesToBase64url } from "../crypto";

const KEY = "cipherkeep:audit_pubkey";

export function loadPinnedPubkey(): Uint8Array | null {
  const s = localStorage.getItem(KEY);
  if (!s) return null;
  try {
    return base64urlToBytes(s);
  } catch {
    return null;
  }
}

export function pinPubkey(pk: Uint8Array): void {
  if (pk.length !== 32) throw new Error("audit: pubkey must be 32 bytes");
  localStorage.setItem(KEY, bytesToBase64url(pk));
}

export function clearPinnedPubkey(): void {
  localStorage.removeItem(KEY);
}

/**
 * Reconcile the server-returned pubkey with the pinned one. On first
 * connect this pins TOFU and returns "first-use". Otherwise returns
 * "match" or "mismatch" — caller decides whether to abort or warn.
 */
export function reconcilePubkey(
  serverPubkey: Uint8Array,
): { kind: "first-use" } | { kind: "match" } | { kind: "mismatch"; pinned: Uint8Array } {
  const pinned = loadPinnedPubkey();
  if (pinned === null) {
    pinPubkey(serverPubkey);
    return { kind: "first-use" };
  }
  if (bytesEqual(pinned, serverPubkey)) return { kind: "match" };
  return { kind: "mismatch", pinned };
}
