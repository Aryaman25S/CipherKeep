// In-memory session state. The bearer token is persisted to localStorage so
// a page refresh keeps the user "logged in" for read-only endpoints like
// /api/me. The unlocked key material (MK, private keys) is *not* persisted:
// a refresh drops it, and the user must re-enter their password to get it
// back. This is a deliberate trade-off: keeping the MK on disk would weaken
// the device-compromise story in docs/threat-model.md §3 (A4).

import type { UnlockedMaterial } from "./keys";

const TOKEN_KEY = "cipherkeep:session_token";

export interface Session {
  userID: string;
  username: string;
  sessionToken: string;
  /** Present right after login/register; undefined after a page refresh. */
  material?: UnlockedMaterial;
}

let current: Session | null = null;
const listeners = new Set<() => void>();

export function getSession(): Session | null {
  return current;
}

export function setSession(s: Session | null): void {
  current = s;
  if (s) localStorage.setItem(TOKEN_KEY, s.sessionToken);
  else localStorage.removeItem(TOKEN_KEY);
  for (const l of listeners) l();
}

export function subscribeSession(l: () => void): () => void {
  listeners.add(l);
  return () => listeners.delete(l);
}

export function loadPersistedToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}
