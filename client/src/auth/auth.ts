// Orchestrates the registration and login flows by stitching together the
// KDF (kdf.ts), the long-term key hierarchy (keys.ts), and the API client.
// UI components call these functions and do not reach for `api.*` directly.

import {
  api,
  type ChangePasswordResponse,
  type LoginResponse,
  type MeResponse,
  type RegisterResponse,
} from "../api/client";
import { refreshSTH, verifyAppendedEntry } from "../audit";
import { base64urlToBytes, bytesToBase64url } from "../crypto";
import { deriveAuthKeys } from "./kdf";
import {
  createLongTermMaterial,
  rewrapMK,
  unlockLongTermMaterial,
  type UnlockedMaterial,
} from "./keys";
import type { Session } from "./session";

export interface AuthenticatedSession {
  userID: string;
  username: string;
  sessionToken: string;
  material: UnlockedMaterial;
}

async function fetchSalt(username: string): Promise<Uint8Array> {
  const { salt } = await api.post<{ salt: string }>("/auth/salt", { username });
  return base64urlToBytes(salt);
}

export async function register(username: string, password: string): Promise<RegisterResponse> {
  const salt = await fetchSalt(username);
  const { authKey, kek } = await deriveAuthKeys(password, salt);
  const material = await createLongTermMaterial(kek);

  const resp = await api.post<RegisterResponse>("/auth/register", {
    username,
    auth_key: bytesToBase64url(authKey),
    wrapped_mk: bytesToBase64url(material.wrappedMK),
    wrapped_signing_key: bytesToBase64url(material.wrappedSigningKey),
    wrapped_enc_key: bytesToBase64url(material.wrappedEncKey),
    public_signing_key: bytesToBase64url(material.publicSigningKey),
    public_enc_key: bytesToBase64url(material.publicEncKey),
    pubkey_binding_signature: bytesToBase64url(material.pubkeyBindingSignature),
  });
  // Verify the server actually appended a user_registered leaf and that
  // it's included in a fresh STH signed under the pinned audit pubkey.
  // Best-effort: a tamper signal flips global audit state; we don't
  // block registration since the user is already in the store.
  if (resp.audit) {
    try {
      await verifyAppendedEntry(resp.audit);
    } catch {
      /* state already updated to "tamper"; UI surfaces it */
    }
  }
  return resp;
}

export async function login(username: string, password: string): Promise<AuthenticatedSession> {
  const salt = await fetchSalt(username);
  const { authKey, kek } = await deriveAuthKeys(password, salt);
  const resp = await api.post<LoginResponse>("/auth/login", {
    username,
    auth_key: bytesToBase64url(authKey),
  });
  const material = await unlockLongTermMaterial({
    kek,
    wrappedMK: base64urlToBytes(resp.wrapped_mk),
    wrappedSigningKey: base64urlToBytes(resp.wrapped_signing_key),
    wrappedEncKey: base64urlToBytes(resp.wrapped_enc_key),
  });
  // No new audit leaf is produced on login (registration already did),
  // but we still refresh the STH so the persistent indicator is fresh
  // and any rollback since the last login is detectable.
  try {
    await refreshSTH();
  } catch {
    /* tamper status already updated */
  }
  return {
    userID: resp.user_id,
    username: resp.username,
    sessionToken: resp.session_token,
    material,
  };
}

export async function fetchMe(sessionToken: string): Promise<MeResponse> {
  return api.get<MeResponse>("/me", sessionToken);
}

/**
 * Changes the user's password.
 *
 * Re-derives (AK_old, KEK_old) and (AK_new, KEK_new) from the same per-user
 * salt. Re-wraps the in-memory MK under KEK_new and POSTs (AK_old, AK_new,
 * wrappedMK_new) to the server. MK itself is unchanged, so wrappedSigningKey,
 * wrappedEncKey, and every wrappedFK on owned/shared files remain valid; the
 * user does not lose access to their files.
 *
 * Existing session tokens are NOT invalidated by design — see
 * server/internal/api/handlers.go:changePassword for the rationale.
 */
export async function changePassword(
  session: Session,
  oldPassword: string,
  newPassword: string,
): Promise<ChangePasswordResponse> {
  if (!session.material) {
    throw new Error("changePassword: session is locked; log in again before changing the password");
  }
  const salt = await fetchSalt(session.username);
  const { authKey: oldAK } = await deriveAuthKeys(oldPassword, salt);
  const { authKey: newAK, kek: newKEK } = await deriveAuthKeys(newPassword, salt);
  const newWrappedMK = await rewrapMK(session.material.mk, newKEK);
  const resp = await api.post<ChangePasswordResponse>(
    "/auth/change-password",
    {
      old_auth_key: bytesToBase64url(oldAK),
      new_auth_key: bytesToBase64url(newAK),
      new_wrapped_mk: bytesToBase64url(newWrappedMK),
    },
    session.sessionToken,
  );
  if (resp.audit) {
    try {
      await verifyAppendedEntry(resp.audit);
    } catch {
      /* tamper status flips globally; UI surfaces it */
    }
  }
  return resp;
}
