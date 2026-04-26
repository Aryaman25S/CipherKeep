// Orchestrates the registration and login flows by stitching together the
// KDF (kdf.ts), the long-term key hierarchy (keys.ts), and the API client.
// UI components call these functions and do not reach for `api.*` directly.

import { api, type LoginResponse, type MeResponse, type RegisterResponse } from "../api/client";
import { refreshSTH, verifyAppendedEntry } from "../audit";
import { base64urlToBytes, bytesToBase64url } from "../crypto";
import { deriveAuthKeys } from "./kdf";
import { createLongTermMaterial, unlockLongTermMaterial, type UnlockedMaterial } from "./keys";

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
