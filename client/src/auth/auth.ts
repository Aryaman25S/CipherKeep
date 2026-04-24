// Orchestrates the registration and login flows by stitching together the
// KDF (kdf.ts), the long-term key hierarchy (keys.ts), and the API client.
// UI components call these functions and do not reach for `api.*` directly.

import { api, type LoginResponse, type MeResponse, type RegisterResponse } from "../api/client";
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

  return api.post<RegisterResponse>("/auth/register", {
    username,
    auth_key: bytesToBase64url(authKey),
    wrapped_mk: bytesToBase64url(material.wrappedMK),
    wrapped_signing_key: bytesToBase64url(material.wrappedSigningKey),
    wrapped_enc_key: bytesToBase64url(material.wrappedEncKey),
    public_signing_key: bytesToBase64url(material.publicSigningKey),
    public_enc_key: bytesToBase64url(material.publicEncKey),
    pubkey_binding_signature: bytesToBase64url(material.pubkeyBindingSignature),
  });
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
