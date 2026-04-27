// Typed HTTP client for the CipherKeep API. Everything lives under `/api/`
// (see server/internal/api/router.go). Binary fields on the wire are
// base64url-encoded without padding (Go `base64.RawURLEncoding`).

export class APIError extends Error {
  constructor(public status: number, public code: string, message: string) {
    super(message);
    this.name = "APIError";
  }
}

type RawJSON = Record<string, unknown>;

async function request<T>(path: string, init: RequestInit, bearer?: string): Promise<T> {
  const headers = new Headers(init.headers);
  if (!headers.has("content-type") && init.body) headers.set("content-type", "application/json");
  if (bearer) headers.set("authorization", `Bearer ${bearer}`);
  const r = await fetch("/api" + path, { ...init, headers });
  let parsed: RawJSON = {};
  try {
    parsed = (await r.json()) as RawJSON;
  } catch {
    /* allow empty body on 204-ish responses */
  }
  if (!r.ok) {
    const code = typeof parsed["code"] === "string" ? parsed["code"] : "unknown";
    const msg = typeof parsed["message"] === "string" ? parsed["message"] : r.statusText;
    throw new APIError(r.status, code, msg);
  }
  return parsed as T;
}

export const api = {
  post<T>(path: string, body: unknown, bearer?: string): Promise<T> {
    return request<T>(path, { method: "POST", body: JSON.stringify(body) }, bearer);
  },
  get<T>(path: string, bearer?: string): Promise<T> {
    return request<T>(path, { method: "GET" }, bearer);
  },
};

// ---- Auth endpoint schemas (match spec/openapi.yaml) ---------------------

export interface SaltResponse {
  salt: string;
}
export interface RegisterRequest {
  username: string;
  auth_key: string;
  wrapped_mk: string;
  wrapped_signing_key: string;
  wrapped_enc_key: string;
  public_signing_key: string;
  public_enc_key: string;
  pubkey_binding_signature: string;
}
export interface AuditEntrySummary {
  leaf_index: number;
  entry: string; // base64url canonical-JSON entry bytes
}

export interface RegisterResponse {
  user_id: string;
  audit?: AuditEntrySummary;
}
export interface LoginRequest {
  username: string;
  auth_key: string;
}
export interface LoginResponse {
  session_token: string;
  user_id: string;
  username: string;
  wrapped_mk: string;
  wrapped_signing_key: string;
  wrapped_enc_key: string;
}
export interface MeResponse {
  user_id: string;
  username: string;
  public_signing_key: string;
  public_enc_key: string;
}
export interface ChangePasswordRequest {
  old_auth_key: string;
  new_auth_key: string;
  new_wrapped_mk: string;
}
export interface ChangePasswordResponse {
  audit?: AuditEntrySummary;
}
export interface RotateOwnedFileUpdate {
  file_id: string;
  new_envelope: string;
  new_signature: string;
  new_wrapped_fk_for_owner: string;
}
export interface RotateShareUpdate {
  file_id: string;
  new_wrapped_fk_for_recipient: string;
}
export interface RotateKeysRequest {
  new_public_signing_key: string;
  new_public_enc_key: string;
  new_wrapped_signing_key: string;
  new_wrapped_enc_key: string;
  new_pubkey_binding_signature: string;
  transition_signature: string;
  owned_file_updates: RotateOwnedFileUpdate[];
  share_recipient_updates: RotateShareUpdate[];
}
export interface RotateKeysResponse {
  audit?: AuditEntrySummary;
}

// ---- Public-profile lookup (sharing) -------------------------------------

export interface PublicProfile {
  user_id: string;
  username: string;
  public_signing_key: string;
  public_enc_key: string;
  pubkey_binding_signature: string;
}
