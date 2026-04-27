// Thin fetch wrappers for the public /api/audit/* surface. These
// endpoints are deliberately unauthenticated — the only trust input is
// the pubkey the user pinned out-of-band — so we don't pass the session
// bearer here.

export interface PubkeyResponse {
  public_key: string; // base64url
}

export interface SignedSTHResponse {
  sth: string;       // base64url canonical-JSON bytes
  signature: string; // base64url Ed25519 sig
}

export interface InclusionProofResponse {
  leaf_index: number;
  tree_size: number;
  path: string[]; // base64url 32-byte sibling hashes, leaf-up
}

export interface ConsistencyProofResponse {
  from: number;
  to: number;
  path: string[];
}

export interface AuditEntryRow {
  leaf_index: number;
  leaf_hash: string;     // base64url SHA-256
  entry: string;         // base64url canonical-JSON entry bytes
  created_at: string;    // RFC3339
}

export interface AuditEntriesResponse {
  tree_size: number;
  entries: AuditEntryRow[];
}

async function getJSON<T>(url: string): Promise<T> {
  const r = await fetch(url);
  if (!r.ok) {
    throw new Error(`audit fetch ${url}: status=${r.status}`);
  }
  return (await r.json()) as T;
}

export const auditAPI = {
  pubkey(): Promise<PubkeyResponse> {
    return getJSON<PubkeyResponse>("/api/audit/pubkey");
  },
  sth(): Promise<SignedSTHResponse> {
    return getJSON<SignedSTHResponse>("/api/audit/sth");
  },
  inclusion(leafHashB64: string, treeSize: number): Promise<InclusionProofResponse> {
    const url = `/api/audit/proof/inclusion?leaf_hash=${encodeURIComponent(leafHashB64)}&tree_size=${treeSize}`;
    return getJSON<InclusionProofResponse>(url);
  },
  consistency(from: number, to: number): Promise<ConsistencyProofResponse> {
    return getJSON<ConsistencyProofResponse>(`/api/audit/proof/consistency?from=${from}&to=${to}`);
  },
  entries(from = 0, to = -1, limit = 100): Promise<AuditEntriesResponse> {
    const url = `/api/audit/entries?from=${from}&to=${to}&limit=${limit}`;
    return getJSON<AuditEntriesResponse>(url);
  },
};
