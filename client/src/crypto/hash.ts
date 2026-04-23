import { concatBytes, utf8Encode } from "./bytes";

// SHA-256 via WebCrypto. One-shot only; we deliberately do not expose a
// streaming update/finalize API because nothing in CipherKeep needs one and
// streaming hashes are an easy place to forget the finalize step.

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  // Cast: TS 5.7+ requires `BufferSource` backed by `ArrayBuffer` specifically,
  // but any Uint8Array satisfies this at runtime. Same pattern in kdf.ts.
  const buf = await crypto.subtle.digest("SHA-256", data as BufferSource);
  return new Uint8Array(buf);
}

// Domain-separated hash: SHA-256(tag || p1 || p2 || …). The tag is always a
// string of the form "cipherkeep/v1/<purpose>"; see docs/crypto-spec.md §4.
export async function taggedHash(tag: string, ...parts: Uint8Array[]): Promise<Uint8Array> {
  return sha256(concatBytes(utf8Encode(tag), ...parts));
}
