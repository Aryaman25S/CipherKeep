// Helpers that bridge the on-the-wire field shapes and our in-memory ones.
// The server and the client agree on these byte-exactly: the client
// canonicalizes JSON (RFC 8785) before signing, sends the canonical bytes
// in a header, and the server verifies the signature against those exact
// bytes — there is no cross-language re-canonicalization step.

import {
  AEAD_NONCE_BYTES,
  aeadDecrypt,
  aeadEncrypt,
  bytesToBase64url,
  bytesToHex,
  canonicalize,
  concatBytes,
  getRandomBytes,
  utf8Decode,
  utf8Encode,
} from "../crypto";
import { sign } from "../crypto/signing";
import type { FileMetadata } from "./types";

/** Per-file encrypted-metadata blob: nonce || AEAD(FK, JCS(metadata)). */
export async function encryptMetadata(metadata: FileMetadata, fk: Uint8Array): Promise<Uint8Array> {
  const plaintext = utf8Encode(canonicalize(metadata));
  const { nonce, ciphertext } = await aeadEncrypt(plaintext, null, fk);
  return concatBytes(nonce, ciphertext);
}

/** Inverse of encryptMetadata. Throws if the AEAD tag fails. */
export async function decryptMetadata(blob: Uint8Array, fk: Uint8Array): Promise<FileMetadata> {
  if (blob.length < AEAD_NONCE_BYTES) {
    throw new Error("decryptMetadata: blob too short");
  }
  const nonce = blob.slice(0, AEAD_NONCE_BYTES);
  const ct = blob.slice(AEAD_NONCE_BYTES);
  const plaintext = await aeadDecrypt(ct, nonce, null, fk);
  const parsed = JSON.parse(utf8Decode(plaintext));
  if (parsed?.v !== 1) {
    throw new Error("decryptMetadata: unknown version");
  }
  return parsed as FileMetadata;
}

/** Random 32-byte file_id rendered as 64 hex chars. Matches server validation. */
export function newFileID(): string {
  return bytesToHex(getRandomBytes(32));
}

export interface UploadEnvelope {
  v: 1;
  type: "upload";
  file_id: string;
  owner: string;
  encrypted_metadata: string;
  wrapped_fk_for_owner: string;
  ciphertext_hash: string;
  ciphertext_size: number;
}

/**
 * Build the canonical-JSON bytes the client signs and sends in the
 * X-CipherKeep-Envelope header. Returns the bytes and the base64url
 * form ready for the header value.
 */
export function buildEnvelopeBytes(env: UploadEnvelope): { bytes: Uint8Array; base64url: string } {
  const json = canonicalize(env);
  const bytes = utf8Encode(json);
  return { bytes, base64url: bytesToBase64url(bytes) };
}

/** Sign envelope bytes with the user's Ed25519 sk_sig and return base64url. */
export async function signEnvelope(bytes: Uint8Array, signPriv: Uint8Array): Promise<string> {
  const sig = await sign(bytes, signPriv);
  return bytesToBase64url(sig);
}
