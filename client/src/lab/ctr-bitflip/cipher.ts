// Lab-only AES helpers for the bit-flip demo. CTR is exposed without a
// MAC on purpose — without authentication, an attacker who sees a
// ciphertext can pick the plaintext bytes they want it to decrypt to.
// Side-by-side we expose AES-GCM, which is exactly the same primitive
// (CTR over AES with a counter) PLUS a Poly1305-style auth tag. The
// auth tag is the entire reason CipherKeep never ships unauthenticated
// modes.

import { ctr, gcm } from "@noble/ciphers/aes.js";

export const AES_KEY_BYTES = 32;
export const CTR_NONCE_BYTES = 16;
export const GCM_NONCE_BYTES = 12;

/**
 * AES-CTR — no MAC. ciphertext = plaintext XOR keystream(K, nonce).
 * Encrypt and decrypt are the same operation (CTR is a stream cipher).
 */
export function aesCtrEncrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  data: Uint8Array,
): Uint8Array {
  if (key.length !== AES_KEY_BYTES) {
    throw new Error(`aesCtrEncrypt: key must be ${AES_KEY_BYTES} bytes`);
  }
  if (nonce.length !== CTR_NONCE_BYTES) {
    throw new Error(`aesCtrEncrypt: nonce must be ${CTR_NONCE_BYTES} bytes`);
  }
  return ctr(key, nonce).encrypt(data);
}

export const aesCtrDecrypt = aesCtrEncrypt; // CTR is symmetric.

/**
 * AES-GCM (authenticated). Encrypt prepends/appends a 16-byte tag the
 * decryptor verifies. Any change to the ciphertext or tag fails the
 * verification — decrypt throws.
 */
export function aesGcmEncrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
): Uint8Array {
  if (key.length !== AES_KEY_BYTES) {
    throw new Error(`aesGcmEncrypt: key must be ${AES_KEY_BYTES} bytes`);
  }
  if (nonce.length !== GCM_NONCE_BYTES) {
    throw new Error(`aesGcmEncrypt: nonce must be ${GCM_NONCE_BYTES} bytes`);
  }
  return gcm(key, nonce).encrypt(plaintext);
}

/**
 * Returns null (rather than throwing) on tag failure — easier for the
 * demo UI to render "DECRYPTION FAILED" without a try/catch boundary.
 */
export function aesGcmDecrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
): Uint8Array | null {
  try {
    return gcm(key, nonce).decrypt(ciphertext);
  } catch {
    return null;
  }
}

/** XOR two equal-length byte arrays. Truncates to the shorter length. */
export function xorBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  const n = Math.min(a.length, b.length);
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) out[i] = a[i] ^ b[i];
  return out;
}

/**
 * Apply a per-byte XOR delta to a ciphertext at offset 0. Used by the
 * demo to forge a "target plaintext": delta = P_original XOR P_target,
 * applied to the CTR ciphertext, decrypts to P_target exactly.
 */
export function applyDeltaAtZero(ct: Uint8Array, delta: Uint8Array): Uint8Array {
  const out = new Uint8Array(ct);
  const n = Math.min(out.length, delta.length);
  for (let i = 0; i < n; i++) out[i] ^= delta[i];
  return out;
}
