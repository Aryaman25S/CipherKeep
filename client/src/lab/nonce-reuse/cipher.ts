// Lab-only stream-cipher helpers. Real ChaCha20 from @noble/ciphers.
// Production code must NOT import from here — use the AEAD path in
// src/crypto/aead.ts instead. The whole point of this file is to expose
// the raw stream-cipher primitive so we can demonstrate the disaster
// that follows from reusing a (key, nonce) pair across two messages.

import { chacha20 } from "@noble/ciphers/chacha.js";

export const CHACHA_KEY_BYTES = 32;
export const CHACHA_NONCE_BYTES = 12; // IETF ChaCha20

/**
 * Raw ChaCha20: ciphertext = plaintext XOR keystream(key, nonce). Same
 * function works for encrypt and decrypt because the operation is its
 * own inverse. This is the building block — production code never sees
 * this without a Poly1305 tag wrapped around it.
 */
export function chacha20Encrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
): Uint8Array {
  if (key.length !== CHACHA_KEY_BYTES) {
    throw new Error(`chacha20Encrypt: key must be ${CHACHA_KEY_BYTES} bytes`);
  }
  if (nonce.length !== CHACHA_NONCE_BYTES) {
    throw new Error(`chacha20Encrypt: nonce must be ${CHACHA_NONCE_BYTES} bytes`);
  }
  return chacha20(key, nonce, plaintext);
}

/** Byte-wise XOR. Returns the longer-length truncated to the shorter. */
export function xorBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  const n = Math.min(a.length, b.length);
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) out[i] = a[i] ^ b[i];
  return out;
}
