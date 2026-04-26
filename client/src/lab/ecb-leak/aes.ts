// Lab-only AES helpers. *Intentionally* exposes ECB mode — that is the
// whole point of this demo. The lab module is firewalled from the
// production crypto module by the cipherkeep/lab-boundary ESLint rule
// (see client/eslint.config.js); production code cannot accidentally
// reach for any of this.
//
// We use @noble/ciphers' AES rather than libsodium's XChaCha20-Poly1305
// (which is what the rest of CipherKeep uses) for two reasons:
//   1. WebCrypto refuses to expose AES-ECB at all, by design — exactly
//      because exposing it lets developers shoot themselves in the foot.
//      The lab is precisely where we *want* that footgun visible.
//   2. We want the visualization to be over a fixed 16-byte block size,
//      so the side-by-side images line up.
//
// Padding is disabled on both modes so the ciphertext byte count equals
// the plaintext byte count — image dimensions match across all three
// panels.

import { cbc, ecb } from "@noble/ciphers/aes.js";

export const AES_BLOCK_BYTES = 16;
export const AES_KEY_BYTES = 16; // AES-128 is fine for a teaching demo
export const AES_IV_BYTES = 16;

/**
 * Encrypt `plaintext` (must be a multiple of 16 bytes) under AES-ECB.
 * Each 16-byte block is encrypted independently with no chaining and no
 * padding. Identical plaintext blocks produce IDENTICAL ciphertext blocks
 * — that's the leak this demo is built around.
 */
export function aesEcbEncrypt(key: Uint8Array, plaintext: Uint8Array): Uint8Array {
  assertBlockAligned(plaintext, "aesEcbEncrypt");
  return ecb(key, { disablePadding: true }).encrypt(plaintext);
}

/**
 * Encrypt `plaintext` (must be a multiple of 16 bytes) under AES-CBC
 * with the given IV. Each block is XORed with the previous block's
 * ciphertext before encryption, so identical plaintext blocks produce
 * different ciphertext blocks (with overwhelming probability). With a
 * fresh random IV the ciphertext is indistinguishable from random.
 */
export function aesCbcEncrypt(
  key: Uint8Array,
  iv: Uint8Array,
  plaintext: Uint8Array,
): Uint8Array {
  assertBlockAligned(plaintext, "aesCbcEncrypt");
  if (iv.length !== AES_IV_BYTES) {
    throw new Error(`aesCbcEncrypt: iv must be ${AES_IV_BYTES} bytes, got ${iv.length}`);
  }
  return cbc(key, iv, { disablePadding: true }).encrypt(plaintext);
}

function assertBlockAligned(b: Uint8Array, fn: string): void {
  if (b.length % AES_BLOCK_BYTES !== 0) {
    throw new Error(
      `${fn}: plaintext length must be a multiple of ${AES_BLOCK_BYTES}, got ${b.length}`,
    );
  }
}
