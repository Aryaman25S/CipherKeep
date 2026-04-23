import { sodium } from "./sodium";
import { getRandomBytes } from "./random";

// One-shot authenticated encryption with XChaCha20-Poly1305 (IETF).
// Key: 256 bits. Nonce: 192 bits — random nonces collide with negligible
// probability, which is why we chose the extended-nonce variant over plain
// ChaCha20-Poly1305 (RFC 8439)'s 96-bit nonce.

export const AEAD_KEY_BYTES = 32;
export const AEAD_NONCE_BYTES = 24;
export const AEAD_TAG_BYTES = 16;

export interface AeadCiphertext {
  nonce: Uint8Array;
  ciphertext: Uint8Array;
}

export async function aeadEncrypt(
  plaintext: Uint8Array,
  aad: Uint8Array | null,
  key: Uint8Array,
  nonce?: Uint8Array,
): Promise<AeadCiphertext> {
  if (key.length !== AEAD_KEY_BYTES) {
    throw new Error(`aeadEncrypt: key must be ${AEAD_KEY_BYTES} bytes, got ${key.length}`);
  }
  const n = nonce ?? getRandomBytes(AEAD_NONCE_BYTES);
  if (n.length !== AEAD_NONCE_BYTES) {
    throw new Error(`aeadEncrypt: nonce must be ${AEAD_NONCE_BYTES} bytes, got ${n.length}`);
  }
  const s = await sodium();
  const ct = s.crypto_aead_xchacha20poly1305_ietf_encrypt(plaintext, aad, null, n, key);
  return { nonce: n, ciphertext: ct };
}

// Decryption throws on tag mismatch; that is the behavior the rest of the
// code assumes. Callers must not catch-and-ignore this exception; bubble up.
export async function aeadDecrypt(
  ciphertext: Uint8Array,
  nonce: Uint8Array,
  aad: Uint8Array | null,
  key: Uint8Array,
): Promise<Uint8Array> {
  if (key.length !== AEAD_KEY_BYTES) {
    throw new Error(`aeadDecrypt: key must be ${AEAD_KEY_BYTES} bytes, got ${key.length}`);
  }
  if (nonce.length !== AEAD_NONCE_BYTES) {
    throw new Error(`aeadDecrypt: nonce must be ${AEAD_NONCE_BYTES} bytes, got ${nonce.length}`);
  }
  const s = await sodium();
  return s.crypto_aead_xchacha20poly1305_ietf_decrypt(null, ciphertext, aad, nonce, key);
}
