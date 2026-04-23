import { sodium } from "./sodium";

// Asymmetric key wrapping via libsodium sealed boxes.
// Construction: X25519 ephemeral-static ECDH + XSalsa20-Poly1305 AEAD, with
// the nonce derived deterministically from the ephemeral and recipient keys.
// We use this to wrap per-file keys (FK) to each recipient's long-term pk_enc.
// Property: senders are anonymous (the ciphertext does not identify them),
// which matches our threat model — identity is asserted by the separate
// Ed25519-signed share record, not by the wrapped-key ciphertext.

export const KEYWRAP_PUBLIC_KEY_BYTES = 32;
export const KEYWRAP_PRIVATE_KEY_BYTES = 32;
export const KEYWRAP_OVERHEAD_BYTES = 48; // 32-byte ephemeral pubkey + 16-byte tag

export interface KeyWrapKeypair {
  publicKey: Uint8Array;
  privateKey: Uint8Array;
}

export async function generateKeyWrapKeypair(): Promise<KeyWrapKeypair> {
  const s = await sodium();
  const kp = s.crypto_box_keypair();
  return { publicKey: kp.publicKey, privateKey: kp.privateKey };
}

export async function wrap(
  plaintext: Uint8Array,
  recipientPublicKey: Uint8Array,
): Promise<Uint8Array> {
  if (recipientPublicKey.length !== KEYWRAP_PUBLIC_KEY_BYTES) {
    throw new Error(`wrap: recipientPublicKey must be ${KEYWRAP_PUBLIC_KEY_BYTES} bytes`);
  }
  const s = await sodium();
  return s.crypto_box_seal(plaintext, recipientPublicKey);
}

// Throws on failed decryption (bad tag / wrong recipient key).
export async function unwrap(
  ciphertext: Uint8Array,
  recipient: KeyWrapKeypair,
): Promise<Uint8Array> {
  if (recipient.publicKey.length !== KEYWRAP_PUBLIC_KEY_BYTES) {
    throw new Error(`unwrap: publicKey must be ${KEYWRAP_PUBLIC_KEY_BYTES} bytes`);
  }
  if (recipient.privateKey.length !== KEYWRAP_PRIVATE_KEY_BYTES) {
    throw new Error(`unwrap: privateKey must be ${KEYWRAP_PRIVATE_KEY_BYTES} bytes`);
  }
  const s = await sodium();
  return s.crypto_box_seal_open(ciphertext, recipient.publicKey, recipient.privateKey);
}
