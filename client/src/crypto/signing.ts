import { sodium } from "./sodium";

// Ed25519 detached signatures. Used on every audit-log-bearing action
// (share records, key-rotation transitions, upload metadata).

export const SIGNING_PUBLIC_KEY_BYTES = 32;
export const SIGNING_PRIVATE_KEY_BYTES = 64;
export const SIGNATURE_BYTES = 64;

export interface SigningKeypair {
  publicKey: Uint8Array;
  privateKey: Uint8Array;
}

export async function generateSigningKeypair(): Promise<SigningKeypair> {
  const s = await sodium();
  const kp = s.crypto_sign_keypair();
  return { publicKey: kp.publicKey, privateKey: kp.privateKey };
}

/** Ed25519 key derivation from a 32-byte seed (RFC 8032 §5.1.5). */
export async function signingKeypairFromSeed(seed: Uint8Array): Promise<SigningKeypair> {
  if (seed.length !== 32) {
    throw new Error(`signingKeypairFromSeed: seed must be 32 bytes, got ${seed.length}`);
  }
  const s = await sodium();
  const kp = s.crypto_sign_seed_keypair(seed);
  return { publicKey: kp.publicKey, privateKey: kp.privateKey };
}

export async function sign(message: Uint8Array, privateKey: Uint8Array): Promise<Uint8Array> {
  if (privateKey.length !== SIGNING_PRIVATE_KEY_BYTES) {
    throw new Error(`sign: privateKey must be ${SIGNING_PRIVATE_KEY_BYTES} bytes`);
  }
  const s = await sodium();
  return s.crypto_sign_detached(message, privateKey);
}

export async function verify(
  signature: Uint8Array,
  message: Uint8Array,
  publicKey: Uint8Array,
): Promise<boolean> {
  if (publicKey.length !== SIGNING_PUBLIC_KEY_BYTES) {
    throw new Error(`verify: publicKey must be ${SIGNING_PUBLIC_KEY_BYTES} bytes`);
  }
  if (signature.length !== SIGNATURE_BYTES) return false;
  const s = await sodium();
  return s.crypto_sign_verify_detached(signature, message, publicKey);
}
