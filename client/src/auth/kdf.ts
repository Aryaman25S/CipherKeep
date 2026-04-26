import { argon2idAsync } from "@noble/hashes/argon2.js";
import { utf8Encode } from "../crypto/bytes";

// Password-stretching KDF for CipherKeep. Derives (AK, KEK) from password
// and per-user salt via Argon2id:
//
//     passKey = Argon2id(password, salt, 64 bytes)
//     AK      = passKey[:32]         sent to the server as the authenticator
//     KEK     = passKey[32:]         stays client-side; unwraps the MK
//
// The server never sees the password; it stores SHA-256(AK). See
// docs/adr/0002-opaque-for-auth.md for the rationale and trade-offs.
//
// Implementation note: we use @noble/hashes' pure-JS Argon2id rather than
// libsodium's WASM crypto_pwhash. The WASM build of libsodium-wrappers-sumo
// 0.7.15 was observed to produce non-deterministic output for identical
// (password, salt) pairs in some browsers — same `passwordBytes`, same
// salt, same byteLength=64 output buffer, but different bytes between two
// successive calls in a single page session, with only a handful of bytes
// stable. Noble's implementation is deterministic, browser/node-identical,
// and well-audited (Paul Miller). See the kdf.test.ts regression and the
// console-logged repro from 2026-04-24.

export const AUTH_KEY_BYTES = 32;
export const KEK_BYTES = 32;
export const SALT_BYTES = 16;
const OUTPUT_BYTES = AUTH_KEY_BYTES + KEK_BYTES;

// OWASP "second-tier" Argon2id parameters for password hashing
// (m=9216 KiB, t=3, p=1). Strong enough to make per-guess offline cost
// meaningful, fast enough that pure-JS in a browser tab returns in
// under a second on a typical laptop.
const ARGON2_PARAMS = { t: 3, m: 9216, p: 1, dkLen: OUTPUT_BYTES } as const;

export interface DerivedKeys {
  /** 32-byte authenticator sent to the server. Server stores SHA-256(AK). */
  authKey: Uint8Array;
  /** 32-byte Key-Encryption Key; stays client-side and unwraps the MK. */
  kek: Uint8Array;
}

/**
 * Derives (AK, KEK) from password + salt using Argon2id.
 * Cost: ~9 MiB / 3 passes (OWASP second-tier). Returns in <1s on typical
 * hardware; the page yields to the event loop while the algorithm runs.
 */
export async function deriveAuthKeys(password: string, salt: Uint8Array): Promise<DerivedKeys> {
  if (salt.length !== SALT_BYTES) {
    throw new Error(`deriveAuthKeys: salt must be ${SALT_BYTES} bytes, got ${salt.length}`);
  }
  const passwordBytes = utf8Encode(password);
  const passKey = await argon2idAsync(passwordBytes, salt, ARGON2_PARAMS);
  // Slices are independent buffers in the noble implementation — but be
  // explicit for readers who skim and use the same Uint8Array.from idiom
  // we'd want elsewhere.
  return {
    authKey: Uint8Array.from(passKey.subarray(0, AUTH_KEY_BYTES)),
    kek: Uint8Array.from(passKey.subarray(AUTH_KEY_BYTES)),
  };
}
