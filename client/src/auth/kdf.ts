import { sodium } from "../crypto/sodium";

// Password-stretching KDF for CipherKeep. Derives (AK, KEK) from password
// and per-user salt via Argon2id:
//
//     passKey = Argon2id(password, salt, 64 bytes)
//     AK      = passKey[:32]         sent to the server as the authenticator
//     KEK     = passKey[32:]         stays client-side; unwraps the MK
//
// The server never sees the password; it stores SHA-256(AK). See
// docs/adr/0002-opaque-for-auth.md for the full rationale and trade-offs.

export const AUTH_KEY_BYTES = 32;
export const KEK_BYTES = 32;
export const SALT_BYTES = 16;
const OUTPUT_BYTES = AUTH_KEY_BYTES + KEK_BYTES;

export interface DerivedKeys {
  /** 32-byte authenticator sent to the server. Server stores SHA-256(AK). */
  authKey: Uint8Array;
  /** 32-byte Key-Encryption Key; stays client-side and unwraps the MK. */
  kek: Uint8Array;
}

/**
 * Derives (AK, KEK) from password + salt using Argon2id at
 * `OPSLIMIT_INTERACTIVE`/`MEMLIMIT_INTERACTIVE`. Interactive cost
 * (~100 ms on modern hardware) is the appropriate tier for a login
 * that blocks the UI; SENSITIVE would make the page feel broken.
 */
export async function deriveAuthKeys(password: string, salt: Uint8Array): Promise<DerivedKeys> {
  if (salt.length !== SALT_BYTES) {
    throw new Error(`deriveAuthKeys: salt must be ${SALT_BYTES} bytes, got ${salt.length}`);
  }
  const s = await sodium();
  const passKey = s.crypto_pwhash(
    OUTPUT_BYTES,
    password,
    salt,
    s.crypto_pwhash_OPSLIMIT_INTERACTIVE,
    s.crypto_pwhash_MEMLIMIT_INTERACTIVE,
    s.crypto_pwhash_ALG_ARGON2ID13,
  );
  return {
    authKey: passKey.slice(0, AUTH_KEY_BYTES),
    kek: passKey.slice(AUTH_KEY_BYTES),
  };
}
