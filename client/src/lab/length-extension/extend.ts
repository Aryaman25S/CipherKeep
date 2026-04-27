// The length-extension attack itself.
//
// Premise: a server "MACs" messages by concatenating a secret K with
// the message m and hashing — T = SHA-256(K || m). The construction
// looks like a MAC but isn't: SHA-256 is Merkle-Damgård, and its
// final state IS the digest. Given (m, T) and the byte-length of K,
// an attacker can:
//
//   1. Compute the glue padding p that SHA-256 appended after K || m
//      to push it to a 64-byte boundary.
//   2. Use T as the running state of SHA-256 and continue compressing
//      a chosen suffix s.
//   3. Output the new state as T'.
//
// The verifier, who recomputes SHA-256(K || m'), where m' = m || p || s,
// gets exactly T'. The forgery is valid even though the attacker
// never learned K.

import { sha256, sha256ContinueFromDigest, sha256GluePadding } from "./sha256";

export interface ExtendedForgery {
  /** The full extended message the verifier will re-MAC, as bytes. */
  extendedMessage: Uint8Array;
  /** The forged tag the verifier will compute on it. */
  forgedTag: Uint8Array;
  /** The glue-padding bytes the attacker had to insert between m and s. */
  gluePadding: Uint8Array;
}

/**
 * Forge a length-extension attack. Caller supplies the original
 * message bytes, the original tag, the byte-length of the secret K
 * (the only thing the attacker needs to know about K), and the suffix
 * they want appended. Returns the bytes the verifier should be sent
 * and the forged tag.
 */
export function forgeLengthExtension(
  originalMessage: Uint8Array,
  originalTag: Uint8Array,
  secretLengthBytes: number,
  suffix: Uint8Array,
): ExtendedForgery {
  const gluePadding = sha256GluePadding(secretLengthBytes + originalMessage.length);
  // The attacker's "extended" message that the verifier will re-MAC:
  //   m' = m || gluePadding || suffix
  const extendedMessage = concat(originalMessage, gluePadding, suffix);
  // K || m || gluePadding is a multiple of 64 bytes; that's how much
  // SHA-256 had absorbed when it produced `originalTag`. Continue
  // from there with `suffix`.
  const absorbed = secretLengthBytes + originalMessage.length + gluePadding.length;
  const forgedTag = sha256ContinueFromDigest(originalTag, absorbed, suffix);
  return { extendedMessage, forgedTag, gluePadding };
}

/**
 * Compute the broken "MAC" the demo's server runs. Returns SHA-256(K || m).
 * This construction is what the demo is showing is unsafe.
 */
export function brokenMac(secret: Uint8Array, message: Uint8Array): Uint8Array {
  return sha256(concat(secret, message));
}

function concat(...parts: Uint8Array[]): Uint8Array {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}
