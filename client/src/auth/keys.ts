// Long-term key hierarchy for CipherKeep. See docs/crypto-spec.md §2.2.
//
// On registration, a fresh user gets:
//   MK              256-bit random master key
//   (sk_sig, pk_sig) Ed25519 signing keypair
//   (sk_enc, pk_enc) X25519 key-wrapping keypair
//
// The server receives, in order:
//   wrappedMK        AEAD(KEK, MK)
//   wrappedSigKey    AEAD(MK, sk_sig)
//   wrappedEncKey    AEAD(MK, sk_enc)
//   pk_sig, pk_enc   in the clear
//   bindingSig       Ed25519 sig over (pk_sig || pk_enc) under sk_sig, so a
//                    malicious server cannot serve a forged pk_enc to Alice
//                    for a user who has only ever published pk_sig.
//
// On login, the client receives the wrapped blobs back and unwraps them in
// reverse order using the KEK derived from the login password.

import {
  aeadDecrypt,
  aeadEncrypt,
  AEAD_NONCE_BYTES,
  concatBytes,
  generateKeyWrapKeypair,
  generateSigningKeypair,
  getRandomBytes,
  sign,
  type KeyWrapKeypair,
  type SigningKeypair,
} from "../crypto";

export const MK_BYTES = 32;

/** Prepend the AEAD nonce to the ciphertext so the server stores a single opaque blob. */
async function wrapBlob(plaintext: Uint8Array, key: Uint8Array): Promise<Uint8Array> {
  const { nonce, ciphertext } = await aeadEncrypt(plaintext, null, key);
  return concatBytes(nonce, ciphertext);
}

/** Split the nonce off the front and AEAD-decrypt the remainder. */
async function unwrapBlob(blob: Uint8Array, key: Uint8Array): Promise<Uint8Array> {
  if (blob.length < AEAD_NONCE_BYTES) {
    throw new Error(`unwrapBlob: blob too short (${blob.length} < ${AEAD_NONCE_BYTES})`);
  }
  const nonce = blob.slice(0, AEAD_NONCE_BYTES);
  const ciphertext = blob.slice(AEAD_NONCE_BYTES);
  return aeadDecrypt(ciphertext, nonce, null, key);
}

export interface LongTermMaterial {
  mk: Uint8Array;
  signingKeypair: SigningKeypair;
  encKeypair: KeyWrapKeypair;
  wrappedMK: Uint8Array;
  wrappedSigningKey: Uint8Array;
  wrappedEncKey: Uint8Array;
  publicSigningKey: Uint8Array;
  publicEncKey: Uint8Array;
  pubkeyBindingSignature: Uint8Array;
}

/**
 * Generates fresh long-term key material for a new registration and returns
 * both the private in-memory values (caller keeps until logout) and the
 * wire-safe wrapped blobs (sent to the server).
 */
export async function createLongTermMaterial(kek: Uint8Array): Promise<LongTermMaterial> {
  const mk = getRandomBytes(MK_BYTES);
  const signingKeypair = await generateSigningKeypair();
  const encKeypair = await generateKeyWrapKeypair();

  const bindingMsg = concatBytes(signingKeypair.publicKey, encKeypair.publicKey);
  const pubkeyBindingSignature = await sign(bindingMsg, signingKeypair.privateKey);

  const wrappedMK = await wrapBlob(mk, kek);
  const wrappedSigningKey = await wrapBlob(signingKeypair.privateKey, mk);
  const wrappedEncKey = await wrapBlob(encKeypair.privateKey, mk);

  return {
    mk,
    signingKeypair,
    encKeypair,
    wrappedMK,
    wrappedSigningKey,
    wrappedEncKey,
    publicSigningKey: signingKeypair.publicKey,
    publicEncKey: encKeypair.publicKey,
    pubkeyBindingSignature,
  };
}

export interface UnlockedMaterial {
  mk: Uint8Array;
  signingKeypair: SigningKeypair;
  encKeypair: KeyWrapKeypair;
}

/**
 * Inverts `createLongTermMaterial`: given the wrapped blobs and the KEK
 * from a fresh Argon2id derivation, recover MK and both keypairs.
 */
export async function unlockLongTermMaterial(params: {
  kek: Uint8Array;
  wrappedMK: Uint8Array;
  wrappedSigningKey: Uint8Array;
  wrappedEncKey: Uint8Array;
}): Promise<UnlockedMaterial> {
  // If the password was wrong, AEAD tag fails here. The server already
  // accepted the AK — but AK and KEK come from the same Argon2id output,
  // so a successful server check implies a correct KEK. We defend anyway:
  // a server that returned someone else's wrapped material (a malicious
  // response) would trip the AEAD tag check and throw.
  const mk = await unwrapBlob(params.wrappedMK, params.kek);
  const skSig = await unwrapBlob(params.wrappedSigningKey, mk);
  const skEnc = await unwrapBlob(params.wrappedEncKey, mk);
  // libsodium stores Ed25519 private keys as 64 bytes (seed || pubkey) and
  // X25519 private keys as 32 bytes. We recover the pubkeys from the known
  // structure: Ed25519's last 32 bytes are the pubkey; for X25519 we derive
  // from the private key via scalar mult.
  const pkSig = skSig.slice(32);
  const pkEnc = await scalarBasePointX25519(skEnc);
  return {
    mk,
    signingKeypair: { privateKey: skSig, publicKey: pkSig },
    encKeypair: { privateKey: skEnc, publicKey: pkEnc },
  };
}

async function scalarBasePointX25519(privateKey: Uint8Array): Promise<Uint8Array> {
  const { sodium } = await import("../crypto/sodium");
  const s = await sodium();
  return s.crypto_scalarmult_base(privateKey);
}

/**
 * Re-wraps an in-memory MK under a fresh KEK. Used by the password-change
 * flow: the server's stored wrappedMK is replaced with the output of this
 * function, while every wrappedSigningKey, wrappedEncKey, and wrappedFK
 * (which are keyed by MK or pk_enc, not KEK) keeps its existing ciphertext.
 */
export async function rewrapMK(mk: Uint8Array, newKek: Uint8Array): Promise<Uint8Array> {
  return wrapBlob(mk, newKek);
}
