// Unauthenticated X25519 Diffie–Hellman with a network attacker.
//
// Anonymous DH gives Alice and Bob a shared secret IF they know they're
// talking to each other. They don't. An attacker on the wire can perform
// a separate handshake with each of them, ending up with two shared
// secrets — one with Alice, one with Bob — and shuttle re-encrypted
// messages between the two ends. Neither side can detect this from the
// DH output alone, because every X25519 public key is structurally
// indistinguishable from any other.
//
// The fix is signing the DH share against a long-term identity key the
// peer already trusts (out of band: a fingerprint, certificate, key
// transparency log, manual exchange). The attacker can't forge the
// signature on the substituted DH key, so the peer rejects.
//
// Files in this directory:
//   - dh.ts            — primitives + a single `runHandshake` that
//                        models the attacker's substitution and the
//                        downstream message exchange.
//   - dh.test.ts       — meta-test asserting the unsigned attack
//                        succeeds and the signed handshake rejects.
//   - DhMitmDemo.tsx   — interactive UI.
//
// Production CipherKeep does X25519 (sealed boxes) for key wrapping and
// Ed25519 for share signatures. The MitM defense in production is the
// signature on the share record + audit-log pinning of `pk_sig` for
// each user — the same shape as `runHandshake({ signed: true })`.

import _sodium from "libsodium-wrappers-sumo";
import { generateSigningKeypair, sign, verify } from "../../crypto";
import type { SigningKeypair } from "../../crypto/signing";

let cachedSodium: typeof _sodium | null = null;
async function S(): Promise<typeof _sodium> {
  if (cachedSodium) return cachedSodium;
  await _sodium.ready;
  cachedSodium = _sodium;
  return cachedSodium;
}

export const DH_PUBLIC_KEY_BYTES = 32;
export const DH_PRIVATE_KEY_BYTES = 32;
export const DH_SHARED_SECRET_BYTES = 32;

export interface DhKeypair {
  publicKey: Uint8Array;
  privateKey: Uint8Array;
}

export async function generateDhKeypair(): Promise<DhKeypair> {
  const s = await S();
  const kp = s.crypto_box_keypair();
  return { publicKey: kp.publicKey, privateKey: kp.privateKey };
}

/** Raw X25519 scalar multiplication. Output is the 32-byte shared
 * secret — usually NOT used directly as a symmetric key (variable
 * length, low entropy in some bits); pass it through a KDF. */
export async function dhShared(
  privateKey: Uint8Array,
  peerPublicKey: Uint8Array,
): Promise<Uint8Array> {
  if (privateKey.length !== DH_PRIVATE_KEY_BYTES) {
    throw new Error(`dhShared: privateKey must be ${DH_PRIVATE_KEY_BYTES} bytes`);
  }
  if (peerPublicKey.length !== DH_PUBLIC_KEY_BYTES) {
    throw new Error(`dhShared: peerPublicKey must be ${DH_PUBLIC_KEY_BYTES} bytes`);
  }
  const s = await S();
  return s.crypto_scalarmult(privateKey, peerPublicKey);
}

/** SHA-256 over a domain tag and the DH shared secret → 32-byte AEAD key. */
export async function deriveAeadKey(secret: Uint8Array): Promise<Uint8Array> {
  const s = await S();
  const tag = new TextEncoder().encode("cipherkeep/lab/dh-mitm/v1");
  const buf = new Uint8Array(tag.length + secret.length);
  buf.set(tag, 0);
  buf.set(secret, tag.length);
  return s.crypto_hash_sha256(buf).slice(0, 32);
}

/** XChaCha20-Poly1305: nonce(24) || ct || tag(16). */
export async function aeadSeal(
  key: Uint8Array,
  plaintext: Uint8Array,
): Promise<Uint8Array> {
  const s = await S();
  const nonce = new Uint8Array(s.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
  crypto.getRandomValues(nonce);
  const ct = s.crypto_aead_xchacha20poly1305_ietf_encrypt(
    plaintext, null, null, nonce, key,
  );
  const out = new Uint8Array(nonce.length + ct.length);
  out.set(nonce, 0);
  out.set(ct, nonce.length);
  return out;
}

export async function aeadOpen(
  key: Uint8Array,
  blob: Uint8Array,
): Promise<Uint8Array | null> {
  const s = await S();
  const NPUB = s.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
  if (blob.length < NPUB + 16) return null;
  const nonce = blob.slice(0, NPUB);
  const ct = blob.slice(NPUB);
  try {
    return s.crypto_aead_xchacha20poly1305_ietf_decrypt(null, ct, null, nonce, key);
  } catch {
    return null;
  }
}

export interface Party {
  dh: DhKeypair;
  sig: SigningKeypair;
}

export async function generateParty(): Promise<Party> {
  return {
    dh: await generateDhKeypair(),
    sig: await generateSigningKeypair(),
  };
}

export interface HandshakeOptions {
  alice: Party;
  bob: Party;
  /** Eve's DH keypair used in the leg towards Bob (replaces what Bob
   * thinks is Alice's pubkey). */
  eveTowardBob: DhKeypair;
  /** Eve's DH keypair used in the leg towards Alice. */
  eveTowardAlice: DhKeypair;
  /** When true, Alice and Bob sign their DH pubkeys with their
   * long-term Ed25519 keys and the peer verifies. */
  signed: boolean;
  /** Sample plaintext Alice tries to send to Bob. */
  aliceMessage: string;
}

export interface HandshakeResult {
  // What Alice and Bob put on the wire.
  aliceSentDh: Uint8Array;
  aliceSentSig: Uint8Array | null;
  bobSentDh: Uint8Array;
  bobSentSig: Uint8Array | null;

  // What Eve substitutes — peers receive these instead.
  eveSubToBob: Uint8Array;
  eveSubToAlice: Uint8Array;

  // Verification outcomes (only meaningful when signed=true).
  bobAcceptedAliceDh: boolean;
  aliceAcceptedBobDh: boolean;

  // Shared secrets each party derived (null when verification rejected).
  aliceShared: Uint8Array | null;
  bobShared: Uint8Array | null;
  eveSecretWithAlice: Uint8Array | null;
  eveSecretWithBob: Uint8Array | null;

  // Sample message exchange.
  aliceMessage: string;
  aliceCiphertext: Uint8Array | null;
  eveDecryptsAlice: string | null;
  bobDecryptsForward: string | null;
  /** True when the attack succeeded end-to-end: Eve read Alice's
   * plaintext AND Bob accepted a re-encrypted forwarding. */
  attackSucceeded: boolean;
}

export async function runHandshake(opts: HandshakeOptions): Promise<HandshakeResult> {
  const aliceSentDh = opts.alice.dh.publicKey;
  const bobSentDh = opts.bob.dh.publicKey;
  const aliceSentSig = opts.signed
    ? await sign(aliceSentDh, opts.alice.sig.privateKey)
    : null;
  const bobSentSig = opts.signed
    ? await sign(bobSentDh, opts.bob.sig.privateKey)
    : null;

  const eveSubToBob = opts.eveTowardBob.publicKey;
  const eveSubToAlice = opts.eveTowardAlice.publicKey;

  // Bob receives (eveSubToBob, aliceSentSig). If a signature is
  // attached, Bob verifies it against the DH pubkey he just received.
  // Eve cannot forge the signature, so verification fails on the
  // substituted pubkey.
  let bobAcceptedAliceDh = true;
  if (opts.signed && aliceSentSig) {
    bobAcceptedAliceDh = await verify(aliceSentSig, eveSubToBob, opts.alice.sig.publicKey);
  }
  let aliceAcceptedBobDh = true;
  if (opts.signed && bobSentSig) {
    aliceAcceptedBobDh = await verify(bobSentSig, eveSubToAlice, opts.bob.sig.publicKey);
  }

  let aliceShared: Uint8Array | null = null;
  let bobShared: Uint8Array | null = null;
  let eveSecretWithAlice: Uint8Array | null = null;
  let eveSecretWithBob: Uint8Array | null = null;

  if (aliceAcceptedBobDh) {
    aliceShared = await dhShared(opts.alice.dh.privateKey, eveSubToAlice);
    eveSecretWithAlice = await dhShared(opts.eveTowardAlice.privateKey, opts.alice.dh.publicKey);
  }
  if (bobAcceptedAliceDh) {
    bobShared = await dhShared(opts.bob.dh.privateKey, eveSubToBob);
    eveSecretWithBob = await dhShared(opts.eveTowardBob.privateKey, opts.bob.dh.publicKey);
  }

  let aliceCiphertext: Uint8Array | null = null;
  let eveDecryptsAlice: string | null = null;
  let bobDecryptsForward: string | null = null;
  let attackSucceeded = false;

  if (aliceShared && eveSecretWithAlice) {
    const aliceKey = await deriveAeadKey(aliceShared);
    const eveAliceKey = await deriveAeadKey(eveSecretWithAlice);
    const plain = new TextEncoder().encode(opts.aliceMessage);
    aliceCiphertext = await aeadSeal(aliceKey, plain);
    const eveOpened = await aeadOpen(eveAliceKey, aliceCiphertext);
    eveDecryptsAlice = eveOpened ? new TextDecoder().decode(eveOpened) : null;

    if (eveOpened && bobShared && eveSecretWithBob) {
      const eveBobKey = await deriveAeadKey(eveSecretWithBob);
      const bobKey = await deriveAeadKey(bobShared);
      const reEnc = await aeadSeal(eveBobKey, eveOpened);
      const bobOpened = await aeadOpen(bobKey, reEnc);
      bobDecryptsForward = bobOpened ? new TextDecoder().decode(bobOpened) : null;
      attackSucceeded =
        eveDecryptsAlice === opts.aliceMessage &&
        bobDecryptsForward === opts.aliceMessage;
    }
  }

  return {
    aliceSentDh,
    aliceSentSig,
    bobSentDh,
    bobSentSig,
    eveSubToBob,
    eveSubToAlice,
    bobAcceptedAliceDh,
    aliceAcceptedBobDh,
    aliceShared,
    bobShared,
    eveSecretWithAlice,
    eveSecretWithBob,
    aliceMessage: opts.aliceMessage,
    aliceCiphertext,
    eveDecryptsAlice,
    bobDecryptsForward,
    attackSucceeded,
  };
}
