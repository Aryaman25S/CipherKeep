// Vaudenay-style padding oracle on AES-CBC + PKCS7.
//
// CBC + PKCS7 + a server that distinguishes "bad padding" from anything
// else is the canonical broken pattern. Any oracle that leaks one bit
// of "padding valid" per query lets the attacker recover the plaintext
// byte-by-byte: ~256 oracle queries per byte of plaintext, no key
// material required.
//
// We expose:
//   - aesCbcEncrypt / aesCbcDecryptRaw — manual CBC chaining over a
//     raw AES block primitive (noble's ECB with disablePadding).
//   - pkcs7Pad / pkcs7Unpad — the padding scheme that creates the leak.
//   - paddingOracle — the leaky verifier (returns true iff PKCS7 valid
//     after CBC decrypt). This is the bit the attacker exploits.
//   - paddingOracleAttack — recovers plaintext given the oracle and a
//     ciphertext, reporting per-byte progress and total query count.
//   - aeadEncrypt / aeadOracle — the contrast case. AES-GCM has no
//     padding, only a tag. Modified ciphertexts fail tag verification
//     uniformly — there's no signal for the byte-by-byte attack.
//
// Production CipherKeep uses XChaCha20-Poly1305 secretstream
// (libsodium): chunked AEAD with no padding step and a single
// constant-time tag check per chunk. The oracle has nothing to leak.

import { ecb, gcm } from "@noble/ciphers/aes.js";

export const AES_KEY_BYTES = 32;
export const BLOCK_SIZE = 16;
export const GCM_NONCE_BYTES = 12;

function rawEncryptBlock(key: Uint8Array, block: Uint8Array): Uint8Array {
  return ecb(key, { disablePadding: true }).encrypt(block);
}

function rawDecryptBlock(key: Uint8Array, block: Uint8Array): Uint8Array {
  return ecb(key, { disablePadding: true }).decrypt(block);
}

export function pkcs7Pad(data: Uint8Array): Uint8Array {
  const padLen = BLOCK_SIZE - (data.length % BLOCK_SIZE);
  const out = new Uint8Array(data.length + padLen);
  out.set(data);
  out.fill(padLen, data.length);
  return out;
}

export function pkcs7Unpad(data: Uint8Array): Uint8Array {
  if (data.length === 0 || data.length % BLOCK_SIZE !== 0) {
    throw new Error("pkcs7Unpad: bad length");
  }
  const padLen = data[data.length - 1];
  if (padLen < 1 || padLen > BLOCK_SIZE) {
    throw new Error("pkcs7Unpad: bad padding length");
  }
  for (let i = data.length - padLen; i < data.length; i++) {
    if (data[i] !== padLen) throw new Error("pkcs7Unpad: bad padding bytes");
  }
  return data.slice(0, data.length - padLen);
}

export function aesCbcEncrypt(
  key: Uint8Array,
  iv: Uint8Array,
  plaintext: Uint8Array,
): Uint8Array {
  if (key.length !== AES_KEY_BYTES) {
    throw new Error(`aesCbcEncrypt: key must be ${AES_KEY_BYTES} bytes`);
  }
  if (iv.length !== BLOCK_SIZE) {
    throw new Error(`aesCbcEncrypt: iv must be ${BLOCK_SIZE} bytes`);
  }
  const padded = pkcs7Pad(plaintext);
  const out = new Uint8Array(BLOCK_SIZE + padded.length);
  out.set(iv, 0);
  let prev = iv;
  for (let i = 0; i < padded.length; i += BLOCK_SIZE) {
    const block = padded.slice(i, i + BLOCK_SIZE);
    const xored = new Uint8Array(BLOCK_SIZE);
    for (let j = 0; j < BLOCK_SIZE; j++) xored[j] = block[j] ^ prev[j];
    const enc = rawEncryptBlock(key, xored);
    out.set(enc, BLOCK_SIZE + i);
    prev = enc;
  }
  return out;
}

/** Returns plaintext WITHOUT stripping padding — caller is expected
 * to call pkcs7Unpad. The split lets the leaky oracle be a thin
 * `decrypt + try-unpad` wrapper. */
export function aesCbcDecryptRaw(
  key: Uint8Array,
  ciphertext: Uint8Array,
): Uint8Array {
  if (ciphertext.length < 2 * BLOCK_SIZE || ciphertext.length % BLOCK_SIZE !== 0) {
    throw new Error("aesCbcDecryptRaw: bad ciphertext length");
  }
  const out = new Uint8Array(ciphertext.length - BLOCK_SIZE);
  let prev = ciphertext.slice(0, BLOCK_SIZE);
  for (let i = BLOCK_SIZE; i < ciphertext.length; i += BLOCK_SIZE) {
    const block = ciphertext.slice(i, i + BLOCK_SIZE);
    const dec = rawDecryptBlock(key, block);
    for (let j = 0; j < BLOCK_SIZE; j++) {
      out[i - BLOCK_SIZE + j] = dec[j] ^ prev[j];
    }
    prev = block;
  }
  return out;
}

/**
 * The leak. Returns true iff (a) the ciphertext has a valid CBC shape
 * AND (b) the decrypted plaintext has well-formed PKCS7 padding. In
 * a real broken system this might be a server returning HTTP 500 vs
 * 200 with different bodies, or a verbose error message. Any single
 * bit of distinguishable signal is enough for the attack.
 */
export function paddingOracle(key: Uint8Array, ciphertext: Uint8Array): boolean {
  let plaintext: Uint8Array;
  try {
    plaintext = aesCbcDecryptRaw(key, ciphertext);
  } catch {
    return false;
  }
  try {
    pkcs7Unpad(plaintext);
    return true;
  } catch {
    return false;
  }
}

/** AES-GCM blob: nonce(12) || ct || tag(16). For the contrast panel. */
export function aeadEncrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
): Uint8Array {
  if (key.length !== AES_KEY_BYTES) throw new Error("aeadEncrypt: bad key");
  if (nonce.length !== GCM_NONCE_BYTES) throw new Error("aeadEncrypt: bad nonce");
  const ct = gcm(key, nonce).encrypt(plaintext);
  const out = new Uint8Array(GCM_NONCE_BYTES + ct.length);
  out.set(nonce, 0);
  out.set(ct, GCM_NONCE_BYTES);
  return out;
}

/** Returns true iff the AEAD authentication passes. Modified blobs
 * essentially always fail (the chance of a random tag colliding is
 * 2^-128). No "padding valid but auth fails" middle-ground exists. */
export function aeadOracle(key: Uint8Array, blob: Uint8Array): boolean {
  if (blob.length < GCM_NONCE_BYTES + 16) return false;
  const nonce = blob.slice(0, GCM_NONCE_BYTES);
  const ct = blob.slice(GCM_NONCE_BYTES);
  try {
    gcm(key, nonce).decrypt(ct);
    return true;
  } catch {
    return false;
  }
}

export interface AttackProgress {
  knownBytes: (number | null)[];
  queries: number;
  currentBlock: number;
  currentByte: number;
}

export interface AttackResult {
  /** Full recovered plaintext including PKCS7 padding, or null if the
   * attack bailed before completing. */
  recovered: Uint8Array | null;
  /** PKCS7-unpadded plaintext, or null if recovered is null or the
   * recovered padding was invalid. */
  unpadded: Uint8Array | null;
  /** Per-byte recovery state: index = ciphertext-byte position; null
   * means not recovered. UI uses this to render partial-progress. */
  knownBytes: (number | null)[];
  /** Total oracle queries the attack issued. */
  queries: number;
  /** Where the attack gave up, if it did. */
  failedAt: { block: number; byte: number } | null;
}

/**
 * The textbook attack. For each ciphertext block C_k (after IV), the
 * attacker submits crafted (cPrime, C_k) pairs to the oracle and
 * recovers D_K(C_k) byte-by-byte right-to-left. Once D_K(C_k) is
 * known, P_k = D_K(C_k) XOR C_{k-1}.
 *
 * Worst-case query count: 256 × 16 × numBlocks ≈ 4096 per block,
 * plus disambiguation probes for each block's last byte.
 */
export function paddingOracleAttack(
  oracle: (ct: Uint8Array) => boolean,
  ciphertext: Uint8Array,
  onByte?: (p: AttackProgress) => void,
): AttackResult {
  if (ciphertext.length % BLOCK_SIZE !== 0 || ciphertext.length < 2 * BLOCK_SIZE) {
    throw new Error("paddingOracleAttack: bad ciphertext length");
  }
  const numBlocks = ciphertext.length / BLOCK_SIZE - 1;
  const knownBytes: (number | null)[] = new Array(numBlocks * BLOCK_SIZE).fill(null);
  let queries = 0;

  for (let k = 0; k < numBlocks; k++) {
    const prev = ciphertext.slice(k * BLOCK_SIZE, (k + 1) * BLOCK_SIZE);
    const target = ciphertext.slice((k + 1) * BLOCK_SIZE, (k + 2) * BLOCK_SIZE);
    const dec = new Uint8Array(BLOCK_SIZE);

    for (let j = BLOCK_SIZE - 1; j >= 0; j--) {
      const padByte = BLOCK_SIZE - j;
      const cPrime = new Uint8Array(BLOCK_SIZE);
      for (let i = j + 1; i < BLOCK_SIZE; i++) cPrime[i] = dec[i] ^ padByte;
      let found = -1;
      for (let b = 0; b < 256; b++) {
        cPrime[j] = b;
        const ct = new Uint8Array(2 * BLOCK_SIZE);
        ct.set(cPrime, 0);
        ct.set(target, BLOCK_SIZE);
        queries++;
        if (oracle(ct)) {
          // Disambiguate the last-byte case. When j = 15, multiple b
          // can yield valid padding (e.g. the original block already
          // happens to decrypt with 0x02 0x02 padding). Flip cPrime[14]
          // and re-test: if still valid, the padding really is 0x01.
          if (j === BLOCK_SIZE - 1) {
            const probe = new Uint8Array(cPrime);
            probe[BLOCK_SIZE - 2] ^= 1;
            const probeCt = new Uint8Array(2 * BLOCK_SIZE);
            probeCt.set(probe, 0);
            probeCt.set(target, BLOCK_SIZE);
            queries++;
            if (!oracle(probeCt)) continue;
          }
          found = b;
          break;
        }
      }
      if (found < 0) {
        return {
          recovered: null,
          unpadded: null,
          knownBytes,
          queries,
          failedAt: { block: k, byte: j },
        };
      }
      dec[j] = found ^ padByte;
      knownBytes[k * BLOCK_SIZE + j] = dec[j] ^ prev[j];
      if (onByte) {
        onByte({
          knownBytes: knownBytes.slice(),
          queries,
          currentBlock: k,
          currentByte: j,
        });
      }
    }
  }

  const recovered = new Uint8Array(knownBytes.map((v) => v as number));
  let unpadded: Uint8Array | null;
  try {
    unpadded = pkcs7Unpad(recovered);
  } catch {
    unpadded = null;
  }
  return { recovered, unpadded, knownBytes, queries, failedAt: null };
}

/**
 * The contrast: how many of 256 last-byte modifications make the AEAD
 * oracle return true? Excludes the unmodified original. Result is
 * always 0 — the attacker has no signal to exploit.
 */
export function aeadProbeLastByte(key: Uint8Array, blob: Uint8Array): {
  queries: number;
  successes: number;
} {
  let successes = 0;
  let queries = 0;
  const last = blob[blob.length - 1];
  for (let b = 0; b < 256; b++) {
    if (b === last) continue;
    const probe = new Uint8Array(blob);
    probe[probe.length - 1] = b;
    queries++;
    if (aeadOracle(key, probe)) successes++;
  }
  return { queries, successes };
}
