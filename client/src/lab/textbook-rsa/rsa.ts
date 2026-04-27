// Toy textbook RSA. Both halves of the demo's pedagogy come from this
// file: encrypt = m^e mod n, decrypt = c^d mod n, no padding. Real RSA
// is identical at the math layer but never used without OAEP / PSS
// padding. Production code should never go anywhere near these
// primitives — they're here for the lab to demonstrate exactly why.
//
// Primes are generated with Miller-Rabin once at module load. We use
// 128-bit primes so n is ~256 bits — large enough for the modular
// arithmetic to look real, small enough that BigInt math returns in
// well under a millisecond. NEVER use a key this small for anything.

const PRIME_BITS = 128;
const MILLER_RABIN_ROUNDS = 24; // 2^-24 false-positive ceiling, plenty for the lab

const P = generatePrime(PRIME_BITS);
const Q = generatePrime(PRIME_BITS);

export const N = P * Q;
export const E = 65537n;

const PHI = (P - 1n) * (Q - 1n);
export const D = modInverse(E, PHI);

/** Textbook RSA encryption: c = m^e mod n. Deterministic, no padding. */
export function rsaEncryptRaw(m: bigint): bigint {
  if (m < 0n || m >= N) throw new Error("rsaEncryptRaw: m out of range [0, n)");
  return modPow(m, E, N);
}

/** Textbook RSA decryption: m = c^d mod n. */
export function rsaDecryptRaw(c: bigint): bigint {
  if (c < 0n || c >= N) throw new Error("rsaDecryptRaw: c out of range [0, n)");
  return modPow(c, D, N);
}

// --- "Padded" RSA for the contrast panel ------------------------------
//
// We don't implement RFC 3447 RSA-OAEP — the lab is showing concepts,
// not building a real cipher. We simulate the structural improvements
// OAEP brings:
//   1. Randomness: each encryption draws a fresh `nonce` and packs
//      m_padded = (PADDING_TAG ‖ nonce ‖ m_bytes).
//   2. Structural integrity: decryption re-parses out the PADDING_TAG
//      and rejects anything that doesn't begin with it. Multiplying
//      two ciphertexts then decrypts to a value that almost never
//      starts with PADDING_TAG, so the unpadder throws.
//
// This captures both of OAEP's headline properties (randomization
// kills determinism; structural padding kills multiplicative
// malleability) in 30 lines instead of 300.

// Layout: padded = (TAG ‖ NONCE ‖ M), 152 bits total. With 128-bit
// primes, n ≥ 2^254, so padded < 2^152 < n always — no rejection
// retry, no chance of recursion blowing the stack.
const PADDING_TAG = 0xa1n;
const PADDING_TAG_SHIFT = 144n; // top 8 bits of a 152-bit padded value
const NONCE_BITS = 80;
const NONCE_SHIFT = 64n;
const MESSAGE_MASK = (1n << 64n) - 1n;

/**
 * Pad-and-encrypt: builds a fresh padded plaintext of the form
 * (TAG ‖ nonce ‖ m), runs raw RSA on it. Each call draws a new nonce,
 * so c is randomized.
 */
export function rsaEncryptPadded(m: bigint): bigint {
  if (m < 0n || m >= 1n << 64n) {
    throw new Error("rsaEncryptPadded: m must fit in 64 bits in this toy demo");
  }
  const nonce = randomBigInt(NONCE_BITS);
  const padded =
    (PADDING_TAG << PADDING_TAG_SHIFT) | (nonce << NONCE_SHIFT) | (m & MESSAGE_MASK);
  return modPow(padded, E, N);
}

/**
 * Returns the recovered message m if the padding parses cleanly, or
 * null if the structure is wrong (which is how multiplicative
 * malleability gets caught).
 */
export function rsaDecryptPadded(c: bigint): bigint | null {
  const padded = modPow(c, D, N);
  const tag = padded >> PADDING_TAG_SHIFT;
  if (tag !== PADDING_TAG) return null;
  return padded & MESSAGE_MASK;
}

// --- math helpers -----------------------------------------------------

export function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  let result = 1n;
  let b = base % mod;
  if (b < 0n) b += mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % mod;
    e >>= 1n;
    b = (b * b) % mod;
  }
  return result;
}

function modInverse(a: bigint, m: bigint): bigint {
  let [oldR, r] = [a, m];
  let [oldS, s] = [1n, 0n];
  while (r !== 0n) {
    const q = oldR / r;
    [oldR, r] = [r, oldR - q * r];
    [oldS, s] = [s, oldS - q * s];
  }
  return ((oldS % m) + m) % m;
}

function isProbablyPrime(n: bigint, rounds: number): boolean {
  if (n < 2n) return false;
  // Quick sieve against small primes — kills most candidates immediately.
  const SMALL_PRIMES = [
    2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n, 41n, 43n,
    47n, 53n, 59n, 61n, 67n, 71n, 73n, 79n, 83n, 89n, 97n,
  ];
  for (const p of SMALL_PRIMES) {
    if (n === p) return true;
    if (n % p === 0n) return false;
  }
  // Miller-Rabin.
  let r = 0n;
  let d = n - 1n;
  while (d % 2n === 0n) {
    d /= 2n;
    r++;
  }
  witnessLoop: for (let i = 0; i < rounds; i++) {
    const a = randomBigIntInRange(2n, n - 2n);
    let x = modPow(a, d, n);
    if (x === 1n || x === n - 1n) continue;
    for (let j = 0n; j < r - 1n; j++) {
      x = (x * x) % n;
      if (x === n - 1n) continue witnessLoop;
    }
    return false;
  }
  return true;
}

function generatePrime(bits: number): bigint {
  for (;;) {
    let candidate = randomBigInt(bits);
    // Force the top bit and the bottom bit to ensure full bit-length and oddness.
    candidate |= 1n << BigInt(bits - 1);
    candidate |= 1n;
    if (isProbablyPrime(candidate, MILLER_RABIN_ROUNDS)) return candidate;
  }
}

function randomBigInt(bits: number): bigint {
  const bytes = Math.ceil(bits / 8);
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  let n = 0n;
  for (let i = 0; i < bytes; i++) n = (n << 8n) | BigInt(buf[i]);
  // Trim down to exactly `bits`.
  const excess = bytes * 8 - bits;
  return n >> BigInt(excess);
}

function randomBigIntInRange(min: bigint, maxInclusive: bigint): bigint {
  const span = maxInclusive - min + 1n;
  // Rejection sampling on a power-of-two upper bound — biased samples
  // don't matter for Miller-Rabin (any witness is fine), but keeping
  // the helper unbiased is cheap.
  let bits = 0;
  let tmp = span;
  while (tmp > 0n) {
    bits++;
    tmp >>= 1n;
  }
  for (;;) {
    const r = randomBigInt(bits);
    if (r < span) return min + r;
  }
}
