// Produces cryptographically-strong random bytes. The only source of entropy
// in the client. If this function is ever replaced with something weaker, every
// downstream guarantee (key secrecy, nonce uniqueness, session unpredictability)
// falls over.

const MAX_PER_CALL = 65536; // WebCrypto limit per getRandomValues call.

export function getRandomBytes(n: number): Uint8Array {
  if (!Number.isInteger(n) || n < 0) {
    throw new Error(`getRandomBytes: n must be a non-negative integer, got ${n}`);
  }
  const out = new Uint8Array(n);
  for (let off = 0; off < n; off += MAX_PER_CALL) {
    const chunk = out.subarray(off, Math.min(off + MAX_PER_CALL, n));
    crypto.getRandomValues(chunk);
  }
  return out;
}
