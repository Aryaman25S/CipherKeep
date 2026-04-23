// HKDF-SHA-256 (RFC 5869) via WebCrypto. Used as a PRF wherever we need to
// derive keys from an existing secret (OPAQUE export key → SK_auth, KEK;
// session key → per-message keys when we need them).

const MAX_OUTPUT_BYTES = 255 * 32; // RFC 5869 §2.3: L ≤ 255·HashLen.

export async function hkdfSha256(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
  outputBytes: number,
): Promise<Uint8Array> {
  if (!Number.isInteger(outputBytes) || outputBytes <= 0 || outputBytes > MAX_OUTPUT_BYTES) {
    throw new Error(
      `hkdfSha256: outputBytes must be in (0, ${MAX_OUTPUT_BYTES}], got ${outputBytes}`,
    );
  }
  const key = await crypto.subtle.importKey(
    "raw",
    ikm as BufferSource,
    "HKDF",
    false,
    ["deriveBits"],
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: salt as BufferSource,
      info: info as BufferSource,
    },
    key,
    outputBytes * 8,
  );
  return new Uint8Array(bits);
}
