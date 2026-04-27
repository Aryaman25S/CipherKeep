import { describe, expect, it } from "vitest";
import {
  D,
  E,
  N,
  rsaDecryptPadded,
  rsaDecryptRaw,
  rsaEncryptPadded,
  rsaEncryptRaw,
} from "./rsa";

describe("textbook RSA", () => {
  it("encrypt/decrypt round-trips", () => {
    for (const m of [0n, 1n, 2n, 1234n, 0xdeadbeefn, (1n << 200n)]) {
      const c = rsaEncryptRaw(m);
      expect(rsaDecryptRaw(c)).toBe(m);
    }
  });

  it("is deterministic — the same plaintext produces the same ciphertext", () => {
    const m = 0x12345678n;
    expect(rsaEncryptRaw(m)).toBe(rsaEncryptRaw(m));
  });

  it("multiplicative malleability: E(a) * E(b) mod n = E(a * b)", () => {
    const a = 7n;
    const b = 11n;
    const cA = rsaEncryptRaw(a);
    const cB = rsaEncryptRaw(b);
    const cAB = (cA * cB) % N;
    expect(rsaDecryptRaw(cAB)).toBe(a * b);
  });

  it("the modulus and public exponent are sane", () => {
    expect(E).toBe(65537n);
    expect(N).toBeGreaterThan(1n << 200n);
    // d * e ≡ 1 mod phi(n) — sanity check that key gen succeeded.
    expect(modPow(2n, E * D - 1n, N)).toBe(modPow(2n, 0n, N));
  });
});

describe("'padded' RSA (sketch)", () => {
  it("encrypt/decrypt round-trips for 64-bit messages", () => {
    for (const m of [0n, 1n, 1234n, 0xffffn, (1n << 32n) | 7n]) {
      const c = rsaEncryptPadded(m);
      expect(rsaDecryptPadded(c)).toBe(m);
    }
  });

  it("is randomized — same plaintext produces different ciphertexts", () => {
    const m = 0xaabbn;
    const c1 = rsaEncryptPadded(m);
    const c2 = rsaEncryptPadded(m);
    expect(c1).not.toBe(c2);
    expect(rsaDecryptPadded(c1)).toBe(m);
    expect(rsaDecryptPadded(c2)).toBe(m);
  });

  it("the same multiplicative malleability attack now produces invalid padding", () => {
    const a = 7n;
    const b = 11n;
    const cA = rsaEncryptPadded(a);
    const cB = rsaEncryptPadded(b);
    const cAB = (cA * cB) % N;
    // The decryptor parses the structural padding and rejects on
    // shape mismatch; rsaDecryptPadded returns null.
    expect(rsaDecryptPadded(cAB)).toBeNull();
  });
});

// Re-export the modPow helper just for the keypair sanity test.
function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  let result = 1n;
  let b = base % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % mod;
    e >>= 1n;
    b = (b * b) % mod;
  }
  return result;
}
