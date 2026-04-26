import { describe, expect, it } from "vitest";
import { AES_BLOCK_BYTES, AES_IV_BYTES, AES_KEY_BYTES, aesCbcEncrypt, aesEcbEncrypt } from "./aes";

// Meta-test for the ECB-leak lab demo. The demo's *whole* claim is that
// AES-ECB preserves repeating-block patterns from the plaintext, while
// AES-CBC erases them. If either half stops being true (e.g., a refactor
// silently swaps ECB for CBC, or someone "fixes" CBC to be deterministic),
// the demo's pedagogy is broken — these tests catch that.

const KEY = new Uint8Array(AES_KEY_BYTES).fill(0x42);

function repeatingPlaintext(): Uint8Array {
  // Three blocks: A, A, A. ECB produces three identical ciphertext blocks.
  const blockA = new Uint8Array(AES_BLOCK_BYTES);
  for (let i = 0; i < AES_BLOCK_BYTES; i++) blockA[i] = i;
  const out = new Uint8Array(AES_BLOCK_BYTES * 3);
  out.set(blockA, 0);
  out.set(blockA, AES_BLOCK_BYTES);
  out.set(blockA, AES_BLOCK_BYTES * 2);
  return out;
}

function block(buf: Uint8Array, i: number): Uint8Array {
  return buf.slice(i * AES_BLOCK_BYTES, (i + 1) * AES_BLOCK_BYTES);
}

function blocksEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

describe("AES-ECB leak (the attack the demo demonstrates)", () => {
  it("ECB: identical plaintext blocks produce IDENTICAL ciphertext blocks", () => {
    const ct = aesEcbEncrypt(KEY, repeatingPlaintext());
    expect(blocksEqual(block(ct, 0), block(ct, 1))).toBe(true);
    expect(blocksEqual(block(ct, 1), block(ct, 2))).toBe(true);
  });

  it("CBC with a fresh IV: identical plaintext blocks produce DIFFERENT ciphertext blocks", () => {
    const iv = new Uint8Array(AES_IV_BYTES);
    for (let i = 0; i < AES_IV_BYTES; i++) iv[i] = (i * 7) & 0xff;
    const ct = aesCbcEncrypt(KEY, iv, repeatingPlaintext());
    expect(blocksEqual(block(ct, 0), block(ct, 1))).toBe(false);
    expect(blocksEqual(block(ct, 1), block(ct, 2))).toBe(false);
    expect(blocksEqual(block(ct, 0), block(ct, 2))).toBe(false);
  });

  it("ECB output length equals plaintext length (no padding)", () => {
    const pt = repeatingPlaintext();
    expect(aesEcbEncrypt(KEY, pt).length).toBe(pt.length);
  });

  it("CBC output length equals plaintext length (no padding)", () => {
    const iv = new Uint8Array(AES_IV_BYTES);
    const pt = repeatingPlaintext();
    expect(aesCbcEncrypt(KEY, iv, pt).length).toBe(pt.length);
  });

  it("rejects non-block-aligned plaintext", () => {
    const oddPlaintext = new Uint8Array(17);
    expect(() => aesEcbEncrypt(KEY, oddPlaintext)).toThrow();
    expect(() => aesCbcEncrypt(KEY, new Uint8Array(AES_IV_BYTES), oddPlaintext)).toThrow();
  });
});
