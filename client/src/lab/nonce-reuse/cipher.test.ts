import { describe, expect, it } from "vitest";
import {
  CHACHA_KEY_BYTES,
  CHACHA_NONCE_BYTES,
  chacha20Encrypt,
  xorBytes,
} from "./cipher";

// Meta-test for the nonce-reuse demo. The whole pedagogical claim:
// encrypting two different plaintexts under the same (key, nonce)
// reveals their XOR, and knowing one plaintext recovers the other.
//
// If anything in this file ever stops asserting that, the demo is
// mis-teaching its lesson and CI should refuse to ship.

const KEY = new Uint8Array(CHACHA_KEY_BYTES).fill(0xa1);
const NONCE = new Uint8Array(CHACHA_NONCE_BYTES).fill(0x42);

const encoder = new TextEncoder();
const decoder = new TextDecoder();

describe("Nonce reuse on a stream cipher", () => {
  it("c1 XOR c2 == p1 XOR p2 (the keystream cancels out)", () => {
    const p1 = encoder.encode("attack at dawn");
    const p2 = encoder.encode("retreat at dusk");
    const c1 = chacha20Encrypt(KEY, NONCE, p1);
    const c2 = chacha20Encrypt(KEY, NONCE, p2);
    expect(c1).not.toEqual(c2); // sanity
    const ctXor = xorBytes(c1, c2);
    const ptXor = xorBytes(p1, p2);
    expect(Array.from(ctXor)).toEqual(Array.from(ptXor));
  });

  it("knowing p1 recovers p2 exactly", () => {
    const p1 = encoder.encode("the quick brown fox jumps over");
    const p2 = encoder.encode("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    const c1 = chacha20Encrypt(KEY, NONCE, p1);
    const c2 = chacha20Encrypt(KEY, NONCE, p2);
    const recovered = xorBytes(xorBytes(c1, c2), p1);
    expect(decoder.decode(recovered)).toBe("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
  });

  it("with FRESH nonces the same attack produces garbage", () => {
    const p1 = encoder.encode("attack at dawn");
    const p2 = encoder.encode("retreat at dusk");
    const n1 = new Uint8Array(CHACHA_NONCE_BYTES).fill(0x01);
    const n2 = new Uint8Array(CHACHA_NONCE_BYTES).fill(0x02);
    const c1 = chacha20Encrypt(KEY, n1, p1);
    const c2 = chacha20Encrypt(KEY, n2, p2);
    const recovered = xorBytes(xorBytes(c1, c2), p1);
    expect(Array.from(recovered)).not.toEqual(Array.from(p2));
  });

  it("encrypt + decrypt is the same operation (XOR is involutive)", () => {
    const p = encoder.encode("hello world");
    const c = chacha20Encrypt(KEY, NONCE, p);
    const back = chacha20Encrypt(KEY, NONCE, c);
    expect(decoder.decode(back)).toBe("hello world");
  });

  it("rejects mis-sized key or nonce", () => {
    expect(() =>
      chacha20Encrypt(new Uint8Array(16), NONCE, new Uint8Array(0)),
    ).toThrow();
    expect(() =>
      chacha20Encrypt(KEY, new Uint8Array(8), new Uint8Array(0)),
    ).toThrow();
  });
});
