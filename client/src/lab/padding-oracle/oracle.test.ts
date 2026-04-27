import { describe, expect, it } from "vitest";
import {
  AES_KEY_BYTES,
  BLOCK_SIZE,
  aeadEncrypt,
  aeadOracle,
  aeadProbeLastByte,
  aesCbcEncrypt,
  paddingOracle,
  paddingOracleAttack,
  pkcs7Pad,
  pkcs7Unpad,
} from "./oracle";

const enc = new TextEncoder();
const dec = new TextDecoder();

function fakeKey(): Uint8Array {
  const k = new Uint8Array(AES_KEY_BYTES);
  for (let i = 0; i < k.length; i++) k[i] = (i * 7 + 13) & 0xff;
  return k;
}
function fakeIv(): Uint8Array {
  const v = new Uint8Array(BLOCK_SIZE);
  for (let i = 0; i < v.length; i++) v[i] = (i * 11 + 5) & 0xff;
  return v;
}
function fakeNonce(): Uint8Array {
  const n = new Uint8Array(12);
  for (let i = 0; i < n.length; i++) n[i] = (i * 17 + 3) & 0xff;
  return n;
}

describe("PKCS7 padding", () => {
  it("pads to next block boundary", () => {
    const r = pkcs7Pad(enc.encode("hello"));
    expect(r.length).toBe(BLOCK_SIZE);
    expect(r[r.length - 1]).toBe(BLOCK_SIZE - 5);
  });
  it("appends a full block when input is block-aligned", () => {
    const r = pkcs7Pad(new Uint8Array(BLOCK_SIZE));
    expect(r.length).toBe(2 * BLOCK_SIZE);
    expect(r[r.length - 1]).toBe(BLOCK_SIZE);
  });
  it("rejects bad padding", () => {
    const zero = new Uint8Array(BLOCK_SIZE);
    expect(() => pkcs7Unpad(zero)).toThrow();
    const wrong = new Uint8Array(BLOCK_SIZE);
    wrong[wrong.length - 1] = 5;
    wrong[wrong.length - 2] = 4;
    expect(() => pkcs7Unpad(wrong)).toThrow();
  });
  it("round-trips", () => {
    for (const s of ["", "x", "TOP SECRET MSG", "exactly one block"]) {
      const padded = pkcs7Pad(enc.encode(s));
      expect(dec.decode(pkcs7Unpad(padded))).toBe(s);
    }
  });
});

describe("CBC encrypt/decrypt round-trip", () => {
  it("encrypts and decrypts inverses correctly", () => {
    const key = fakeKey();
    const iv = fakeIv();
    const plaintext = enc.encode("the quick brown fox jumped over the lazy dog");
    const ct = aesCbcEncrypt(key, iv, plaintext);
    // Ciphertext is IV || padded plaintext blocks
    const expectedBlocks = Math.ceil((plaintext.length + 1) / BLOCK_SIZE);
    expect(ct.length).toBe(BLOCK_SIZE + expectedBlocks * BLOCK_SIZE);
    expect(paddingOracle(key, ct)).toBe(true);
  });
});

describe("padding oracle attack", () => {
  it("recovers a single-block plaintext", () => {
    const key = fakeKey();
    const iv = fakeIv();
    const plaintext = enc.encode("TOP SECRET MSG"); // 14 bytes — pads to 16
    const ct = aesCbcEncrypt(key, iv, plaintext);
    expect(ct.length).toBe(2 * BLOCK_SIZE); // IV + 1 block
    const r = paddingOracleAttack((c) => paddingOracle(key, c), ct);
    expect(r.unpadded).not.toBeNull();
    expect(dec.decode(r.unpadded!)).toBe("TOP SECRET MSG");
    expect(r.failedAt).toBeNull();
  });

  it("recovers a multi-block plaintext", () => {
    const key = fakeKey();
    const iv = fakeIv();
    const msg = "the quick brown fox jumped over the lazy dog";
    const ct = aesCbcEncrypt(key, iv, enc.encode(msg));
    const r = paddingOracleAttack((c) => paddingOracle(key, c), ct);
    expect(r.unpadded).not.toBeNull();
    expect(dec.decode(r.unpadded!)).toBe(msg);
    // 3 blocks × ≤256 queries × 16 bytes per block, plus disambig probes
    expect(r.queries).toBeLessThan(BLOCK_SIZE * 3 * 300);
  });

  it("FAILS against an AEAD oracle (the fix)", () => {
    const key = fakeKey();
    // Construct any 32-byte 16-aligned input — the AEAD oracle never
    // returns true for arbitrary garbage, so the attack stalls on the
    // first byte of the first block.
    const fake = new Uint8Array(32);
    crypto.getRandomValues(fake);
    const r = paddingOracleAttack((c) => aeadOracle(key, c), fake);
    expect(r.recovered).toBeNull();
    expect(r.failedAt).not.toBeNull();
    expect(r.failedAt!.block).toBe(0);
    expect(r.failedAt!.byte).toBe(BLOCK_SIZE - 1);
  });
});

describe("AEAD probe", () => {
  it("zero successes when the attacker tweaks the last byte", () => {
    const key = fakeKey();
    const nonce = fakeNonce();
    const ct = aeadEncrypt(key, nonce, enc.encode("TOP SECRET MSG"));
    const { queries, successes } = aeadProbeLastByte(key, ct);
    expect(queries).toBe(255);
    expect(successes).toBe(0);
  });
});
