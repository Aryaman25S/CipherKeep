import { describe, expect, it } from "vitest";
import {
  AES_KEY_BYTES,
  CTR_NONCE_BYTES,
  GCM_NONCE_BYTES,
  aesCtrDecrypt,
  aesCtrEncrypt,
  aesGcmDecrypt,
  aesGcmEncrypt,
  applyDeltaAtZero,
  xorBytes,
} from "./cipher";

const KEY = new Uint8Array(AES_KEY_BYTES).fill(0xa1);
const CTR_NONCE = new Uint8Array(CTR_NONCE_BYTES).fill(0x01);
const GCM_NONCE = new Uint8Array(GCM_NONCE_BYTES).fill(0x02);

const enc = new TextEncoder();
const dec = new TextDecoder();

describe("CTR bit-flipping (the attack)", () => {
  it("an attacker can forge a chosen plaintext via XOR delta on CTR ciphertext", () => {
    const original = enc.encode("user=alice;admin=0;exp=2026-12-31");
    const target = enc.encode("user=alice;admin=1;exp=2026-12-31");
    const delta = xorBytes(original, target);

    const ct = aesCtrEncrypt(KEY, CTR_NONCE, original);
    const forged = applyDeltaAtZero(ct, delta);
    const decrypted = aesCtrDecrypt(KEY, CTR_NONCE, forged);

    expect(dec.decode(decrypted)).toBe("user=alice;admin=1;exp=2026-12-31");
  });

  it("the delta is mostly zeros — only the changed byte differs", () => {
    const original = enc.encode("user=alice;admin=0;exp=2026-12-31");
    const target = enc.encode("user=alice;admin=1;exp=2026-12-31");
    const delta = xorBytes(original, target);
    let nonZero = 0;
    for (const b of delta) if (b !== 0) nonZero++;
    expect(nonZero).toBe(1);
    // The flipped byte is 0x01: ASCII '0' (0x30) XOR ASCII '1' (0x31).
    expect(delta[17]).toBe(0x01);
  });

  it("CTR encrypt and decrypt are the same operation (stream cipher)", () => {
    const p = enc.encode("hello world");
    const c = aesCtrEncrypt(KEY, CTR_NONCE, p);
    const back = aesCtrDecrypt(KEY, CTR_NONCE, c);
    expect(dec.decode(back)).toBe("hello world");
  });
});

describe("AES-GCM (the fix)", () => {
  it("the same XOR-delta forgery on GCM ciphertext decrypts to null (auth failure)", () => {
    const original = enc.encode("user=alice;admin=0;exp=2026-12-31");
    const target = enc.encode("user=alice;admin=1;exp=2026-12-31");
    const delta = xorBytes(original, target);

    const ct = aesGcmEncrypt(KEY, GCM_NONCE, original);
    // Mutate just the ciphertext body (don't touch the appended tag);
    // the demo UI does the same. Either way GCM will reject.
    const forged = applyDeltaAtZero(ct, delta);
    const decrypted = aesGcmDecrypt(KEY, GCM_NONCE, forged);
    expect(decrypted).toBeNull();
  });

  it("untouched GCM ciphertext decrypts cleanly", () => {
    const p = enc.encode("user=alice;admin=0");
    const c = aesGcmEncrypt(KEY, GCM_NONCE, p);
    const back = aesGcmDecrypt(KEY, GCM_NONCE, c);
    expect(back).not.toBeNull();
    expect(dec.decode(back!)).toBe("user=alice;admin=0");
  });
});
