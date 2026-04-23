import { describe, it, expect } from "vitest";
import { generateKeyWrapKeypair, wrap, unwrap } from "./keywrap";
import { utf8Decode, utf8Encode } from "./bytes";
import { getRandomBytes } from "./random";

describe("keywrap (crypto_box_seal / X25519)", () => {
  it("round-trips a 32-byte payload (typical file key)", async () => {
    const recipient = await generateKeyWrapKeypair();
    const payload = getRandomBytes(32);
    const ct = await wrap(payload, recipient.publicKey);
    const out = await unwrap(ct, recipient);
    expect(Array.from(out)).toEqual(Array.from(payload));
  });

  it("round-trips a short message", async () => {
    const recipient = await generateKeyWrapKeypair();
    const ct = await wrap(utf8Encode("shared file key"), recipient.publicKey);
    expect(utf8Decode(await unwrap(ct, recipient))).toBe("shared file key");
  });

  it("rejects unwrap with a different recipient keypair", async () => {
    const alice = await generateKeyWrapKeypair();
    const bob = await generateKeyWrapKeypair();
    const ct = await wrap(utf8Encode("for alice"), alice.publicKey);
    await expect(unwrap(ct, bob)).rejects.toThrow();
  });

  it("rejects a tampered ciphertext", async () => {
    const recipient = await generateKeyWrapKeypair();
    const ct = await wrap(utf8Encode("data"), recipient.publicKey);
    ct[ct.length - 1] ^= 1;
    await expect(unwrap(ct, recipient)).rejects.toThrow();
  });

  it("produces fresh ciphertexts for identical plaintexts (ephemeral sender key)", async () => {
    const recipient = await generateKeyWrapKeypair();
    const pt = utf8Encode("same plaintext");
    const a = await wrap(pt, recipient.publicKey);
    const b = await wrap(pt, recipient.publicKey);
    let same = a.length === b.length;
    if (same) for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) same = false;
    expect(same).toBe(false);
  });
});
