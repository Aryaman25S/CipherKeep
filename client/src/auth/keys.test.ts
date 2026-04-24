import { describe, it, expect } from "vitest";
import { createLongTermMaterial, unlockLongTermMaterial } from "./keys";
import { getRandomBytes, bytesToHex, bytesEqual, verify, concatBytes } from "../crypto";

describe("long-term key material", () => {
  it("wrapping round-trips under the same KEK", async () => {
    const kek = getRandomBytes(32);
    const created = await createLongTermMaterial(kek);

    const unlocked = await unlockLongTermMaterial({
      kek,
      wrappedMK: created.wrappedMK,
      wrappedSigningKey: created.wrappedSigningKey,
      wrappedEncKey: created.wrappedEncKey,
    });

    expect(bytesEqual(unlocked.mk, created.mk)).toBe(true);
    expect(bytesEqual(unlocked.signingKeypair.privateKey, created.signingKeypair.privateKey)).toBe(true);
    expect(bytesEqual(unlocked.signingKeypair.publicKey, created.publicSigningKey)).toBe(true);
    expect(bytesEqual(unlocked.encKeypair.privateKey, created.encKeypair.privateKey)).toBe(true);
    expect(bytesEqual(unlocked.encKeypair.publicKey, created.publicEncKey)).toBe(true);
  });

  it("rejects unwrap under the wrong KEK (AEAD tag mismatch)", async () => {
    const kek = getRandomBytes(32);
    const wrongKek = getRandomBytes(32);
    const created = await createLongTermMaterial(kek);

    await expect(
      unlockLongTermMaterial({
        kek: wrongKek,
        wrappedMK: created.wrappedMK,
        wrappedSigningKey: created.wrappedSigningKey,
        wrappedEncKey: created.wrappedEncKey,
      }),
    ).rejects.toThrow();
  });

  it("pubkey binding signature verifies under pk_sig", async () => {
    const kek = getRandomBytes(32);
    const m = await createLongTermMaterial(kek);

    const msg = concatBytes(m.publicSigningKey, m.publicEncKey);
    const valid = await verify(m.pubkeyBindingSignature, msg, m.publicSigningKey);
    expect(valid).toBe(true);
  });

  it("fresh materials have independent master keys", async () => {
    const kek = getRandomBytes(32);
    const a = await createLongTermMaterial(kek);
    const b = await createLongTermMaterial(kek);
    expect(bytesToHex(a.mk)).not.toBe(bytesToHex(b.mk));
  });
});
