import { describe, it, expect } from "vitest";
import { deriveAuthKeys, AUTH_KEY_BYTES, KEK_BYTES, SALT_BYTES } from "./kdf";
import { bytesToHex } from "../crypto";

describe("deriveAuthKeys (Argon2id)", () => {
  const password = "correct horse battery staple";
  const salt = new Uint8Array(SALT_BYTES).fill(0x01);

  it("returns AK and KEK of the right lengths", async () => {
    const { authKey, kek } = await deriveAuthKeys(password, salt);
    expect(authKey.length).toBe(AUTH_KEY_BYTES);
    expect(kek.length).toBe(KEK_BYTES);
  });

  it("is deterministic: same (password, salt) gives identical outputs", async () => {
    const a = await deriveAuthKeys(password, salt);
    const b = await deriveAuthKeys(password, salt);
    expect(bytesToHex(a.authKey)).toBe(bytesToHex(b.authKey));
    expect(bytesToHex(a.kek)).toBe(bytesToHex(b.kek));
  });

  it("AK and KEK are independent slices — a different password diverges both", async () => {
    const a = await deriveAuthKeys(password, salt);
    const b = await deriveAuthKeys(password + "!", salt);
    expect(bytesToHex(a.authKey)).not.toBe(bytesToHex(b.authKey));
    expect(bytesToHex(a.kek)).not.toBe(bytesToHex(b.kek));
  });

  it("a different salt diverges both AK and KEK", async () => {
    const otherSalt = new Uint8Array(SALT_BYTES).fill(0x02);
    const a = await deriveAuthKeys(password, salt);
    const b = await deriveAuthKeys(password, otherSalt);
    expect(bytesToHex(a.authKey)).not.toBe(bytesToHex(b.authKey));
    expect(bytesToHex(a.kek)).not.toBe(bytesToHex(b.kek));
  });

  it("rejects a wrong-size salt", async () => {
    await expect(deriveAuthKeys(password, new Uint8Array(8))).rejects.toThrow();
  });

  // Regression for the 2026-04-24 bug: libsodium-wrappers returns a Uint8Array
  // that views into WASM memory, so subsequent libsodium calls can stomp on
  // the AK bytes if they weren't copied out. We fix this in kdf.ts by using
  // `Uint8Array.from`; this test locks it down by running unrelated libsodium
  // operations between derive and inspection, and requiring the AK to be
  // unchanged afterwards.
  it("AK survives unrelated libsodium calls made after derivation", async () => {
    const { authKey: ak1 } = await deriveAuthKeys(password, salt);
    const snapshot = bytesToHex(ak1);

    // Do enough libsodium work to scribble all over WASM memory.
    const { generateSigningKeypair, generateKeyWrapKeypair, aeadEncrypt, getRandomBytes } =
      await import("../crypto");
    await generateSigningKeypair();
    await generateKeyWrapKeypair();
    await aeadEncrypt(getRandomBytes(256), null, getRandomBytes(32));
    await aeadEncrypt(getRandomBytes(512), null, getRandomBytes(32));

    expect(bytesToHex(ak1)).toBe(snapshot);
  });
});
