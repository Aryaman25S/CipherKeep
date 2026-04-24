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
});
