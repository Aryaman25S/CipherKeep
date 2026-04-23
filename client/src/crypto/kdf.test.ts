import { describe, it, expect } from "vitest";
import { hkdfSha256 } from "./kdf";
import { bytesToHex, hexToBytes } from "./bytes";

describe("HKDF-SHA-256 (RFC 5869)", () => {
  // RFC 5869 Appendix A.1 — Test Case 1.
  it("matches Test Case 1", async () => {
    const ikm = hexToBytes("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    const salt = hexToBytes("000102030405060708090a0b0c");
    const info = hexToBytes("f0f1f2f3f4f5f6f7f8f9");
    const okm = await hkdfSha256(ikm, salt, info, 42);
    expect(bytesToHex(okm)).toBe(
      "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
    );
  });

  // RFC 5869 Appendix A.2 — Test Case 2 (longer inputs, L=82).
  it("matches Test Case 2", async () => {
    const ikm = hexToBytes(
      "000102030405060708090a0b0c0d0e0f" +
        "101112131415161718191a1b1c1d1e1f" +
        "202122232425262728292a2b2c2d2e2f" +
        "303132333435363738393a3b3c3d3e3f" +
        "404142434445464748494a4b4c4d4e4f",
    );
    const salt = hexToBytes(
      "606162636465666768696a6b6c6d6e6f" +
        "707172737475767778797a7b7c7d7e7f" +
        "808182838485868788898a8b8c8d8e8f" +
        "909192939495969798999a9b9c9d9e9f" +
        "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
    );
    const info = hexToBytes(
      "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf" +
        "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf" +
        "d0d1d2d3d4d5d6d7d8d9dadbdcdddedf" +
        "e0e1e2e3e4e5e6e7e8e9eaebecedeeef" +
        "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
    );
    const okm = await hkdfSha256(ikm, salt, info, 82);
    expect(bytesToHex(okm)).toBe(
      "b11e398dc80327a1c8e7f78c596a4934" +
        "4f012eda2d4efad8a050cc4c19afa97c" +
        "59045a99cac7827271cb41c65e590e09" +
        "da3275600c2f09b8367793a9aca3db71" +
        "cc30c58179ec3e87c14c01d5c1f3434f" +
        "1d87",
    );
  });

  it("rejects zero and oversize outputs", async () => {
    const ikm = new Uint8Array([0x01]);
    await expect(hkdfSha256(ikm, new Uint8Array(), new Uint8Array(), 0)).rejects.toThrow();
    await expect(
      hkdfSha256(ikm, new Uint8Array(), new Uint8Array(), 255 * 32 + 1),
    ).rejects.toThrow();
  });
});
