import { describe, it, expect } from "vitest";
import { sha256, taggedHash } from "./hash";
import { bytesToHex, hexToBytes, utf8Encode } from "./bytes";

describe("SHA-256 (FIPS 180-4)", () => {
  // Official FIPS 180-4 Appendix B test vectors.
  const KATS: Array<{ name: string; input: Uint8Array; expectedHex: string }> = [
    {
      name: "empty string",
      input: new Uint8Array(),
      expectedHex: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    },
    {
      name: '"abc"',
      input: utf8Encode("abc"),
      expectedHex: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    },
    {
      name: '"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"',
      input: utf8Encode(
        "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
      ),
      expectedHex: "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
    },
  ];

  for (const kat of KATS) {
    it(`matches RFC vector for ${kat.name}`, async () => {
      const out = await sha256(kat.input);
      expect(bytesToHex(out)).toBe(kat.expectedHex);
    });
  }
});

describe("taggedHash", () => {
  it("is SHA-256 of (tag || parts)", async () => {
    const tag = "cipherkeep/v1/test";
    const data = utf8Encode("payload");
    const out = await taggedHash(tag, data);
    const manual = await sha256(new Uint8Array([...utf8Encode(tag), ...data]));
    expect(bytesToHex(out)).toBe(bytesToHex(manual));
  });

  it("different tags yield different digests for the same input", async () => {
    const data = utf8Encode("payload");
    const a = await taggedHash("cipherkeep/v1/one", data);
    const b = await taggedHash("cipherkeep/v1/two", data);
    expect(bytesToHex(a)).not.toBe(bytesToHex(b));
  });

  it("concatenates multiple parts in order", async () => {
    const combined = await taggedHash("t", utf8Encode("ab"), utf8Encode("cd"));
    const singlePart = await sha256(utf8Encode("tabcd"));
    expect(bytesToHex(combined)).toBe(bytesToHex(singlePart));
  });
});

// Sanity: the hexToBytes helper round-trips against the KATs.
describe("hex sanity", () => {
  it("KAT digests round-trip through hex", () => {
    const hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    expect(bytesToHex(hexToBytes(hex))).toBe(hex);
  });
});
