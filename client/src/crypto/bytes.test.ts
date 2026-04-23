import { describe, it, expect } from "vitest";
import {
  concatBytes,
  bytesEqual,
  bytesToHex,
  hexToBytes,
  utf8Encode,
  utf8Decode,
} from "./bytes";

describe("bytes utilities", () => {
  it("concatBytes concatenates in order", () => {
    const r = concatBytes(new Uint8Array([1, 2]), new Uint8Array([3]), new Uint8Array([4, 5]));
    expect(Array.from(r)).toEqual([1, 2, 3, 4, 5]);
  });

  it("concatBytes handles empty parts", () => {
    const r = concatBytes(new Uint8Array(), new Uint8Array([1]));
    expect(Array.from(r)).toEqual([1]);
  });

  it("bytesEqual recognizes equal arrays", () => {
    expect(bytesEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 3]))).toBe(true);
  });

  it("bytesEqual rejects unequal content", () => {
    expect(bytesEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 4]))).toBe(false);
  });

  it("bytesEqual rejects different-length arrays", () => {
    expect(bytesEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2, 0]))).toBe(false);
  });

  it("hex roundtrips", () => {
    const bytes = new Uint8Array([0x00, 0x7f, 0x80, 0xff, 0xde, 0xad, 0xbe, 0xef]);
    const hex = bytesToHex(bytes);
    expect(hex).toBe("007f80ffdeadbeef");
    expect(Array.from(hexToBytes(hex))).toEqual(Array.from(bytes));
  });

  it("hexToBytes accepts upper case", () => {
    expect(Array.from(hexToBytes("DEADBEEF"))).toEqual([0xde, 0xad, 0xbe, 0xef]);
  });

  it("hexToBytes rejects odd length", () => {
    expect(() => hexToBytes("abc")).toThrow();
  });

  it("hexToBytes rejects non-hex", () => {
    expect(() => hexToBytes("0g")).toThrow();
  });

  it("utf8 roundtrips", () => {
    const s = "CipherKeep — Žluťoučký 🔐";
    expect(utf8Decode(utf8Encode(s))).toBe(s);
  });
});
