import { describe, it, expect } from "vitest";
import { getRandomBytes } from "./random";

describe("getRandomBytes", () => {
  it("returns the requested length", () => {
    expect(getRandomBytes(0).length).toBe(0);
    expect(getRandomBytes(1).length).toBe(1);
    expect(getRandomBytes(32).length).toBe(32);
    expect(getRandomBytes(1024).length).toBe(1024);
  });

  it("handles lengths larger than one getRandomValues call", () => {
    const n = 65536 + 17;
    const out = getRandomBytes(n);
    expect(out.length).toBe(n);
    // Sanity: two successive calls produce different outputs.
    const other = getRandomBytes(n);
    expect(bytesEqual(out, other)).toBe(false);
  });

  it("rejects negative or non-integer n", () => {
    expect(() => getRandomBytes(-1)).toThrow();
    expect(() => getRandomBytes(1.5)).toThrow();
  });
});

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}
