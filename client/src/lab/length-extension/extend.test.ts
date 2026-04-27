import { sha256 as nobleSha256 } from "@noble/hashes/sha2.js";
import { hmac } from "@noble/hashes/hmac.js";
import { describe, expect, it } from "vitest";
import { brokenMac, forgeLengthExtension } from "./extend";
import { sha256 } from "./sha256";

const enc = new TextEncoder();

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

describe("hand-rolled SHA-256", () => {
  it("matches @noble/hashes' SHA-256 on the empty string", () => {
    expect(bytesEqual(sha256(new Uint8Array()), nobleSha256(new Uint8Array()))).toBe(true);
  });
  it("matches on 'abc'", () => {
    const m = enc.encode("abc");
    expect(bytesEqual(sha256(m), nobleSha256(m))).toBe(true);
  });
  it("matches on a multi-block message", () => {
    const m = enc.encode("the quick brown fox jumps over the lazy dog ".repeat(20));
    expect(bytesEqual(sha256(m), nobleSha256(m))).toBe(true);
  });
  it("matches on a message exactly 55, 56, 64, 119, 120 bytes (padding edge cases)", () => {
    for (const n of [55, 56, 64, 119, 120]) {
      const m = new Uint8Array(n);
      for (let i = 0; i < n; i++) m[i] = i & 0xff;
      expect(bytesEqual(sha256(m), nobleSha256(m))).toBe(true);
    }
  });
});

describe("Length-extension attack against H(K || m)", () => {
  const SECRET = enc.encode("super-secret-server-key-32-bytes");
  const MESSAGE = enc.encode("user=alice;role=guest");
  const SUFFIX = enc.encode(";role=admin");

  it("attacker forges a tag that the verifier accepts", () => {
    const tag = brokenMac(SECRET, MESSAGE);
    const { extendedMessage, forgedTag } = forgeLengthExtension(
      MESSAGE,
      tag,
      SECRET.length,
      SUFFIX,
    );
    // Re-run the broken MAC on the extended message — what the server
    // would do — and confirm we hit the same forged tag.
    const verifierTag = brokenMac(SECRET, extendedMessage);
    expect(bytesEqual(forgedTag, verifierTag)).toBe(true);
  });

  it("the extended message contains the original m, then glue padding, then suffix", () => {
    const tag = brokenMac(SECRET, MESSAGE);
    const { extendedMessage, gluePadding } = forgeLengthExtension(
      MESSAGE,
      tag,
      SECRET.length,
      SUFFIX,
    );
    // Layout check: [MESSAGE][gluePadding][SUFFIX]
    expect(extendedMessage.length).toBe(MESSAGE.length + gluePadding.length + SUFFIX.length);
    expect(bytesEqual(extendedMessage.subarray(0, MESSAGE.length), MESSAGE)).toBe(true);
    expect(
      bytesEqual(
        extendedMessage.subarray(MESSAGE.length, MESSAGE.length + gluePadding.length),
        gluePadding,
      ),
    ).toBe(true);
    expect(
      bytesEqual(extendedMessage.subarray(extendedMessage.length - SUFFIX.length), SUFFIX),
    ).toBe(true);
    // Glue starts with 0x80 (the 1-bit terminator).
    expect(gluePadding[0]).toBe(0x80);
  });

  it("the same forgery on HMAC-SHA-256 fails — that's the fix", () => {
    const tag = hmac(nobleSha256, SECRET, MESSAGE);
    const { extendedMessage, forgedTag } = forgeLengthExtension(
      MESSAGE,
      tag,
      SECRET.length,
      SUFFIX,
    );
    const verifierTag = hmac(nobleSha256, SECRET, extendedMessage);
    // The attacker's forged tag and HMAC's tag for the extended
    // message disagree — HMAC's inner / outer pad structure breaks
    // the Merkle-Damgård extension property.
    expect(bytesEqual(forgedTag, verifierTag)).toBe(false);
  });
});
