import { describe, expect, it } from "vitest";
import { constantTimeCompare, naiveCompare, recoverTagByTiming } from "./compare";

const enc = new TextEncoder();
const SECRET = enc.encode("0123456789abcdef"); // 16 bytes

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

describe("naive == comparator", () => {
  it("returns match=true when bytes are equal", () => {
    const r = naiveCompare(SECRET, SECRET);
    expect(r.match).toBe(true);
  });
  it("returns match=false on mismatch", () => {
    const wrong = new Uint8Array(SECRET);
    wrong[0] ^= 1;
    expect(naiveCompare(SECRET, wrong).match).toBe(false);
  });
  it("rejects length mismatch", () => {
    expect(naiveCompare(SECRET, new Uint8Array(8)).match).toBe(false);
  });
});

describe("constant-time comparator", () => {
  it("same inputs match", () => {
    expect(constantTimeCompare(SECRET, SECRET).match).toBe(true);
  });
  it("any byte difference rejects", () => {
    for (let i = 0; i < SECRET.length; i++) {
      const wrong = new Uint8Array(SECRET);
      wrong[i] ^= 0xff;
      expect(constantTimeCompare(SECRET, wrong).match).toBe(false);
    }
  });
});

describe("recoverTagByTiming", () => {
  it("recovers the secret byte-for-byte against the naive comparator", () => {
    // 400 samples per candidate × 256 candidates × 16 positions ≈ 1.6M
    // synthetic measurements — runs in under a second and shrinks the
    // SEM well below the per-byte signal so the attack is deterministic
    // for the test.
    const { recovered } = recoverTagByTiming(SECRET, naiveCompare, 400);
    expect(bytesEqual(recovered, SECRET)).toBe(true);
  });

  it("does NOT recover the secret against the constant-time comparator", () => {
    const { recovered } = recoverTagByTiming(SECRET, constantTimeCompare, 40);
    // The recovered bytes are essentially noise — most positions miss.
    // Treat "match in fewer than half the positions" as the attack
    // having failed.
    let correct = 0;
    for (let i = 0; i < SECRET.length; i++) if (recovered[i] === SECRET[i]) correct++;
    expect(correct).toBeLessThan(SECRET.length / 2);
  });
});
