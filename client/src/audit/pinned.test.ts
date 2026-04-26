// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { clearPinnedPubkey, loadPinnedPubkey, reconcilePubkey } from "./pinned";

// Pin TOFU semantics: first connect pins; later mismatch is a hard
// "mismatch" — never silently overwrites. These tests use jsdom's
// localStorage; clear before/after.

const aliceKey = new Uint8Array(32).fill(0xa1);
const malloryKey = new Uint8Array(32).fill(0xff);

describe("audit pubkey pinning (TOFU)", () => {
  beforeEach(() => {
    localStorage.clear();
  });
  afterEach(() => {
    localStorage.clear();
  });

  it("first-use pins the server-returned pubkey", () => {
    const r = reconcilePubkey(aliceKey);
    expect(r).toEqual({ kind: "first-use" });
    const pinned = loadPinnedPubkey();
    expect(pinned).not.toBeNull();
    expect(Array.from(pinned!)).toEqual(Array.from(aliceKey));
  });

  it("second connect with same pubkey returns match", () => {
    reconcilePubkey(aliceKey);
    expect(reconcilePubkey(aliceKey)).toEqual({ kind: "match" });
  });

  it("second connect with different pubkey returns mismatch and does NOT overwrite", () => {
    reconcilePubkey(aliceKey);
    const r = reconcilePubkey(malloryKey);
    expect(r.kind).toBe("mismatch");
    if (r.kind === "mismatch") {
      expect(Array.from(r.pinned)).toEqual(Array.from(aliceKey));
    }
    // Pin must STILL be alice's (not overwritten by the mismatch).
    expect(Array.from(loadPinnedPubkey()!)).toEqual(Array.from(aliceKey));
  });

  it("clearPinnedPubkey lets a fresh first-use happen", () => {
    reconcilePubkey(aliceKey);
    clearPinnedPubkey();
    expect(loadPinnedPubkey()).toBeNull();
    expect(reconcilePubkey(malloryKey)).toEqual({ kind: "first-use" });
    expect(Array.from(loadPinnedPubkey()!)).toEqual(Array.from(malloryKey));
  });

  it("rejects a non-32-byte pubkey at pin time", () => {
    expect(() => reconcilePubkey(new Uint8Array(16))).toThrow();
  });
});
