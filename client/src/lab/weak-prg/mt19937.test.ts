import { describe, expect, it } from "vitest";
import { MT19937, recoverStateFromOutputs, untemper } from "./mt19937";

describe("MT19937", () => {
  it("two generators with the same seed produce the same sequence", () => {
    const a = new MT19937(0xdeadbeef);
    const b = new MT19937(0xdeadbeef);
    for (let i = 0; i < 100; i++) expect(a.next()).toBe(b.next());
  });

  it("different seeds produce different sequences", () => {
    const a = new MT19937(1);
    const b = new MT19937(2);
    let allEqual = true;
    for (let i = 0; i < 50; i++) {
      if (a.next() !== b.next()) {
        allEqual = false;
        break;
      }
    }
    expect(allEqual).toBe(false);
  });

  it("output range is uint32 (top bit may be set)", () => {
    const m = new MT19937(7);
    for (let i = 0; i < 1000; i++) {
      const v = m.next();
      expect(v >>> 0).toBe(v);
      expect(v).toBeGreaterThanOrEqual(0);
      expect(v).toBeLessThanOrEqual(0xffffffff);
    }
  });
});

describe("untemper(temper(x)) == x for arbitrary 32-bit values", () => {
  function temper(x: number): number {
    let y = x >>> 0;
    y ^= y >>> 11;
    y ^= (y << 7) & 0x9d2c5680;
    y ^= (y << 15) & 0xefc60000;
    y ^= y >>> 18;
    return y >>> 0;
  }

  it("round-trips on hand-picked values", () => {
    const cases = [0, 1, 2, 0xffffffff, 0x80000000, 0x12345678, 0xdeadbeef, 0xcafebabe];
    for (const x of cases) {
      expect(untemper(temper(x))).toBe(x >>> 0);
    }
  });

  it("round-trips on 200 random values from a separate MT", () => {
    const m = new MT19937(12345);
    for (let i = 0; i < 200; i++) {
      const x = m.next();
      // Re-temper x is the wrong test; use untemper(temper(x)) instead.
      expect(untemper(temper(x))).toBe(x);
    }
  });
});

describe("State-recovery attack against MT19937", () => {
  it("predicts the next output exactly after observing 624 outputs", () => {
    const source = new MT19937(0x42);
    const observed = new Uint32Array(624);
    for (let i = 0; i < 624; i++) observed[i] = source.next();
    const clone = recoverStateFromOutputs(observed);
    // Both generators are now at the same state (post-624-outputs).
    // Predicted outputs must match the source's next outputs.
    for (let i = 0; i < 100; i++) {
      expect(clone.next()).toBe(source.next());
    }
  });

  it("predicts after multiple twist boundaries", () => {
    // Run the source past several twist cycles before snapshotting,
    // then snapshot 624 outputs, then keep predicting another window.
    const source = new MT19937(99);
    for (let i = 0; i < 624 * 3; i++) source.next();
    const observed = new Uint32Array(624);
    for (let i = 0; i < 624; i++) observed[i] = source.next();
    const clone = recoverStateFromOutputs(observed);
    for (let i = 0; i < 624; i++) {
      expect(clone.next()).toBe(source.next());
    }
  });

  it("rejects an output array of the wrong length", () => {
    expect(() => recoverStateFromOutputs(new Uint32Array(100))).toThrow();
  });
});
