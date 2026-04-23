import { describe, it, expect } from "vitest";
import { canonicalize } from "./jcs";

// Fixtures drawn from RFC 8785 §3.2.3 plus the extra cases we rely on.

describe("JCS canonicalize (RFC 8785)", () => {
  it("sorts object keys by UTF-16 code unit", () => {
    expect(canonicalize({ b: 1, a: 2 })).toBe('{"a":2,"b":1}');
  });

  it("sorts non-ASCII keys by UTF-16 code unit (A < Ž)", () => {
    const input: Record<string, string> = { "Ž": "Z-caron", A: "Latin A" };
    expect(canonicalize(input)).toBe(`{"A":"Latin A","Ž":"Z-caron"}`);
  });

  it("canonicalizes the RFC 8785 bank-transfer sample", () => {
    const input = {
      from_account: "543 232 625-3",
      to_account: "321 567 636-4",
      amount: 500,
      currency: "USD",
    };
    expect(canonicalize(input)).toBe(
      '{"amount":500,"currency":"USD","from_account":"543 232 625-3","to_account":"321 567 636-4"}',
    );
  });

  it("recurses into arrays and nested objects", () => {
    const input = { z: [{ b: 1, a: 2 }, { y: null, x: true }] };
    expect(canonicalize(input)).toBe('{"z":[{"a":2,"b":1},{"x":true,"y":null}]}');
  });

  it("escapes control chars with lowercase \\uXXXX", () => {
    expect(canonicalize("")).toBe('"\\u0001\\u001f"');
  });

  it("uses JSON shortcuts for \\b \\t \\n \\f \\r", () => {
    expect(canonicalize("\b\t\n\f\r")).toBe('"\\b\\t\\n\\f\\r"');
  });

  it("escapes quote and backslash", () => {
    expect(canonicalize('a"b\\c')).toBe('"a\\"b\\\\c"');
  });

  it("emits characters >= 0x20 verbatim, including non-ASCII", () => {
    expect(canonicalize("abc é 中")).toBe('"abc é 中"');
  });

  it("handles literals", () => {
    expect(canonicalize(null)).toBe("null");
    expect(canonicalize(true)).toBe("true");
    expect(canonicalize(false)).toBe("false");
  });

  it("integer numbers round-trip through String(n)", () => {
    expect(canonicalize(0)).toBe("0");
    expect(canonicalize(-1)).toBe("-1");
    expect(canonicalize(42)).toBe("42");
    expect(canonicalize(1e10)).toBe("10000000000");
  });

  it("rejects non-finite numbers", () => {
    expect(() => canonicalize(Infinity)).toThrow();
    expect(() => canonicalize(NaN)).toThrow();
  });

  it("rejects undefined", () => {
    expect(() => canonicalize(undefined)).toThrow();
  });

  it("produces identical output for logically-equivalent inputs", () => {
    const a = { b: 1, a: 2 };
    const b = { a: 2, b: 1 };
    expect(canonicalize(a)).toBe(canonicalize(b));
  });
});
