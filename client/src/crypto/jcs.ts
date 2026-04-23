// RFC 8785 JSON Canonicalization Scheme (JCS).
// Purpose: produce byte-identical output on client and server for the same
// logical JSON value, so that signatures and hashes commute across languages.
// Rules we implement:
//   - Object keys: sorted by UTF-16 code-unit value (RFC 8785 §3.2.3).
//   - No whitespace.
//   - Strings: minimal JSON escaping, \uXXXX hex is lowercase (§3.2.2.2).
//   - Numbers: must be finite. Integers up to 2^53-1 use `String(n)`; non-
//     integer numbers are permitted but this codebase does not use them in
//     signed/hashed payloads (documented restriction).
//   - `undefined` or functions: rejected (JSON cannot represent them).
// Cross-language parity: scripts/test-vectors/jcs-fixtures.json is fed to
// both the Go and the TS implementations and the outputs must match.

export function canonicalize(value: unknown): string {
  return serialize(value);
}

function serialize(v: unknown): string {
  if (v === null) return "null";
  if (v === true) return "true";
  if (v === false) return "false";
  if (typeof v === "number") return serializeNumber(v);
  if (typeof v === "string") return serializeString(v);
  if (Array.isArray(v)) return "[" + v.map(serialize).join(",") + "]";
  if (typeof v === "object") return serializeObject(v as Record<string, unknown>);
  throw new TypeError(`JCS: cannot serialize value of type ${typeof v}`);
}

function serializeNumber(n: number): string {
  if (!Number.isFinite(n)) throw new RangeError("JCS: numbers must be finite");
  // ECMAScript ToString(Number) matches RFC 8785 §3.2.2.3.
  return String(n);
}

function serializeObject(o: Record<string, unknown>): string {
  const keys = Object.keys(o).sort(compareUtf16);
  const parts: string[] = new Array(keys.length);
  for (let i = 0; i < keys.length; i++) {
    parts[i] = serializeString(keys[i]) + ":" + serialize(o[keys[i]]);
  }
  return "{" + parts.join(",") + "}";
}

function compareUtf16(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function serializeString(s: string): string {
  let out = '"';
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (code === 0x22 /* " */) out += '\\"';
    else if (code === 0x5c /* \ */) out += "\\\\";
    else if (code === 0x08) out += "\\b";
    else if (code === 0x09) out += "\\t";
    else if (code === 0x0a) out += "\\n";
    else if (code === 0x0c) out += "\\f";
    else if (code === 0x0d) out += "\\r";
    else if (code < 0x20) out += "\\u" + code.toString(16).padStart(4, "0");
    else out += s[i];
  }
  return out + '"';
}
