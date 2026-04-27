import { useMemo, useState } from "react";
import {
  D,
  E,
  N,
  rsaDecryptPadded,
  rsaDecryptRaw,
  rsaEncryptPadded,
  rsaEncryptRaw,
} from "./rsa";

// Two pedagogical claims, both rendered side by side:
//   1. Determinism: textbook RSA encrypts the same m to the same c.
//      Anyone with the public key can recognize known plaintexts.
//   2. Multiplicative malleability: E(a) * E(b) mod n = E(a * b).
//      An attacker who only sees the public key can mint a valid
//      ciphertext for a product they never authored.
// "Use random padding" toggle re-runs both panels on a sketched
// padded RSA scheme. Determinism breaks (every encryption is fresh)
// and the malleability product decrypts to a structural-padding
// mismatch — the unpadder rejects.

void D; // exported for tests; not used by the demo UI

export function TextbookRsaDemo() {
  const [usePadding, setUsePadding] = useState(false);
  const [a, setA] = useState("7");
  const [b, setB] = useState("11");
  const [determinismM, setDeterminismM] = useState("4242");

  const determinism = useMemo(() => {
    const m = parseBigIntDigits(determinismM, 10n);
    if (m === null) return null;
    if (m >= 1n << 64n) return null;
    if (usePadding) {
      const c1 = rsaEncryptPadded(m);
      const c2 = rsaEncryptPadded(m);
      return { m, c1, c2, equal: c1 === c2 };
    }
    const c1 = rsaEncryptRaw(m);
    const c2 = rsaEncryptRaw(m);
    return { m, c1, c2, equal: c1 === c2 };
  }, [determinismM, usePadding]);

  const malleability = useMemo(() => {
    const aN = parseBigIntDigits(a, 10n);
    const bN = parseBigIntDigits(b, 10n);
    if (aN === null || bN === null) return null;
    if (aN >= 1n << 32n || bN >= 1n << 32n) return null;
    if (usePadding) {
      const cA = rsaEncryptPadded(aN);
      const cB = rsaEncryptPadded(bN);
      const cProduct = (cA * cB) % N;
      const recovered = rsaDecryptPadded(cProduct);
      return { aN, bN, cA, cB, cProduct, recovered, expected: aN * bN };
    }
    const cA = rsaEncryptRaw(aN);
    const cB = rsaEncryptRaw(bN);
    const cProduct = (cA * cB) % N;
    const recovered = rsaDecryptRaw(cProduct);
    return { aN, bN, cA, cB, cProduct, recovered, expected: aN * bN };
  }, [a, b, usePadding]);

  return (
    <section className="space-y-8">
      <header>
        <h2 className="text-lg font-semibold">Textbook RSA</h2>
        <p className="mt-1 text-xs text-slate-500">
          The math underneath every RSA library is just c = m<sup>e</sup> mod n.
          The math is correct; the problem is everything that's <em>missing</em>:
          no per-encryption randomness, no structural integrity check on
          the plaintext. Both gaps are demonstrated below. OAEP / PSS
          padding closes them — toggle "use random padding" to watch
          the same attacks fail.
        </p>
      </header>

      <div className="rounded border border-slate-800 bg-slate-900/30 p-4 text-xs">
        <div className="mb-3 flex items-center justify-between">
          <h3 className="text-[10px] uppercase tracking-wider text-slate-500">
            public key
          </h3>
          <label className="flex cursor-pointer items-center gap-2 text-slate-400">
            <input
              type="checkbox"
              checked={usePadding}
              onChange={(e2) => setUsePadding(e2.target.checked)}
            />
            <span className={usePadding ? "text-emerald-300" : ""}>
              use random padding (sketch of OAEP)
            </span>
          </label>
        </div>
        <BigIntField label={`n  (${N.toString(2).length} bits)`} value={N} />
        <BigIntField label="e" value={E} />
      </div>

      <div className="rounded border border-slate-800 bg-slate-900/30 p-4 text-xs">
        <h3 className="text-[10px] uppercase tracking-wider text-slate-500">
          determinism: same plaintext → same ciphertext (the leak)
        </h3>
        <Field
          label="m  (decimal, < 2^64)"
          value={determinismM}
          onChange={setDeterminismM}
          tone="emerald"
        />
        {determinism === null ? (
          <p className="mt-2 text-amber-300">m must be a non-negative decimal &lt; 2^64</p>
        ) : (
          <>
            <BigIntField label="encrypt #1: c = m^e mod n" value={determinism.c1} />
            <BigIntField label="encrypt #2: c = m^e mod n" value={determinism.c2} />
            <p
              className={`mt-2 ${
                determinism.equal ? "text-red-300" : "text-emerald-300"
              }`}
            >
              {determinism.equal
                ? "ciphertexts identical — anyone with (n, e) can compute E(m) for any m and recognize this one."
                : "ciphertexts differ — the random padding made them unrecognizable across encryptions."}
            </p>
          </>
        )}
      </div>

      <div className="rounded border border-slate-800 bg-slate-900/30 p-4 text-xs">
        <h3 className="text-[10px] uppercase tracking-wider text-slate-500">
          multiplicative malleability: E(a) · E(b) mod n
        </h3>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          <Field
            label="a  (decimal, < 2^32)"
            value={a}
            onChange={setA}
            tone="emerald"
          />
          <Field
            label="b  (decimal, < 2^32)"
            value={b}
            onChange={setB}
            tone="emerald"
          />
        </div>
        {malleability === null ? (
          <p className="mt-2 text-amber-300">a and b must be non-negative decimals &lt; 2^32</p>
        ) : (
          <>
            <BigIntField label="E(a)" value={malleability.cA} />
            <BigIntField label="E(b)" value={malleability.cB} />
            <BigIntField
              label="attacker computes E(a) · E(b) mod n"
              value={malleability.cProduct}
              tone="red"
            />
            <RecoveryVerdict
              recovered={malleability.recovered}
              expected={malleability.expected}
              usePadding={usePadding}
              a={malleability.aN}
              b={malleability.bN}
            />
          </>
        )}
      </div>

      <div className="space-y-3 text-xs leading-relaxed text-slate-400">
        <h3 className="text-xs uppercase tracking-wider text-slate-500">why</h3>
        <p>
          RSA is multiplicatively homomorphic: (a<sup>e</sup> mod n) · (b
          <sup>e</sup> mod n) ≡ (ab)<sup>e</sup> mod n. Without
          padding that property leaks straight through to the application.
          An attacker who can substitute the ciphertext on the wire — with
          no key, no signing oracle, no decryption oracle — produces a
          new ciphertext that the legitimate decryptor will accept and
          interpret as the multiplied message.
        </p>
        <p>
          Real RSA padding (RFC 3447 OAEP for encryption, PSS for
          signatures) prepends a random nonce, structural tag, and a
          mask-derived value built from a hash function. The tag check
          on decryption catches malleability attempts (the multiplied
          ciphertext doesn't have a valid tag); the random nonce kills
          determinism. We sketch this above with a tiny scheme that
          carries those two properties without implementing the full
          MGF1 mask construction.
        </p>
        <p>
          <span className="text-slate-200">CipherKeep does not use RSA</span>{" "}
          — every public-key operation is over Curve25519 (X25519 for
          ECDH, Ed25519 for signatures). The pedagogical value of the
          textbook-RSA failures is that they generalize to "any
          unauthenticated, unrandomized public-key encryption," and the
          same family of failures shows up on weak constructions over
          any curve too.
        </p>
      </div>
    </section>
  );
}

function RecoveryVerdict({
  recovered,
  expected,
  usePadding,
  a,
  b,
}: {
  recovered: bigint | null;
  expected: bigint;
  usePadding: boolean;
  a: bigint;
  b: bigint;
}) {
  if (recovered === null) {
    return (
      <p className="mt-2 text-emerald-300">
        attack rejected — the unpadder caught the structural mismatch and
        returned null. (Random padding ≠ valid plaintext after the
        product.)
      </p>
    );
  }
  const ok = recovered === expected;
  return (
    <>
      <BigIntField
        label="recipient decrypts the product"
        value={recovered}
        tone={ok ? "red" : undefined}
      />
      <p className={`mt-2 ${ok ? "text-red-300" : "text-slate-400"}`}>
        {ok
          ? `attack succeeded — decrypts to a · b = ${a.toString()} · ${b.toString()} = ${expected.toString()}, a message the attacker authored without knowing d.`
          : usePadding
            ? "the unpadder accepted the product, which it shouldn't have — bug in the demo."
            : "decrypted value differs from a · b — should not happen for textbook RSA."}
      </p>
    </>
  );
}

function Field({
  label,
  value,
  onChange,
  tone,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  tone: "emerald";
}) {
  void tone;
  return (
    <label className="block text-xs">
      <span className="text-[10px] uppercase tracking-wider text-slate-500">
        {label}
      </span>
      <input
        className="mt-1 w-full rounded border border-slate-800 bg-slate-950 px-2 py-1.5 font-mono text-slate-200 focus:border-emerald-500/60 focus:outline-none"
        value={value}
        onChange={(e) => onChange(e.target.value)}
      />
    </label>
  );
}

function BigIntField({
  label,
  value,
  tone,
}: {
  label: string;
  value: bigint;
  tone?: "red";
}) {
  return (
    <div className="mb-1 flex flex-wrap items-baseline gap-x-3 font-mono text-[11px]">
      <span className="text-slate-500">{label}</span>
      <span
        className={`break-all ${tone === "red" ? "text-red-300" : "text-slate-300"}`}
      >
        0x{truncateHex(value.toString(16))}
      </span>
    </div>
  );
}

function truncateHex(hex: string): string {
  if (hex.length <= 64) return hex;
  return hex.slice(0, 32) + "…" + hex.slice(-16);
}

function parseBigIntDigits(s: string, base: bigint): bigint | null {
  const trimmed = s.trim();
  if (!trimmed.length) return null;
  let n = 0n;
  for (const c of trimmed) {
    if (c < "0" || c > "9") return null;
    n = n * base + BigInt(c.charCodeAt(0) - 48);
  }
  return n;
}
