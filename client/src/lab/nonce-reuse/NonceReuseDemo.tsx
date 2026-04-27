import { useMemo, useState } from "react";
import {
  CHACHA_KEY_BYTES,
  CHACHA_NONCE_BYTES,
  chacha20Encrypt,
  xorBytes,
} from "./cipher";

// Three-stage demo:
//   1. User types two plaintexts. We show the ciphertexts under the
//      SAME (key, nonce) and the leaked p1 XOR p2.
//   2. User edits a "guessed plaintext for message 1" — we show the
//      attacker's recovered message 2 derived from (c1 XOR c2 XOR guess).
//      When the guess matches the actual p1, the recovered message
//      matches the actual p2 byte-for-byte.
//   3. A toggle re-runs the encryption with FRESH nonces; the same
//      attack now produces garbage, demonstrating that the bug is
//      specifically nonce reuse, not stream-cipher choice.

const KEY = fillBytes(CHACHA_KEY_BYTES, 0xa1);
const NONCE_A = fillBytes(CHACHA_NONCE_BYTES, 0x42);
const NONCE_B = fillBytes(CHACHA_NONCE_BYTES, 0x99); // only used in "fresh nonces" mode

const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: false });

export function NonceReuseDemo() {
  const [p1, setP1] = useState("attack at dawn");
  const [p2, setP2] = useState("retreat at dusk");
  const [guess, setGuess] = useState("attack at dawn");
  const [freshNonces, setFreshNonces] = useState(false);

  const result = useMemo(() => {
    const p1Bytes = enc.encode(p1);
    const p2Bytes = enc.encode(p2);
    const guessBytes = enc.encode(guess);

    const nonce1 = NONCE_A;
    const nonce2 = freshNonces ? NONCE_B : NONCE_A;

    const c1 = chacha20Encrypt(KEY, nonce1, p1Bytes);
    const c2 = chacha20Encrypt(KEY, nonce2, p2Bytes);
    // Truncate to common length so the demo doesn't lie when one
    // plaintext is longer than the other.
    const n = Math.min(c1.length, c2.length);
    const c1n = c1.subarray(0, n);
    const c2n = c2.subarray(0, n);
    const ctXor = xorBytes(c1n, c2n);
    const recovered = xorBytes(ctXor, guessBytes.subarray(0, n));
    return {
      nonce1,
      nonce2,
      c1: c1n,
      c2: c2n,
      ctXor,
      recovered,
      p2Truncated: p2Bytes.subarray(0, n),
    };
  }, [p1, p2, guess, freshNonces]);

  const fullMatch = bytesEqual(result.recovered, result.p2Truncated);

  return (
    <section className="space-y-8">
      <header>
        <h2 className="text-lg font-semibold">Nonce reuse on a stream cipher</h2>
        <p className="mt-1 text-xs text-slate-500">
          Stream ciphers (ChaCha20, AES-CTR, the inside of any AEAD) work by
          XOR-ing your plaintext against a keystream. The keystream is a
          deterministic function of the key and the nonce. Reuse the (key,
          nonce) pair across two messages and the keystream cancels out
          when you XOR the two ciphertexts.
        </p>
      </header>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <Field
          label="message 1 (plaintext)"
          value={p1}
          onChange={setP1}
          tone="emerald"
        />
        <Field
          label="message 2 (plaintext)"
          value={p2}
          onChange={setP2}
          tone="emerald"
        />
      </div>

      <div className="rounded border border-slate-800 bg-slate-900/30 p-4 text-xs">
        <div className="mb-3 flex items-center justify-between">
          <h3 className="text-[10px] uppercase tracking-wider text-slate-500">
            on the wire
          </h3>
          <label className="flex cursor-pointer items-center gap-2 text-slate-400">
            <input
              type="checkbox"
              checked={freshNonces}
              onChange={(e) => setFreshNonces(e.target.checked)}
            />
            <span className={freshNonces ? "text-emerald-300" : ""}>
              use fresh nonces (the fix)
            </span>
          </label>
        </div>
        <Hex label="key" value={KEY} />
        <Hex label="nonce for c1" value={result.nonce1} />
        <Hex label="nonce for c2" value={result.nonce2} muted={!freshNonces} />
        <Hex label="c1" value={result.c1} />
        <Hex label="c2" value={result.c2} />
        <Hex
          label="c1 ⊕ c2  (= p1 ⊕ p2 when nonces collide)"
          value={result.ctXor}
        />
      </div>

      <div className="space-y-3 rounded border border-slate-800 bg-slate-900/30 p-4 text-xs">
        <h3 className="text-[10px] uppercase tracking-wider text-slate-500">
          attack: what an eavesdropper can recover
        </h3>
        <p className="text-slate-400">
          The attacker sees only c1 and c2. If they can <em>guess</em>{" "}
          message 1 (or know any prefix of it from a known protocol header,
          a known username, etc.), they recover message 2 by computing
          (c1 ⊕ c2) ⊕ guess.
        </p>
        <Field
          label="attacker's guess for message 1"
          value={guess}
          onChange={setGuess}
          tone="red"
        />
        <div className="space-y-1">
          <div className="text-[10px] uppercase tracking-wider text-slate-500">
            recovered message 2
          </div>
          <pre
            className={`whitespace-pre-wrap break-all rounded border p-3 font-mono ${
              freshNonces
                ? "border-slate-700 bg-slate-950 text-slate-500"
                : fullMatch
                  ? "border-red-500 bg-red-950/30 text-red-200"
                  : "border-slate-700 bg-slate-950 text-slate-300"
            }`}
          >
            {dec.decode(result.recovered) || "(empty)"}
          </pre>
          <div className="text-[10px] text-slate-500">
            {freshNonces
              ? "fresh nonces: garbage, as it should be"
              : fullMatch
                ? "match: the attacker recovered message 2 exactly."
                : "edit the guess to match message 1 above and watch this fill in"}
          </div>
        </div>
      </div>

      <div className="space-y-3 text-xs leading-relaxed text-slate-400">
        <h3 className="text-xs uppercase tracking-wider text-slate-500">why</h3>
        <p>
          ChaCha20 expands the (key, nonce) into an effectively-random
          keystream and XOR-encrypts. With c = p ⊕ ks, having two
          ciphertexts under the SAME ks gives c1 ⊕ c2 = p1 ⊕ p2. Once the
          attacker has p1 ⊕ p2, any one of the plaintexts decrypts the
          other. This is sometimes called the "two-time pad" footgun and
          it's the reason every AEAD primitive demands a unique nonce.
        </p>
        <p>
          <span className="text-slate-200">What CipherKeep uses:</span>{" "}
          XChaCha20-Poly1305 with a 192-bit random nonce per encryption
          (see{" "}
          <code className="rounded bg-slate-800 px-1 text-slate-300">
            client/src/crypto/aead.ts
          </code>
          ). The 192-bit nonce makes accidental collisions so unlikely
          that we don't track a counter — the birthday bound is well
          past 2<sup>80</sup> messages.
        </p>
      </div>
    </section>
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
  tone: "emerald" | "red";
}) {
  const colors =
    tone === "emerald"
      ? "border-slate-800 focus:ring-emerald-500/60"
      : "border-red-900/60 focus:ring-red-500/60";
  return (
    <label className="block text-xs">
      <span className="text-[10px] uppercase tracking-wider text-slate-500">
        {label}
      </span>
      <input
        className={`mt-1 w-full rounded border bg-slate-950 px-2 py-1.5 font-mono text-slate-200 focus:outline-none focus:ring-2 ${colors}`}
        value={value}
        onChange={(e) => onChange(e.target.value)}
      />
    </label>
  );
}

function Hex({
  label,
  value,
  muted,
}: {
  label: string;
  value: Uint8Array;
  muted?: boolean;
}) {
  return (
    <div className="mb-1 flex flex-wrap items-baseline gap-x-3 font-mono text-[11px]">
      <span className="text-slate-500">{label}</span>
      <span className={muted ? "break-all text-slate-600" : "break-all text-slate-300"}>
        {bytesToHex(value)}
      </span>
    </div>
  );
}

function bytesToHex(b: Uint8Array): string {
  let out = "";
  for (let i = 0; i < b.length; i++) {
    out += (b[i] >> 4).toString(16) + (b[i] & 0xf).toString(16);
  }
  return out;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function fillBytes(n: number, value: number): Uint8Array {
  const b = new Uint8Array(n);
  b.fill(value);
  return b;
}
