import { useMemo, useState } from "react";
import { MT19937, recoverStateFromOutputs } from "./mt19937";

// Pedagogical framing: a server generates "session tokens" by calling
// a non-cryptographic PRG several times and packing the results. The
// PRG is Mersenne Twister (the canonical "default" for `Math.random`-
// style use cases). The attacker is shown 624 prior outputs — which
// they could plausibly have scraped from any code path that surfaces
// such outputs (game RNG, dice rolls in a logging service, public
// shuffles, etc.). From those outputs the attacker recovers the
// internal state and predicts everything after — including the
// session tokens the server generates next.
//
// A "use crypto.getRandomValues instead" toggle re-runs the same
// attack against fresh CSPRNG outputs; recovery returns garbage and
// the predicted "future tokens" don't match the actual ones.

const N = 624;
const SEED = 0x123456;

const decoder = new TextDecoder("utf-8", { fatal: false });
void decoder; // reserved for future enrichment (e.g., decoding tokens)

interface DemoOutputs {
  observed: Uint32Array; // first 624 outputs the attacker saw
  futureFromSource: number[]; // next 8 outputs the source actually produced
  futureFromAttacker: number[]; // attacker's prediction
  matches: boolean;
  futureTokenSource: string; // hex pack of source's next outputs
  futureTokenPredicted: string; // hex pack of attacker's prediction
}

function genFromSource(useCsprng: boolean): DemoOutputs {
  const observed = new Uint32Array(N);
  const futureFromSource: number[] = [];
  if (useCsprng) {
    // Real CSPRNG outputs. We sample N + 8 fresh 32-bit values via
    // crypto.getRandomValues and pretend the first N are "observed"
    // and the next 8 are the "future" the attacker is trying to
    // predict.
    const buf = new Uint32Array(N + 8);
    crypto.getRandomValues(buf);
    observed.set(buf.subarray(0, N));
    for (let i = 0; i < 8; i++) futureFromSource.push(buf[N + i]);
  } else {
    const source = new MT19937(SEED);
    for (let i = 0; i < N; i++) observed[i] = source.next();
    for (let i = 0; i < 8; i++) futureFromSource.push(source.next());
  }

  // Attacker tries the MT-state-recovery attack on whatever they
  // observed. Against MT outputs this works exactly. Against CSPRNG
  // outputs it produces a "predicted" sequence with no relation to
  // the actual future.
  let futureFromAttacker: number[];
  try {
    const clone = recoverStateFromOutputs(observed);
    futureFromAttacker = [];
    for (let i = 0; i < 8; i++) futureFromAttacker.push(clone.next());
  } catch {
    futureFromAttacker = new Array(8).fill(0);
  }

  let matches = true;
  for (let i = 0; i < 8; i++) {
    if (futureFromAttacker[i] !== futureFromSource[i]) {
      matches = false;
      break;
    }
  }

  return {
    observed,
    futureFromSource,
    futureFromAttacker,
    matches,
    futureTokenSource: packToken(futureFromSource),
    futureTokenPredicted: packToken(futureFromAttacker),
  };
}

function packToken(words: number[]): string {
  // Pack the first N words into a hex token. 8 32-bit words = 32 bytes.
  let s = "";
  for (let i = 0; i < words.length; i++) {
    const w = words[i];
    s += ((w >>> 24) & 0xff).toString(16).padStart(2, "0");
    s += ((w >>> 16) & 0xff).toString(16).padStart(2, "0");
    s += ((w >>> 8) & 0xff).toString(16).padStart(2, "0");
    s += (w & 0xff).toString(16).padStart(2, "0");
  }
  return s;
}

export function WeakPrgDemo() {
  const [useCsprng, setUseCsprng] = useState(false);
  const [seedNonce, setSeedNonce] = useState(0); // bumps to force a re-roll for CSPRNG
  const out = useMemo(() => {
    void seedNonce; // intentional dependency; bumping it re-runs CSPRNG sampling
    return genFromSource(useCsprng);
  }, [useCsprng, seedNonce]);

  return (
    <section className="space-y-8">
      <header>
        <h2 className="text-lg font-semibold">Predicting Math.random()</h2>
        <p className="mt-1 text-xs text-slate-500">
          Mersenne Twister (MT19937) is the default PRG behind most
          "Math.random()"-style APIs in standard libraries. It produces
          beautiful statistical noise — but its output filter ("tempering")
          is fully invertible, so 624 consecutive outputs are enough to
          clone its internal state and predict every output after that. A
          server generating session tokens by packing PRG bytes is, in
          effect, handing the attacker a free authentication bypass.
        </p>
      </header>

      <div className="rounded border border-slate-800 bg-slate-900/30 p-4 text-xs">
        <div className="mb-3 flex items-center justify-between">
          <h3 className="text-[10px] uppercase tracking-wider text-slate-500">
            the "server"
          </h3>
          <label className="flex cursor-pointer items-center gap-2 text-slate-400">
            <input
              type="checkbox"
              checked={useCsprng}
              onChange={(e) => setUseCsprng(e.target.checked)}
            />
            <span className={useCsprng ? "text-emerald-300" : ""}>
              use crypto.getRandomValues instead (the fix)
            </span>
          </label>
        </div>
        <pre className="overflow-x-auto rounded border border-slate-800 bg-slate-950 p-3 font-mono text-[11px] leading-snug text-slate-300">
          {useCsprng
            ? "// new code:\nfunction newSessionToken() {\n  const w = new Uint32Array(8);\n  crypto.getRandomValues(w);\n  return packHex(w);  // 32 bytes of CSPRNG output\n}"
            : "// the broken code:\nfunction newSessionToken() {\n  return packHex([\n    rng.next(), rng.next(), rng.next(), rng.next(),\n    rng.next(), rng.next(), rng.next(), rng.next(),\n  ]);  // 8 32-bit MT19937 words = 32-byte token\n}"}
        </pre>
        {useCsprng && (
          <button
            onClick={() => setSeedNonce((n) => n + 1)}
            className="mt-2 rounded border border-slate-700 px-2 py-0.5 text-[10px] text-slate-400 hover:bg-slate-800"
          >
            re-roll (sample fresh CSPRNG outputs)
          </button>
        )}
      </div>

      <div className="rounded border border-slate-800 bg-slate-900/30 p-4 text-xs">
        <h3 className="text-[10px] uppercase tracking-wider text-slate-500">
          attacker has observed {N} prior 32-bit outputs
        </h3>
        <ObservedList observed={out.observed} />
      </div>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <PredictionPanel
          title="attacker's prediction (next 8 outputs)"
          values={out.futureFromAttacker}
          token={out.futureTokenPredicted}
          tone="red"
        />
        <PredictionPanel
          title="actual next 8 outputs from the source"
          values={out.futureFromSource}
          token={out.futureTokenSource}
          tone="emerald"
        />
      </div>

      <Verdict matches={out.matches} useCsprng={useCsprng} />

      <div className="space-y-3 text-xs leading-relaxed text-slate-400">
        <h3 className="text-xs uppercase tracking-wider text-slate-500">why</h3>
        <p>
          MT19937's tempering function is the composition of four shift-XOR
          operations. Each is individually invertible: a right-shift-XOR
          can be undone by reapplying the same shift and XOR (because the
          shifted bits get re-shifted into positions where they cancel),
          and a left-shift-XOR with a mask can be inverted by bottom-up
          reconstruction. <code className="rounded bg-slate-800 px-1 text-slate-300">
            untemper
          </code>{" "}
          in <code className="rounded bg-slate-800 px-1 text-slate-300">mt19937.ts</code>{" "}
          composes those four inverses, so each observed output gives back
          one full word of internal state. 624 outputs = the entire 624-word
          state.
        </p>
        <p>
          Cryptographic generators don't have this property. AES-CTR DRBG,
          ChaCha20-based PRGs, the kernel's {" "}
          <code className="rounded bg-slate-800 px-1 text-slate-300">
            getrandom(2)
          </code>
          : their outputs are produced by primitives that are designed to
          be one-way. Even if an attacker captures terabytes of outputs,
          the next byte stays unpredictable.
        </p>
        <p>
          <span className="text-slate-200">What CipherKeep uses:</span>{" "}
          <code className="rounded bg-slate-800 px-1 text-slate-300">
            crypto.getRandomValues
          </code>{" "}
          for every key, nonce, salt, and ID — see{" "}
          <code className="rounded bg-slate-800 px-1 text-slate-300">
            client/src/crypto/random.ts
          </code>
          . The browser routes that to the kernel CSPRNG, which is the only
          source we trust for security-bearing values.
        </p>
      </div>
    </section>
  );
}

function ObservedList({ observed }: { observed: Uint32Array }) {
  // Show the first 16 outputs as a hex table so the user can see real
  // 32-bit values streaming out of the PRG, plus a count of how many
  // more they'd see in a real attack.
  const head = Array.from(observed.subarray(0, 16));
  return (
    <>
      <pre className="grid grid-cols-4 gap-x-4 gap-y-1 overflow-x-auto rounded border border-slate-800 bg-slate-950 p-3 font-mono text-[11px] text-slate-300">
        {head.map((v, i) => (
          <span key={i}>
            <span className="text-slate-600">[{i.toString().padStart(3, "0")}]</span>{" "}
            {hex32(v)}
          </span>
        ))}
      </pre>
      <p className="mt-1 text-[10px] text-slate-500">
        … {observed.length - head.length} more observed outputs (full list
        omitted for readability; the attack uses all {observed.length}).
      </p>
    </>
  );
}

function PredictionPanel({
  title,
  values,
  token,
  tone,
}: {
  title: string;
  values: number[];
  token: string;
  tone: "red" | "emerald";
}) {
  const border =
    tone === "red"
      ? "border-red-900/60"
      : "border-emerald-900/60";
  return (
    <div className={`rounded border ${border} bg-slate-950/60 p-3 text-xs`}>
      <div className="text-[10px] uppercase tracking-wider text-slate-500">{title}</div>
      <pre className="mt-2 grid grid-cols-2 gap-x-4 gap-y-1 font-mono text-[11px] text-slate-300">
        {values.map((v, i) => (
          <span key={i}>
            <span className="text-slate-600">[{i}]</span> {hex32(v)}
          </span>
        ))}
      </pre>
      <div className="mt-2 text-[10px] uppercase tracking-wider text-slate-500">
        packed as a 32-byte session token
      </div>
      <pre className="mt-1 break-all rounded border border-slate-800 bg-slate-950 p-2 font-mono text-[11px] text-slate-300">
        {token}
      </pre>
    </div>
  );
}

function Verdict({ matches, useCsprng }: { matches: boolean; useCsprng: boolean }) {
  if (useCsprng) {
    return (
      <div className="rounded border border-emerald-500/60 bg-emerald-950/20 p-4 text-xs text-emerald-200">
        attack failed: predicted token does NOT match the source. CSPRNG
        outputs are independent of one another; observing N of them tells
        you nothing about output N+1.
      </div>
    );
  }
  return (
    <div className="rounded border border-red-500/60 bg-red-950/20 p-4 text-xs text-red-200">
      {matches
        ? "attack succeeded: the attacker's predicted token matches the source byte-for-byte. Anyone who logs in with this server-generated token can be impersonated."
        : "(state recovery failed — should not happen for MT)"}
    </div>
  );
}

function hex32(v: number): string {
  return (v >>> 0).toString(16).padStart(8, "0");
}
