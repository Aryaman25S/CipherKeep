import { useMemo, useState } from "react";
import { constantTimeCompare, naiveCompare, recoverTagByTiming } from "./compare";

// We construct a 16-byte secret tag at module load and let the user
// run the byte-by-byte timing-recovery attack against either the
// naive == comparator or the constant-time one. After the attack the
// demo lays the recovered bytes alongside the secret with a green /
// red byte coloring and renders the timing histogram for the first
// byte position so the leak (or lack thereof) is visible.

const SECRET = (() => {
  const buf = new Uint8Array(16);
  crypto.getRandomValues(buf);
  return buf;
})();

export function TimingAttackDemo() {
  const [useConstantTime, setUseConstantTime] = useState(false);
  const [samples, setSamples] = useState(200);
  const [secretRevealed, setSecretRevealed] = useState(false);

  const result = useMemo(() => {
    const comparator = useConstantTime ? constantTimeCompare : naiveCompare;
    return recoverTagByTiming(SECRET, comparator, samples);
  }, [useConstantTime, samples]);

  const matchedBytes = useMemo(() => {
    let n = 0;
    for (let i = 0; i < SECRET.length; i++) if (result.recovered[i] === SECRET[i]) n++;
    return n;
  }, [result]);

  const allMatch = matchedBytes === SECRET.length;

  return (
    <section className="space-y-8">
      <header>
        <h2 className="text-lg font-semibold">Timing attack on tag compare</h2>
        <p className="mt-1 text-xs text-slate-500">
          A short-circuit comparator (== / strcmp / Array.equals) returns at
          the first mismatch, so the time it takes to reject a candidate
          tag correlates with how many leading bytes were correct. Given
          enough samples, an attacker who can call the comparator can
          recover the secret tag one byte at a time. Toggle "use
          constant-time comparator" — the same attack returns garbage
          because the comparator's run time depends only on input length,
          not on input contents.
        </p>
        <p className="mt-2 text-xs text-slate-500">
          Browser wall-clock timing is too noisy for an interactive demo,
          so this one runs against a deliberately-modeled cycle counter
          (100 cycles per byte compared, plus Gaussian noise). The
          conclusions are the same — short-circuit leaks, constant-time
          doesn't.
        </p>
      </header>

      <div className="rounded border border-slate-800 bg-slate-900/30 p-4 text-xs">
        <div className="mb-3 flex items-center justify-between">
          <h3 className="text-[10px] uppercase tracking-wider text-slate-500">
            controls
          </h3>
          <label className="flex cursor-pointer items-center gap-2 text-slate-400">
            <input
              type="checkbox"
              checked={useConstantTime}
              onChange={(e) => setUseConstantTime(e.target.checked)}
            />
            <span className={useConstantTime ? "text-emerald-300" : ""}>
              use constant-time comparator (the fix)
            </span>
          </label>
        </div>
        <label className="block">
          <div className="text-[10px] uppercase tracking-wider text-slate-500">
            samples per candidate byte ({samples})
          </div>
          <input
            type="range"
            min={20}
            max={800}
            step={20}
            value={samples}
            onChange={(e) => setSamples(parseInt(e.target.value, 10))}
            className="mt-2 w-full"
          />
          <div className="text-[10px] text-slate-500">
            More samples = lower SEM = the attack succeeds even with high
            noise. Real attacks against networked services run thousands
            of probes per byte to fight latency jitter.
          </div>
        </label>
      </div>

      <div className="rounded border border-slate-800 bg-slate-900/30 p-4 text-xs">
        <div className="mb-2 flex items-center gap-3">
          <span className="text-[10px] uppercase tracking-wider text-slate-500">
            secret tag (16 bytes, freshly generated this page-load)
          </span>
          {secretRevealed ? (
            <code className="break-all font-mono text-[11px] text-slate-300">
              {bytesToHex(SECRET)}
            </code>
          ) : (
            <button
              onClick={() => setSecretRevealed(true)}
              className="rounded border border-slate-700 px-2 py-0.5 text-[10px] text-slate-400 hover:bg-slate-800"
            >
              reveal (would not be visible to the attacker)
            </button>
          )}
        </div>
        <div className="text-[10px] uppercase tracking-wider text-slate-500">
          recovered tag (each byte colored against the actual secret)
        </div>
        <div className="mt-1 break-all rounded border border-slate-800 bg-slate-950 p-2 font-mono text-[11px]">
          {Array.from(result.recovered).map((byte, i) => {
            const ok = byte === SECRET[i];
            return (
              <span key={i} className={ok ? "text-emerald-300" : "text-red-300"}>
                {byte.toString(16).padStart(2, "0")}
              </span>
            );
          })}
        </div>
        <Verdict allMatch={allMatch} matched={matchedBytes} useConstantTime={useConstantTime} />
      </div>

      <div className="rounded border border-slate-800 bg-slate-900/30 p-4 text-xs">
        <h3 className="text-[10px] uppercase tracking-wider text-slate-500">
          mean comparison time per candidate byte (position 0)
        </h3>
        <Histogram values={result.sampleHistogramFirstByte} highlight={SECRET[0]} />
        <p className="mt-2 text-slate-500">
          The horizontal axis is the candidate byte (0..255); the vertical
          is mean simulated cycle count.{" "}
          {useConstantTime
            ? "Under constant-time, the bars are flat noise — no candidate stands out."
            : "Under short-circuit, the bar at the correct byte stands tall — the comparator went one byte deeper before failing."}
        </p>
      </div>

      <div className="space-y-3 text-xs leading-relaxed text-slate-400">
        <h3 className="text-xs uppercase tracking-wider text-slate-500">why</h3>
        <p>
          A naïve byte comparison loop has two exit paths: "mismatch
          found, return false" (early) and "all bytes equal, return true"
          (late). The early path is faster on average than the late one,
          and that fastness scales with how many bytes did match before
          the first mismatch. So the function leaks the prefix-match
          length as a side channel.
        </p>
        <p>
          Constant-time compare folds an XOR-OR accumulator over the
          whole input regardless of contents and returns a single boolean
          derived from the accumulator. Same execution path for every
          input; same number of operations; the only timing signal left
          is input length, which the attacker already knows.
        </p>
        <p>
          <span className="text-slate-200">In CipherKeep:</span> Poly1305
          (inside our AEAD) verifies its tag in constant time inside
          libsodium's C implementation. The session-token check in{" "}
          <code className="rounded bg-slate-800 px-1 text-slate-300">
            server/internal/auth/session.go
          </code>{" "}
          uses Go's{" "}
          <code className="rounded bg-slate-800 px-1 text-slate-300">
            subtle.ConstantTimeCompare
          </code>
          ; reverting it to{" "}
          <code className="rounded bg-slate-800 px-1 text-slate-300">
            bytes.Equal
          </code>{" "}
          would expose this exact attack.
        </p>
      </div>
    </section>
  );
}

function Verdict({
  allMatch,
  matched,
  useConstantTime,
}: {
  allMatch: boolean;
  matched: number;
  useConstantTime: boolean;
}) {
  const tone = allMatch
    ? "border-red-500/60 bg-red-950/20 text-red-200"
    : "border-emerald-500/60 bg-emerald-950/20 text-emerald-200";
  const text = allMatch
    ? `attack succeeded — full ${SECRET.length}-byte tag recovered. With this tag the attacker can authenticate as the secret's holder.`
    : `attack failed — only ${matched}/${SECRET.length} bytes correct (chance = ~${(SECRET.length / 256).toFixed(1)} per random guess). ${useConstantTime ? "Constant-time compare gave the attacker no timing signal." : "Try more samples per candidate."}`;
  return (
    <div className={`mt-2 rounded border p-2 text-[11px] ${tone}`}>{text}</div>
  );
}

function Histogram({ values, highlight }: { values: number[]; highlight: number }) {
  if (values.length === 0) return null;
  const min = Math.min(...values);
  const max = Math.max(...values);
  const span = Math.max(1, max - min);
  return (
    <div className="mt-2 flex h-24 items-end gap-px overflow-x-auto rounded border border-slate-800 bg-slate-950 p-1">
      {values.map((v, i) => {
        const norm = ((v - min) / span) * 100;
        const isHighlight = i === highlight;
        return (
          <div
            key={i}
            title={`byte 0x${i.toString(16).padStart(2, "0")}: ${v.toFixed(1)} cycles`}
            className={`h-full w-[2px] flex-shrink-0 ${isHighlight ? "bg-emerald-400" : "bg-slate-600"}`}
            style={{ height: `${Math.max(2, norm)}%` }}
          />
        );
      })}
    </div>
  );
}

function bytesToHex(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i++) {
    s += b[i].toString(16).padStart(2, "0");
  }
  return s;
}

