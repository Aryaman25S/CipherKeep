// Side-by-side comparators with a deliberately-simulated timing model.
// Real wall-clock timing in a browser is too noisy — JIT warm-up,
// scheduler jitter, GC, frame deadlines — so the demo gets cleaner
// pedagogy by computing "how long would this take in cycles" directly.
// The model still teaches the right thing: short-circuit comparators
// leak via prefix-match length; constant-time comparators don't.

export interface CompareResult {
  match: boolean;
  /** Simulated cycle count (with Gaussian noise). */
  time: number;
}

const CYCLES_PER_BYTE = 100;
const NOISE_STDDEV = 30; // ~1/3 of the per-byte signal — enough to make 1-sample probes useless

/**
 * Naive `==`-style comparator. Returns at the first mismatch, so the
 * total time correlates with the prefix-match length. Anyone who can
 * measure many comparisons against the same secret can recover it
 * byte-by-byte.
 */
export function naiveCompare(
  secret: Uint8Array,
  candidate: Uint8Array,
): CompareResult {
  if (secret.length !== candidate.length) {
    return { match: false, time: gaussianNoise() };
  }
  let cycles = 0;
  for (let i = 0; i < secret.length; i++) {
    cycles += CYCLES_PER_BYTE;
    if (secret[i] !== candidate[i]) {
      return { match: false, time: cycles + gaussianNoise() };
    }
  }
  // Simulate the "no mismatch found, set up return-true" overhead so the
  // very last byte still has a per-position timing signal. Without this,
  // both "matched all 16" and "mismatched on byte 15" take 16 *
  // CYCLES_PER_BYTE and the attacker can't distinguish the two cases.
  cycles += CYCLES_PER_BYTE;
  return { match: true, time: cycles + gaussianNoise() };
}

/**
 * Constant-time comparator. Always touches every byte regardless of
 * whether they match; the elapsed time depends only on `secret.length`,
 * never on `candidate`'s contents.
 */
export function constantTimeCompare(
  secret: Uint8Array,
  candidate: Uint8Array,
): CompareResult {
  if (secret.length !== candidate.length) {
    return { match: false, time: secret.length * CYCLES_PER_BYTE + gaussianNoise() };
  }
  let diff = 0;
  for (let i = 0; i < secret.length; i++) {
    diff |= secret[i] ^ candidate[i];
  }
  return {
    match: diff === 0,
    time: secret.length * CYCLES_PER_BYTE + gaussianNoise(),
  };
}

/**
 * Box-Muller — gives one normally-distributed sample per call. Good
 * enough for a teaching demo; nobody is checking convergence rates.
 */
function gaussianNoise(): number {
  const u1 = Math.random() || 1e-300;
  const u2 = Math.random();
  const z = Math.sqrt(-2 * Math.log(u1)) * Math.cos(2 * Math.PI * u2);
  return z * NOISE_STDDEV;
}

/**
 * The byte-by-byte recovery attack. For each tag position p, sample
 * `samplesPerByte` measurements for each candidate byte 0..255 with
 * (recovered_so_far ‖ candidate ‖ zeros) as the probe. The candidate
 * with the largest mean time wins (the comparator went deepest before
 * mismatching).
 */
export function recoverTagByTiming(
  secret: Uint8Array,
  comparator: (s: Uint8Array, c: Uint8Array) => CompareResult,
  samplesPerByte: number,
): { recovered: Uint8Array; sampleHistogramFirstByte: number[] } {
  const recovered = new Uint8Array(secret.length);
  // We capture the first-byte timing histogram for the visualization.
  let sampleHistogramFirstByte: number[] = [];
  for (let pos = 0; pos < secret.length; pos++) {
    let bestByte = 0;
    let bestMean = -Infinity;
    const histogram: number[] = new Array(256).fill(0);
    for (let candidate = 0; candidate < 256; candidate++) {
      const probe = new Uint8Array(secret.length);
      probe.set(recovered.subarray(0, pos));
      probe[pos] = candidate;
      let total = 0;
      for (let s = 0; s < samplesPerByte; s++) {
        total += comparator(secret, probe).time;
      }
      const mean = total / samplesPerByte;
      histogram[candidate] = mean;
      if (mean > bestMean) {
        bestMean = mean;
        bestByte = candidate;
      }
    }
    recovered[pos] = bestByte;
    if (pos === 0) sampleHistogramFirstByte = histogram;
  }
  return { recovered, sampleHistogramFirstByte };
}
