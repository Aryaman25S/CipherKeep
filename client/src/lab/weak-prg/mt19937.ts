// Mersenne Twister (MT19937) and its state-recovery attack.
//
// MT19937 is the classical "default" non-cryptographic PRG: 32-bit
// outputs, 19937-bit internal state, beautiful statistical properties,
// and a tempering output filter that the designers thought made the
// state hard to invert. It's not. The tempering is a small composition
// of right-shift-XOR and left-shift-XOR-with-mask; each step is
// individually invertible, so observing 624 consecutive outputs is
// enough to recover the entire state and predict everything after.
//
// This file ships:
//   - MT19937: a from-scratch implementation. Same outputs as Python's
//     random module if seeded the same way, modulo the int-mode wrapping.
//   - untemper: the per-output tempering inverse.
//   - recoverStateFromOutputs: recover the full state from 624 outputs.
//
// All deliberately exposed for the lab. Production code never uses any
// non-cryptographic PRG; for keys / nonces / salts CipherKeep reaches for
// crypto.getRandomValues (see src/crypto/random.ts).

const N = 624;
const M = 397;
const MATRIX_A = 0x9908b0df;
const UPPER_MASK = 0x80000000;
const LOWER_MASK = 0x7fffffff;

export class MT19937 {
  private state: Uint32Array = new Uint32Array(N);
  private index: number = N;

  constructor(seed?: number) {
    if (seed !== undefined) this.seed(seed);
  }

  seed(s: number): void {
    this.state[0] = s >>> 0;
    for (let i = 1; i < N; i++) {
      const prev = this.state[i - 1];
      this.state[i] = ((1812433253 * (prev ^ (prev >>> 30)) + i) >>> 0);
    }
    this.index = N;
  }

  /** Inject a recovered state directly. Used by the attacker. */
  static fromState(state: Uint32Array, index: number = N): MT19937 {
    if (state.length !== N) throw new Error("MT19937.fromState: state must be 624 words");
    const m = new MT19937();
    m.state.set(state);
    m.index = index;
    return m;
  }

  next(): number {
    if (this.index >= N) this.twist();
    let y = this.state[this.index++];
    // Tempering — see the reverse in `untemper` below.
    y ^= y >>> 11;
    y ^= (y << 7) & 0x9d2c5680;
    y ^= (y << 15) & 0xefc60000;
    y ^= y >>> 18;
    return y >>> 0;
  }

  private twist(): void {
    for (let i = 0; i < N; i++) {
      const y = (this.state[i] & UPPER_MASK) | (this.state[(i + 1) % N] & LOWER_MASK);
      let xA = y >>> 1;
      if ((y & 1) !== 0) xA ^= MATRIX_A;
      this.state[i] = this.state[(i + M) % N] ^ xA;
    }
    this.index = 0;
  }
}

/**
 * Inverse of MT19937's tempering function. Each tempering step is one
 * of two reversible primitives:
 *   - x ^= x >>> shift     (right-shift XOR)
 *   - x ^= (x << shift) & mask  (left-shift XOR with mask)
 * Both are invertible by reconstructing bits from the side that wasn't
 * touched by the shift.
 */
export function untemper(y: number): number {
  // Reverse: y ^= y >>> 18  (single re-application suffices, 18+18 >= 32)
  y = y ^ (y >>> 18);
  // Reverse: y ^= (y << 15) & 0xefc60000
  y = inverseLeftShift(y, 15, 0xefc60000);
  // Reverse: y ^= (y << 7) & 0x9d2c5680
  y = inverseLeftShift(y, 7, 0x9d2c5680);
  // Reverse: y ^= y >>> 11  (11+11+11 >= 32, need bit-by-bit)
  y = inverseRightShift(y, 11);
  return y >>> 0;
}

/**
 * The state-recovery attack: given 624 consecutive 32-bit outputs of
 * an MT19937 generator, return a generator object whose internal state
 * is a clone of the source's state at the moment AFTER the 624th output.
 * Subsequent .next() calls predict the source's next outputs exactly.
 */
export function recoverStateFromOutputs(outputs: Uint32Array): MT19937 {
  if (outputs.length !== N) {
    throw new Error(`recoverStateFromOutputs: need exactly ${N} outputs, got ${outputs.length}`);
  }
  const state = new Uint32Array(N);
  for (let i = 0; i < N; i++) state[i] = untemper(outputs[i]);
  // The 624 outputs we just consumed correspond to one full window of
  // post-twist state. The attacker's clone should be ready to twist
  // again on the next .next() call, exactly like the source.
  return MT19937.fromState(state, N);
}

function inverseRightShift(y: number, shift: number): number {
  // y = x ^ (x >>> shift). Top `shift` bits of x are the top `shift`
  // bits of y. The rest are reconstructed top-down.
  let x = 0;
  for (let i = 31; i >= 0; i--) {
    const yi = (y >>> i) & 1;
    const xUpper = (i + shift < 32) ? ((x >>> (i + shift)) & 1) : 0;
    const xi = yi ^ xUpper;
    x |= xi << i;
  }
  return x >>> 0;
}

function inverseLeftShift(y: number, shift: number, mask: number): number {
  // y = x ^ ((x << shift) & mask). Bottom `shift` bits unchanged; rest
  // reconstructed bottom-up.
  let x = 0;
  for (let i = 0; i < 32; i++) {
    const yi = (y >>> i) & 1;
    const mi = (mask >>> i) & 1;
    const xLower = (i >= shift) ? ((x >>> (i - shift)) & 1) : 0;
    const xi = yi ^ (mi & xLower);
    x |= xi << i;
  }
  return x >>> 0;
}
