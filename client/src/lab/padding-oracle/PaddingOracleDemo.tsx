import { useMemo, useState } from "react";
import {
  AES_KEY_BYTES,
  BLOCK_SIZE,
  GCM_NONCE_BYTES,
  aeadEncrypt,
  aeadProbeLastByte,
  aesCbcEncrypt,
  paddingOracle,
  paddingOracleAttack,
} from "./oracle";

// The keys and nonces are fixed at module load. Same plaintext byte
// values across a page session, so the user can rerun the attack and
// see consistent ciphertexts.

const KEY = (() => {
  const k = new Uint8Array(AES_KEY_BYTES);
  crypto.getRandomValues(k);
  return k;
})();
const IV = (() => {
  const v = new Uint8Array(BLOCK_SIZE);
  crypto.getRandomValues(v);
  return v;
})();
const GCM_NONCE = (() => {
  const n = new Uint8Array(GCM_NONCE_BYTES);
  crypto.getRandomValues(n);
  return n;
})();

const DEFAULT_SECRET = "the password is hunter2";

export function PaddingOracleDemo() {
  const [secret, setSecret] = useState(DEFAULT_SECRET);
  const [useAead, setUseAead] = useState(false);
  const [attackRun, setAttackRun] = useState(false);
  const [secretRevealed, setSecretRevealed] = useState(false);

  const ciphertext = useMemo(() => {
    const bytes = new TextEncoder().encode(secret);
    if (useAead) return aeadEncrypt(KEY, GCM_NONCE, bytes);
    return aesCbcEncrypt(KEY, IV, bytes);
  }, [secret, useAead]);

  const cbcResult = useMemo(() => {
    if (!attackRun || useAead) return null;
    return paddingOracleAttack((c) => paddingOracle(KEY, c), ciphertext);
  }, [attackRun, useAead, ciphertext]);

  const aeadResult = useMemo(() => {
    if (!attackRun || !useAead) return null;
    return aeadProbeLastByte(KEY, ciphertext);
  }, [attackRun, useAead, ciphertext]);

  return (
    <section className="space-y-8">
      <header>
        <h2 className="text-lg font-semibold">MAC-then-encrypt padding oracle</h2>
        <p className="mt-1 text-xs text-slate-500">
          AES-CBC with PKCS7 padding, decrypted by a server that
          distinguishes "bad padding" from anything else (Vaudenay
          2002). One bit of leak per oracle query is enough to recover
          the entire plaintext byte-by-byte. The fix that closes this
          family of attacks isn't "constant-time padding check" — it's
          authenticated encryption, where the decryptor has nothing to
          tell the attacker because the tag rejects every modified
          ciphertext uniformly.
        </p>
        <p className="mt-2 text-xs text-slate-500">
          The attacker has the ciphertext and the public oracle. They
          submit ~256 modified ciphertexts per byte of plaintext;
          when one decrypts to valid PKCS7 padding the oracle answers
          "yes". Each yes pins down one byte of the underlying CBC
          decryption. ~4096 queries per 16-byte block, no key, no
          decryption oracle, no signing oracle — just the binary
          padding-valid signal.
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
              checked={useAead}
              onChange={(e) => {
                setUseAead(e.target.checked);
                setAttackRun(false);
              }}
            />
            <span className={useAead ? "text-emerald-300" : ""}>
              use AES-GCM (the fix)
            </span>
          </label>
        </div>
        <label className="block">
          <div className="text-[10px] uppercase tracking-wider text-slate-500">
            plaintext (the attacker doesn't see this — only the
            ciphertext and the oracle)
          </div>
          {secretRevealed ? (
            <input
              className="mt-2 w-full rounded border border-slate-800 bg-slate-950 px-2 py-1.5 font-mono text-xs text-slate-200 focus:border-emerald-500/60 focus:outline-none"
              value={secret}
              onChange={(e) => {
                setSecret(e.target.value);
                setAttackRun(false);
              }}
              maxLength={120}
            />
          ) : (
            <button
              onClick={() => setSecretRevealed(true)}
              className="mt-2 rounded border border-slate-700 px-2 py-0.5 text-[10px] text-slate-400 hover:bg-slate-800"
            >
              reveal (would not be visible to the attacker)
            </button>
          )}
        </label>
      </div>

      <div className="rounded border border-slate-800 bg-slate-900/30 p-4 text-xs">
        <h3 className="text-[10px] uppercase tracking-wider text-slate-500">
          {useAead
            ? `AES-GCM ciphertext (${ciphertext.length} bytes: nonce ${GCM_NONCE_BYTES} || ct ${ciphertext.length - GCM_NONCE_BYTES - 16} || tag 16)`
            : `AES-CBC ciphertext (${ciphertext.length} bytes: IV ${BLOCK_SIZE} || ${ciphertext.length / BLOCK_SIZE - 1} block(s) of ${BLOCK_SIZE})`}
        </h3>
        <CiphertextHex bytes={ciphertext} useAead={useAead} />
      </div>

      <div className="rounded border border-slate-800 bg-slate-900/30 p-4 text-xs">
        <div className="mb-2 flex items-center justify-between">
          <h3 className="text-[10px] uppercase tracking-wider text-slate-500">
            the attack
          </h3>
          <button
            onClick={() => setAttackRun(true)}
            disabled={attackRun}
            className="rounded border border-emerald-500/60 px-3 py-1 text-emerald-300 hover:bg-emerald-950/40 disabled:cursor-not-allowed disabled:border-slate-700 disabled:text-slate-600"
          >
            {attackRun ? "attack run" : "run attack"}
          </button>
        </div>
        {!attackRun ? (
          <p className="text-slate-500">
            Click "run attack" — the attacker submits modified
            ciphertexts to the oracle and tries to recover the
            plaintext byte-by-byte.
          </p>
        ) : useAead ? (
          <AeadVerdict result={aeadResult} />
        ) : (
          <CbcVerdict result={cbcResult} secret={secret} />
        )}
      </div>

      <div className="space-y-3 text-xs leading-relaxed text-slate-400">
        <h3 className="text-xs uppercase tracking-wider text-slate-500">why</h3>
        <p>
          The attack works because the verifier gives the attacker two
          observably-different paths through the code: bad padding
          rejects "loudly" (a different status code, a different
          response time, a different log line), good padding does not.
          The attacker exploits that distinction by submitting{" "}
          <code className="rounded bg-slate-800 px-1">(C', C)</code> and
          checking the response. CBC's structure makes the math
          tractable: <code className="rounded bg-slate-800 px-1">D_K(C)
          ⊕ C'</code> appears as the candidate "plaintext" the verifier
          inspects, and the attacker controls{" "}
          <code className="rounded bg-slate-800 px-1">C'</code> directly.
        </p>
        <p>
          Authenticated encryption has no padding to leak and no
          padding-validity branch in the verifier. AES-GCM (or
          ChaCha20-Poly1305) computes a single tag over the whole
          ciphertext + associated data; the verifier compares it in
          constant time and either accepts or rejects. There is no
          intermediate "shape was right but contents were wrong"
          observable for the attacker to distinguish.
        </p>
        <p>
          <span className="text-slate-200">In CipherKeep:</span>{" "}
          file content is encrypted with libsodium's secretstream
          (XChaCha20-Poly1305, chunked AEAD). There is no padding scheme
          and the per-chunk auth tag is verified inside C code that
          uses constant-time comparison. The padding-oracle attack family
          has no surface to attach to.
        </p>
      </div>
    </section>
  );
}

function CiphertextHex({ bytes, useAead }: { bytes: Uint8Array; useAead: boolean }) {
  return (
    <div className="mt-1 break-all rounded border border-slate-800 bg-slate-950 p-2 font-mono text-[10px] leading-relaxed">
      {Array.from(bytes).map((b, i) => {
        let label: "iv" | "block" | "nonce" | "ct" | "tag" = "block";
        if (useAead) {
          if (i < GCM_NONCE_BYTES) label = "nonce";
          else if (i >= bytes.length - 16) label = "tag";
          else label = "ct";
        } else {
          if (i < BLOCK_SIZE) label = "iv";
          else label = "block";
        }
        const cls =
          label === "iv" || label === "nonce"
            ? "text-amber-300"
            : label === "tag"
              ? "text-emerald-300"
              : "text-slate-300";
        return (
          <span
            key={i}
            className={cls}
            title={`byte ${i}: ${label}`}
          >
            {b.toString(16).padStart(2, "0")}
            {(i + 1) % BLOCK_SIZE === 0 ? " " : ""}
          </span>
        );
      })}
      <div className="mt-2 text-[10px] text-slate-500">
        {useAead
          ? "amber = 12-byte nonce; slate = ciphertext; emerald = 16-byte auth tag"
          : "amber = 16-byte IV; slate = ciphertext blocks (16 bytes each)"}
      </div>
    </div>
  );
}

function CbcVerdict({
  result,
  secret,
}: {
  result: ReturnType<typeof paddingOracleAttack> | null;
  secret: string;
}) {
  if (!result) return null;
  const success = result.unpadded !== null;
  const recoveredText = result.unpadded
    ? new TextDecoder("utf-8", { fatal: false }).decode(result.unpadded)
    : null;
  const exactMatch = recoveredText === secret;
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap gap-x-6 gap-y-1 text-[11px] text-slate-400">
        <span>
          oracle queries:{" "}
          <span className="font-mono text-slate-200">{result.queries.toLocaleString()}</span>
        </span>
        <span>
          ciphertext blocks attacked:{" "}
          <span className="font-mono text-slate-200">
            {(result.knownBytes.length / BLOCK_SIZE) | 0}
          </span>
        </span>
        <span>
          bytes recovered:{" "}
          <span className="font-mono text-slate-200">
            {result.knownBytes.filter((v) => v !== null).length}
          </span>
        </span>
      </div>
      <div>
        <div className="text-[10px] uppercase tracking-wider text-slate-500">
          recovered plaintext (with PKCS7 padding stripped)
        </div>
        <div className="mt-1 rounded border border-slate-800 bg-slate-950 p-2 font-mono text-xs text-emerald-300">
          {recoveredText !== null ? recoveredText : "(unpadding failed)"}
        </div>
      </div>
      <div
        className={`rounded border p-2 text-[11px] ${
          success && exactMatch
            ? "border-red-500/60 bg-red-950/20 text-red-200"
            : "border-amber-500/60 bg-amber-950/20 text-amber-200"
        }`}
      >
        {success && exactMatch
          ? `attack succeeded — full plaintext recovered using only the padding-validity bit. The attacker held no key and got no decryption oracle; ~256 queries per byte was enough.`
          : `attack ran but recovered plaintext differs from the secret — bug in the demo or the disambiguator missed an edge case.`}
      </div>
    </div>
  );
}

function AeadVerdict({ result }: { result: { queries: number; successes: number } | null }) {
  if (!result) return null;
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap gap-x-6 gap-y-1 text-[11px] text-slate-400">
        <span>
          attacker probes (last-byte mutations):{" "}
          <span className="font-mono text-slate-200">{result.queries}</span>
        </span>
        <span>
          oracle "valid" responses:{" "}
          <span className="font-mono text-slate-200">{result.successes}</span>
        </span>
      </div>
      <div className="rounded border border-emerald-500/60 bg-emerald-950/20 p-2 text-[11px] text-emerald-200">
        attack stalls — every modified ciphertext fails GCM tag
        verification with the same uniform error. No padding-vs-other
        distinction exists; the attacker has zero bits of signal to
        exploit, regardless of how many queries they're allowed.
      </div>
    </div>
  );
}
