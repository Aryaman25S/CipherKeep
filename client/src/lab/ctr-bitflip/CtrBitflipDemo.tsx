import { useMemo, useState } from "react";
import {
  AES_KEY_BYTES,
  CTR_NONCE_BYTES,
  GCM_NONCE_BYTES,
  aesCtrDecrypt,
  aesCtrEncrypt,
  aesGcmDecrypt,
  aesGcmEncrypt,
  applyDeltaAtZero,
  xorBytes,
} from "./cipher";

// Shows that without authentication, an attacker who sees a CTR
// ciphertext can rewrite the plaintext to whatever they want — they
// don't need the key. The "attack" is one XOR. The fix is to wrap the
// stream cipher in a MAC (i.e., use an AEAD). Toggling "use AEAD" makes
// the same forgery decrypt to nothing.

const KEY = fillBytes(AES_KEY_BYTES, 0xa1);
const CTR_NONCE = fillBytes(CTR_NONCE_BYTES, 0x01);
const GCM_NONCE = fillBytes(GCM_NONCE_BYTES, 0x02);

const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: false });

export function CtrBitflipDemo() {
  const [original, setOriginal] = useState("user=alice;admin=0;exp=2026-12-31");
  const [target, setTarget] = useState("user=alice;admin=1;exp=2026-12-31");
  const [useAead, setUseAead] = useState(false);

  const result = useMemo(() => {
    const oBytes = enc.encode(original);
    const tBytes = enc.encode(target);
    const lengthMatch = oBytes.length === tBytes.length;

    if (useAead) {
      const ct = aesGcmEncrypt(KEY, GCM_NONCE, oBytes);
      const delta = lengthMatch ? xorBytes(oBytes, tBytes) : null;
      const forged = delta ? applyDeltaAtZero(ct, delta) : ct;
      const decrypted = aesGcmDecrypt(KEY, GCM_NONCE, forged);
      return {
        mode: "gcm" as const,
        lengthMatch,
        ct,
        delta,
        forged,
        decrypted,
        nonce: GCM_NONCE,
      };
    }

    const ct = aesCtrEncrypt(KEY, CTR_NONCE, oBytes);
    const delta = lengthMatch ? xorBytes(oBytes, tBytes) : null;
    const forged = delta ? applyDeltaAtZero(ct, delta) : ct;
    const decrypted = aesCtrDecrypt(KEY, CTR_NONCE, forged);
    return {
      mode: "ctr" as const,
      lengthMatch,
      ct,
      delta,
      forged,
      decrypted,
      nonce: CTR_NONCE,
    };
  }, [original, target, useAead]);

  const decryptedText = result.decrypted ? dec.decode(result.decrypted) : null;
  const matchesTarget = decryptedText === target;

  return (
    <section className="space-y-8">
      <header>
        <h2 className="text-lg font-semibold">CTR bit-flipping (no MAC)</h2>
        <p className="mt-1 text-xs text-slate-500">
          A stream cipher without authentication lets the attacker forge
          arbitrary plaintexts: ciphertext_forged = ciphertext ⊕ (P_original
          ⊕ P_target). The keystream cancels out and the recipient
          decrypts whatever P_target the attacker chose. AEAD modes catch
          this because the auth tag covers the ciphertext.
        </p>
      </header>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <Field
          label="original plaintext (what alice sent)"
          value={original}
          onChange={setOriginal}
          tone="emerald"
        />
        <Field
          label="attacker's target plaintext"
          value={target}
          onChange={setTarget}
          tone="red"
        />
      </div>

      {!result.lengthMatch && (
        <div className="rounded border border-amber-500/60 bg-amber-950/20 p-3 text-xs text-amber-200">
          target must be the same byte length as the original (CTR / GCM
          encrypt N bytes to N bytes). currently: {enc.encode(original).length}{" "}
          vs {enc.encode(target).length}.
        </div>
      )}

      <div className="rounded border border-slate-800 bg-slate-900/30 p-4 text-xs">
        <div className="mb-3 flex items-center justify-between">
          <h3 className="text-[10px] uppercase tracking-wider text-slate-500">
            on the wire — {result.mode === "ctr" ? "AES-CTR (no auth)" : "AES-GCM (authenticated)"}
          </h3>
          <label className="flex cursor-pointer items-center gap-2 text-slate-400">
            <input
              type="checkbox"
              checked={useAead}
              onChange={(e) => setUseAead(e.target.checked)}
            />
            <span className={useAead ? "text-emerald-300" : ""}>
              wrap the cipher in an AEAD (the fix)
            </span>
          </label>
        </div>
        <Hex label="key" value={KEY} />
        <Hex label="nonce" value={result.nonce} />
        <Hex label="ciphertext (legit)" value={result.ct} />
        {result.delta && (
          <Hex
            label="attacker's XOR delta (P_original ⊕ P_target)"
            value={result.delta}
            tone="red"
          />
        )}
        <Hex
          label="forged ciphertext (= ct ⊕ delta)"
          value={result.forged}
          tone={result.delta && nonZeroBytes(result.delta) > 0 ? "red" : undefined}
        />
      </div>

      <DecryptionPanel
        decryptedText={decryptedText}
        target={target}
        matchesTarget={matchesTarget}
        mode={result.mode}
      />

      <div className="space-y-3 text-xs leading-relaxed text-slate-400">
        <h3 className="text-xs uppercase tracking-wider text-slate-500">why</h3>
        <p>
          Without a MAC, the recipient has no way to tell whether the
          ciphertext bits in front of them were the bits the sender
          produced. CTR and ChaCha20 are stream ciphers: any byte-flip
          on the wire becomes the corresponding byte-flip in the
          decrypted plaintext. With an AEAD (AES-GCM, ChaCha20-Poly1305,
          XChaCha20-Poly1305) the encryption produces an additional
          16-byte tag that's a deterministic function of the entire
          ciphertext under the secret key. Tampering with even one bit
          invalidates the tag, and the decryptor refuses.
        </p>
        <p>
          <span className="text-slate-200">What CipherKeep uses:</span>{" "}
          XChaCha20-Poly1305 for one-shot AEAD (
          <code className="rounded bg-slate-800 px-1 text-slate-300">
            client/src/crypto/aead.ts
          </code>
          ) and libsodium's secretstream for chunked AEAD on file uploads
          (<code className="rounded bg-slate-800 px-1 text-slate-300">
            client/src/crypto/stream.ts
          </code>
          ). Both wrap the same Poly1305 tag check, so this class of
          bit-flip attack can't reach a vault byte without surviving the
          AEAD reject — and AEAD doesn't.
        </p>
      </div>
    </section>
  );
}

function DecryptionPanel({
  decryptedText,
  target,
  matchesTarget,
  mode,
}: {
  decryptedText: string | null;
  target: string;
  matchesTarget: boolean;
  mode: "ctr" | "gcm";
}) {
  const failed = decryptedText === null;
  const toneFrame = failed
    ? "border-emerald-500/60 bg-emerald-950/20"
    : matchesTarget
      ? "border-red-500/60 bg-red-950/20"
      : "border-slate-800 bg-slate-900/30";
  const toneText = failed
    ? "text-emerald-200"
    : matchesTarget
      ? "text-red-200"
      : "text-slate-300";
  return (
    <div className={`rounded border p-4 text-xs ${toneFrame}`}>
      <h3 className="text-[10px] uppercase tracking-wider text-slate-500">
        what the recipient decrypts
      </h3>
      <pre className={`mt-2 whitespace-pre-wrap break-all rounded border border-slate-800 bg-slate-950 p-3 font-mono ${toneText}`}>
        {failed
          ? "DECRYPTION FAILED — Poly1305 auth tag did not verify"
          : decryptedText || "(empty)"}
      </pre>
      <div className="mt-2 text-[10px]">
        {failed ? (
          <span className="text-emerald-300">
            AEAD rejected the forgery. Without the secret key the attacker
            cannot produce a valid tag for their tampered ciphertext.
          </span>
        ) : matchesTarget ? (
          <span className="text-red-300">
            attack succeeded — the attacker fully chose the plaintext
            (matches target byte-for-byte: <code>{target}</code>).
          </span>
        ) : (
          <span className="text-slate-500">
            edit the target above; the recipient will decrypt to whatever
            you put there (
            {mode === "ctr"
              ? "as long as the lengths match"
              : "or the AEAD will reject"}
            ).
          </span>
        )}
      </div>
    </div>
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
  tone,
}: {
  label: string;
  value: Uint8Array;
  tone?: "red";
}) {
  return (
    <div className="mb-1 flex flex-wrap items-baseline gap-x-3 font-mono text-[11px]">
      <span className="text-slate-500">{label}</span>
      <span
        className={`break-all ${tone === "red" ? "text-red-300" : "text-slate-300"}`}
      >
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

function nonZeroBytes(b: Uint8Array): number {
  let n = 0;
  for (const x of b) if (x !== 0) n++;
  return n;
}

function fillBytes(n: number, value: number): Uint8Array {
  const out = new Uint8Array(n);
  out.fill(value);
  return out;
}
