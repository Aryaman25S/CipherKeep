import { hmac } from "@noble/hashes/hmac.js";
import { sha256 as nobleSha256 } from "@noble/hashes/sha2.js";
import { useMemo, useState } from "react";
import { brokenMac, forgeLengthExtension } from "./extend";

// Three actors visible side by side:
//   1. server: holds K, computes T = MAC(K, m). Two MAC modes —
//      H(K || m) (broken) and HMAC-SHA-256 (the fix).
//   2. attacker: sees only (m, T, |K|). Picks a suffix to append.
//      Runs forgeLengthExtension. Sends (m', T') back.
//   3. verifier: re-runs MAC(K, m') and checks against T'.
//
// In the broken mode the verifier always accepts; in HMAC mode the
// verifier always rejects. Same attacker, same suffix.

const SECRET = new TextEncoder().encode("super-secret-server-key-32-bytes");

const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: false });

export function LengthExtensionDemo() {
  const [originalMessage, setOriginalMessage] = useState("user=alice;role=guest");
  const [suffix, setSuffix] = useState(";role=admin");
  const [useHmac, setUseHmac] = useState(false);
  const [secretRevealed, setSecretRevealed] = useState(false);

  const result = useMemo(() => {
    const m = enc.encode(originalMessage);
    const s = enc.encode(suffix);

    const serverTag = useHmac ? hmac(nobleSha256, SECRET, m) : brokenMac(SECRET, m);

    // The attacker only knows (m, serverTag, |K|). They run the
    // length-extension forgery; this is the same code regardless of
    // which MAC mode the server actually used.
    const forgery = forgeLengthExtension(m, serverTag, SECRET.length, s);

    // Verifier re-runs the MAC on the extended message and compares.
    const verifierTag = useHmac
      ? hmac(nobleSha256, SECRET, forgery.extendedMessage)
      : brokenMac(SECRET, forgery.extendedMessage);
    const accepted = bytesEqual(verifierTag, forgery.forgedTag);

    return { serverTag, forgery, verifierTag, accepted };
  }, [originalMessage, suffix, useHmac]);

  return (
    <section className="space-y-8">
      <header>
        <h2 className="text-lg font-semibold">Length extension on H(K ‖ m)</h2>
        <p className="mt-1 text-xs text-slate-500">
          A common-looking but unsafe construction: the server has a secret
          K, and "MACs" each message by hashing T = SHA-256(K ‖ m). Because
          SHA-256 is Merkle-Damgård (its final state IS its output), an
          attacker who only sees (m, T, |K|) can append any suffix they
          want and produce a valid tag — without ever learning K. HMAC was
          designed specifically to close this hole.
        </p>
      </header>

      {/* Server panel */}
      <div className="rounded border border-slate-800 bg-slate-900/30 p-4 text-xs">
        <div className="mb-3 flex items-center justify-between">
          <h3 className="text-[10px] uppercase tracking-wider text-slate-500">
            server (holds the secret K)
          </h3>
          <label className="flex cursor-pointer items-center gap-2 text-slate-400">
            <input
              type="checkbox"
              checked={useHmac}
              onChange={(e) => setUseHmac(e.target.checked)}
            />
            <span className={useHmac ? "text-emerald-300" : ""}>
              use HMAC-SHA-256 instead of H(K ‖ m)  (the fix)
            </span>
          </label>
        </div>
        <div className="mb-2 flex items-center gap-3">
          <span className="text-[10px] uppercase tracking-wider text-slate-500">
            secret K
          </span>
          {secretRevealed ? (
            <code className="break-all font-mono text-[11px] text-slate-300">
              {bytesToHex(SECRET)}{" "}
              <span className="text-slate-500">({SECRET.length} bytes)</span>
            </code>
          ) : (
            <button
              onClick={() => setSecretRevealed(true)}
              className="rounded border border-slate-700 px-2 py-0.5 text-[10px] text-slate-400 hover:bg-slate-800"
            >
              reveal (would not be visible to the attacker in production)
            </button>
          )}
        </div>
        <Field
          label="original message m"
          value={originalMessage}
          onChange={setOriginalMessage}
          tone="emerald"
        />
        <div className="mt-2">
          <Hex label={useHmac ? "T = HMAC-SHA-256(K, m)" : "T = SHA-256(K ‖ m)"} value={result.serverTag} />
        </div>
      </div>

      {/* Attacker panel */}
      <div className="rounded border border-red-900/40 bg-red-950/10 p-4 text-xs">
        <h3 className="text-[10px] uppercase tracking-wider text-slate-500">
          attacker (knows only m, T, and |K| = {SECRET.length})
        </h3>
        <Field
          label="suffix to append"
          value={suffix}
          onChange={setSuffix}
          tone="red"
        />
        <div className="mt-2 space-y-1">
          <div className="text-[10px] uppercase tracking-wider text-slate-500">
            glue padding the attacker computes from |K| + |m|
          </div>
          <Hex label={`${result.forgery.gluePadding.length} bytes`} value={result.forgery.gluePadding} tone="muted" />
        </div>
        <div className="mt-2 space-y-1">
          <div className="text-[10px] uppercase tracking-wider text-slate-500">
            extended message m' = m ‖ glue ‖ suffix (sent to the verifier)
          </div>
          <pre className="whitespace-pre-wrap break-all rounded border border-slate-800 bg-slate-950 p-2 font-mono text-[11px] text-slate-300">
            {visualizeBytes(result.forgery.extendedMessage)}
          </pre>
        </div>
        <Hex label="forged T'" value={result.forgery.forgedTag} tone="red" />
      </div>

      {/* Verifier panel */}
      <VerifyPanel
        useHmac={useHmac}
        verifierTag={result.verifierTag}
        accepted={result.accepted}
      />

      <div className="space-y-3 text-xs leading-relaxed text-slate-400">
        <h3 className="text-xs uppercase tracking-wider text-slate-500">why</h3>
        <p>
          SHA-256 processes its input in 64-byte blocks. After every block
          its 8-word internal state IS what gets returned at the end. So if
          you've seen a digest T from H(prefix), you can pretend you ARE
          the SHA-256 implementation that produced T, set its state to T,
          and keep feeding bytes. Whatever you feed gets absorbed into T
          as if you'd hashed prefix‖more in one go.
        </p>
        <p>
          The "glue padding" the attacker has to insert is the standard
          SHA-256 padding (a 0x80 byte, zeros, and a 64-bit length) for
          the original prefix length |K| + |m|. They don't need to know K
          itself — only |K| — because the padding only depends on the
          length, and SHA-256 padding is deterministic.
        </p>
        <p>
          HMAC closes this by computing H(K_outer ‖ H(K_inner ‖ m)). The
          outer hash starts a fresh Merkle-Damgård chain, so any extension
          attempt produces a tag for the wrong inner-state continuation.
        </p>
        <p>
          <span className="text-slate-200">What CipherKeep uses:</span>{" "}
          Poly1305 (inside XChaCha20-Poly1305) for AEAD; HMAC-SHA-256
          inside HKDF for key derivation. We don't construct any "MAC =
          H(K ‖ m)" anywhere in the codebase, by deliberate choice.
        </p>
      </div>
    </section>
  );
}

function VerifyPanel({
  useHmac,
  verifierTag,
  accepted,
}: {
  useHmac: boolean;
  verifierTag: Uint8Array;
  accepted: boolean;
}) {
  const tone = accepted
    ? "border-red-500/60 bg-red-950/20"
    : "border-emerald-500/60 bg-emerald-950/20";
  const verdictText = accepted
    ? `ATTACK SUCCEEDED — verifier accepted the forged tag, and the suffix "(role=admin)" sneaks in alongside the legitimate message.`
    : "FORGERY REJECTED — the attacker's tag does not match what the verifier computed.";
  const verdictTone = accepted ? "text-red-300" : "text-emerald-300";
  return (
    <div className={`rounded border p-4 text-xs ${tone}`}>
      <h3 className="text-[10px] uppercase tracking-wider text-slate-500">
        verifier (re-runs the MAC on m')
      </h3>
      <Hex
        label={useHmac ? "verifier's HMAC-SHA-256(K, m')" : "verifier's SHA-256(K ‖ m')"}
        value={verifierTag}
      />
      <p className={`mt-2 ${verdictTone}`}>{verdictText}</p>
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
  tone?: "red" | "muted";
}) {
  const cls =
    tone === "red"
      ? "text-red-300"
      : tone === "muted"
        ? "text-slate-500"
        : "text-slate-300";
  return (
    <div className="mb-1 flex flex-wrap items-baseline gap-x-3 font-mono text-[11px]">
      <span className="text-slate-500">{label}</span>
      <span className={`break-all ${cls}`}>{bytesToHex(value)}</span>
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

function visualizeBytes(b: Uint8Array): string {
  // Print printable ASCII as-is, anything else as \xHH so the glue
  // padding's binary middle is visible without breaking the layout.
  let out = "";
  for (let i = 0; i < b.length; i++) {
    const c = b[i];
    if (c >= 0x20 && c <= 0x7e) {
      out += String.fromCharCode(c);
    } else {
      out += "\\x" + (c >> 4).toString(16) + (c & 0xf).toString(16);
    }
  }
  return out;
}

void dec; // currently unused; reserved for richer message rendering.

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}
