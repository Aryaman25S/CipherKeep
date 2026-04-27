import { useEffect, useState, type ComponentType } from "react";
import { CtrBitflipDemo } from "./ctr-bitflip/CtrBitflipDemo";
import { DhMitmDemo } from "./dh-mitm/DhMitmDemo";
import { EcbLeakDemo } from "./ecb-leak/EcbLeakDemo";
import { LengthExtensionDemo } from "./length-extension/LengthExtensionDemo";
import { MerkleTamperDemo } from "./merkle-tamper/MerkleTamperDemo";
import { NonceReuseDemo } from "./nonce-reuse/NonceReuseDemo";
import { PaddingOracleDemo } from "./padding-oracle/PaddingOracleDemo";
import { TextbookRsaDemo } from "./textbook-rsa/TextbookRsaDemo";
import { TimingAttackDemo } from "./timing-attack/TimingAttackDemo";
import { WeakPrgDemo } from "./weak-prg/WeakPrgDemo";

// The lab module's top-level navigation. Each demo lives at its own
// hash route (#/lab/<id>) so links are shareable. The lab is public —
// no auth required — and runs entirely in the browser.

interface DemoEntry {
  id: string;
  title: string;
  status: "available" | "coming-soon";
  blurb: string;
  Component?: ComponentType;
}

const DEMOS: DemoEntry[] = [
  {
    id: "ecb-leak",
    title: "ECB pattern leakage",
    status: "available",
    blurb:
      "Why AES with the wrong mode of operation lets an attacker recognize " +
      "your image even though the bytes are encrypted.",
    Component: EcbLeakDemo,
  },
  {
    id: "nonce-reuse",
    title: "Nonce reuse on stream ciphers",
    status: "available",
    blurb:
      "What happens when two messages share a ChaCha20 / AES-CTR nonce. " +
      "Spoiler: the XOR of the plaintexts falls out for free.",
    Component: NonceReuseDemo,
  },
  {
    id: "ctr-bitflip",
    title: "CTR bit-flipping (no MAC)",
    status: "available",
    blurb:
      "Without authentication, an attacker who sees a CTR ciphertext can " +
      "rewrite the plaintext to whatever they want — same length, no key.",
    Component: CtrBitflipDemo,
  },
  {
    id: "padding-oracle",
    title: "MAC-then-encrypt padding oracle",
    status: "available",
    blurb:
      "A Vaudenay-style oracle that reveals plaintext one byte at a time. " +
      "Why encrypt-then-MAC (or AEAD) is the only defensible order.",
    Component: PaddingOracleDemo,
  },
  {
    id: "textbook-rsa",
    title: "Textbook RSA",
    status: "available",
    blurb:
      "Deterministic ciphertexts and multiplicative malleability. " +
      "Contrasted with a sketched OAEP-style padding.",
    Component: TextbookRsaDemo,
  },
  {
    id: "length-extension",
    title: "Hash length extension",
    status: "available",
    blurb: "Why H(k || m) is not a MAC, and why HMAC fixes it.",
    Component: LengthExtensionDemo,
  },
  {
    id: "timing-attack",
    title: "Timing-attack on tag compare",
    status: "available",
    blurb:
      "Short-circuit == leaks the prefix-match length as timing. Recovers " +
      "a 16-byte tag byte-by-byte; constant-time compare blocks the same attack.",
    Component: TimingAttackDemo,
  },
  {
    id: "dh-mitm",
    title: "Unauthenticated DH ⇒ MitM",
    status: "available",
    blurb:
      "Two users do X25519 in the browser; an attacker sits in the middle " +
      "and reads + relays. Add an Ed25519 signature on the DH share → attack fails.",
    Component: DhMitmDemo,
  },
  {
    id: "weak-prg",
    title: "Predicting Math.random()",
    status: "available",
    blurb:
      "What you can recover from a non-cryptographic PRG given enough " +
      "outputs. Why crypto.getRandomValues is the only safe source.",
    Component: WeakPrgDemo,
  },
  {
    id: "merkle-tamper",
    title: "Audit-log tamper visualizer",
    status: "available",
    blurb:
      "Edit a leaf in CipherKeep's own audit log and watch the inclusion " +
      "proof fail. Walks through the Merkle path interactively.",
    Component: MerkleTamperDemo,
  },
];

function getDemoIDFromHash(): string | null {
  const m = window.location.hash.match(/^#\/lab\/(.+)$/);
  return m ? m[1] : null;
}

export function Lab() {
  const [activeID, setActiveID] = useState<string | null>(getDemoIDFromHash());
  useEffect(() => {
    const onHash = () => setActiveID(getDemoIDFromHash());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  const active = activeID ? DEMOS.find((d) => d.id === activeID) ?? null : null;

  return (
    <section className="mt-12 space-y-8">
      <nav className="flex items-center gap-3 text-xs">
        <a href="#/" className="text-slate-400 hover:text-slate-200">
          ← back to vault
        </a>
        {active && (
          <>
            <span className="text-slate-600">/</span>
            <a href="#/lab" className="text-slate-400 hover:text-slate-200">
              lab
            </a>
            <span className="text-slate-600">/</span>
            <span className="text-slate-300">{active.title}</span>
          </>
        )}
      </nav>

      {active && active.Component ? (
        <active.Component />
      ) : (
        <LabIndex />
      )}
    </section>
  );
}

function LabIndex() {
  return (
    <div className="space-y-6">
      <header>
        <h2 className="text-2xl font-bold">Cryptography Lab</h2>
        <p className="mt-2 max-w-2xl text-sm text-slate-400">
          Most of CipherKeep is about getting cryptography{" "}
          <span className="text-slate-200">right</span>. The lab is about
          watching what happens when it's done{" "}
          <span className="text-slate-200">wrong</span> — interactive,
          in-browser demos of the failure modes the production code in{" "}
          <code className="rounded bg-slate-800 px-1">src/crypto/</code>{" "}
          is built to avoid. Every demo has a meta-test asserting that the
          attack actually succeeds against the broken primitive, so refactors
          can't silently neutralize the lesson.
        </p>
      </header>

      <ul className="grid grid-cols-1 gap-3 md:grid-cols-2">
        {DEMOS.map((d) => (
          <li key={d.id}>
            {d.status === "available" ? (
              <a
                href={`#/lab/${d.id}`}
                className="block rounded border border-slate-800 bg-slate-900/30 p-4 hover:border-emerald-500/60"
              >
                <div className="flex items-baseline justify-between">
                  <span className="font-medium text-slate-200">{d.title}</span>
                  <span className="text-[10px] uppercase tracking-wider text-emerald-400">
                    available
                  </span>
                </div>
                <p className="mt-1 text-xs text-slate-500">{d.blurb}</p>
              </a>
            ) : (
              <div className="block cursor-not-allowed rounded border border-slate-800/50 bg-slate-900/10 p-4 opacity-60">
                <div className="flex items-baseline justify-between">
                  <span className="font-medium text-slate-300">{d.title}</span>
                  <span className="text-[10px] uppercase tracking-wider text-slate-500">
                    coming soon
                  </span>
                </div>
                <p className="mt-1 text-xs text-slate-500">{d.blurb}</p>
              </div>
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}
