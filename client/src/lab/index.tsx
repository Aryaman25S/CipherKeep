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
    <div className="space-y-6">
      {active && (
        <nav className="flex items-center gap-2 text-sm">
          <a href="#/lab" className="text-slate-400 hover:text-slate-100">
            Lab
          </a>
          <span className="text-slate-700">/</span>
          <span className="text-slate-200">{active.title}</span>
        </nav>
      )}
      {active && active.Component ? <active.Component /> : <LabIndex />}
    </div>
  );
}

function LabIndex() {
  return (
    <div className="space-y-6">
      <header>
        <div className="label-eyebrow mb-2 text-proof-300/80">cryptographic misuse · interactive</div>
        <h1 className="text-xl font-semibold tracking-tight text-slate-100">Cryptography Lab</h1>
        <p className="mt-1.5 max-w-2xl text-sm leading-relaxed text-slate-400">
          Most of CipherKeep is about getting cryptography{" "}
          <span className="text-slate-200">right</span>. The lab is about
          watching what happens when it's done{" "}
          <span className="text-slate-200">wrong</span> — ten interactive,
          in-browser demos of failure modes the production code is built to
          avoid. Each demo has a meta-test asserting the attack actually
          succeeds against the broken primitive.
        </p>
      </header>

      <ul className="grid grid-cols-1 gap-3 md:grid-cols-2">
        {DEMOS.map((d, i) => (
          <li key={d.id}>
            {d.status === "available" ? (
              <a
                href={`#/lab/${d.id}`}
                className="group block rounded-lg border border-slate-800/70 bg-slate-900/40 p-4 transition-all duration-150 hover:border-proof-500/40 hover:bg-slate-900/60 hover:shadow-card"
              >
                <div className="flex items-baseline justify-between">
                  <span className="text-[10px] font-mono text-slate-500">#{String(i + 1).padStart(2, "0")}</span>
                  <span className="text-[10px] font-medium uppercase tracking-wider text-emerald-400 group-hover:text-emerald-300">
                    available
                  </span>
                </div>
                <h3 className="mt-1 text-sm font-medium text-slate-100 group-hover:text-proof-200">
                  {d.title}
                </h3>
                <p className="mt-1.5 text-xs leading-relaxed text-slate-500">{d.blurb}</p>
              </a>
            ) : (
              <div className="block cursor-not-allowed rounded-lg border border-slate-800/40 bg-slate-900/20 p-4 opacity-60">
                <div className="flex items-baseline justify-between">
                  <span className="text-[10px] font-mono text-slate-600">#{String(i + 1).padStart(2, "0")}</span>
                  <span className="text-[10px] font-medium uppercase tracking-wider text-slate-500">
                    coming soon
                  </span>
                </div>
                <h3 className="mt-1 text-sm font-medium text-slate-300">{d.title}</h3>
                <p className="mt-1.5 text-xs leading-relaxed text-slate-500">{d.blurb}</p>
              </div>
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}
