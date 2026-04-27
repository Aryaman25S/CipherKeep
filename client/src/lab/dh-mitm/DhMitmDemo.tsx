import { useEffect, useState } from "react";
import {
  type DhKeypair,
  type HandshakeResult,
  type Party,
  generateDhKeypair,
  generateParty,
  runHandshake,
} from "./dh";

// Three actors: Alice (left), Eve (middle, attacker), Bob (right).
// We pre-generate stable keypairs at mount so the page can re-render
// the handshake under signed / unsigned without keys jumping. Eve's
// substitution is fixed for the same reason. Toggle "Alice signs DH
// pubkey" to watch the same attack fail.

interface PartyBundle {
  alice: Party;
  bob: Party;
  eveTowardBob: DhKeypair;
  eveTowardAlice: DhKeypair;
}

export function DhMitmDemo() {
  const [signed, setSigned] = useState(false);
  const [aliceMessage, setAliceMessage] = useState("buy 100 BTC at market");
  const [parties, setParties] = useState<PartyBundle | null>(null);
  const [result, setResult] = useState<HandshakeResult | null>(null);

  useEffect(() => {
    let alive = true;
    (async () => {
      const alice = await generateParty();
      const bob = await generateParty();
      const eveTowardBob = await generateDhKeypair();
      const eveTowardAlice = await generateDhKeypair();
      if (!alive) return;
      setParties({ alice, bob, eveTowardBob, eveTowardAlice });
    })();
    return () => {
      alive = false;
    };
  }, []);

  useEffect(() => {
    if (!parties) return;
    let alive = true;
    runHandshake({
      alice: parties.alice,
      bob: parties.bob,
      eveTowardBob: parties.eveTowardBob,
      eveTowardAlice: parties.eveTowardAlice,
      signed,
      aliceMessage,
    }).then((r) => {
      if (alive) setResult(r);
    });
    return () => {
      alive = false;
    };
  }, [parties, signed, aliceMessage]);

  return (
    <section className="space-y-8">
      <header>
        <h2 className="text-lg font-semibold">Unauthenticated Diffie–Hellman ⇒ MitM</h2>
        <p className="mt-1 text-xs text-slate-500">
          X25519 lets two parties derive a shared secret over a public
          channel without ever sending the secret itself. The math is
          beautiful and the security is real — provided each side knows
          the other's public key is theirs. An attacker on the wire can
          replace the public keys mid-flight and complete two separate
          handshakes (one with each victim), then sit in the middle
          decrypting and re-encrypting messages. Both ends believe
          they're talking directly to each other.
        </p>
        <p className="mt-2 text-xs text-slate-500">
          The fix is a long-term identity key, trusted out of band, used
          to sign the DH share. Eve has no signing key for either
          identity and cannot forge a valid signature on her substituted
          DH pubkey — verification on the receiving side fails and the
          handshake aborts.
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
              checked={signed}
              onChange={(e) => setSigned(e.target.checked)}
            />
            <span className={signed ? "text-emerald-300" : ""}>
              sign DH pubkey with long-term Ed25519 (the fix)
            </span>
          </label>
        </div>
        <label className="block">
          <div className="text-[10px] uppercase tracking-wider text-slate-500">
            Alice's message to Bob
          </div>
          <input
            className="mt-2 w-full rounded border border-slate-800 bg-slate-950 px-2 py-1.5 font-mono text-xs text-slate-200 focus:border-emerald-500/60 focus:outline-none"
            value={aliceMessage}
            onChange={(e) => setAliceMessage(e.target.value)}
            maxLength={120}
          />
        </label>
      </div>

      {!result || !parties ? (
        <p className="text-xs text-slate-500">deriving keys…</p>
      ) : (
        <Diagram parties={parties} result={result} signed={signed} />
      )}

      <div className="space-y-3 text-xs leading-relaxed text-slate-400">
        <h3 className="text-xs uppercase tracking-wider text-slate-500">why</h3>
        <p>
          DH gives Alice and Bob a key. It does not tell them who they
          shared it with. That's a separate problem — call it
          <em> authentication of the peer's public key</em> — and any
          construction that doesn't solve it explicitly is vulnerable
          to substitution. The MitM attack is not a bug in X25519;
          X25519 holds up perfectly. The bug is that anonymous DH
          guarantees secrecy <em>against passive observers</em>, not
          against an attacker who can rewrite bytes on the wire.
        </p>
        <p>
          The signed handshake makes the peer's identity key the
          anchor. Bob trusts Alice's Ed25519 verify key (out of band:
          a fingerprint, a key-transparency log, a mutual contact);
          Alice signs her DH pubkey under it; Bob's verifier checks
          the signature against the DH key he actually received. If
          the bytes were rewritten, the signature won't verify, and
          Bob refuses to derive a shared secret with the rewritten key.
        </p>
        <p>
          <span className="text-slate-200">In CipherKeep:</span> every
          file share carries an Ed25519 signature from the sender's
          long-term <code className="rounded bg-slate-800 px-1">pk_sig</code>,
          which is itself pinned in the audit log when the user
          registers. Recipients verify share signatures against the
          pinned pubkey before unwrapping the file key. A network
          attacker that swaps out a wrapped FK fails verification and
          the recipient rejects the share — the same defense the
          signed handshake demonstrates here.
        </p>
      </div>
    </section>
  );
}

function Diagram({
  parties,
  result,
  signed,
}: {
  parties: PartyBundle;
  result: HandshakeResult;
  signed: boolean;
}) {
  const verdictTone = result.attackSucceeded
    ? "border-red-500/60 bg-red-950/20 text-red-200"
    : signed
      ? "border-emerald-500/60 bg-emerald-950/20 text-emerald-200"
      : "border-amber-500/60 bg-amber-950/20 text-amber-200";
  const verdictText = result.attackSucceeded
    ? "attack succeeded — Eve read Alice's plaintext and forwarded a re-encrypted version Bob accepted as if from Alice."
    : signed
      ? `signature verification failed on the substituted DH pubkey (Bob: ${result.bobAcceptedAliceDh ? "ok" : "REJECTED"}, Alice: ${result.aliceAcceptedBobDh ? "ok" : "REJECTED"}). No shared secret was ever established with the impostor.`
      : "attack ran but failed end-to-end — bug in the demo (this case shouldn't trigger for unsigned).";

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
        <ActorCard
          name="Alice"
          tone="blue"
          dhPub={parties.alice.dh.publicKey}
          sigPub={parties.alice.sig.publicKey}
          highlight={signed ? "trusts Bob's pk_sig" : null}
        />
        <ActorCard
          name="Eve (network attacker)"
          tone="red"
          dhPub={null}
          sigPub={null}
          highlight={
            signed
              ? "no signing key for either identity — can't forge"
              : "rewrites DH pubkeys in flight"
          }
        />
        <ActorCard
          name="Bob"
          tone="blue"
          dhPub={parties.bob.dh.publicKey}
          sigPub={parties.bob.sig.publicKey}
          highlight={signed ? "trusts Alice's pk_sig" : null}
        />
      </div>

      <RoundCard
        title="round 1: Alice → Bob (DH pubkey)"
        leftLabel="Alice sends"
        leftPayload={result.aliceSentDh}
        leftSig={result.aliceSentSig}
        eveAction={`Eve replaces with eveSubToBob`}
        eveBytes={result.eveSubToBob}
        rightLabel="Bob receives + verifies"
        rightAccepted={signed ? result.bobAcceptedAliceDh : null}
        rightLabelAccepted="signature verifies against Alice's pk_sig"
        rightLabelRejected="signature does NOT verify — Bob refuses"
      />

      <RoundCard
        title="round 2: Bob → Alice (DH pubkey)"
        leftLabel="Bob sends"
        leftPayload={result.bobSentDh}
        leftSig={result.bobSentSig}
        eveAction={`Eve replaces with eveSubToAlice`}
        eveBytes={result.eveSubToAlice}
        rightLabel="Alice receives + verifies"
        rightAccepted={signed ? result.aliceAcceptedBobDh : null}
        rightLabelAccepted="signature verifies against Bob's pk_sig"
        rightLabelRejected="signature does NOT verify — Alice refuses"
      />

      <SecretsCard result={result} />
      <MessageCard result={result} />

      <div className={`rounded border p-3 text-[11px] ${verdictTone}`}>
        {verdictText}
      </div>
    </div>
  );
}

function ActorCard({
  name,
  tone,
  dhPub,
  sigPub,
  highlight,
}: {
  name: string;
  tone: "blue" | "red";
  dhPub: Uint8Array | null;
  sigPub: Uint8Array | null;
  highlight: string | null;
}) {
  const border =
    tone === "red"
      ? "border-red-500/40 bg-red-950/10"
      : "border-blue-500/40 bg-blue-950/10";
  return (
    <div className={`rounded border p-3 text-[11px] ${border}`}>
      <div className="mb-2 font-medium text-slate-200">{name}</div>
      {dhPub ? (
        <div className="mb-1">
          <span className="text-slate-500">pk_dh </span>
          <span className="break-all font-mono text-slate-300">
            {bytesToHexShort(dhPub)}
          </span>
        </div>
      ) : null}
      {sigPub ? (
        <div className="mb-1">
          <span className="text-slate-500">pk_sig </span>
          <span className="break-all font-mono text-slate-300">
            {bytesToHexShort(sigPub)}
          </span>
        </div>
      ) : null}
      {highlight ? <div className="mt-2 text-slate-400">{highlight}</div> : null}
    </div>
  );
}

function RoundCard({
  title,
  leftLabel,
  leftPayload,
  leftSig,
  eveAction,
  eveBytes,
  rightLabel,
  rightAccepted,
  rightLabelAccepted,
  rightLabelRejected,
}: {
  title: string;
  leftLabel: string;
  leftPayload: Uint8Array;
  leftSig: Uint8Array | null;
  eveAction: string;
  eveBytes: Uint8Array;
  rightLabel: string;
  rightAccepted: boolean | null;
  rightLabelAccepted: string;
  rightLabelRejected: string;
}) {
  return (
    <div className="rounded border border-slate-800 bg-slate-900/30 p-4 text-[11px]">
      <h3 className="mb-2 text-[10px] uppercase tracking-wider text-slate-500">
        {title}
      </h3>
      <div className="grid grid-cols-1 gap-2 md:grid-cols-3">
        <div className="rounded bg-slate-950 p-2">
          <div className="text-slate-500">{leftLabel}</div>
          <div className="break-all font-mono text-slate-300">
            dh: {bytesToHexShort(leftPayload)}
          </div>
          {leftSig ? (
            <div className="break-all font-mono text-emerald-300">
              sig: {bytesToHexShort(leftSig)}
            </div>
          ) : (
            <div className="font-mono text-slate-600">sig: (none)</div>
          )}
        </div>
        <div className="rounded bg-red-950/20 p-2 text-red-200">
          <div className="text-slate-400">{eveAction}</div>
          <div className="break-all font-mono text-red-200">
            dh: {bytesToHexShort(eveBytes)}
          </div>
          {leftSig ? (
            <div className="font-mono text-slate-400">sig: (forwarded unchanged)</div>
          ) : (
            <div className="font-mono text-slate-600">sig: (none)</div>
          )}
        </div>
        <div className="rounded bg-slate-950 p-2">
          <div className="text-slate-500">{rightLabel}</div>
          {rightAccepted === null ? (
            <div className="text-slate-400">no signature → no check → accepted</div>
          ) : rightAccepted ? (
            <div className="text-emerald-300">✓ {rightLabelAccepted}</div>
          ) : (
            <div className="text-red-300">✗ {rightLabelRejected}</div>
          )}
        </div>
      </div>
    </div>
  );
}

function SecretsCard({ result }: { result: HandshakeResult }) {
  return (
    <div className="rounded border border-slate-800 bg-slate-900/30 p-4 text-[11px]">
      <h3 className="mb-2 text-[10px] uppercase tracking-wider text-slate-500">
        derived shared secrets
      </h3>
      <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
        <SecretRow label="Alice computes" value={result.aliceShared} />
        <SecretRow label="Eve (with Alice)" value={result.eveSecretWithAlice} match={result.aliceShared} tone="red" />
        <SecretRow label="Bob computes" value={result.bobShared} />
        <SecretRow label="Eve (with Bob)" value={result.bobShared !== null ? result.eveSecretWithBob : null} match={result.bobShared} tone="red" />
      </div>
      {result.aliceShared && result.bobShared ? (
        <p className="mt-2 text-slate-500">
          Note: Alice and Bob's "shared" secrets do not match each other —
          there is no shared session between them. They only match Eve's
          two ends. Neither side compares their secret to the peer's,
          so neither notices.
        </p>
      ) : null}
    </div>
  );
}

function SecretRow({
  label,
  value,
  match,
  tone,
}: {
  label: string;
  value: Uint8Array | null;
  match?: Uint8Array | null;
  tone?: "red";
}) {
  const isMatch = match && value && bytesEqual(value, match);
  return (
    <div>
      <span className="text-slate-500">{label}: </span>
      {value ? (
        <span
          className={`break-all font-mono ${
            tone === "red" && isMatch ? "text-red-300" : "text-slate-300"
          }`}
        >
          {bytesToHexShort(value)}
          {tone === "red" && isMatch ? " (= peer)" : ""}
        </span>
      ) : (
        <span className="font-mono text-slate-600">(none — handshake aborted)</span>
      )}
    </div>
  );
}

function MessageCard({ result }: { result: HandshakeResult }) {
  return (
    <div className="rounded border border-slate-800 bg-slate-900/30 p-4 text-[11px]">
      <h3 className="mb-2 text-[10px] uppercase tracking-wider text-slate-500">
        message exchange
      </h3>
      <div className="space-y-2">
        <Row label="Alice's plaintext" tone="default">
          {result.aliceMessage}
        </Row>
        <Row label="Alice's ciphertext to Bob" tone="default">
          {result.aliceCiphertext
            ? bytesToHexShort(result.aliceCiphertext)
            : "(not sent — no shared key)"}
        </Row>
        <Row label="Eve decrypts" tone={result.eveDecryptsAlice ? "red" : "emerald"}>
          {result.eveDecryptsAlice ?? "(can't — no derived key with Alice)"}
        </Row>
        <Row
          label="Bob receives + decrypts"
          tone={result.bobDecryptsForward ? "red" : "emerald"}
        >
          {result.bobDecryptsForward ?? "(channel never established)"}
        </Row>
      </div>
    </div>
  );
}

function Row({
  label,
  tone,
  children,
}: {
  label: string;
  tone: "default" | "red" | "emerald";
  children: React.ReactNode;
}) {
  const cls =
    tone === "red"
      ? "text-red-300"
      : tone === "emerald"
        ? "text-emerald-300"
        : "text-slate-300";
  return (
    <div>
      <span className="text-slate-500">{label}: </span>
      <span className={`break-all font-mono ${cls}`}>{children}</span>
    </div>
  );
}

function bytesToHexShort(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i++) {
    s += b[i].toString(16).padStart(2, "0");
  }
  if (s.length <= 32) return s;
  return s.slice(0, 16) + "…" + s.slice(-8);
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}
