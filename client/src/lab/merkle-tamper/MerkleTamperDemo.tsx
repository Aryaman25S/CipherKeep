import { useEffect, useMemo, useState } from "react";
import { bytesToHex, verifyInclusionProof } from "../../crypto";
import { buildFourLeafTree, inclusionPathFor, type FourLeafTree } from "./tree";

// Interactive Merkle-tamper visualizer. We build a 4-leaf tree from
// strings that mimic real CipherKeep audit-log entries, snapshot its
// root (think: the moment the server signed an STH that committed to
// this tree), then let the user edit any leaf. Every edit re-runs the
// hash chain up to a fresh root; the snapshotted root is left unchanged.
// The contrast is the point: the tampered tree is internally consistent
// (its own leaves verify under its own root) but its root has DIVERGED
// from the original signed value, and any inclusion proof issued in
// the original tree no longer verifies against the new root.

const ORIGINAL_LEAVES = [
  "user_registered: alice",
  "user_registered: bob",
  "file_uploaded: notes.txt by alice",
  "file_shared: notes.txt -> bob",
];

interface VerifyResult {
  vsCurrent: boolean;
  vsSnapshot: boolean;
}

export function MerkleTamperDemo() {
  const [labels, setLabels] = useState<string[]>(ORIGINAL_LEAVES);
  const [snapshot, setSnapshot] = useState<FourLeafTree | null>(null);
  const [current, setCurrent] = useState<FourLeafTree | null>(null);
  const [selectedLeaf, setSelectedLeaf] = useState<number>(2);
  const [verify, setVerify] = useState<VerifyResult | null>(null);

  // Build the snapshot once on mount — this is the "STH-committed" tree.
  useEffect(() => {
    void buildFourLeafTree(ORIGINAL_LEAVES).then(setSnapshot);
  }, []);

  // Rebuild the "current" (possibly-tampered) tree on every label edit.
  useEffect(() => {
    void buildFourLeafTree(labels).then(setCurrent);
  }, [labels]);

  // Re-run the verifications whenever any of the inputs change.
  useEffect(() => {
    if (!snapshot || !current) return;
    void (async () => {
      // Inclusion proof for `selectedLeaf` AS IT WAS IN THE SNAPSHOT.
      // The path elements are sibling hashes from the original tree.
      const path = inclusionPathFor(snapshot, selectedLeaf);
      const leafHash = snapshot.leafHashes[selectedLeaf];
      const vsCurrent = await verifyInclusionProof(
        leafHash,
        selectedLeaf,
        4,
        current.root,
        path,
      );
      const vsSnapshot = await verifyInclusionProof(
        leafHash,
        selectedLeaf,
        4,
        snapshot.root,
        path,
      );
      setVerify({ vsCurrent, vsSnapshot });
    })();
  }, [snapshot, current, selectedLeaf]);

  const tampered = useMemo(() => {
    if (!labels) return false;
    return labels.some((l, i) => l !== ORIGINAL_LEAVES[i]);
  }, [labels]);

  return (
    <section className="space-y-8">
      <header>
        <h2 className="text-lg font-semibold">Audit-log tamper visualizer</h2>
        <p className="mt-1 text-xs text-slate-500">
          The same RFC-6962 Merkle construction CipherKeep's audit log uses
          (see <code className="rounded bg-slate-800 px-1">internal/audit/merkle.go</code>{" "}
          on the server,{" "}
          <code className="rounded bg-slate-800 px-1">src/crypto/merkle.ts</code>{" "}
          on the client). Edit any leaf and watch the root hash diverge
          from the signed snapshot — and watch the inclusion proof for
          some other, untouched leaf stop verifying against that snapshot.
        </p>
      </header>

      {current && snapshot ? (
        <>
          <TreeView
            tree={current}
            selectedLeaf={selectedLeaf}
            onSelectLeaf={setSelectedLeaf}
            labels={labels}
            onLabelChange={(i, v) => {
              setLabels((prev) => {
                const next = prev.slice();
                next[i] = v;
                return next;
              });
            }}
          />

          <RootDiff snapshot={snapshot} current={current} tampered={tampered} />

          <VerifyPanel
            selectedLeaf={selectedLeaf}
            verify={verify}
            tampered={tampered}
            path={inclusionPathFor(snapshot, selectedLeaf)}
          />
        </>
      ) : (
        <p className="text-xs text-slate-500">building tree…</p>
      )}

      <div className="space-y-3 text-xs leading-relaxed text-slate-400">
        <h3 className="text-xs uppercase tracking-wider text-slate-500">why this works</h3>
        <p>
          Each leaf hash <code>d_i = SHA-256(0x00 ‖ leaf_bytes)</code> commits
          to one entry. Each internal node <code>n = SHA-256(0x01 ‖ left ‖ right)</code>{" "}
          commits to its subtree. The root commits to <em>everything</em>{" "}
          beneath it — change any byte of any leaf and the root changes.
        </p>
        <p>
          Tampering with the tree is a local operation that produces an
          internally-valid tree. The detection mechanism is the{" "}
          <em>signed</em> root: an attacker who modifies a leaf would have
          to forge a fresh Ed25519 signature on the new root, which they
          can only do with the audit-log private key. The pinned pubkey on
          the client is what makes that forgery impossible.
        </p>
        <p>
          <span className="text-slate-200">In CipherKeep:</span> the
          server's STH endpoint serves the current signed root; the
          browser pins the audit pubkey on first connect and verifies every
          STH it sees. M7 wires this end-to-end — see{" "}
          <code className="rounded bg-slate-800 px-1">src/audit/sth.ts</code>.
        </p>
      </div>
    </section>
  );
}

// --- subcomponents -----------------------------------------------------

function TreeView({
  tree,
  labels,
  selectedLeaf,
  onSelectLeaf,
  onLabelChange,
}: {
  tree: FourLeafTree;
  labels: string[];
  selectedLeaf: number;
  onSelectLeaf: (i: number) => void;
  onLabelChange: (i: number, v: string) => void;
}) {
  // Highlight the audit path for the selected leaf:
  //   selected leaf 0 or 1 → its sibling at the leaf row + the right internal node
  //   selected leaf 2 or 3 → its sibling at the leaf row + the left internal node
  const leftInternalOnPath = selectedLeaf >= 2;
  const rightInternalOnPath = selectedLeaf < 2;
  const siblingLeafIndex =
    selectedLeaf === 0 ? 1 : selectedLeaf === 1 ? 0 : selectedLeaf === 2 ? 3 : 2;

  return (
    <div className="space-y-3">
      {/* Root */}
      <div className="flex justify-center">
        <NodeBox
          title="root  (the value the server signs)"
          hash={tree.root}
          accent="root"
        />
      </div>
      {/* Internal nodes */}
      <div className="flex justify-around gap-4">
        <NodeBox
          title="n01 = H(0x01 ‖ d0 ‖ d1)"
          hash={tree.internalLeft}
          accent={leftInternalOnPath ? "path" : "neutral"}
        />
        <NodeBox
          title="n23 = H(0x01 ‖ d2 ‖ d3)"
          hash={tree.internalRight}
          accent={rightInternalOnPath ? "path" : "neutral"}
        />
      </div>
      {/* Leaves */}
      <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
        {labels.map((label, i) => (
          <LeafBox
            key={i}
            index={i}
            label={label}
            hash={tree.leafHashes[i]}
            tampered={label !== ORIGINAL_LEAVES[i]}
            isSelected={i === selectedLeaf}
            isOnPath={i === siblingLeafIndex}
            onClick={() => onSelectLeaf(i)}
            onChange={(v) => onLabelChange(i, v)}
          />
        ))}
      </div>
    </div>
  );
}

function NodeBox({
  title,
  hash,
  accent,
}: {
  title: string;
  hash: Uint8Array;
  accent: "root" | "path" | "neutral";
}) {
  const tone = {
    root: "border-emerald-500/70 bg-emerald-950/20",
    path: "border-amber-500/60 bg-amber-950/10",
    neutral: "border-slate-800 bg-slate-900/30",
  }[accent];
  return (
    <div className={`flex-1 rounded border p-3 text-xs ${tone}`}>
      <div className="text-[10px] uppercase tracking-wider text-slate-500">{title}</div>
      <div className="mt-1 break-all font-mono text-[11px] text-slate-200">
        {bytesToHex(hash)}
      </div>
    </div>
  );
}

function LeafBox({
  index,
  label,
  hash,
  tampered,
  isSelected,
  isOnPath,
  onClick,
  onChange,
}: {
  index: number;
  label: string;
  hash: Uint8Array;
  tampered: boolean;
  isSelected: boolean;
  isOnPath: boolean;
  onClick: () => void;
  onChange: (v: string) => void;
}) {
  const tone = isSelected
    ? "border-emerald-500/70 bg-emerald-950/20"
    : isOnPath
      ? "border-amber-500/60 bg-amber-950/10"
      : tampered
        ? "border-red-500/60 bg-red-950/10"
        : "border-slate-800 bg-slate-900/30";
  return (
    <div
      role="button"
      tabIndex={0}
      onClick={onClick}
      onKeyDown={(e) => {
        if (e.key === "Enter" || e.key === " ") onClick();
      }}
      className={`cursor-pointer rounded border p-3 text-xs ${tone}`}
    >
      <div className="flex items-baseline justify-between">
        <span className="text-[10px] uppercase tracking-wider text-slate-500">
          d{index}
        </span>
        {tampered && (
          <span className="text-[10px] uppercase tracking-wider text-red-400">
            tampered
          </span>
        )}
      </div>
      <input
        value={label}
        onChange={(e) => {
          e.stopPropagation();
          onChange(e.target.value);
        }}
        onClick={(e) => e.stopPropagation()}
        className="mt-2 w-full rounded border border-slate-800 bg-slate-950 px-2 py-1 font-mono text-[11px] text-slate-200 focus:border-emerald-500/60 focus:outline-none"
      />
      <div className="mt-2 break-all font-mono text-[10px] text-slate-400">
        {bytesToHex(hash).slice(0, 32)}…
      </div>
    </div>
  );
}

function RootDiff({
  snapshot,
  current,
  tampered,
}: {
  snapshot: FourLeafTree;
  current: FourLeafTree;
  tampered: boolean;
}) {
  return (
    <div className="rounded border border-slate-800 bg-slate-900/30 p-4 text-xs">
      <h3 className="text-[10px] uppercase tracking-wider text-slate-500">
        signed snapshot vs. current state
      </h3>
      <Hex label="signed root (what the server's Ed25519 sig committed to)" value={snapshot.root} />
      <Hex
        label="current root (what the tampered tree produces)"
        value={current.root}
        tone={tampered ? "red" : "muted"}
      />
      <p className="mt-2 text-slate-400">
        {tampered
          ? "the current root has DIVERGED from the signed snapshot. The audit log has been tampered with."
          : "no edits yet — the current root matches the signed snapshot exactly."}
      </p>
    </div>
  );
}

function VerifyPanel({
  selectedLeaf,
  verify,
  tampered,
  path,
}: {
  selectedLeaf: number;
  verify: VerifyResult | null;
  tampered: boolean;
  path: Uint8Array[];
}) {
  return (
    <div className="rounded border border-slate-800 bg-slate-900/30 p-4 text-xs">
      <h3 className="text-[10px] uppercase tracking-wider text-slate-500">
        inclusion proof for leaf d{selectedLeaf}
      </h3>
      <p className="mt-1 text-slate-400">
        Click any leaf above to switch which leaf we&apos;re proving inclusion
        for. The audit path below comes from the snapshot tree (the path
        the server would have published when it signed the snapshot root).
      </p>
      <div className="mt-2 space-y-1">
        {path.map((h, i) => (
          <Hex key={i} label={`path[${i}]`} value={h} />
        ))}
      </div>
      <div className="mt-3 grid grid-cols-1 gap-2 md:grid-cols-2">
        <Verdict
          label="verifies against signed snapshot root"
          ok={verify?.vsSnapshot}
          subtitle={
            verify?.vsSnapshot
              ? "always true; the snapshot's own proof verifies against the snapshot's own root."
              : "should never fail — if it does, the snapshot tree is internally inconsistent."
          }
        />
        <Verdict
          label="verifies against CURRENT (possibly-tampered) root"
          ok={verify?.vsCurrent}
          subtitle={
            verify === null
              ? "verifying…"
              : verify.vsCurrent
                ? "no tamper detected for this leaf's path."
                : tampered
                  ? "FAIL — a leaf this path passes through (or the leaf itself) was edited."
                  : "FAIL — should not happen on an untampered tree."
          }
        />
      </div>
    </div>
  );
}

function Verdict({
  label,
  ok,
  subtitle,
}: {
  label: string;
  ok: boolean | undefined;
  subtitle: string;
}) {
  const tone =
    ok === undefined
      ? "border-slate-700 bg-slate-950 text-slate-400"
      : ok
        ? "border-emerald-500/60 bg-emerald-950/20 text-emerald-200"
        : "border-red-500/60 bg-red-950/20 text-red-200";
  const verdict = ok === undefined ? "…" : ok ? "OK" : "FAIL";
  return (
    <div className={`rounded border p-3 ${tone}`}>
      <div className="flex items-baseline justify-between">
        <span className="text-[10px] uppercase tracking-wider">{label}</span>
        <span className="font-mono text-xs">{verdict}</span>
      </div>
      <p className="mt-1 text-[10px] opacity-80">{subtitle}</p>
    </div>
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
  const valueClass =
    tone === "red"
      ? "text-red-300"
      : tone === "muted"
        ? "text-slate-500"
        : "text-slate-300";
  return (
    <div className="mb-1 flex flex-wrap items-baseline gap-x-3 font-mono text-[11px]">
      <span className="text-slate-500">{label}</span>
      <span className={`break-all ${valueClass}`}>{bytesToHex(value)}</span>
    </div>
  );
}
