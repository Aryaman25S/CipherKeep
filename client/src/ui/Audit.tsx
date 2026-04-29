// The audit-log feature page. Live feed of every state-changing action
// with click-to-verify proof animation per leaf. The intent: make
// "tamper-evident" visceral, not abstract.

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { auditAPI, type AuditEntryRow } from "../audit/api";
import { refreshSTH } from "../audit/sth";
import {
  base64urlToBytes,
  bytesEqual,
  bytesToBase64url,
  bytesToHex,
  leafHash,
  nodeHash,
  utf8Decode,
} from "../crypto";
import {
  Card,
  CheckIcon,
  ChevronIcon,
  Hash,
  Identicon,
  KeyIcon,
  RelativeTime,
  SectionHeader,
  StatusDot,
  XIcon,
} from "./primitives";
import { useAuditStatus } from "./AppShell";

interface DecodedEntry {
  row: AuditEntryRow;
  json: Record<string, unknown>;
  type: string;
  timestamp: string;
  actor: string;
}

const TYPE_META: Record<
  string,
  { label: string; color: "emerald" | "proof" | "amber" | "rose" | "slate" }
> = {
  user_registered: { label: "user registered", color: "emerald" },
  file_uploaded: { label: "file uploaded", color: "slate" },
  file_shared: { label: "file shared", color: "slate" },
  password_changed: { label: "password changed", color: "amber" },
  key_rotated: { label: "key rotated", color: "proof" },
};

const FILTERS: { id: string; label: string }[] = [
  { id: "all", label: "All" },
  { id: "file_uploaded", label: "Uploads" },
  { id: "file_shared", label: "Shares" },
  { id: "key_rotated", label: "Rotations" },
  { id: "password_changed", label: "Password changes" },
  { id: "user_registered", label: "Registrations" },
];

export function AuditPage() {
  const status = useAuditStatus();
  const [rows, setRows] = useState<AuditEntryRow[] | null>(null);
  const [treeSize, setTreeSize] = useState<number>(0);
  const [filter, setFilter] = useState<string>("all");
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pubkey, setPubkey] = useState<Uint8Array | null>(null);

  const refresh = useCallback(async () => {
    setRefreshing(true);
    setError(null);
    try {
      // Always refresh the STH first — verifies the audit pubkey and
      // runs the consistency check vs the previously-pinned STH.
      await refreshSTH().catch(() => {
        /* tamper status flips globally; we still want to render entries */
      });
      const resp = await auditAPI.entries(0, -1, 500);
      setRows(resp.entries);
      setTreeSize(resp.tree_size);
      const pk = await auditAPI.pubkey();
      setPubkey(base64urlToBytes(pk.public_key));
    } catch (err) {
      setError(err instanceof Error ? err.message : "failed to load audit log");
    } finally {
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
    const t = setInterval(() => void refresh(), 15_000);
    return () => clearInterval(t);
  }, [refresh]);

  const decoded: DecodedEntry[] = useMemo(() => {
    if (!rows) return [];
    return rows.map((r) => decodeEntry(r));
  }, [rows]);

  const filtered = useMemo(() => {
    if (filter === "all") return decoded;
    return decoded.filter((d) => d.type === filter);
  }, [decoded, filter]);

  return (
    <div className="space-y-6">
      <SectionHeader
        eyebrow="cryptographic transparency"
        title="Audit log"
        description="Every state-changing action is a signed leaf in an RFC-6962 Merkle tree. Verifiable here, in the cipherkeep-audit CLI, or anywhere a third party runs the same algorithm."
        right={
          <button
            onClick={() => void refresh()}
            disabled={refreshing}
            className="btn-secondary text-xs"
          >
            {refreshing ? "refreshing…" : "refresh"}
          </button>
        }
      />

      {/* Hero stat cards */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <StatCard
          eyebrow="tree size"
          value={treeSize.toLocaleString()}
          subtitle="leaves committed since the log was minted"
          tone="proof"
        />
        <StatCard
          eyebrow="latest STH"
          value={
            status.kind === "verified"
              ? truncateHash(bytesToHex(status.sth.rootHash))
              : "—"
          }
          subtitle={status.kind === "verified" ? `signed at ${formatTime(status.sth.timestamp)}` : "no signed root yet"}
          tone={status.kind === "verified" ? "emerald" : "muted"}
          mono
        />
        <StatCard
          eyebrow="audit pubkey"
          value={pubkey ? truncateHash(bytesToHex(pubkey)) : "—"}
          subtitle="pinned on first connect; rotation invalidates every prior STH"
          tone="proof"
          mono
          icon={<KeyIcon className="size-3.5" />}
        />
      </div>

      {/* Filter chips */}
      <div className="flex flex-wrap items-center gap-1.5">
        {FILTERS.map((f) => {
          const count =
            f.id === "all"
              ? decoded.length
              : decoded.filter((d) => d.type === f.id).length;
          const active = filter === f.id;
          return (
            <button
              key={f.id}
              onClick={() => setFilter(f.id)}
              className={`rounded-full border px-2.5 py-1 text-xs transition-colors duration-150 ${
                active
                  ? "border-proof-500/40 bg-proof-500/10 text-proof-200"
                  : "border-slate-800 bg-slate-900/40 text-slate-400 hover:border-slate-700 hover:text-slate-200"
              }`}
            >
              {f.label}
              <span className="ml-1.5 text-slate-500">{count}</span>
            </button>
          );
        })}
      </div>

      {error && (
        <div className="rounded-md border border-rose-500/40 bg-rose-500/10 p-3 text-sm text-rose-200">
          {error}
        </div>
      )}

      {/* Feed hint */}
      {rows && filtered.length > 0 && (
        <div className="flex items-center gap-2 rounded-md border border-proof-500/20 bg-proof-500/5 px-3 py-2 text-[12px] text-proof-200/90">
          <StatusDot tone="proof" />
          <span>
            Click any entry to expand it and verify its inclusion proof in
            your browser — the same algorithm a third-party auditor would run.
          </span>
        </div>
      )}

      {/* Feed */}
      <div className="space-y-2">
        {!rows && (
          <div className="rounded-lg border border-slate-800/70 bg-slate-900/30 p-12 text-center text-sm text-slate-500">
            <span className="inline-block animate-pulse-soft">loading audit feed…</span>
          </div>
        )}
        {rows && filtered.length === 0 && (
          <Card className="p-8 text-center text-sm text-slate-500">
            No entries match this filter.
          </Card>
        )}
        {filtered
          .slice()
          .reverse()
          .map((d, idxInFiltered) => (
            <EntryRow
              key={d.row.leaf_index}
              entry={d}
              treeSize={treeSize}
              autoVerifyOnce={idxInFiltered === 0 && filter === "all"}
            />
          ))}
      </div>
    </div>
  );
}

// ─── Stat card ────────────────────────────────────────────────────────────

function StatCard({
  eyebrow,
  value,
  subtitle,
  tone,
  mono,
  icon,
}: {
  eyebrow: string;
  value: string;
  subtitle: string;
  tone: "proof" | "emerald" | "muted";
  mono?: boolean;
  icon?: React.ReactNode;
}) {
  const valueColor = {
    proof: "text-proof-200",
    emerald: "text-emerald-300",
    muted: "text-slate-400",
  }[tone];
  return (
    <Card className="p-4">
      <div className="flex items-center justify-between">
        <div className="label-eyebrow">{eyebrow}</div>
        {icon && <div className="text-slate-600">{icon}</div>}
      </div>
      <div
        className={`mt-1.5 font-semibold ${mono ? "font-mono text-[15px]" : "text-[26px] tracking-tight"} ${valueColor}`}
      >
        {value}
      </div>
      <div className="mt-1 text-[11px] text-slate-500">{subtitle}</div>
    </Card>
  );
}

// ─── One entry row ────────────────────────────────────────────────────────

// Sticky session-level flag so we only auto-demo the proof animation
// the first time this user lands on /audit in a tab. Subsequent visits
// are non-noisy.
const AUTO_DEMO_KEY = "cipherkeep:audit-demo-shown";

function EntryRow({
  entry,
  treeSize,
  autoVerifyOnce,
}: {
  entry: DecodedEntry;
  treeSize: number;
  autoVerifyOnce: boolean;
}) {
  const [expanded, setExpanded] = useState(false);
  const [autoVerify, setAutoVerify] = useState(false);
  const meta = TYPE_META[entry.type] ?? { label: entry.type, color: "slate" as const };

  // First-visit demo: expand + auto-trigger verification on the newest
  // entry, ONCE per session. Surfacing the proof animation without
  // requiring discovery is the whole pedagogy point.
  useEffect(() => {
    if (!autoVerifyOnce) return;
    if (sessionStorage.getItem(AUTO_DEMO_KEY)) return;
    sessionStorage.setItem(AUTO_DEMO_KEY, "1");
    setExpanded(true);
    setAutoVerify(true);
  }, [autoVerifyOnce]);

  function expandAndVerify() {
    setExpanded(true);
    setAutoVerify(true);
  }

  return (
    <Card className="overflow-hidden transition-colors duration-150 hover:border-slate-700/80">
      <div className="flex items-center gap-3 px-4 py-3">
        <Identicon id={entry.actor} size={28} />
        <button
          onClick={() => setExpanded((v) => !v)}
          className="flex min-w-0 flex-1 items-center gap-3 text-left"
        >
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2">
              <TypeBadge type={entry.type} label={meta.label} color={meta.color} />
              <span className="truncate text-sm text-slate-300">
                {summarize(entry)}
              </span>
            </div>
            <div className="mt-0.5 flex items-center gap-2 text-[11px] text-slate-500">
              <span className="font-mono">#{entry.row.leaf_index}</span>
              <span>·</span>
              <RelativeTime iso={entry.row.created_at} />
              <span className="hidden sm:inline">·</span>
              <span className="hidden font-mono sm:inline">
                leaf {truncateHash(entry.row.leaf_hash, 12)}
              </span>
            </div>
          </div>
        </button>
        <button
          onClick={expandAndVerify}
          className="hidden shrink-0 items-center gap-1.5 rounded-md border border-proof-500/30 bg-proof-500/10 px-2.5 py-1 text-xs font-medium text-proof-200 transition-colors duration-150 hover:bg-proof-500/20 sm:inline-flex"
        >
          <CheckIcon className="size-3" /> Verify
        </button>
        <button
          onClick={() => setExpanded((v) => !v)}
          aria-label={expanded ? "collapse" : "expand"}
          className="grid size-7 shrink-0 place-items-center rounded text-slate-500 hover:bg-slate-800/60 hover:text-slate-200"
        >
          <ChevronIcon
            className={`size-4 transition-transform duration-200 ${expanded ? "rotate-90" : ""}`}
          />
        </button>
      </div>
      {expanded && (
        <div className="animate-slide-up border-t border-slate-800/70 bg-slate-950/30 p-4">
          <ProofPanel
            entry={entry}
            treeSize={treeSize}
            autoVerify={autoVerify}
            onAutoVerified={() => setAutoVerify(false)}
          />
        </div>
      )}
    </Card>
  );
}

function TypeBadge({
  type,
  label,
  color,
}: {
  type: string;
  label: string;
  color: "emerald" | "proof" | "amber" | "rose" | "slate";
}) {
  const cls = {
    emerald: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
    proof: "border-proof-500/30 bg-proof-500/10 text-proof-300",
    amber: "border-amber-500/30 bg-amber-500/10 text-amber-200",
    rose: "border-rose-500/30 bg-rose-500/10 text-rose-200",
    slate: "border-slate-700 bg-slate-800/40 text-slate-300",
  }[color];
  return (
    <span
      title={type}
      className={`inline-flex shrink-0 items-center rounded border px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wider ${cls}`}
    >
      {label}
    </span>
  );
}

// ─── Proof panel: animates the inclusion verification ────────────────────

type ProofPhase =
  | { kind: "idle" }
  | { kind: "running"; steps: ProofStep[]; current: number }
  | { kind: "done"; steps: ProofStep[]; ok: boolean }
  | { kind: "error"; message: string };

interface ProofStep {
  label: string;
  detail: string;
}

function ProofPanel({
  entry,
  treeSize,
  autoVerify,
  onAutoVerified,
}: {
  entry: DecodedEntry;
  treeSize: number;
  autoVerify?: boolean;
  onAutoVerified?: () => void;
}) {
  const [phase, setPhase] = useState<ProofPhase>({ kind: "idle" });
  const cancelRef = useRef(false);

  useEffect(() => {
    return () => {
      cancelRef.current = true;
    };
  }, []);

  useEffect(() => {
    if (!autoVerify || phase.kind !== "idle") return;
    onAutoVerified?.();
    void verify();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [autoVerify]);

  async function verify() {
    cancelRef.current = false;
    setPhase({ kind: "running", steps: [], current: -1 });
    try {
      const entryBytes = base64urlToBytes(entry.row.entry);
      const lh = await leafHash(entryBytes);
      const sth = await refreshSTH();
      const lhB64 = bytesToBase64url(lh);
      const proof = await auditAPI.inclusion(lhB64, sth.treeSize);
      const path = proof.path.map(base64urlToBytes);

      const steps: ProofStep[] = [];
      steps.push({
        label: "Compute leaf hash",
        detail: `SHA-256(0x00 || entry) = ${truncateHash(bytesToHex(lh), 16)}`,
      });

      // Walk the proof path step-by-step.
      let r = lh;
      let fn = entry.row.leaf_index;
      let sn = sth.treeSize - 1;
      for (let i = 0; i < path.length; i++) {
        const p = path[i];
        const isRight = (fn & 1) === 1 || fn === sn;
        const next = isRight ? await nodeHash(p, r) : await nodeHash(r, p);
        steps.push({
          label: `Combine sibling #${i + 1}`,
          detail: isRight
            ? `node = SHA-256(0x01 || ${truncateHash(bytesToHex(p), 8)} || running) = ${truncateHash(bytesToHex(next), 12)}`
            : `node = SHA-256(0x01 || running || ${truncateHash(bytesToHex(p), 8)}) = ${truncateHash(bytesToHex(next), 12)}`,
        });
        r = next;
        if ((fn & 1) === 1 || fn === sn) {
          if ((fn & 1) === 0) {
            while ((fn & 1) === 0 && fn !== 0) {
              fn >>>= 1;
              sn >>>= 1;
            }
          }
        }
        fn >>>= 1;
        sn >>>= 1;
      }

      const matches = bytesEqual(r, sth.rootHash);
      steps.push({
        label: matches ? "Match against signed root" : "MISMATCH against signed root",
        detail: matches
          ? `recomputed root = STH root = ${truncateHash(bytesToHex(sth.rootHash), 16)}`
          : `recomputed ${truncateHash(bytesToHex(r), 12)} ≠ STH ${truncateHash(bytesToHex(sth.rootHash), 12)}`,
      });

      // Animate step-by-step. The last step (final root match) gets an
      // extra pause so the user has a beat to register the punchline.
      for (let i = 0; i < steps.length; i++) {
        if (cancelRef.current) return;
        setPhase({ kind: "running", steps, current: i });
        const isLast = i === steps.length - 1;
        await sleep(isLast ? 1100 : 700);
      }
      if (cancelRef.current) return;
      setPhase({ kind: "done", steps, ok: matches });
    } catch (err) {
      setPhase({
        kind: "error",
        message: err instanceof Error ? err.message : "verification failed",
      });
    }
  }

  void treeSize;

  return (
    <div className="grid grid-cols-1 gap-5 xl:grid-cols-[minmax(0,1fr)_minmax(0,460px)]">
      {/* Left: pretty-printed entry JSON */}
      <div className="min-w-0">
        <div className="label-eyebrow mb-1.5">Canonical-JSON entry</div>
        <pre className="max-h-72 overflow-auto rounded-md border border-slate-800 bg-slate-950 p-3 font-mono text-[11px] leading-relaxed text-slate-300">
{JSON.stringify(entry.json, null, 2)}
        </pre>
        <div className="mt-3 grid grid-cols-1 gap-1.5 text-xs sm:grid-cols-2">
          <KV label="leaf_index" value={`#${entry.row.leaf_index}`} />
          <KV label="created_at" value={formatTime(entry.row.created_at)} />
          <KV
            label="leaf_hash"
            value={<Hash bytes={entry.row.leaf_hash} />}
          />
          <KV label="actor" value={truncateHash(entry.actor, 16)} />
        </div>
      </div>

      {/* Right: verifier */}
      <div className="min-w-0">
        <div className="label-eyebrow mb-1.5">Inclusion proof</div>
        <div className="space-y-2">
          {phase.kind === "idle" && (
            <button
              onClick={() => void verify()}
              className="btn-primary w-full"
            >
              Verify in browser
            </button>
          )}
          {phase.kind === "running" && (
            <ProofSteps steps={phase.steps} currentIndex={phase.current} />
          )}
          {phase.kind === "done" && (
            <>
              <ProofSteps steps={phase.steps} currentIndex={phase.steps.length} doneOk={phase.ok} />
              <div
                className={`mt-2 rounded-md border p-2.5 text-xs leading-relaxed ${
                  phase.ok
                    ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-200"
                    : "border-rose-500/40 bg-rose-500/10 text-rose-200"
                }`}
              >
                <span className="flex items-start gap-1.5">
                  {phase.ok ? (
                    <CheckIcon className="mt-[2px] size-3.5 shrink-0" />
                  ) : (
                    <XIcon className="mt-[2px] size-3.5 shrink-0" />
                  )}
                  <span className="min-w-0">
                    {phase.ok
                      ? "Inclusion proof verifies. The server has not lied about this entry."
                      : "Proof does not reconstruct the signed root."}
                  </span>
                </span>
              </div>
              <button onClick={() => void verify()} className="btn-secondary mt-2 w-full text-xs">
                run again
              </button>
            </>
          )}
          {phase.kind === "error" && (
            <div className="rounded-md border border-rose-500/40 bg-rose-500/10 p-2.5 text-xs text-rose-200">
              {phase.message}
            </div>
          )}
        </div>
        <p className="mt-3 text-[11px] leading-relaxed text-slate-500">
          The proof is a list of sibling hashes. Combined with the leaf,
          it must reproduce the root hash signed in the latest STH. If it
          doesn't, the server has either dropped this entry, reordered
          the tree, or signed a different history to a different client —
          all detectable.
        </p>
      </div>
    </div>
  );
}

function ProofSteps({
  steps,
  currentIndex,
  doneOk,
}: {
  steps: ProofStep[];
  currentIndex: number;
  doneOk?: boolean;
}) {
  return (
    <ol className="space-y-1.5">
      {steps.map((s, i) => {
        const status =
          i < currentIndex
            ? "done"
            : i === currentIndex
              ? "active"
              : "pending";
        const failed = doneOk === false && i === steps.length - 1;
        const cls = failed
          ? "proof-step-failed"
          : status === "done"
            ? "proof-step-done"
            : status === "active"
              ? "proof-step-active animate-pulse-soft"
              : "proof-step-pending";
        return (
          <li key={i} className={`proof-step items-start ${cls}`}>
            <span className="mt-0.5 grid size-4 shrink-0 place-items-center text-[10px]">
              {failed ? (
                <XIcon className="size-3" />
              ) : status === "done" ? (
                <CheckIcon className="size-3" />
              ) : status === "active" ? (
                <StatusDot tone="proof" pulse />
              ) : (
                <StatusDot tone="muted" />
              )}
            </span>
            <span className="min-w-0 flex-1 text-[11px]">
              <span className="block font-medium leading-snug">{s.label}</span>
              <span className="mt-0.5 block break-all font-mono text-[10px] leading-snug text-slate-500">
                {s.detail}
              </span>
            </span>
          </li>
        );
      })}
    </ol>
  );
}

function KV({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div className="flex items-baseline gap-2">
      <span className="text-slate-500">{label}</span>
      <span className="text-slate-300">{value}</span>
    </div>
  );
}

// ─── Helpers ──────────────────────────────────────────────────────────────

function decodeEntry(row: AuditEntryRow): DecodedEntry {
  const json = JSON.parse(utf8Decode(base64urlToBytes(row.entry))) as Record<
    string,
    unknown
  >;
  const type = String(json.type ?? "unknown");
  const timestamp = String(json.timestamp ?? row.created_at);
  const actor =
    typeof json.user_id === "string"
      ? json.user_id
      : typeof json.owner_user_id === "string"
        ? json.owner_user_id
        : typeof json.granter_user_id === "string"
          ? json.granter_user_id
          : "system";
  return { row, json, type, timestamp, actor };
}

function summarize(d: DecodedEntry): string {
  const j = d.json;
  switch (d.type) {
    case "user_registered":
      return `${str(j.username) ?? "user"} registered`;
    case "file_uploaded":
      return `file uploaded · ${str(j.file_id)?.slice(0, 12) ?? ""}…`;
    case "file_shared":
      return `file shared with ${str(j.recipient_user_id)?.slice(0, 12) ?? ""}…`;
    case "password_changed":
      return `password changed`;
    case "key_rotated": {
      const o = num(j.owned_files_rotated);
      const s = num(j.incoming_shares_rotated);
      return `compromise rotation · ${o ?? 0} files re-signed, ${s ?? 0} shares re-keyed`;
    }
    default:
      return d.type;
  }
}

function str(v: unknown): string | undefined {
  return typeof v === "string" ? v : undefined;
}
function num(v: unknown): number | undefined {
  return typeof v === "number" ? v : undefined;
}

function truncateHash(s: string, head = 8): string {
  if (s.length <= head + 8) return s;
  return s.slice(0, head) + "…" + s.slice(-8);
}

function formatTime(iso: string): string {
  return new Date(iso).toLocaleString();
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}
