import { useEffect, useState } from "react";
import {
  getAuditStatus,
  subscribeAuditStatus,
  type AuditStatus as Status,
} from "../audit";

// Two surfaces:
//   - <AuditStatusBadge/> — small, inline, shown in Home's header.
//   - <TamperBanner/>     — big red persistent strip across the top of
//                           the page when verification has ever failed.

export function AuditStatusBadge() {
  const status = useAuditStatus();
  switch (status.kind) {
    case "unknown":
      return <Badge color="slate" label="audit log: not checked" />;
    case "verified":
      return (
        <Badge
          color="emerald"
          label={`audit log verified · tree size ${status.sth.treeSize}`}
          title={`last STH timestamp: ${status.sth.timestamp}`}
        />
      );
    case "tamper":
      return <Badge color="red" label="audit log: TAMPER DETECTED" title={status.reason} />;
  }
}

export function TamperBanner() {
  const status = useAuditStatus();
  if (status.kind !== "tamper") return null;
  return (
    <div className="border-l-4 border-red-500 bg-red-950/40 p-4 text-sm text-red-200">
      <div className="font-semibold">Audit log: TAMPER DETECTED</div>
      <div className="mt-1 break-words">{status.reason}</div>
      <div className="mt-2 text-xs text-red-300/80">
        Your view of the server's history did not verify under the audit pubkey
        you pinned on first connect. Do not trust subsequent server responses.
      </div>
    </div>
  );
}

function useAuditStatus(): Status {
  const [s, setS] = useState<Status>(getAuditStatus());
  useEffect(() => subscribeAuditStatus(() => setS(getAuditStatus())), []);
  return s;
}

function Badge({
  color,
  label,
  title,
}: {
  color: "slate" | "emerald" | "red";
  label: string;
  title?: string;
}) {
  const tone = {
    slate: "border-slate-700 text-slate-400",
    emerald: "border-emerald-600/60 text-emerald-300",
    red: "border-red-500 text-red-200",
  }[color];
  return (
    <span
      title={title}
      className={`rounded border px-2 py-0.5 font-mono text-[10px] uppercase tracking-wider ${tone}`}
    >
      {label}
    </span>
  );
}
