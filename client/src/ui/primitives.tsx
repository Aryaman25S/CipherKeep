// Reusable UI primitives shared across the app. Kept small so each
// component is grokkable in one screen.

import { useEffect, useRef, useState } from "react";

// ─── Hash display ─────────────────────────────────────────────────────────
//
// Crypto bytes are the only thing in the app rendered in monospace. The
// component shows a truncated middle-ellipsis form by default and
// expands on click. A "copy" button is exposed via hover.

export function Hash({
  bytes,
  label,
  long,
  className = "",
}: {
  bytes: Uint8Array | string;
  label?: string;
  long?: boolean;
  className?: string;
}) {
  const [expanded, setExpanded] = useState(false);
  const [copied, setCopied] = useState(false);
  const hex = typeof bytes === "string" ? bytes : toHex(bytes);
  const display = expanded || long ? hex : truncateMiddle(hex);

  async function copy() {
    try {
      await navigator.clipboard.writeText(hex);
      setCopied(true);
      setTimeout(() => setCopied(false), 1100);
    } catch {
      /* clipboard might be unavailable in test envs */
    }
  }

  return (
    <span
      className={`group inline-flex items-center gap-1.5 ${className}`}
      title={label}
    >
      <code
        onClick={() => setExpanded((v) => !v)}
        className="cursor-pointer break-all rounded bg-slate-950/60 px-1.5 py-0.5 font-mono text-[11px] text-slate-300 ring-1 ring-inset ring-slate-800 transition-colors hover:text-slate-100 hover:ring-slate-700"
      >
        {display}
      </code>
      <button
        onClick={copy}
        className="opacity-0 transition-opacity duration-150 group-hover:opacity-100"
        aria-label="copy"
        type="button"
      >
        {copied ? <CheckIcon className="size-3 text-emerald-400" /> : <CopyIcon className="size-3 text-slate-500 hover:text-slate-300" />}
      </button>
    </span>
  );
}

// ─── Status pill ──────────────────────────────────────────────────────────

export function StatusDot({
  tone,
  pulse,
  className = "",
}: {
  tone: "verified" | "proof" | "warn" | "danger" | "muted";
  pulse?: boolean;
  className?: string;
}) {
  const color = {
    verified: "bg-emerald-400",
    proof: "bg-proof-400",
    warn: "bg-amber-300",
    danger: "bg-rose-400",
    muted: "bg-slate-500",
  }[tone];
  return (
    <span className={`relative inline-flex size-2 ${className}`}>
      {pulse && (
        <span className={`absolute inline-flex h-full w-full animate-ping rounded-full opacity-60 ${color}`} />
      )}
      <span className={`relative inline-flex size-2 rounded-full ${color}`} />
    </span>
  );
}

// ─── Card ─────────────────────────────────────────────────────────────────

export function Card({
  children,
  className = "",
  glow,
}: {
  children: React.ReactNode;
  className?: string;
  glow?: "proof" | "emerald";
}) {
  const glowClass =
    glow === "proof"
      ? "shadow-glow"
      : glow === "emerald"
        ? "shadow-glow-emerald"
        : "shadow-card hover:shadow-card-hover transition-shadow duration-200";
  return (
    <div className={`rounded-lg border border-slate-800/70 bg-slate-900/40 backdrop-blur-sm ${glowClass} ${className}`}>
      {children}
    </div>
  );
}

// ─── Section header ───────────────────────────────────────────────────────

export function SectionHeader({
  eyebrow,
  title,
  description,
  right,
}: {
  eyebrow?: string;
  title: string;
  description?: string;
  right?: React.ReactNode;
}) {
  return (
    <header className="flex items-start justify-between gap-6">
      <div>
        {eyebrow && <div className="label-eyebrow mb-2 text-proof-300/80">{eyebrow}</div>}
        <h1 className="text-xl font-semibold tracking-tight text-slate-100">{title}</h1>
        {description && (
          <p className="mt-1.5 max-w-2xl text-sm text-slate-400">{description}</p>
        )}
      </div>
      {right && <div className="shrink-0">{right}</div>}
    </header>
  );
}

// ─── Time helpers ─────────────────────────────────────────────────────────

export function RelativeTime({ iso }: { iso: string }) {
  const [, force] = useState(0);
  useEffect(() => {
    const i = setInterval(() => force((v) => v + 1), 30_000);
    return () => clearInterval(i);
  }, []);
  return <time title={iso} dateTime={iso} className="text-slate-500">{relativeTimeFromIso(iso)}</time>;
}

// ─── Identicon ────────────────────────────────────────────────────────────
// Cheap, deterministic 5x5 symmetric identicon from a string.

export function Identicon({ id, size = 24, className = "" }: { id: string; size?: number; className?: string }) {
  const ref = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    const canvas = ref.current;
    if (!canvas) return;
    let ctx: CanvasRenderingContext2D | null = null;
    try {
      ctx = canvas.getContext("2d");
    } catch {
      return; // jsdom in tests
    }
    if (!ctx) return;
    const dpr = window.devicePixelRatio || 1;
    canvas.width = size * dpr;
    canvas.height = size * dpr;
    canvas.style.width = `${size}px`;
    canvas.style.height = `${size}px`;
    ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, size, size);
    const hash = simpleHash(id);
    const hue = (hash >>> 24) % 360;
    const fg = `hsl(${hue}, 60%, 65%)`;
    const bg = `hsla(${hue}, 30%, 30%, 0.4)`;
    ctx.fillStyle = bg;
    ctx.fillRect(0, 0, size, size);
    ctx.fillStyle = fg;
    const cells = 5;
    const cell = size / cells;
    for (let y = 0; y < cells; y++) {
      for (let x = 0; x < Math.ceil(cells / 2); x++) {
        if (((hash >>> (y * 3 + x)) & 1) === 1) {
          ctx.fillRect(x * cell, y * cell, cell, cell);
          ctx.fillRect((cells - 1 - x) * cell, y * cell, cell, cell);
        }
      }
    }
  }, [id, size]);
  return <canvas ref={ref} className={`rounded ${className}`} />;
}

function simpleHash(s: string): number {
  let h = 0;
  for (let i = 0; i < s.length; i++) {
    h = (h << 5) - h + s.charCodeAt(i);
    h |= 0;
  }
  return h >>> 0;
}

// ─── Icons (inline SVG, no external deps) ─────────────────────────────────

export function CheckIcon({ className = "" }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" className={className}>
      <polyline points="20 6 9 17 4 12" />
    </svg>
  );
}
export function XIcon({ className = "" }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" className={className}>
      <line x1="18" y1="6" x2="6" y2="18" />
      <line x1="6" y1="6" x2="18" y2="18" />
    </svg>
  );
}
export function CopyIcon({ className = "" }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className={className}>
      <rect x="9" y="9" width="13" height="13" rx="2" ry="2" />
      <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
    </svg>
  );
}
export function ShieldIcon({ className = "" }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" className={className}>
      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
    </svg>
  );
}
export function VaultIcon({ className = "" }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" className={className}>
      <rect x="3" y="4" width="18" height="16" rx="2" />
      <circle cx="12" cy="12" r="3" />
      <path d="M12 9v-1M12 16v-1M9 12h-1M16 12h-1" />
    </svg>
  );
}
export function ScrollIcon({ className = "" }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" className={className}>
      <path d="M8 21h12a2 2 0 0 0 2-2v-2H10v2a2 2 0 1 1-4 0V5a2 2 0 0 0-4 0v3h4" />
      <path d="M21 17V5a2 2 0 0 0-2-2H8" />
    </svg>
  );
}
export function FlaskIcon({ className = "" }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" className={className}>
      <path d="M9 2h6M10 2v6L4.5 17a2.5 2.5 0 0 0 2.2 3.7h10.6A2.5 2.5 0 0 0 19.5 17L14 8V2" />
    </svg>
  );
}
export function ChevronIcon({ className = "" }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className={className}>
      <polyline points="9 18 15 12 9 6" />
    </svg>
  );
}
export function LogoutIcon({ className = "" }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" className={className}>
      <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4" />
      <polyline points="16 17 21 12 16 7" />
      <line x1="21" y1="12" x2="9" y2="12" />
    </svg>
  );
}
export function UploadIcon({ className = "" }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className={className}>
      <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
      <polyline points="17 8 12 3 7 8" />
      <line x1="12" y1="3" x2="12" y2="15" />
    </svg>
  );
}
export function DownloadIcon({ className = "" }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className={className}>
      <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
      <polyline points="7 10 12 15 17 10" />
      <line x1="12" y1="15" x2="12" y2="3" />
    </svg>
  );
}
export function ShareIcon({ className = "" }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className={className}>
      <circle cx="18" cy="5" r="3" />
      <circle cx="6" cy="12" r="3" />
      <circle cx="18" cy="19" r="3" />
      <line x1="8.59" y1="13.51" x2="15.42" y2="17.49" />
      <line x1="15.41" y1="6.51" x2="8.59" y2="10.49" />
    </svg>
  );
}
export function KeyIcon({ className = "" }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" className={className}>
      <circle cx="7.5" cy="15.5" r="3.5" />
      <path d="m21 2-9.6 9.6M15 6l3 3" />
    </svg>
  );
}

// ─── Helpers ──────────────────────────────────────────────────────────────

function toHex(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i++) s += b[i].toString(16).padStart(2, "0");
  return s;
}

function truncateMiddle(s: string): string {
  if (s.length <= 18) return s;
  return s.slice(0, 8) + "…" + s.slice(-8);
}

function relativeTimeFromIso(iso: string): string {
  const t = new Date(iso).getTime();
  const now = Date.now();
  const diffSec = Math.round((now - t) / 1000);
  if (diffSec < 5) return "just now";
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.round(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.round(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  const diffDay = Math.round(diffHr / 24);
  if (diffDay < 30) return `${diffDay}d ago`;
  return new Date(iso).toLocaleDateString();
}
