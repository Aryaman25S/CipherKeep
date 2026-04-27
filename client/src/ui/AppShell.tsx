// AppShell: persistent layout for every authenticated route. Left rail
// (icon nav), top bar (logo + tamper status + user), main content, and a
// thin bottom status strip showing the audit-chain summary.
//
// Inspired by Linear's chrome — minimal, dark-mode-native, monospace
// reserved for cryptographic substance.

import { useEffect, useState } from "react";
import {
  getAuditStatus,
  subscribeAuditStatus,
  type AuditStatus as Status,
} from "../audit";
import { setSession } from "../auth/session";
import type { Session } from "../auth/session";
import {
  ChevronIcon,
  FlaskIcon,
  Identicon,
  LogoutIcon,
  ScrollIcon,
  ShieldIcon,
  StatusDot,
  VaultIcon,
} from "./primitives";

type Route =
  | { kind: "vault" }
  | { kind: "audit" }
  | { kind: "lab"; demoID: string | null }
  | { kind: "auth" };

export function parseRoute(): Route {
  const hash = window.location.hash;
  if (hash.startsWith("#/audit")) return { kind: "audit" };
  if (hash.startsWith("#/lab")) {
    const m = hash.match(/^#\/lab\/(.+)$/);
    return { kind: "lab", demoID: m ? m[1] : null };
  }
  if (hash === "#/auth" || hash === "") return { kind: "vault" };
  return { kind: "vault" };
}

export function useRoute(): Route {
  const [r, setR] = useState<Route>(parseRoute());
  useEffect(() => {
    const onHash = () => setR(parseRoute());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);
  return r;
}

export function useAuditStatus(): Status {
  const [s, setS] = useState<Status>(getAuditStatus());
  useEffect(() => subscribeAuditStatus(() => setS(getAuditStatus())), []);
  return s;
}

export function AppShell({
  session,
  children,
  unauthenticated,
}: {
  session: Session | null;
  children: React.ReactNode;
  unauthenticated?: boolean;
}) {
  const route = useRoute();
  const status = useAuditStatus();

  return (
    <div className="flex h-screen w-full overflow-hidden bg-transparent text-slate-200">
      {!unauthenticated && <Sidebar route={route} />}
      <div className="flex flex-1 flex-col overflow-hidden">
        <TopBar session={session} status={status} />
        <main className="flex-1 overflow-y-auto">
          <div className="mx-auto max-w-6xl px-6 py-8">{children}</div>
        </main>
        <BottomStatusStrip status={status} />
      </div>
    </div>
  );
}

// ─── Logo ─────────────────────────────────────────────────────────────────

export function Logo({ compact = false }: { compact?: boolean }) {
  return (
    <a href="#/" className="group inline-flex items-center gap-2.5 text-slate-100">
      <span className="grid size-7 place-items-center rounded-md bg-gradient-to-br from-proof-500 to-proof-700 text-white shadow-glow">
        <ShieldIcon className="size-3.5" />
      </span>
      {!compact && (
        <span className="text-[15px] font-semibold tracking-tight">
          Cipher<span className="text-proof-300">Keep</span>
        </span>
      )}
    </a>
  );
}

// ─── Sidebar ──────────────────────────────────────────────────────────────

function Sidebar({ route }: { route: Route }) {
  const items = [
    { id: "vault", label: "Vault", href: "#/", icon: VaultIcon, active: route.kind === "vault" },
    { id: "audit", label: "Audit log", href: "#/audit", icon: ScrollIcon, active: route.kind === "audit" },
    { id: "lab", label: "Lab", href: "#/lab", icon: FlaskIcon, active: route.kind === "lab" },
  ];

  return (
    <aside className="flex w-[60px] shrink-0 flex-col items-center gap-1 border-r border-slate-800/60 bg-slate-950/40 py-4 backdrop-blur-sm">
      <a href="#/" className="mb-3 grid size-9 place-items-center rounded-lg bg-gradient-to-br from-proof-500 to-proof-700 text-white shadow-glow transition-transform hover:scale-105" aria-label="CipherKeep">
        <ShieldIcon className="size-4" />
      </a>
      <div className="my-1 h-px w-6 bg-slate-800/60" />
      {items.map((it) => (
        <a
          key={it.id}
          href={it.href}
          aria-label={it.label}
          className={`group relative grid size-10 place-items-center rounded-md transition-colors duration-150 ${
            it.active
              ? "bg-proof-500/15 text-proof-300"
              : "text-slate-500 hover:bg-slate-800/40 hover:text-slate-200"
          }`}
        >
          <it.icon className="size-[18px]" />
          {it.active && (
            <span className="absolute -left-[1px] top-1/2 h-5 w-[2px] -translate-y-1/2 rounded-r bg-proof-400" />
          )}
          {/* tooltip on hover */}
          <span className="pointer-events-none absolute left-full ml-3 whitespace-nowrap rounded-md border border-slate-800 bg-slate-900 px-2 py-1 text-xs text-slate-200 opacity-0 shadow-card transition-opacity duration-150 group-hover:opacity-100">
            {it.label}
          </span>
        </a>
      ))}
    </aside>
  );
}

// ─── Top bar ──────────────────────────────────────────────────────────────

function TopBar({ session, status }: { session: Session | null; status: Status }) {
  return (
    <header className="flex h-12 shrink-0 items-center justify-between gap-3 border-b border-slate-800/60 bg-slate-950/30 px-4 backdrop-blur-sm">
      <div className="flex items-center gap-3">
        <Logo />
        <span className="hidden text-slate-700 sm:inline">/</span>
        <Breadcrumb />
      </div>
      <div className="flex items-center gap-2">
        <TamperPill status={status} />
        {session && <UserMenu session={session} />}
      </div>
    </header>
  );
}

function Breadcrumb() {
  const route = useRoute();
  const label = {
    vault: "Vault",
    audit: "Audit log",
    lab: "Lab",
    auth: "Sign in",
  }[route.kind];
  return <span className="text-sm text-slate-300">{label}</span>;
}

function TamperPill({ status }: { status: Status }) {
  switch (status.kind) {
    case "unknown":
      return (
        <span className="chip">
          <StatusDot tone="muted" /> not checked
        </span>
      );
    case "verified":
      return (
        <a
          href="#/audit"
          title={`tree size ${status.sth.treeSize} • ${status.sth.timestamp}`}
          className="chip chip-verified hover:bg-emerald-500/20"
        >
          <StatusDot tone="verified" /> chain verified
          <span className="text-emerald-400/70">·</span>
          <span className="font-mono text-[11px]">size {status.sth.treeSize}</span>
        </a>
      );
    case "tamper":
      return (
        <a href="#/audit" className="chip chip-danger animate-pulse-soft" title={status.reason}>
          <StatusDot tone="danger" pulse /> tamper detected
        </a>
      );
  }
}

function UserMenu({ session }: { session: Session }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="relative">
      <button
        onClick={() => setOpen((v) => !v)}
        className="flex items-center gap-2 rounded-md px-2 py-1 text-sm text-slate-200 hover:bg-slate-800/60"
      >
        <Identicon id={session.userID} size={20} />
        <span className="hidden sm:inline">{session.username}</span>
        <ChevronIcon className="size-3 rotate-90 text-slate-500" />
      </button>
      {open && (
        <>
          <button
            type="button"
            className="fixed inset-0 z-10 cursor-default"
            onClick={() => setOpen(false)}
            aria-hidden
          />
          <div className="absolute right-0 top-[calc(100%+4px)] z-20 w-64 animate-fade-in rounded-lg border border-slate-800 bg-slate-950 p-1.5 shadow-card">
            <div className="border-b border-slate-800 p-3">
              <div className="flex items-center gap-3">
                <Identicon id={session.userID} size={36} />
                <div className="min-w-0">
                  <div className="truncate text-sm font-medium text-slate-100">
                    {session.username}
                  </div>
                  <div className="truncate font-mono text-[11px] text-slate-500">
                    {session.userID.slice(0, 16)}…
                  </div>
                </div>
              </div>
            </div>
            <button
              onClick={() => {
                setSession(null);
                setOpen(false);
              }}
              className="mt-1 flex w-full items-center gap-2 rounded px-3 py-2 text-sm text-slate-300 transition-colors hover:bg-slate-800/60 hover:text-rose-300"
            >
              <LogoutIcon className="size-4" />
              Sign out
            </button>
          </div>
        </>
      )}
    </div>
  );
}

// ─── Bottom status strip ──────────────────────────────────────────────────

function BottomStatusStrip({ status }: { status: Status }) {
  return (
    <footer className="flex h-7 shrink-0 items-center gap-3 border-t border-slate-800/60 bg-slate-950/40 px-4 text-[11px] text-slate-500 backdrop-blur-sm">
      <span className="flex items-center gap-1.5">
        <StatusDot
          tone={
            status.kind === "verified" ? "verified" : status.kind === "tamper" ? "danger" : "muted"
          }
          pulse={status.kind === "tamper"}
        />
        <span>
          {status.kind === "verified"
            ? "audit chain verified"
            : status.kind === "tamper"
              ? "audit chain tampered"
              : "audit chain unchecked"}
        </span>
      </span>
      {status.kind === "verified" && (
        <>
          <Sep />
          <span className="font-mono">tree size {status.sth.treeSize}</span>
          <Sep />
          <span className="font-mono">root {shortHex(status.sth.rootHash)}</span>
          <Sep />
          <span>last STH {timeSince(status.sth.timestamp)}</span>
        </>
      )}
      <span className="ml-auto" />
      <span className="font-mono text-slate-600">cipherkeep · v1</span>
    </footer>
  );
}

function Sep() {
  return <span className="text-slate-700">·</span>;
}

function shortHex(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < Math.min(b.length, 4); i++) s += b[i].toString(16).padStart(2, "0");
  return s + "…";
}

function timeSince(iso: string): string {
  const diff = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000));
  if (diff < 60) return `${diff}s ago`;
  if (diff < 3600) return `${Math.round(diff / 60)}m ago`;
  return `${Math.round(diff / 3600)}h ago`;
}
