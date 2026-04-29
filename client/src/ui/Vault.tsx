import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { changePassword } from "../auth/auth";
import { rotateUserKeys, type RotationProgress } from "../auth/rotate";
import { setSession } from "../auth/session";
import type { Session } from "../auth/session";
import { listVaultFiles } from "../vault/list";
import { uploadFile } from "../vault/upload";
import { downloadFile } from "../vault/download";
import { shareFile } from "../vault/share";
import type { VaultFileListItem } from "../vault/types";
import {
  Card,
  CheckIcon,
  DownloadIcon,
  Identicon,
  KeyIcon,
  RelativeTime,
  SectionHeader,
  ShareIcon,
  StatusDot,
  UploadIcon,
  XIcon,
} from "./primitives";

export function Vault({ session }: { session: Session }) {
  const [files, setFiles] = useState<VaultFileListItem[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<"idle" | "uploading" | "loading">("idle");
  const fileInputRef = useRef<HTMLInputElement>(null);

  const refresh = useCallback(async () => {
    setError(null);
    setBusy("loading");
    try {
      setFiles(await listVaultFiles(session));
    } catch (err) {
      setError(messageFor(err));
    } finally {
      setBusy("idle");
    }
  }, [session]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  async function handleFile(e: React.ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0];
    if (!f) return;
    setError(null);
    setBusy("uploading");
    try {
      await uploadFile(f, session);
      await refresh();
    } catch (err) {
      setError(messageFor(err));
    } finally {
      setBusy("idle");
      if (fileInputRef.current) fileInputRef.current.value = "";
    }
  }

  async function handleDownload(item: VaultFileListItem) {
    setError(null);
    try {
      const out = await downloadFile(item.id, session);
      const blob = new Blob([new Uint8Array(out.bytes)], { type: out.mime });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = out.filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(messageFor(err));
    }
  }

  const counts = useMemo(() => {
    if (!files) return { owned: 0, shared: 0, total: 0, bytes: 0 };
    let owned = 0, shared = 0, bytes = 0;
    for (const f of files) {
      if (f.kind === "owned") owned++;
      else shared++;
      bytes += f.metadata.size;
    }
    return { owned, shared, total: files.length, bytes };
  }, [files]);

  if (!session.material) {
    return (
      <div className="space-y-6">
        <SectionHeader
          eyebrow="vault"
          title="Session is locked"
          description="Your session token is restored, but the master key is held in memory only — it does not persist across page refreshes. Sign in again to unlock the vault."
        />
        <Card className="p-8 text-center">
          <button
            onClick={() => setSession(null)}
            className="btn-secondary"
          >
            Sign in again
          </button>
        </Card>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <SectionHeader
        eyebrow="end-to-end encrypted"
        title="Your vault"
        description="Files encrypted in your browser, keys wrapped to your X25519 pubkey. The server stores opaque ciphertext."
        right={
          <div className="flex items-center gap-2">
            <RotateKeysControl session={session} />
            <ChangePasswordControl session={session} />
            <label className="btn-emerald cursor-pointer">
              <UploadIcon className="size-3.5" />
              {busy === "uploading" ? "uploading…" : "Upload"}
              <input
                ref={fileInputRef}
                type="file"
                className="hidden"
                disabled={busy !== "idle"}
                onChange={handleFile}
              />
            </label>
          </div>
        }
      />

      {/* Stat strip */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <Stat label="Total files" value={counts.total.toLocaleString()} />
        <Stat label="Owned" value={counts.owned.toLocaleString()} />
        <Stat label="Shared with you" value={counts.shared.toLocaleString()} />
        <Stat label="Total size" value={prettyBytes(counts.bytes)} />
      </div>

      {error && (
        <div className="flex items-center gap-2 rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-sm text-rose-200">
          <XIcon className="size-3.5" />
          {error}
        </div>
      )}

      {files === null ? (
        <Card className="p-12 text-center text-sm text-slate-500">
          <span className="inline-block animate-pulse-soft">loading vault…</span>
        </Card>
      ) : files.length === 0 ? (
        <EmptyState onUploadClick={() => fileInputRef.current?.click()} />
      ) : (
        <Card className="overflow-hidden">
          <div className="grid grid-cols-[1fr_140px_140px_120px] items-center gap-4 border-b border-slate-800/70 px-4 py-2 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
            <span>File</span>
            <span>Size</span>
            <span>Uploaded</span>
            <span className="text-right">Actions</span>
          </div>
          <ul className="divide-y divide-slate-800/60">
            {files.map((f) => (
              <FileRow
                key={`${f.kind}:${f.id}`}
                file={f}
                session={session}
                onDownload={() => void handleDownload(f)}
                onSharedSuccess={() => void refresh()}
              />
            ))}
          </ul>
        </Card>
      )}
    </div>
  );
}

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <Card className="p-3.5">
      <div className="label-eyebrow">{label}</div>
      <div className="mt-1 text-[22px] font-semibold tracking-tight text-slate-100">
        {value}
      </div>
    </Card>
  );
}

function EmptyState({ onUploadClick }: { onUploadClick: () => void }) {
  return (
    <Card className="p-12 text-center">
      <div className="mx-auto grid size-12 place-items-center rounded-full bg-proof-500/10 text-proof-300">
        <UploadIcon className="size-5" />
      </div>
      <div className="mt-3 text-sm font-medium text-slate-200">Your vault is empty</div>
      <p className="mx-auto mt-1.5 max-w-md text-xs text-slate-500">
        Upload a file to encrypt it in your browser. Per-file keys are wrapped to your
        X25519 pubkey via libsodium sealed-box; the server stores opaque ciphertext only.
      </p>
      <button onClick={onUploadClick} className="btn-emerald mt-5">
        <UploadIcon className="size-3.5" /> Upload your first file
      </button>
    </Card>
  );
}

function FileRow({
  file,
  session,
  onDownload,
  onSharedSuccess,
}: {
  file: VaultFileListItem;
  session: Session;
  onDownload: () => void;
  onSharedSuccess: () => void;
}) {
  const [showShare, setShowShare] = useState(false);
  const [recipient, setRecipient] = useState("");
  const [sharing, setSharing] = useState(false);
  const [shareError, setShareError] = useState<string | null>(null);

  async function submitShare(e: React.FormEvent) {
    e.preventDefault();
    setShareError(null);
    setSharing(true);
    try {
      await shareFile(file, recipient.trim(), session);
      setShowShare(false);
      setRecipient("");
      onSharedSuccess();
    } catch (err) {
      setShareError(messageFor(err));
    } finally {
      setSharing(false);
    }
  }

  return (
    <li className="grid grid-cols-[1fr_140px_140px_120px] items-center gap-4 px-4 py-3 transition-colors duration-150 hover:bg-slate-800/30">
      <div className="min-w-0">
        <div className="flex items-center gap-2">
          <FileIcon mime={file.metadata.mime} />
          <span className="truncate text-sm font-medium text-slate-100">
            {file.metadata.filename || "(unnamed)"}
          </span>
          {file.kind === "shared" && file.sharedBy && (
            <span className="chip chip-proof shrink-0">
              <Identicon id={file.sharedBy.userID} size={12} />
              {file.sharedBy.username}
            </span>
          )}
        </div>
        <div className="mt-0.5 flex items-center gap-2 text-[11px] text-slate-500">
          <span>{file.metadata.mime || "octet-stream"}</span>
          <span>·</span>
          <span className="font-mono text-slate-600">{file.id.slice(0, 12)}…</span>
        </div>
      </div>
      <span className="text-xs text-slate-400">{prettyBytes(file.metadata.size)}</span>
      <span className="text-xs">
        <RelativeTime iso={file.metadata.uploaded_at} />
      </span>
      <div className="flex items-center justify-end gap-1">
        {file.kind === "owned" && (
          <button
            onClick={() => setShowShare((v) => !v)}
            title={showShare ? "cancel share" : "share"}
            className="grid size-8 place-items-center rounded text-slate-400 transition-colors hover:bg-slate-800/60 hover:text-slate-100"
          >
            <ShareIcon className="size-4" />
          </button>
        )}
        <button
          onClick={onDownload}
          title="download"
          className="grid size-8 place-items-center rounded text-slate-400 transition-colors hover:bg-slate-800/60 hover:text-slate-100"
        >
          <DownloadIcon className="size-4" />
        </button>
      </div>

      {showShare && (
        <form
          onSubmit={submitShare}
          className="col-span-4 mt-1 flex flex-wrap items-center gap-2 rounded-md border border-slate-800 bg-slate-950/40 p-2"
        >
          <input
            type="text"
            value={recipient}
            onChange={(e) => setRecipient(e.target.value)}
            placeholder="recipient username"
            minLength={3}
            maxLength={32}
            pattern="[A-Za-z0-9_.\-]+"
            required
            autoFocus
            className="input-field flex-1 text-xs"
          />
          <button type="submit" disabled={sharing} className="btn-emerald text-xs">
            {sharing ? "sharing…" : "Send"}
          </button>
          <button
            type="button"
            onClick={() => setShowShare(false)}
            className="btn-ghost text-xs"
          >
            cancel
          </button>
          {shareError && (
            <span className="text-[10px] text-rose-300">{shareError}</span>
          )}
        </form>
      )}
    </li>
  );
}

function FileIcon({ mime }: { mime: string }) {
  const tone = mime.startsWith("image/")
    ? "bg-emerald-500/10 text-emerald-300"
    : mime.startsWith("text/") || mime.includes("json")
      ? "bg-proof-500/10 text-proof-300"
      : mime.includes("pdf")
        ? "bg-rose-500/10 text-rose-300"
        : "bg-slate-800/40 text-slate-400";
  return (
    <span className={`grid size-7 shrink-0 place-items-center rounded ${tone}`}>
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" className="size-3.5">
        <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
        <polyline points="14 2 14 8 20 8" />
      </svg>
    </span>
  );
}

// ─── Rotate-keys control ──────────────────────────────────────────────────

function RotateKeysControl({ session }: { session: Session }) {
  const [open, setOpen] = useState(false);
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<RotationProgress | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<{ owned: number; shares: number } | null>(null);

  function close() {
    setOpen(false);
    setConfirmed(false);
    setProgress(null);
    setError(null);
    setDone(null);
  }
  async function run() {
    setError(null);
    setBusy(true);
    try {
      const result = await rotateUserKeys(session, setProgress);
      setDone({ owned: result.ownedFilesRotated, shares: result.incomingSharesRotated });
    } catch (err) {
      setError(messageFor(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <button onClick={() => setOpen(true)} className="btn-secondary text-xs">
        <KeyIcon className="size-3.5" /> Rotate keys
      </button>
      {open && (
        <Modal onClose={close} title="Compromise key rotation" tone="amber">
          {!done ? (
            <>
              <p className="text-sm leading-relaxed text-slate-400">
                Generates fresh{" "}
                <code className="font-mono text-proof-300">(sk_sig, sk_enc)</code>,
                signs the transition with your CURRENT{" "}
                <code className="font-mono text-proof-300">sk_sig</code>, re-wraps
                every owned file's FK to the new{" "}
                <code className="font-mono text-proof-300">pk_enc</code>, and re-signs
                every owned upload envelope under the new key. Your password and
                master key are unchanged.
              </p>
              <div className="mt-4 rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2.5 text-xs text-amber-200">
                <div className="font-semibold">All sessions will be invalidated.</div>
                <div className="mt-0.5 text-amber-200/80">
                  Including this one. You'll be signed out and need to log in again.
                </div>
              </div>
              <label className="mt-3 flex cursor-pointer items-center gap-2 text-sm text-slate-300">
                <input
                  type="checkbox"
                  className="size-4 rounded border-slate-700 bg-slate-900 text-amber-500 focus:ring-amber-500/40"
                  checked={confirmed}
                  onChange={(e) => setConfirmed(e.target.checked)}
                  disabled={busy}
                />
                I understand this will sign me out
              </label>
              {progress && (
                <div className="mt-3 flex items-center gap-2 rounded-md border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-slate-400">
                  <StatusDot tone="proof" pulse />
                  <RotationProgressLabel p={progress} />
                </div>
              )}
              {error && (
                <div className="mt-3 rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
                  {error}
                </div>
              )}
              <div className="mt-4 flex justify-end gap-2">
                <button onClick={close} disabled={busy} className="btn-ghost text-sm">
                  cancel
                </button>
                <button
                  onClick={() => void run()}
                  disabled={!confirmed || busy}
                  className="btn text-sm bg-amber-500 text-slate-950 hover:bg-amber-400 disabled:opacity-50"
                >
                  {busy ? "rotating…" : "Rotate now"}
                </button>
              </div>
            </>
          ) : (
            <>
              <div className="rounded-md border border-emerald-500/40 bg-emerald-500/10 p-3 text-sm text-emerald-200">
                <div className="flex items-center gap-2 font-medium">
                  <CheckIcon className="size-4" /> Keys rotated
                </div>
                <div className="mt-1.5 text-emerald-200/80">
                  {done.owned} owned file{done.owned === 1 ? "" : "s"} re-signed,{" "}
                  {done.shares} incoming share{done.shares === 1 ? "" : "s"} re-keyed.
                  Audit log updated.
                </div>
              </div>
              <div className="mt-4 flex justify-end">
                <button onClick={() => setSession(null)} className="btn-emerald text-sm">
                  Sign out and log back in
                </button>
              </div>
            </>
          )}
        </Modal>
      )}
    </>
  );
}

function RotationProgressLabel({ p }: { p: RotationProgress }) {
  switch (p.stage) {
    case "listing":
      return <>fetching vault listing…</>;
    case "regenerating-keys":
      return <>generating new keypairs + signing transition…</>;
    case "rewrapping-owned":
      return <>re-wrapping owned files {p.ownedDone}/{p.ownedTotal}…</>;
    case "rewrapping-shares":
      return <>re-wrapping incoming shares {p.sharesDone}/{p.sharesTotal}…</>;
    case "uploading":
      return <>posting rotation to server…</>;
    case "verifying-audit":
      return <>verifying audit-log inclusion proof…</>;
    case "done":
      return <>done.</>;
  }
}

// ─── Change-password control ──────────────────────────────────────────────

function ChangePasswordControl({ session }: { session: Session }) {
  const [open, setOpen] = useState(false);
  const [oldPw, setOldPw] = useState("");
  const [newPw, setNewPw] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState(false);

  function close() {
    setOpen(false);
    setOldPw("");
    setNewPw("");
    setConfirm("");
    setError(null);
    setSuccess(false);
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSuccess(false);
    if (newPw.length < 8) {
      setError("new password must be at least 8 characters");
      return;
    }
    if (newPw !== confirm) {
      setError("new password and confirmation do not match");
      return;
    }
    setBusy(true);
    try {
      await changePassword(session, oldPw, newPw);
      setSuccess(true);
      setOldPw("");
      setNewPw("");
      setConfirm("");
    } catch (err) {
      setError(messageFor(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <button onClick={() => setOpen(true)} className="btn-secondary text-xs">
        Change password
      </button>
      {open && (
        <Modal onClose={close} title="Change password" tone="proof">
          <p className="text-sm leading-relaxed text-slate-400">
            Re-derives a new KEK from your new password and re-wraps your
            master key. The master key itself does not change, so you keep
            access to every file and share.
          </p>
          <form onSubmit={submit} className="mt-4 space-y-3">
            <Input
              label="Current password"
              type="password"
              value={oldPw}
              onChange={setOldPw}
              autoComplete="current-password"
            />
            <Input
              label="New password"
              type="password"
              value={newPw}
              onChange={setNewPw}
              autoComplete="new-password"
              hint="min 8 characters"
            />
            <Input
              label="Confirm new password"
              type="password"
              value={confirm}
              onChange={setConfirm}
              autoComplete="new-password"
            />
            {error && (
              <div className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
                {error}
              </div>
            )}
            {success && (
              <div className="rounded-md border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-200">
                Password rotated. KEK changed; MK and file keys are unchanged.
              </div>
            )}
            <div className="flex justify-end gap-2">
              <button type="button" onClick={close} className="btn-ghost text-sm">
                close
              </button>
              <button
                type="submit"
                disabled={busy || !oldPw || !newPw || !confirm}
                className="btn-primary text-sm"
              >
                {busy ? "rotating…" : "Change password"}
              </button>
            </div>
          </form>
        </Modal>
      )}
    </>
  );
}

function Input({
  label,
  type = "text",
  value,
  onChange,
  hint,
  autoComplete,
}: {
  label: string;
  type?: string;
  value: string;
  onChange: (v: string) => void;
  hint?: string;
  autoComplete?: string;
}) {
  return (
    <label className="block">
      <span className="mb-1 block text-xs text-slate-300">{label}</span>
      <input
        type={type}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        autoComplete={autoComplete}
        className="input-field"
      />
      {hint && <span className="mt-1 block text-[11px] text-slate-500">{hint}</span>}
    </label>
  );
}

// ─── Modal primitive ──────────────────────────────────────────────────────

function Modal({
  title,
  children,
  onClose,
  tone,
}: {
  title: string;
  children: React.ReactNode;
  onClose: () => void;
  tone: "proof" | "amber";
}) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  return (
    <div className="fixed inset-0 z-50 grid place-items-center px-6">
      <button
        type="button"
        onClick={onClose}
        aria-label="close"
        className="absolute inset-0 bg-black/50 backdrop-blur-sm"
      />
      <div className="relative w-full max-w-md animate-slide-up rounded-xl border border-slate-800/80 bg-slate-900/95 p-5 shadow-card-hover backdrop-blur-md">
        <div className="mb-3 flex items-center justify-between">
          <h2
            className={`text-sm font-semibold ${
              tone === "amber" ? "text-amber-200" : "text-proof-200"
            }`}
          >
            {title}
          </h2>
          <button
            onClick={onClose}
            className="grid size-6 place-items-center rounded text-slate-500 hover:bg-slate-800/60 hover:text-slate-200"
          >
            <XIcon className="size-3.5" />
          </button>
        </div>
        <div>{children}</div>
      </div>
    </div>
  );
}

// ─── Helpers ──────────────────────────────────────────────────────────────

function messageFor(err: unknown): string {
  if (err && typeof err === "object" && "message" in err) {
    return String((err as { message: unknown }).message);
  }
  return "something went wrong";
}

function prettyBytes(n: number): string {
  const units = ["B", "KB", "MB", "GB"];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024;
    i++;
  }
  return `${n.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}
