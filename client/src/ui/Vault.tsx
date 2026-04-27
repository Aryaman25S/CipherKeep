import { useCallback, useEffect, useRef, useState } from "react";
import { changePassword } from "../auth/auth";
import { rotateUserKeys, type RotationProgress } from "../auth/rotate";
import { setSession } from "../auth/session";
import type { Session } from "../auth/session";
import { listVaultFiles } from "../vault/list";
import { uploadFile } from "../vault/upload";
import { downloadFile } from "../vault/download";
import { shareFile } from "../vault/share";
import type { VaultFileListItem } from "../vault/types";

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

  if (!session.material) {
    return (
      <section className="space-y-2">
        <h3 className="text-xs uppercase tracking-wider text-slate-500">Vault</h3>
        <div className="text-xs text-slate-500">
          Session is locked. Log in again to upload or view your files.
        </div>
      </section>
    );
  }

  return (
    <section className="relative space-y-4">
      <header className="flex items-center justify-between">
        <h3 className="text-xs uppercase tracking-wider text-slate-500">Vault</h3>
        <div className="flex items-center gap-2">
          <RotateKeysControl session={session} />
          <ChangePasswordControl session={session} />
          <label className="cursor-pointer rounded bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400">
            {busy === "uploading" ? "uploading…" : "upload file"}
            <input
              ref={fileInputRef}
              type="file"
              className="hidden"
              disabled={busy !== "idle"}
              onChange={handleFile}
            />
          </label>
        </div>
      </header>

      {error && <div className="text-xs text-red-400">{error}</div>}

      {files === null && busy === "loading" && (
        <div className="text-xs text-slate-500">loading…</div>
      )}

      {files !== null && files.length === 0 && (
        <div className="text-xs text-slate-500">
          No files yet. Pick something to upload — it will be encrypted in your browser before
          leaving this tab.
        </div>
      )}

      {files !== null && files.length > 0 && (
        <ul className="divide-y divide-slate-800 rounded border border-slate-800">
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
      )}

      <p className="text-[11px] text-slate-600">
        Files are encrypted with a fresh per-file key, which is itself wrapped to your{" "}
        <code>pk_enc</code> via X25519 sealed-box. The server stores opaque ciphertext, an
        Ed25519-signed envelope, and your wrapped key — never the file or its name.
      </p>
    </section>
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
    <li className="px-4 py-3 text-xs">
      <div className="flex items-center justify-between gap-3">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <span className="truncate font-medium text-slate-200">{file.metadata.filename}</span>
            {file.kind === "shared" && file.sharedBy && (
              <span className="rounded border border-emerald-700 bg-emerald-900/20 px-1.5 py-0.5 text-[9px] uppercase tracking-wider text-emerald-300">
                shared by {file.sharedBy.username}
              </span>
            )}
          </div>
          <div className="text-[10px] text-slate-500">
            {prettyBytes(file.metadata.size)} · {file.metadata.mime || "octet-stream"} ·
            uploaded {new Date(file.metadata.uploaded_at).toLocaleString()}
          </div>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          {file.kind === "owned" && (
            <button
              onClick={() => setShowShare((v) => !v)}
              className="rounded border border-slate-700 px-2 py-1 text-[10px] uppercase tracking-wider text-slate-300 hover:bg-slate-900"
            >
              {showShare ? "cancel" : "share"}
            </button>
          )}
          <button
            onClick={onDownload}
            className="rounded border border-slate-700 px-2 py-1 text-[10px] uppercase tracking-wider text-slate-300 hover:bg-slate-900"
          >
            download
          </button>
        </div>
      </div>

      {showShare && (
        <form onSubmit={submitShare} className="mt-3 flex flex-wrap items-center gap-2">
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
            className="rounded bg-slate-900 px-2 py-1 text-xs text-slate-100 focus:outline-none focus:ring-2 focus:ring-emerald-500"
          />
          <button
            type="submit"
            disabled={sharing}
            className="rounded bg-emerald-500 px-3 py-1 text-[10px] font-semibold uppercase tracking-wider text-slate-950 hover:bg-emerald-400 disabled:opacity-50"
          >
            {sharing ? "sharing…" : "send"}
          </button>
          {shareError && <span className="text-[10px] text-red-400">{shareError}</span>}
        </form>
      )}
    </li>
  );
}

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

  function logout() {
    setSession(null);
  }

  if (!open) {
    return (
      <button
        onClick={() => setOpen(true)}
        className="rounded border border-amber-700 px-2 py-1 text-[10px] uppercase tracking-wider text-amber-300 hover:bg-amber-950/40"
      >
        rotate keys
      </button>
    );
  }

  return (
    <div className="absolute right-4 top-12 z-10 w-80 rounded border border-amber-700/60 bg-slate-950 p-3 text-xs shadow-lg">
      <div className="mb-2 flex items-center justify-between">
        <span className="text-[10px] uppercase tracking-wider text-amber-400">
          compromise key rotation
        </span>
        <button
          onClick={close}
          className="text-[10px] text-slate-500 hover:text-slate-300"
        >
          close
        </button>
      </div>
      {!done ? (
        <>
          <p className="text-[11px] text-slate-400">
            Generates fresh <code>(sk_sig, sk_enc)</code>, signs the
            transition with your CURRENT <code>sk_sig</code>, re-wraps
            every owned file's FK to the new <code>pk_enc</code>, and
            re-signs every owned upload envelope under the new{" "}
            <code>sk_sig</code>. Your password and master key are
            unchanged.
          </p>
          <p className="mt-2 text-[11px] text-amber-300">
            All sessions for your account (including this one) will be
            invalidated. You will need to log in again.
          </p>
          <label className="mt-3 flex cursor-pointer items-center gap-2 text-[11px] text-slate-300">
            <input
              type="checkbox"
              checked={confirmed}
              onChange={(e) => setConfirmed(e.target.checked)}
              disabled={busy}
            />
            I understand this will log me out
          </label>
          {progress && (
            <div className="mt-2 text-[10px] text-slate-500">
              <RotationProgressLabel p={progress} />
            </div>
          )}
          {error && <div className="mt-2 text-[10px] text-red-400">{error}</div>}
          <button
            onClick={() => void run()}
            disabled={!confirmed || busy}
            className="mt-3 w-full rounded bg-amber-500 px-2 py-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-950 hover:bg-amber-400 disabled:opacity-50"
          >
            {busy ? "rotating…" : "rotate now"}
          </button>
        </>
      ) : (
        <>
          <div className="rounded border border-emerald-500/60 bg-emerald-950/20 p-2 text-[11px] text-emerald-200">
            keys rotated. {done.owned} owned file{done.owned === 1 ? "" : "s"} re-signed,{" "}
            {done.shares} incoming share{done.shares === 1 ? "" : "s"} re-keyed.
            Audit log updated. Click "log out" — your old session token
            has been invalidated server-side.
          </div>
          <button
            onClick={logout}
            className="mt-3 w-full rounded bg-emerald-500 px-2 py-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-950 hover:bg-emerald-400"
          >
            log out and re-login
          </button>
        </>
      )}
    </div>
  );
}

function RotationProgressLabel({ p }: { p: RotationProgress }) {
  switch (p.stage) {
    case "listing":
      return <>fetching vault listing…</>;
    case "regenerating-keys":
      return <>generating new keypairs + signing transition…</>;
    case "rewrapping-owned":
      return (
        <>
          re-wrapping owned files {p.ownedDone}/{p.ownedTotal}…
        </>
      );
    case "rewrapping-shares":
      return (
        <>
          re-wrapping incoming shares {p.sharesDone}/{p.sharesTotal}…
        </>
      );
    case "uploading":
      return <>posting rotation to server…</>;
    case "verifying-audit":
      return <>verifying audit-log inclusion proof…</>;
    case "done":
      return <>done.</>;
  }
}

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

  if (!open) {
    return (
      <button
        onClick={() => {
          setOpen(true);
          setSuccess(false);
        }}
        className="rounded border border-slate-700 px-2 py-1 text-[10px] uppercase tracking-wider text-slate-300 hover:bg-slate-900"
      >
        change password
      </button>
    );
  }

  return (
    <div className="absolute right-4 top-12 z-10 w-72 rounded border border-slate-700 bg-slate-950 p-3 text-xs shadow-lg">
      <div className="mb-2 flex items-center justify-between">
        <span className="text-[10px] uppercase tracking-wider text-slate-400">
          change password
        </span>
        <button
          onClick={close}
          className="text-[10px] text-slate-500 hover:text-slate-300"
        >
          close
        </button>
      </div>
      <form onSubmit={submit} className="space-y-2">
        <input
          type="password"
          placeholder="current password"
          value={oldPw}
          onChange={(e) => setOldPw(e.target.value)}
          autoComplete="current-password"
          className="w-full rounded border border-slate-700 bg-slate-900 px-2 py-1.5 text-xs text-slate-200 focus:border-emerald-500/60 focus:outline-none"
        />
        <input
          type="password"
          placeholder="new password (min 8)"
          value={newPw}
          onChange={(e) => setNewPw(e.target.value)}
          autoComplete="new-password"
          className="w-full rounded border border-slate-700 bg-slate-900 px-2 py-1.5 text-xs text-slate-200 focus:border-emerald-500/60 focus:outline-none"
        />
        <input
          type="password"
          placeholder="confirm new password"
          value={confirm}
          onChange={(e) => setConfirm(e.target.value)}
          autoComplete="new-password"
          className="w-full rounded border border-slate-700 bg-slate-900 px-2 py-1.5 text-xs text-slate-200 focus:border-emerald-500/60 focus:outline-none"
        />
        <button
          type="submit"
          disabled={busy || !oldPw || !newPw || !confirm}
          className="w-full rounded bg-emerald-500 px-2 py-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-950 hover:bg-emerald-400 disabled:opacity-50"
        >
          {busy ? "rotating…" : "change password"}
        </button>
        {error && <div className="text-[10px] text-red-400">{error}</div>}
        {success && (
          <div className="text-[10px] text-emerald-400">
            password rotated. KEK changed; MK and file keys are unchanged.
          </div>
        )}
        <p className="text-[10px] text-slate-500">
          Re-derives a new KEK and re-wraps your master key. The master
          key itself does not change, so you keep access to every file
          and share.
        </p>
      </form>
    </div>
  );
}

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
