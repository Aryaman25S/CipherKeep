import { useCallback, useEffect, useRef, useState } from "react";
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
    <section className="space-y-4">
      <header className="flex items-center justify-between">
        <h3 className="text-xs uppercase tracking-wider text-slate-500">Vault</h3>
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
