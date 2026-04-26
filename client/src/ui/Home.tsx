import { bytesToHex } from "../crypto";
import type { Session } from "../auth/session";
import { setSession } from "../auth/session";
import { AuditStatusBadge, TamperBanner } from "./AuditStatus";
import { Vault } from "./Vault";

export function Home({ session }: { session: Session }) {
  const m = session.material;

  return (
    <section className="mt-16 space-y-8">
      <TamperBanner />
      <header className="flex items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold">
            Hello, <span className="text-emerald-400">{session.username}</span>
          </h2>
          <p className="text-xs text-slate-500">user_id {session.userID.slice(0, 12)}…</p>
          <div className="mt-2"><AuditStatusBadge /></div>
        </div>
        <button
          onClick={() => setSession(null)}
          className="rounded border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-900"
        >
          log out
        </button>
      </header>

      <div className="space-y-4">
        <h3 className="text-xs uppercase tracking-wider text-slate-500">Keys in memory</h3>
        {m ? (
          <dl className="space-y-2 text-xs">
            <KeyLine label="pk_sig (Ed25519)" value={m.signingKeypair.publicKey} />
            <KeyLine label="pk_enc (X25519)" value={m.encKeypair.publicKey} />
            <div className="pt-2 text-slate-500">
              MK and private keys decrypted locally via Argon2id → KEK → AEAD. Nothing about them
              leaves this tab.
            </div>
          </dl>
        ) : (
          <div className="text-xs text-slate-500">
            Session token restored from a previous page. Key material is not persisted to disk,
            so you are authenticated for read-only endpoints but must log in again to unlock
            your vault.
          </div>
        )}
      </div>

      <Vault session={session} />

      <div className="pt-6 text-xs text-slate-600">
        Sharing lands at M5. Audit-log verification lands at M7.
      </div>
    </section>
  );
}

function KeyLine({ label, value }: { label: string; value: Uint8Array }) {
  return (
    <div>
      <dt className="text-slate-500">{label}</dt>
      <dd className="break-all font-mono text-emerald-300">{bytesToHex(value)}</dd>
    </div>
  );
}
