import { useEffect, useState, useSyncExternalStore } from "react";
import { fetchMe } from "./auth/auth";
import { refreshSTH } from "./audit";
import {
  getSession,
  loadPersistedToken,
  setSession,
  subscribeSession,
  type Session,
} from "./auth/session";
import { AuthPage } from "./ui/AuthPage";
import { Home } from "./ui/Home";

function useSession(): Session | null {
  return useSyncExternalStore(subscribeSession, getSession, () => null);
}

export function App() {
  const session = useSession();
  const [restoring, setRestoring] = useState(true);

  useEffect(() => {
    // Audit-log heartbeat: pin the audit pubkey on first connect, verify the
    // STH signature, and run a consistency proof against any previously
    // pinned STH. Independent of session state — anyone visiting the app
    // can flip the global indicator. Best-effort: failures set "tamper",
    // success sets "verified".
    refreshSTH().catch(() => {
      /* status already updated to "tamper" by refreshSTH */
    });

    const token = loadPersistedToken();
    if (!token) {
      setRestoring(false);
      return;
    }
    // A persisted bearer token is only ever good enough for /api/me-style
    // reads. We never restore decrypted MK or private keys across a refresh;
    // the user must log in again to unlock their vault.
    fetchMe(token)
      .then((me) =>
        setSession({ userID: me.user_id, username: me.username, sessionToken: token }),
      )
      .catch(() => setSession(null))
      .finally(() => setRestoring(false));
  }, []);

  return (
    <main className="mx-auto max-w-2xl px-6 py-12 font-mono">
      <header>
        <h1 className="text-3xl font-bold tracking-tight">CipherKeep</h1>
        <p className="mt-2 text-sm text-slate-400">
          End-to-end encrypted vault + cryptography lab.
        </p>
      </header>

      {restoring ? (
        <p className="mt-16 text-xs text-slate-500">checking for an existing session…</p>
      ) : session ? (
        <Home session={session} />
      ) : (
        <AuthPage />
      )}
    </main>
  );
}
