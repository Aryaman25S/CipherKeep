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
import { Lab } from "./lab";
import { AppShell, useRoute } from "./ui/AppShell";
import { AuditPage } from "./ui/Audit";
import { AuthPage } from "./ui/AuthPage";
import { Vault } from "./ui/Vault";

function useSession(): Session | null {
  return useSyncExternalStore(subscribeSession, getSession, () => null);
}

export function App() {
  const session = useSession();
  const [restoring, setRestoring] = useState(true);
  const route = useRoute();

  useEffect(() => {
    // Audit-log heartbeat on every page load.
    refreshSTH().catch(() => {
      /* tamper status already updated */
    });

    const token = loadPersistedToken();
    if (!token) {
      setRestoring(false);
      return;
    }
    // A persisted bearer is only good for read-only endpoints; the user
    // must log in again to unlock their vault keys.
    fetchMe(token)
      .then((me) =>
        setSession({ userID: me.user_id, username: me.username, sessionToken: token }),
      )
      .catch(() => setSession(null))
      .finally(() => setRestoring(false));
  }, []);

  if (restoring) {
    return (
      <div className="grid min-h-screen place-items-center text-sm text-slate-500">
        <span className="animate-pulse-soft">restoring session…</span>
      </div>
    );
  }

  // Audit + Lab routes are public; the shell still renders.
  if (route.kind === "audit") {
    return (
      <AppShell session={session}>
        <AuditPage />
      </AppShell>
    );
  }
  if (route.kind === "lab") {
    return (
      <AppShell session={session}>
        <Lab />
      </AppShell>
    );
  }

  // Vault path requires a session.
  if (!session) {
    return <AuthPage />;
  }

  return (
    <AppShell session={session}>
      <Vault session={session} />
    </AppShell>
  );
}
