import { useEffect, useState } from "react";

type Health = { status: string; env: string; timestamp: string };

export function App() {
  const [health, setHealth] = useState<Health | null>(null);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    fetch("/api/health")
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error(String(r.status)))))
      .then(setHealth)
      .catch((e: Error) => setErr(e.message));
  }, []);

  return (
    <main className="mx-auto max-w-3xl px-6 py-16 font-mono">
      <h1 className="text-3xl font-bold tracking-tight">CipherKeep</h1>
      <p className="mt-3 text-slate-400">
        End-to-end encrypted vault + cryptography lab. Bootstrap milestone.
      </p>

      <section className="mt-12">
        <h2 className="text-sm uppercase tracking-wider text-slate-500">Server health</h2>
        <pre className="mt-3 rounded bg-slate-900 p-4 text-sm text-emerald-300">
          {err
            ? `error: ${err}`
            : health
              ? JSON.stringify(health, null, 2)
              : "checking…"}
        </pre>
      </section>
    </main>
  );
}
