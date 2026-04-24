import { useState } from "react";
import { login, register } from "../auth/auth";
import { setSession } from "../auth/session";
import { APIError } from "../api/client";

type Mode = "login" | "register";

export function AuthPage() {
  const [mode, setMode] = useState<Mode>("login");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      if (mode === "register") {
        await register(username, password);
        // Auto-login after successful registration.
      }
      const session = await login(username, password);
      setSession(session);
    } catch (err) {
      if (err instanceof APIError) {
        setError(messageFor(err, mode));
      } else if (err instanceof Error) {
        setError(err.message);
      } else {
        setError("something went wrong");
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="mt-16">
      <div className="flex gap-2 text-sm">
        <button
          type="button"
          className={tabClass(mode === "login")}
          onClick={() => setMode("login")}
        >
          log in
        </button>
        <button
          type="button"
          className={tabClass(mode === "register")}
          onClick={() => setMode("register")}
        >
          register
        </button>
      </div>

      <form onSubmit={handleSubmit} className="mt-6 space-y-4">
        <label className="block text-sm">
          <div className="text-slate-400">username</div>
          <input
            className="mt-1 w-full rounded bg-slate-900 px-3 py-2 text-slate-100 focus:outline-none focus:ring-2 focus:ring-emerald-500"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            autoComplete="username"
            minLength={3}
            maxLength={32}
            pattern="[A-Za-z0-9_.\-]+"
            required
          />
        </label>
        <label className="block text-sm">
          <div className="text-slate-400">password</div>
          <input
            type="password"
            className="mt-1 w-full rounded bg-slate-900 px-3 py-2 text-slate-100 focus:outline-none focus:ring-2 focus:ring-emerald-500"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete={mode === "register" ? "new-password" : "current-password"}
            minLength={8}
            required
          />
        </label>

        {error && <div className="text-sm text-red-400">{error}</div>}

        <button
          type="submit"
          disabled={busy}
          className="rounded bg-emerald-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-50"
        >
          {busy ? "working…" : mode === "login" ? "sign in" : "create account"}
        </button>
      </form>

      <p className="mt-6 text-xs text-slate-500">
        Argon2id on your password happens in your browser. The server only sees a
        derived 32-byte auth key; it never sees your password and cannot reconstruct it.
      </p>
    </section>
  );
}

function tabClass(active: boolean): string {
  return [
    "rounded px-3 py-1.5",
    active ? "bg-slate-800 text-slate-100" : "text-slate-500 hover:text-slate-200",
  ].join(" ");
}

function messageFor(err: APIError, mode: Mode): string {
  if (err.code === "username_taken") return "That username is taken.";
  if (err.code === "invalid_username") return "Username must be 3–32 chars (letters, digits, _ . -).";
  if (err.code === "invalid_credentials") return "Invalid username or password.";
  if (mode === "register" && err.status === 400) return "Registration failed: " + err.message;
  return err.message || "Request failed.";
}
