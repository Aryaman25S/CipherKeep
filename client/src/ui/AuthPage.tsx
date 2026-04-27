import { useState } from "react";
import { login, register } from "../auth/auth";
import { setSession } from "../auth/session";
import { APIError } from "../api/client";
import { Logo } from "./AppShell";
import { CheckIcon } from "./primitives";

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
    <div className="flex min-h-screen items-center justify-center px-6 py-12">
      <div className="w-full max-w-[920px] grid-cols-1 grid lg:grid-cols-[1fr_minmax(360px,420px)] lg:gap-12 lg:items-center">
        {/* Left column — pitch */}
        <div className="hidden lg:block">
          <Logo />
          <h1 className="mt-8 text-3xl font-semibold tracking-tight text-slate-100">
            End-to-end encrypted vault.
            <br />
            <span className="text-proof-300">Cryptographically transparent.</span>
          </h1>
          <p className="mt-4 max-w-md text-sm leading-relaxed text-slate-400">
            Files are encrypted in your browser before they leave. The server
            stores opaque ciphertext and a signed Merkle audit log — every
            action it records is independently verifiable, in this tab and
            from a CLI.
          </p>
          <ul className="mt-6 space-y-2.5 text-sm text-slate-300">
            <Feature>Password-derived keys via Argon2id (m=9 MiB, t=3, OWASP tier 2)</Feature>
            <Feature>Per-file XChaCha20-Poly1305 secretstream</Feature>
            <Feature>X25519 sealed-box key wrapping for sharing</Feature>
            <Feature>RFC-6962 audit log with browser-side proof verification</Feature>
            <Feature>Compromise key rotation with Ed25519 transition signatures</Feature>
          </ul>
        </div>

        {/* Right column — auth form */}
        <div className="mx-auto w-full max-w-[420px] rounded-xl border border-slate-800/80 bg-slate-900/60 p-6 shadow-card backdrop-blur-md sm:p-8">
          <div className="mb-6 lg:hidden">
            <Logo />
          </div>
          <div className="grid grid-cols-2 gap-1 rounded-md border border-slate-800 bg-slate-950/40 p-1">
            <ModeTab active={mode === "login"} onClick={() => setMode("login")}>
              Sign in
            </ModeTab>
            <ModeTab active={mode === "register"} onClick={() => setMode("register")}>
              Create account
            </ModeTab>
          </div>

          <form onSubmit={handleSubmit} className="mt-6 space-y-4">
            <Field
              label="Username"
              htmlFor="username"
              hint={mode === "register" ? "3–32 chars · letters, digits, _ . -" : undefined}
            >
              <input
                id="username"
                className="input-field"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                autoComplete="username"
                minLength={3}
                maxLength={32}
                pattern="[A-Za-z0-9_.\-]+"
                required
              />
            </Field>
            <Field
              label="Password"
              htmlFor="password"
              hint={mode === "register" ? "Argon2id is run in your browser; the server never sees this." : undefined}
            >
              <input
                id="password"
                type="password"
                className="input-field"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoComplete={mode === "register" ? "new-password" : "current-password"}
                minLength={8}
                required
              />
            </Field>

            {error && (
              <div className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-sm text-rose-200">
                {error}
              </div>
            )}

            <button type="submit" disabled={busy} className="btn-primary w-full">
              {busy ? (
                <span className="inline-flex items-center gap-2">
                  <span className="size-3 animate-spin rounded-full border-2 border-white/30 border-t-white" />
                  {mode === "register" ? "creating…" : "signing in…"}
                </span>
              ) : mode === "login" ? (
                "Sign in"
              ) : (
                "Create account"
              )}
            </button>
          </form>

          <p className="mt-6 border-t border-slate-800/60 pt-4 text-[11px] leading-relaxed text-slate-500">
            CipherKeep derives a 32-byte authenticator from your password
            via Argon2id and a per-user salt; the server stores only its
            SHA-256. Your password never leaves this tab.
          </p>
        </div>
      </div>
    </div>
  );
}

function ModeTab({
  active,
  onClick,
  children,
}: {
  active: boolean;
  onClick: () => void;
  children: React.ReactNode;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={`rounded px-3 py-1.5 text-sm transition-colors duration-150 ${
        active
          ? "bg-slate-800/80 text-slate-100 shadow-[0_0_0_1px_rgb(51_65_85)]"
          : "text-slate-400 hover:text-slate-200"
      }`}
    >
      {children}
    </button>
  );
}

function Field({
  label,
  htmlFor,
  hint,
  children,
}: {
  label: string;
  htmlFor: string;
  hint?: string;
  children: React.ReactNode;
}) {
  return (
    <div>
      <label htmlFor={htmlFor} className="mb-1.5 block text-xs font-medium text-slate-300">
        {label}
      </label>
      {children}
      {hint && <p className="mt-1 text-[11px] text-slate-500">{hint}</p>}
    </div>
  );
}

function Feature({ children }: { children: React.ReactNode }) {
  return (
    <li className="flex items-start gap-2.5">
      <span className="mt-[3px] grid size-4 shrink-0 place-items-center rounded-full bg-proof-500/20 text-proof-300">
        <CheckIcon className="size-2.5" />
      </span>
      <span className="text-slate-400">{children}</span>
    </li>
  );
}

function messageFor(err: APIError, mode: Mode): string {
  if (err.code === "username_taken") return "That username is taken.";
  if (err.code === "invalid_username") return "Username must be 3–32 chars (letters, digits, _ . -).";
  if (err.code === "invalid_credentials") return "Invalid username or password.";
  if (mode === "register" && err.status === 400) return "Registration failed: " + err.message;
  return err.message || "Request failed.";
}
