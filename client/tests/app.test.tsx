import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import { App } from "../src/App";

describe("App bootstrap", () => {
  beforeEach(() => {
    localStorage.clear();
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    localStorage.clear();
  });

  it("renders the app title", () => {
    render(<App />);
    expect(screen.getByRole("heading", { name: /CipherKeep/i })).toBeInTheDocument();
  });

  it("shows the register/login UI when no persisted session exists", async () => {
    render(<App />);
    await waitFor(() => {
      expect(screen.getByRole("button", { name: /log in/i })).toBeInTheDocument();
    });
    expect(screen.getByRole("button", { name: /register/i })).toBeInTheDocument();
  });

  it("restores a session from localStorage if /api/me succeeds", async () => {
    localStorage.setItem("cipherkeep:session_token", "test-token");
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => ({
        ok: true,
        json: async () => ({
          user_id: "abc123",
          username: "alice",
          public_signing_key: "",
          public_enc_key: "",
        }),
      })),
    );

    render(<App />);
    await waitFor(() => {
      expect(screen.getByText(/Hello,/)).toBeInTheDocument();
      expect(screen.getByText(/alice/)).toBeInTheDocument();
    });
  });

  it("clears the persisted session if /api/me returns 401", async () => {
    localStorage.setItem("cipherkeep:session_token", "stale-token");
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => ({
        ok: false,
        status: 401,
        json: async () => ({ code: "unauthorized", message: "unauthorized" }),
      })),
    );

    render(<App />);
    await waitFor(() => {
      expect(screen.getByRole("button", { name: /log in/i })).toBeInTheDocument();
    });
    expect(localStorage.getItem("cipherkeep:session_token")).toBeNull();
  });
});
