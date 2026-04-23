import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import { App } from "../src/App";

describe("App", () => {
  beforeEach(() => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => ({
        ok: true,
        json: async () => ({ status: "ok", env: "test", timestamp: "2026-04-22T00:00:00Z" }),
      })),
    );
  });
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("renders the app title and fetches health", async () => {
    render(<App />);
    expect(screen.getByRole("heading", { name: /CipherKeep/i })).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getByText(/"status": "ok"/)).toBeInTheDocument();
    });
  });
});
