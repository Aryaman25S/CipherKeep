import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": { target: "http://localhost:8080", changeOrigin: true },
    },
  },
  test: {
    globals: true,
    // Crypto primitives run in the `node` realm; libsodium checks args via
    // `instanceof Uint8Array` and cross-realm Uint8Arrays (from jsdom's
    // separate global) fail that check. React/UI tests still run in jsdom.
    environmentMatchGlobs: [
      ["src/crypto/**", "node"],
      ["tests/**", "jsdom"],
    ],
    environment: "node",
    setupFiles: ["./vitest.setup.ts"],
    css: false,
  },
});
