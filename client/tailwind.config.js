/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      fontFamily: {
        // system-ui is genuinely beautiful on every modern OS (SF Pro on
        // macOS, Segoe UI on Windows, system default on Linux). Avoids
        // an external font load + CSP changes for a Google Fonts fetch.
        sans: [
          "system-ui",
          "-apple-system",
          "BlinkMacSystemFont",
          "Segoe UI",
          "Roboto",
          "Helvetica Neue",
          "sans-serif",
        ],
        mono: [
          "ui-monospace",
          "SFMono-Regular",
          "Menlo",
          "Cascadia Code",
          "Consolas",
          "Liberation Mono",
          "monospace",
        ],
      },
      colors: {
        // Audit / proof / cryptographic-substance accent. Distinct from
        // emerald (which we reserve for "verified / signed / ok") so the
        // user can scan the page and tell "this is a proof" from
        // "this is a check that passed".
        proof: {
          50:  "#f5f3ff",
          100: "#ede9fe",
          200: "#ddd6fe",
          300: "#c4b5fd",
          400: "#a78bfa",
          500: "#8b5cf6",
          600: "#7c3aed",
          700: "#6d28d9",
          800: "#5b21b6",
          900: "#4c1d95",
          950: "#2e1065",
        },
      },
      boxShadow: {
        card: "0 0 0 1px rgb(30 41 59 / 0.8), 0 4px 20px -8px rgb(0 0 0 / 0.5)",
        "card-hover": "0 0 0 1px rgb(51 65 85 / 0.9), 0 8px 30px -8px rgb(0 0 0 / 0.6)",
        glow: "0 0 0 1px rgb(167 139 250 / 0.4), 0 0 24px -4px rgb(167 139 250 / 0.3)",
        "glow-emerald": "0 0 0 1px rgb(52 211 153 / 0.4), 0 0 24px -4px rgb(52 211 153 / 0.3)",
      },
      animation: {
        "pulse-soft": "pulseSoft 1.6s ease-in-out infinite",
        "pulse-ring": "pulseRing 1.4s ease-out infinite",
        "fade-in": "fadeIn 250ms ease-out",
        "slide-up": "slideUp 350ms cubic-bezier(0.16, 1, 0.3, 1)",
        shimmer: "shimmer 2s linear infinite",
      },
      keyframes: {
        pulseSoft: {
          "0%, 100%": { opacity: "1" },
          "50%": { opacity: "0.5" },
        },
        pulseRing: {
          "0%": { boxShadow: "0 0 0 0 rgb(167 139 250 / 0.7)" },
          "100%": { boxShadow: "0 0 0 12px rgb(167 139 250 / 0)" },
        },
        fadeIn: {
          "0%": { opacity: "0" },
          "100%": { opacity: "1" },
        },
        slideUp: {
          "0%": { opacity: "0", transform: "translateY(8px)" },
          "100%": { opacity: "1", transform: "translateY(0)" },
        },
        shimmer: {
          "0%": { backgroundPosition: "-200% 0" },
          "100%": { backgroundPosition: "200% 0" },
        },
      },
      transitionTimingFunction: {
        "out-quint": "cubic-bezier(0.22, 1, 0.36, 1)",
      },
    },
  },
  plugins: [],
};
