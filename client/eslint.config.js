import tseslint from "typescript-eslint";
import reactHooks from "eslint-plugin-react-hooks";

// The lab-boundary rule is the architectural claim that production
// crypto / vault / auth / audit code never accidentally imports the
// intentionally-broken demo code in src/lab/. Enforced in CI; see
// docs/educational-scope.md and client/src/lab/README.md.
//
// Scope is data-path code only. App.tsx is allowed to mount the Lab
// route at the top level (its only contact with src/lab/ is a single
// `import { Lab } from "./lab"` — there's no way for the lab module's
// broken primitives to reach a vault byte from there). src/ui/ is
// allowed for the same reason — the UI layer is presentational and
// has no access to plaintext or keys.
const labBoundary = {
  name: "cipherkeep/lab-boundary",
  files: [
    "src/crypto/**/*.{ts,tsx}",
    "src/vault/**/*.{ts,tsx}",
    "src/auth/**/*.{ts,tsx}",
    "src/audit/**/*.{ts,tsx}",
    "src/api/**/*.{ts,tsx}",
  ],
  rules: {
    "no-restricted-imports": [
      "error",
      {
        patterns: [
          {
            group: ["**/lab", "**/lab/**", "@/lab", "@/lab/**"],
            message:
              "Production data-path code must not import from src/lab/. The lab module is intentionally-broken by design; see client/src/lab/README.md.",
          },
        ],
      },
    ],
  },
};

export default tseslint.config(
  {
    ignores: ["dist/**", "node_modules/**"],
  },
  {
    files: ["src/**/*.{ts,tsx}", "tests/**/*.{ts,tsx}"],
    extends: [...tseslint.configs.recommended],
    plugins: {
      "react-hooks": reactHooks,
    },
    rules: {
      ...reactHooks.configs.recommended.rules,
    },
  },
  labBoundary,
);
