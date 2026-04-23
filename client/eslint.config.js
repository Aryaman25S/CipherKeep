import tseslint from "typescript-eslint";
import reactHooks from "eslint-plugin-react-hooks";

// The lab-boundary rule is the architectural claim that production crypto
// never accidentally imports the intentionally-broken demo code in src/lab/.
// Enforced in CI; see docs/educational-scope.md and client/src/lab/README.md.
const labBoundary = {
  name: "cipherkeep/lab-boundary",
  files: ["src/**/*.{ts,tsx}"],
  ignores: ["src/lab/**"],
  rules: {
    "no-restricted-imports": [
      "error",
      {
        patterns: [
          {
            group: ["**/lab", "**/lab/**", "@/lab", "@/lab/**"],
            message:
              "Production code must not import from src/lab/. The lab module is intentionally-broken by design; see client/src/lab/README.md.",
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
