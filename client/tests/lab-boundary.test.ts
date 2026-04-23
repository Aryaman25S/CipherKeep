import { describe, it, expect } from "vitest";
import { ESLint } from "eslint";
import path from "node:path";
import { fileURLToPath } from "node:url";

// Architectural claim: production code must not be able to import from src/lab/.
// This test lints two synthetic source files and asserts the rule fires (and
// only fires) where it should. If it stops firing, the lab boundary has been
// silently weakened and the whole point of the separation is lost.

const here = path.dirname(fileURLToPath(import.meta.url));
const clientDir = path.resolve(here, "..");

describe("lab boundary rule", () => {
  it("blocks src/crypto importing from src/lab", async () => {
    const eslint = new ESLint({ cwd: clientDir });
    const [result] = await eslint.lintText(
      `import { labModuleVersion } from "../lab";\nconsole.log(labModuleVersion);\n`,
      { filePath: path.join(clientDir, "src/crypto/__test-probe.ts") },
    );
    const hasBoundaryError = result.messages.some(
      (m) => m.ruleId === "no-restricted-imports",
    );
    expect(hasBoundaryError).toBe(true);
  });

  it("allows src/lab to import from src/lab", async () => {
    const eslint = new ESLint({ cwd: clientDir });
    const [result] = await eslint.lintText(
      `import { labModuleVersion } from "./index";\nconsole.log(labModuleVersion);\n`,
      { filePath: path.join(clientDir, "src/lab/__test-probe.ts") },
    );
    const hasBoundaryError = result.messages.some(
      (m) => m.ruleId === "no-restricted-imports",
    );
    expect(hasBoundaryError).toBe(false);
  });
});
