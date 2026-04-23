// Production cryptography entry point. All exports in this module are thin
// wrappers over audited primitives; the module boundary is enforced by the
// `cipherkeep/lab-boundary` ESLint rule and documented in ./README.md.
// Primitives land at milestone M2.

export const cryptoModuleVersion = "v1" as const;
