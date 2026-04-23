// Package audit implements the CipherKeep tamper-evident audit log:
// an RFC-6962-style append-only Merkle tree, signed tree heads, and
// the inclusion/consistency proof generators consumed by clients and
// by the cipherkeep-audit CLI.
//
// Design lives in docs/audit-log.md. Implementation lands at milestone M6.
package audit
