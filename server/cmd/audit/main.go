// cipherkeep-audit is the external verifier CLI for the CipherKeep audit log.
// Full subcommand surface lands at M6; this M1 stub exists to pin the binary
// target so the build system and Dockerfile can reference it from day one.
package main

import (
	"fmt"
	"os"
)

const usage = `cipherkeep-audit — external verifier for the CipherKeep audit log

Usage:
  cipherkeep-audit <command> [flags]

Commands (coming in M6):
  pubkey print        Print the server's pinned Ed25519 audit-log pubkey.
  sth fetch           Download the latest Signed Tree Head.
  sth verify          Verify an STH's signature under a known pubkey.
  consistency verify  Verify a consistency proof between two STHs.
  inclusion verify    Verify an inclusion proof for a single entry.
  history replay      Replay a user's entries and verify every signature.

Currently in Week 1 bootstrap; subcommands are stubbed.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "-h", "--help", "help":
		fmt.Fprint(os.Stdout, usage)
	case "version":
		fmt.Println("cipherkeep-audit dev")
	default:
		fmt.Fprintf(os.Stderr, "not yet implemented: %q\n\n", os.Args[1])
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
}
