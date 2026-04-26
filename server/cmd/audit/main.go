// cipherkeep-audit is the external verifier CLI for the CipherKeep audit
// log. It speaks only the public /api/audit/* surface and a few file
// formats; it never needs a session token. An auditor with a pinned
// audit-log pubkey can confirm:
//
//   - that any STH the server has published was signed by that pubkey
//   - that two STHs are consistent (the smaller is a prefix of the larger)
//   - that a specific leaf is included in a given STH's tree
//
// File formats are the JSON shapes the HTTP endpoints return — the CLI
// is happy to consume responses written straight from `curl ... > foo.json`.
package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/aryaman/cipherkeep/server/internal/audit"
)

const usage = `cipherkeep-audit — external verifier for the CipherKeep audit log

Usage:
  cipherkeep-audit pubkey [--remote URL]
        Fetch the audit-log Ed25519 public key from the server and
        print it as base64url. Pin this value out-of-band.

  cipherkeep-audit sth [--remote URL] [--out FILE]
        Fetch the latest Signed Tree Head and write the server's
        response JSON ({sth, signature}) to FILE or stdout.

  cipherkeep-audit verify-sth --sth FILE --pubkey B64URL
        Verify a stored STH against a known-pinned pubkey.

  cipherkeep-audit verify-inclusion --sth FILE --proof FILE --leaf-hash B64URL --pubkey B64URL
        Verify that the leaf with the given hash is included in the
        tree the STH commits to. Validates the STH signature first.

  cipherkeep-audit verify-consistency --old-sth FILE --new-sth FILE --proof FILE --pubkey B64URL
        Verify that the older STH's tree is a prefix of the newer
        STH's tree. Validates both STH signatures first.

  cipherkeep-audit version
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "-h", "--help", "help":
		fmt.Fprint(os.Stdout, usage)
	case "version":
		fmt.Println("cipherkeep-audit dev")
	case "pubkey":
		err = cmdPubkey(os.Args[2:])
	case "sth":
		err = cmdSTH(os.Args[2:])
	case "verify-sth":
		err = cmdVerifySTH(os.Args[2:])
	case "verify-inclusion":
		err = cmdVerifyInclusion(os.Args[2:])
	case "verify-consistency":
		err = cmdVerifyConsistency(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// -------- network helpers --------------------------------------------

type pubkeyResp struct {
	PublicKey string `json:"public_key"`
}

type signedSTHJSON struct {
	STH       string `json:"sth"`
	Signature string `json:"signature"`
}

type sthFields struct {
	TreeSize  int    `json:"tree_size"`
	RootHash  string `json:"root_hash"`
	Timestamp string `json:"timestamp"`
	Version   int    `json:"v"`
}

type proofJSON struct {
	LeafIndex int      `json:"leaf_index,omitempty"`
	TreeSize  int      `json:"tree_size,omitempty"`
	From      int      `json:"from,omitempty"`
	To        int      `json:"to,omitempty"`
	Path      []string `json:"path"`
}

func httpGetJSON(url string, into any) error {
	cli := &http.Client{Timeout: 30 * time.Second}
	resp, err := cli.Get(url)
	if err != nil {
		return fmt.Errorf("GET %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("GET %s: status=%d body=%s", url, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return json.NewDecoder(resp.Body).Decode(into)
}

// -------- subcommands ------------------------------------------------

func cmdPubkey(args []string) error {
	fs := flag.NewFlagSet("pubkey", flag.ExitOnError)
	remote := fs.String("remote", "http://localhost:8080", "server base URL")
	_ = fs.Parse(args)
	var r pubkeyResp
	if err := httpGetJSON(*remote+"/api/audit/pubkey", &r); err != nil {
		return err
	}
	fmt.Println(r.PublicKey)
	return nil
}

func cmdSTH(args []string) error {
	fs := flag.NewFlagSet("sth", flag.ExitOnError)
	remote := fs.String("remote", "http://localhost:8080", "server base URL")
	out := fs.String("out", "", "write to FILE (default: stdout)")
	_ = fs.Parse(args)
	var s signedSTHJSON
	if err := httpGetJSON(*remote+"/api/audit/sth", &s); err != nil {
		return err
	}
	data, _ := json.MarshalIndent(s, "", "  ")
	if *out == "" {
		fmt.Println(string(data))
		return nil
	}
	return os.WriteFile(*out, append(data, '\n'), 0o600)
}

func cmdVerifySTH(args []string) error {
	fs := flag.NewFlagSet("verify-sth", flag.ExitOnError)
	sthPath := fs.String("sth", "", "path to STH JSON file ({sth,signature})")
	pubkeyB64 := fs.String("pubkey", "", "audit-log pubkey, base64url")
	_ = fs.Parse(args)
	if *sthPath == "" || *pubkeyB64 == "" {
		return errors.New("--sth and --pubkey are required")
	}
	pub, err := base64.RawURLEncoding.DecodeString(*pubkeyB64)
	if err != nil {
		return fmt.Errorf("decode pubkey: %w", err)
	}
	sthBytes, sigBytes, fields, err := loadSTH(*sthPath)
	if err != nil {
		return err
	}
	if !audit.VerifySTH(pub, sthBytes, sigBytes) {
		return errors.New("STH signature does NOT verify under given pubkey")
	}
	fmt.Printf("OK: STH signature verifies (tree_size=%d root=%s timestamp=%s)\n",
		fields.TreeSize, fields.RootHash, fields.Timestamp)
	return nil
}

func cmdVerifyInclusion(args []string) error {
	fs := flag.NewFlagSet("verify-inclusion", flag.ExitOnError)
	sthPath := fs.String("sth", "", "path to STH JSON file")
	proofPath := fs.String("proof", "", "path to inclusion-proof JSON file")
	leafB64 := fs.String("leaf-hash", "", "leaf hash to verify, base64url 32 bytes")
	pubkeyB64 := fs.String("pubkey", "", "audit-log pubkey, base64url")
	_ = fs.Parse(args)
	if *sthPath == "" || *proofPath == "" || *leafB64 == "" || *pubkeyB64 == "" {
		return errors.New("--sth, --proof, --leaf-hash, --pubkey are required")
	}
	pub, err := base64.RawURLEncoding.DecodeString(*pubkeyB64)
	if err != nil {
		return fmt.Errorf("decode pubkey: %w", err)
	}
	leafHash, err := base64.RawURLEncoding.DecodeString(*leafB64)
	if err != nil {
		return fmt.Errorf("decode leaf-hash: %w", err)
	}
	if len(leafHash) != 32 {
		return fmt.Errorf("leaf hash must be 32 bytes, got %d", len(leafHash))
	}
	sthBytes, sigBytes, fields, err := loadSTH(*sthPath)
	if err != nil {
		return err
	}
	if !audit.VerifySTH(pub, sthBytes, sigBytes) {
		return errors.New("STH signature does NOT verify; refusing to use its root hash")
	}
	proof, err := loadProof(*proofPath)
	if err != nil {
		return err
	}
	if proof.TreeSize != fields.TreeSize {
		return fmt.Errorf("proof.tree_size=%d != sth.tree_size=%d", proof.TreeSize, fields.TreeSize)
	}
	root, err := base64.RawURLEncoding.DecodeString(fields.RootHash)
	if err != nil {
		return fmt.Errorf("decode root hash from STH: %w", err)
	}
	path := make([][]byte, len(proof.Path))
	for i, s := range proof.Path {
		path[i], err = base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			return fmt.Errorf("decode proof path[%d]: %w", i, err)
		}
	}
	if !audit.VerifyInclusion(leafHash, proof.LeafIndex, proof.TreeSize, root, path) {
		return errors.New("inclusion proof does NOT verify")
	}
	fmt.Printf("OK: leaf at index %d included in tree of size %d (root %s)\n",
		proof.LeafIndex, proof.TreeSize, fields.RootHash)
	return nil
}

func cmdVerifyConsistency(args []string) error {
	fs := flag.NewFlagSet("verify-consistency", flag.ExitOnError)
	oldPath := fs.String("old-sth", "", "path to older STH JSON file")
	newPath := fs.String("new-sth", "", "path to newer STH JSON file")
	proofPath := fs.String("proof", "", "path to consistency-proof JSON file")
	pubkeyB64 := fs.String("pubkey", "", "audit-log pubkey, base64url")
	_ = fs.Parse(args)
	if *oldPath == "" || *newPath == "" || *proofPath == "" || *pubkeyB64 == "" {
		return errors.New("--old-sth, --new-sth, --proof, --pubkey are required")
	}
	pub, err := base64.RawURLEncoding.DecodeString(*pubkeyB64)
	if err != nil {
		return fmt.Errorf("decode pubkey: %w", err)
	}
	oldBytes, oldSig, oldFields, err := loadSTH(*oldPath)
	if err != nil {
		return fmt.Errorf("old: %w", err)
	}
	newBytes, newSig, newFields, err := loadSTH(*newPath)
	if err != nil {
		return fmt.Errorf("new: %w", err)
	}
	if !audit.VerifySTH(pub, oldBytes, oldSig) {
		return errors.New("old STH signature does NOT verify under given pubkey")
	}
	if !audit.VerifySTH(pub, newBytes, newSig) {
		return errors.New("new STH signature does NOT verify under given pubkey")
	}
	proof, err := loadProof(*proofPath)
	if err != nil {
		return err
	}
	if proof.From != oldFields.TreeSize || proof.To != newFields.TreeSize {
		return fmt.Errorf("proof sizes (from=%d, to=%d) do not match STH sizes (old=%d, new=%d)",
			proof.From, proof.To, oldFields.TreeSize, newFields.TreeSize)
	}
	oldRoot, err := base64.RawURLEncoding.DecodeString(oldFields.RootHash)
	if err != nil {
		return fmt.Errorf("decode old root: %w", err)
	}
	newRoot, err := base64.RawURLEncoding.DecodeString(newFields.RootHash)
	if err != nil {
		return fmt.Errorf("decode new root: %w", err)
	}
	path := make([][]byte, len(proof.Path))
	for i, s := range proof.Path {
		path[i], err = base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			return fmt.Errorf("decode proof path[%d]: %w", i, err)
		}
	}
	if !audit.VerifyConsistency(oldFields.TreeSize, newFields.TreeSize, oldRoot, newRoot, path) {
		return errors.New("consistency proof does NOT verify; old tree is NOT a prefix of new tree")
	}
	fmt.Printf("OK: old (size=%d) is a verified prefix of new (size=%d)\n",
		oldFields.TreeSize, newFields.TreeSize)
	return nil
}

// -------- file loaders -----------------------------------------------

func loadSTH(path string) (sthBytes, signature []byte, fields sthFields, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fields, fmt.Errorf("read %s: %w", path, err)
	}
	var s signedSTHJSON
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, nil, fields, fmt.Errorf("parse %s: %w", path, err)
	}
	sthBytes, err = base64.RawURLEncoding.DecodeString(s.STH)
	if err != nil {
		return nil, nil, fields, fmt.Errorf("decode sth: %w", err)
	}
	signature, err = base64.RawURLEncoding.DecodeString(s.Signature)
	if err != nil {
		return nil, nil, fields, fmt.Errorf("decode signature: %w", err)
	}
	if err := json.Unmarshal(sthBytes, &fields); err != nil {
		return nil, nil, fields, fmt.Errorf("parse STH inner: %w", err)
	}
	return sthBytes, signature, fields, nil
}

func loadProof(path string) (proofJSON, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return proofJSON{}, fmt.Errorf("read %s: %w", path, err)
	}
	var p proofJSON
	if err := json.Unmarshal(data, &p); err != nil {
		return proofJSON{}, fmt.Errorf("parse %s: %w", path, err)
	}
	return p, nil
}

// silence: used for future hex-formatting helpers (e.g. printing leaf hashes).
var _ = hex.EncodeToString
