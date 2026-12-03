package client

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

var seed = make([]byte, 32)

func init() {
	for i := range seed {
		seed[i] = byte(i + 1)
	}
}

func TestParseOrgKeyFormats(t *testing.T) {
	want := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	wantB64 := base64.StdEncoding.EncodeToString(want)
	pkcs8 := append(append([]byte{}, pkcs8Prefix...), seed...)
	webFile, _ := json.Marshal(map[string]any{"type": "agentzap-org-key", "v": 1, "org": "acme", "pub": wantB64, "pkcs8": base64.StdEncoding.EncodeToString(pkcs8), "createdAt": "2026-01-01T00:00:00Z"})
	devFile, _ := json.Marshal(map[string]any{"slug": "acme", "priv": base64.StdEncoding.EncodeToString(seed), "pub": wantB64})
	for name, in := range map[string]string{
		"web app key file": string(webFile),
		"dev key file":     string(devFile),
		"seed":             base64.StdEncoding.EncodeToString(seed),
		"pkcs8":            base64.StdEncoding.EncodeToString(pkcs8),
		"64-byte key":      base64.StdEncoding.EncodeToString(ed25519.NewKeyFromSeed(seed)),
	} {
		k, err := ParseOrgKey(in)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if k.PublicKeyB64() != wantB64 {
			t.Fatalf("%s: wrong key", name)
		}
	}
	bad, _ := json.Marshal(map[string]any{"priv": base64.StdEncoding.EncodeToString(seed), "pub": base64.StdEncoding.EncodeToString(make([]byte, 32))})
	if _, err := ParseOrgKey(string(bad)); err == nil {
		t.Fatal("a key file whose pub does not match must be refused")
	}
	if _, err := ParseOrgKey("bm9wZQ=="); err == nil {
		t.Fatal("4 bytes is not a key")
	}
}

func TestNormalizeFingerprint(t *testing.T) {
	for _, in := range []string{"4782 2f06 ab1d a62f 1d3d 1714 2290 0ecb", "47822F06AB1DA62F1D3D171422900ECB", "47:82:2f:06:ab:1d:a6:2f:1d:3d:17:14:22:90:0e:cb"} {
		got, err := NormalizeFingerprint(in)
		if err != nil || got != "4782 2f06 ab1d a62f 1d3d 1714 2290 0ecb" {
			t.Fatalf("%q → %q, %v", in, got, err)
		}
	}
	if _, err := NormalizeFingerprint("4782 2f06"); err == nil {
		t.Fatal("too short")
	}
	if _, err := NormalizeFingerprint(strings.Repeat("z", 32)); err == nil {
		t.Fatal("not hex")
	}
}

// The provider's signatures and fingerprints must be byte-for-byte what the TypeScript side (packages/protocol)
// computes and verifies. Runs node from the repository when it is available.
func TestMatchesTypeScriptImplementation(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	_, file, _, _ := runtime.Caller(0)
	repo := filepath.Join(filepath.Dir(file), "..", "..", "..")
	if _, err := os.Stat(filepath.Join(repo, "packages", "protocol", "src", "attestation.ts")); err != nil {
		t.Skip("not inside the agent-zap repository")
	}
	k, _ := ParseOrgKey(base64.StdEncoding.EncodeToString(seed))
	devicePub := base64.StdEncoding.EncodeToString(ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey))
	sig, err := k.SignDevice("alice@acme.agentzap.io", "AbCdEf1234", devicePub, "")
	if err != nil {
		t.Fatal(err)
	}
	fp, _ := Fingerprint(devicePub)
	// the portal verifies approvals with @noble/curves (apps/portal), so the check runs there
	script := `
import { attestationBytes } from "../../packages/protocol/src/attestation.ts"
import { keyFingerprint } from "../../packages/protocol/src/project.ts"
import { ed25519 } from "@noble/curves/ed25519.js"
const [pub, devicePub, sig, fp] = process.argv.slice(-4)
const ok = ed25519.verify(Buffer.from(sig, "base64"), attestationBytes("alice@acme.agentzap.io", "AbCdEf1234", devicePub), Buffer.from(pub, "base64"))
if (!ok) { console.error("signature does not verify"); process.exit(1) }
if (keyFingerprint(devicePub) !== fp) { console.error("fingerprint differs: " + keyFingerprint(devicePub)); process.exit(1) }
`
	dir := filepath.Join(repo, "apps", "portal")
	f := filepath.Join(dir, ".tf-provider-check.ts")
	if err := os.WriteFile(f, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(f)
	cmd := exec.Command(node, "--import", "tsx", f, k.PublicKeyB64(), devicePub, sig, fp)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("TypeScript check failed: %v\n%s", err, out)
	}
}
