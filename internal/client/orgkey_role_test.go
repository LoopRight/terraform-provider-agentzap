package client

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

const (
	roleJid    = "mail@acme.agentzap.io"
	roleDevice = "MaIlBrIdGe01"
)

func TestAttestationBytesRole(t *testing.T) {
	pub, pq := "UFVC", "UFE="
	v1Member := "agentzap-device-v1\n" + roleJid + "\n" + roleDevice + "\n" + pub
	v2Member := "agentzap-device-v2\n" + roleJid + "\n" + roleDevice + "\n" + pub + "\n" + pq
	for _, role := range []string{"", RoleMember} {
		// member keeps the original bytes: every existing attestation stays valid
		if b, err := AttestationBytes(roleJid, roleDevice, pub, role); err != nil || string(b) != v1Member {
			t.Fatalf("v1 %q: %q %v", role, b, err)
		}
		if b, err := AttestationBytesV2(roleJid, roleDevice, pub, pq, role); err != nil || string(b) != v2Member {
			t.Fatalf("v2 %q: %q %v", role, b, err)
		}
	}
	if b, err := AttestationBytes(roleJid, roleDevice, pub, RolePostOnly); err != nil || string(b) != v1Member+"\nrole=post-only" {
		t.Fatalf("v1 post-only: %q %v", b, err)
	}
	if b, err := AttestationBytesV2(roleJid, roleDevice, pub, pq, RolePostOnly); err != nil || string(b) != v2Member+"\nrole=post-only" {
		t.Fatalf("v2 post-only: %q %v", b, err)
	}
	for _, bad := range []string{"admin", "Post-Only", "post-only\n", " member"} {
		if _, err := AttestationBytes(roleJid, roleDevice, pub, bad); err == nil {
			t.Fatalf("v1 accepted role %q", bad)
		}
		if _, err := AttestationBytesV2(roleJid, roleDevice, pub, pq, bad); err == nil {
			t.Fatalf("v2 accepted role %q", bad)
		}
		if err := ValidateRole(bad); err == nil {
			t.Fatalf("ValidateRole accepted %q", bad)
		}
	}
	k, _ := ParseOrgKey(base64.StdEncoding.EncodeToString(seed))
	if _, err := k.SignDevice(roleJid, roleDevice, pub, "admin"); err == nil {
		t.Fatal("SignDevice signed an unknown role")
	}
	_, hk := hybridKeyFile(t)
	if _, _, _, err := hk.SignDeviceV2(roleJid, roleDevice, pub, pq, "admin"); err == nil {
		t.Fatal("SignDeviceV2 signed an unknown role")
	}
}

// a post-only signature is not a member signature (and vice versa): the role cannot be stripped or added
func TestPostOnlySignatureIsBoundToRole(t *testing.T) {
	k, _ := ParseOrgKey(base64.StdEncoding.EncodeToString(seed))
	devicePub := base64.StdEncoding.EncodeToString(ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey))
	sig, err := k.SignDevice(roleJid, roleDevice, devicePub, RolePostOnly)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(sig)
	orgPub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	postOnly, _ := AttestationBytes(roleJid, roleDevice, devicePub, RolePostOnly)
	member, _ := AttestationBytes(roleJid, roleDevice, devicePub, RoleMember)
	if !ed25519.Verify(orgPub, postOnly, raw) {
		t.Fatal("post-only signature does not verify as post-only")
	}
	if ed25519.Verify(orgPub, member, raw) {
		t.Fatal("post-only signature verifies as member")
	}
}

// The role suffix must be byte-identical to packages/protocol (attestationBytes / attestationBytesV2), and the
// portal's verifiers (apps/portal/src/pq.ts verifyV1 / verifyV2) must accept Go's post-only signatures for
// post-only and refuse them as member.
func TestPostOnlyMatchesTypeScriptImplementation(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	_, file, _, _ := runtime.Caller(0)
	repo := filepath.Join(filepath.Dir(file), "..", "..", "..")
	if _, err := os.Stat(filepath.Join(repo, "apps", "portal", "src", "pq.ts")); err != nil {
		t.Skip("not inside the agent-zap repository")
	}
	k, _ := ParseOrgKey(base64.StdEncoding.EncodeToString(seed))
	_, hk := hybridKeyFile(t)
	dpub, _, _ := mldsa87.GenerateKey(rand.Reader)
	devicePq := base64.StdEncoding.EncodeToString(dpub.Bytes())
	devicePub := base64.StdEncoding.EncodeToString(ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey))

	v1, err := AttestationBytes(roleJid, roleDevice, devicePub, RolePostOnly)
	if err != nil {
		t.Fatal(err)
	}
	v2, err := AttestationBytesV2(roleJid, roleDevice, devicePub, devicePq, RolePostOnly)
	if err != nil {
		t.Fatal(err)
	}
	sig1, err := k.SignDevice(roleJid, roleDevice, devicePub, RolePostOnly)
	if err != nil {
		t.Fatal(err)
	}
	ed, pq, slh, err := hk.SignDeviceV2(roleJid, roleDevice, devicePub, devicePq, RolePostOnly)
	if err != nil {
		t.Fatal(err)
	}
	mpub, spub := hk.PqPublicB64()

	script := `
import { attestationBytes, attestationBytesV2 } from "../../packages/protocol/src/attestation.ts"
import { verifyV1, verifyV2 } from "./src/pq.ts"
const [jid, deviceId, devicePub, devicePq, v1Hex, v2Hex, pub1, sig1, pub2, mldsa, slh, orgSig, orgSigPq, orgSigSlh] = process.argv.slice(-14)
const hex = (u: Uint8Array) => Buffer.from(u).toString("hex")
const fail = (m: string) => { console.error(m); process.exit(1) }
const tsV1 = hex(attestationBytes(jid, deviceId, devicePub, "post-only"))
if (tsV1 !== v1Hex) fail("v1 post-only bytes differ:\n ts " + tsV1 + "\n go " + v1Hex)
const tsV2 = hex(attestationBytesV2(jid, deviceId, devicePub, devicePq, "post-only"))
if (tsV2 !== v2Hex) fail("v2 post-only bytes differ:\n ts " + tsV2 + "\n go " + v2Hex)
if (!verifyV1(pub1, jid, deviceId, devicePub, sig1, "post-only")) fail("v1 post-only signature does not verify as post-only")
if (verifyV1(pub1, jid, deviceId, devicePub, sig1, "member")) fail("v1 post-only signature verifies as member")
if (verifyV1(pub1, jid, deviceId, devicePub, sig1)) fail("v1 post-only signature verifies with the default role")
const org = { orgPub: pub2, pq: { mldsa, slh } }
const sigs = { orgSig, orgSigPq, orgSigSlh }
if (!verifyV2(org, jid, deviceId, devicePub, devicePq, sigs, "post-only")) fail("v2 post-only signatures do not verify as post-only")
if (verifyV2(org, jid, deviceId, devicePub, devicePq, sigs, "member")) fail("v2 post-only signatures verify as member")
if (verifyV2(org, jid, deviceId, devicePub, devicePq, sigs)) fail("v2 post-only signatures verify with the default role")
console.log("ok")
`
	dir := filepath.Join(repo, "apps", "portal")
	f := filepath.Join(dir, ".tf-provider-role-check.ts")
	if err := os.WriteFile(f, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(f)
	cmd := exec.Command(node, "--import", "tsx", f,
		roleJid, roleDevice, devicePub, devicePq, hex.EncodeToString(v1), hex.EncodeToString(v2),
		k.PublicKeyB64(), sig1, hk.PublicKeyB64(), mpub, spub, ed, pq, slh)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("TypeScript check failed: %v\n%s", err, out)
	}
	if string(out) != "ok\n" {
		t.Fatalf("TypeScript check did not finish: %s", out)
	}
}
