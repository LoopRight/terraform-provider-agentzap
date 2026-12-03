package client

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"
)

// a hybrid org key file as the web app writes it after "Upgrade to post-quantum"
func hybridKeyFile(t *testing.T) (string, *OrgKey) {
	t.Helper()
	var mseed [mldsa65.SeedSize]byte
	if _, err := rand.Read(mseed[:]); err != nil {
		t.Fatal(err)
	}
	mpub, _ := mldsa65.NewKeyFromSeed(&mseed)
	spub, spriv, err := slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_128s)
	if err != nil {
		t.Fatal(err)
	}
	sprivB, _ := spriv.MarshalBinary()
	spubB, _ := spub.MarshalBinary()
	pkcs8 := append(append([]byte{}, pkcs8Prefix...), seed...)
	pub := base64.StdEncoding.EncodeToString(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	file, _ := json.Marshal(map[string]any{
		"type": "agentzap-org-key", "v": 2, "org": "acme", "pub": pub, "pkcs8": base64.StdEncoding.EncodeToString(pkcs8), "createdAt": "2026-01-01T00:00:00Z",
		"pq": map[string]string{
			"mldsaSeed": base64.StdEncoding.EncodeToString(mseed[:]),
			"mldsaPub":  base64.StdEncoding.EncodeToString(mpub.Bytes()),
			"slhPriv":   base64.StdEncoding.EncodeToString(sprivB),
			"slhPub":    base64.StdEncoding.EncodeToString(spubB),
		},
	})
	k, err := ParseOrgKey(string(file))
	if err != nil {
		t.Fatal(err)
	}
	return string(file), k
}

func TestHybridKeyFileAndSignatures(t *testing.T) {
	_, k := hybridKeyFile(t)
	if !k.HasPq() {
		t.Fatal("the upgraded key file should carry its post-quantum halves")
	}
	dpub, _, _ := mldsa87.GenerateKey(rand.Reader)
	devicePq := base64.StdEncoding.EncodeToString(dpub.Bytes())
	devicePub := base64.StdEncoding.EncodeToString(ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey))
	ed, pq, slh, err := k.SignDeviceV2("alice@acme.agentzap.io", "AbCdEf1234", devicePub, devicePq, "member")
	if err != nil {
		t.Fatal(err)
	}
	msg, _ := AttestationBytesV2("alice@acme.agentzap.io", "AbCdEf1234", devicePub, devicePq, "member")
	edRaw, _ := base64.StdEncoding.DecodeString(ed)
	if !ed25519.Verify(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey), msg, edRaw) {
		t.Fatal("Ed25519 half does not verify")
	}
	mpubB, spubB := k.PqPublicB64()
	var mpub mldsa65.PublicKey
	raw, _ := base64.StdEncoding.DecodeString(mpubB)
	if err := mpub.UnmarshalBinary(raw); err != nil {
		t.Fatal(err)
	}
	pqRaw, _ := base64.StdEncoding.DecodeString(pq)
	if !mldsa65.Verify(&mpub, msg, pqContext, pqRaw) {
		t.Fatal("ML-DSA-65 half does not verify")
	}
	var spub slhdsa.PublicKey = slhdsa.PublicKey{ID: slhdsa.SHA2_128s}
	sraw, _ := base64.StdEncoding.DecodeString(spubB)
	if err := spub.UnmarshalBinary(sraw); err != nil {
		t.Fatal(err)
	}
	slhRaw, _ := base64.StdEncoding.DecodeString(slh)
	if !slhdsa.Verify(&spub, slhdsa.NewMessage(msg), slhRaw, pqContext) {
		t.Fatal("SLH-DSA half does not verify")
	}
	if slhdsa.Verify(&spub, slhdsa.NewMessage(msg), slhRaw, nil) {
		t.Fatal("SLH-DSA signature must be bound to the attestation context")
	}
}

// The portal verifies v2 approvals in TypeScript (apps/portal/src/pq.ts, @noble/post-quantum): check the Go
// signatures and the v2 fingerprint there.
func TestHybridMatchesTypeScriptImplementation(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	_, file, _, _ := runtime.Caller(0)
	repo := filepath.Join(filepath.Dir(file), "..", "..", "..")
	if _, err := os.Stat(filepath.Join(repo, "apps", "portal", "src", "pq.ts")); err != nil {
		t.Skip("not inside the agent-zap repository")
	}
	_, k := hybridKeyFile(t)
	dpub, _, _ := mldsa87.GenerateKey(rand.Reader)
	devicePq := base64.StdEncoding.EncodeToString(dpub.Bytes())
	devicePub := base64.StdEncoding.EncodeToString(ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey))
	ed, pq, slh, err := k.SignDeviceV2("alice@acme.agentzap.io", "AbCdEf1234", devicePub, devicePq, "member")
	if err != nil {
		t.Fatal(err)
	}
	mpub, spub := k.PqPublicB64()
	fp, err := FingerprintV2(k.PublicKeyB64(), mpub, spub)
	if err != nil {
		t.Fatal(err)
	}
	script := `
import { verifyV2 } from "./src/pq.ts"
import { keyFingerprintV2 } from "../../packages/protocol/src/project.ts"
const [pub, mldsa, slh, devicePub, devicePq, orgSig, orgSigPq, orgSigSlh, fp] = process.argv.slice(-9)
const ok = verifyV2({ orgPub: pub, pq: { mldsa, slh } }, "alice@acme.agentzap.io", "AbCdEf1234", devicePub, devicePq, { orgSig, orgSigPq, orgSigSlh })
if (!ok) { console.error("v2 signatures do not verify"); process.exit(1) }
if (keyFingerprintV2(pub, { mldsa, slh }) !== fp) { console.error("v2 fingerprint differs: " + keyFingerprintV2(pub, { mldsa, slh })); process.exit(1) }
`
	dir := filepath.Join(repo, "apps", "portal")
	f := filepath.Join(dir, ".tf-provider-pq-check.ts")
	if err := os.WriteFile(f, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(f)
	cmd := exec.Command(node, "--import", "tsx", f, k.PublicKeyB64(), mpub, spub, devicePub, devicePq, ed, pq, slh, fp)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("TypeScript check failed: %v\n%s", err, out)
	}
}
