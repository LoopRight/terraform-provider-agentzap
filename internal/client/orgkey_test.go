package client

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"
)

// fixed test keys: the ML-DSA-87 seed is 1..32, the SLH-DSA key comes from a fixed byte stream
var (
	mldsaSeed = func() []byte {
		b := make([]byte, mldsa87.SeedSize)
		for i := range b {
			b[i] = byte(i + 1)
		}
		return b
	}()
	testKeyOnce sync.Once
	testSlhPriv []byte
	testSlhPub  []byte
)

// testKeyFile is an org key file as the web app's Org key page downloads it.
func testKeyFile(t *testing.T) string {
	t.Helper()
	testKeyOnce.Do(func() {
		pub, priv, err := slhdsa.GenerateKey(bytes.NewReader(bytes.Repeat([]byte{7}, 96)), slhdsa.SHA2_256s)
		if err != nil {
			panic(err)
		}
		testSlhPriv, _ = priv.MarshalBinary()
		testSlhPub, _ = pub.MarshalBinary()
	})
	var xi [mldsa87.SeedSize]byte
	copy(xi[:], mldsaSeed)
	mpub, _ := mldsa87.NewKeyFromSeed(&xi)
	enc := base64.StdEncoding.EncodeToString
	f, _ := json.Marshal(map[string]any{
		"type": "agentzap-org-key", "v": 3, "org": "acme", "createdAt": "2026-12-01T00:00:00Z",
		"mldsaSeed": enc(mldsaSeed), "mldsaPub": enc(mpub.Bytes()), "slhPriv": enc(testSlhPriv), "slhPub": enc(testSlhPub),
	})
	return string(f)
}

func testKey(t *testing.T) *OrgKey {
	t.Helper()
	k, err := ParseOrgKey(testKeyFile(t))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// a device's ML-DSA-87 public key (base64) from a fixed seed
func testDevicePub() string {
	var xi [mldsa87.SeedSize]byte
	pub, _ := mldsa87.NewKeyFromSeed(&xi)
	return base64.StdEncoding.EncodeToString(pub.Bytes())
}

func TestParseOrgKey(t *testing.T) {
	file := testKeyFile(t)
	k := testKey(t)
	m, s := k.PublicB64()
	if s != base64.StdEncoding.EncodeToString(testSlhPriv[64:]) {
		t.Fatal("the SLH-DSA public key is the last 64 bytes of the secret key")
	}
	if len(m) != base64.StdEncoding.EncodedLen(mldsa87.PublicKeySize) {
		t.Fatalf("ML-DSA-87 public key: %d base64 characters", len(m))
	}

	var f map[string]any
	_ = json.Unmarshal([]byte(file), &f)
	with := func(edit func(map[string]any)) string {
		c := map[string]any{}
		for k, v := range f {
			c[k] = v
		}
		edit(c)
		b, _ := json.Marshal(c)
		return string(b)
	}
	// the public halves are optional, but must match when present
	if _, err := ParseOrgKey(with(func(c map[string]any) { delete(c, "mldsaPub"); delete(c, "slhPub") })); err != nil {
		t.Fatalf("a key file without public keys: %v", err)
	}
	if _, err := ParseOrgKey(with(func(c map[string]any) { c["slhPub"] = base64.StdEncoding.EncodeToString(make([]byte, 64)) })); err == nil {
		t.Fatal("a key file whose public key does not match must be refused")
	}
	if _, err := ParseOrgKey(with(func(c map[string]any) { c["mldsaSeed"] = base64.StdEncoding.EncodeToString(make([]byte, 31)) })); err == nil {
		t.Fatal("a 31-byte seed must be refused")
	}
	if _, err := ParseOrgKey(with(func(c map[string]any) { c["slhPriv"] = base64.StdEncoding.EncodeToString(make([]byte, 64)) })); err == nil {
		t.Fatal("a 64-byte SLH-DSA key (128s) must be refused")
	}
	if _, err := ParseOrgKey(with(func(c map[string]any) { c["type"] = "something" })); err == nil {
		t.Fatal("a file of another type must be refused")
	}

	// everything from before the post-quantum-only release is refused with an explanation
	seed := base64.StdEncoding.EncodeToString(mldsaSeed)
	v1, _ := json.Marshal(map[string]any{"type": "agentzap-org-key", "v": 1, "org": "acme", "pub": seed, "pkcs8": seed})
	v2, _ := json.Marshal(map[string]any{"type": "agentzap-org-key", "v": 2, "org": "acme", "pub": seed, "pkcs8": seed, "pq": map[string]string{"mldsaSeed": seed}})
	dev, _ := json.Marshal(map[string]any{"slug": "acme", "priv": seed, "pub": seed})
	for name, in := range map[string]string{"v1 key file": string(v1), "v2 key file": string(v2), "dev tool key file": string(dev), "bare seed": seed} {
		_, err := ParseOrgKey(in)
		if err == nil || !strings.Contains(err.Error(), "before the post-quantum-only release") {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := ParseOrgKey(""); err == nil {
		t.Fatal("empty")
	}
}

func TestSignDeviceVerifies(t *testing.T) {
	k := testKey(t)
	devicePub := testDevicePub()
	orgSig, orgSigSlh, err := k.SignDevice("alice@acme.agentzap.io", "AbCdEf1234", devicePub, "", KindUser)
	if err != nil {
		t.Fatal(err)
	}
	msg, _ := AttestationBytes("alice@acme.agentzap.io", "AbCdEf1234", devicePub, RoleMember, KindUser, "")
	if !verifyBoth(t, k, msg, orgSig, orgSigSlh, attestationContext) {
		t.Fatal("approval signatures do not verify")
	}
	if verifyML(t, k, msg, orgSig, nil) {
		t.Fatal("the ML-DSA signature must be bound to the attestation context")
	}
	if verifySLH(t, k, msg, orgSigSlh, nil) {
		t.Fatal("the SLH-DSA signature must be bound to the attestation context")
	}
}

func verifyML(t *testing.T, k *OrgKey, msg []byte, sig string, ctx []byte) bool {
	t.Helper()
	raw, _ := base64.StdEncoding.DecodeString(sig)
	return mldsa87.Verify(k.mldsa.Public().(*mldsa87.PublicKey), msg, ctx, raw)
}

func verifySLH(t *testing.T, k *OrgKey, msg []byte, sig string, ctx []byte) bool {
	t.Helper()
	raw, _ := base64.StdEncoding.DecodeString(sig)
	pub := k.slh.PublicKey()
	return slhdsa.Verify(&pub, slhdsa.NewMessage(msg), raw, ctx)
}

func verifyBoth(t *testing.T, k *OrgKey, msg []byte, orgSig, orgSigSlh string, ctx []byte) bool {
	return verifyML(t, k, msg, orgSig, ctx) && verifySLH(t, k, msg, orgSigSlh, ctx)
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

// The provider must agree with the TypeScript side (packages/protocol, packages/crypto) that clients and the portal
// use: byte for byte for the deterministic parts (public keys from the private halves, attestation bytes, both
// fingerprints), and by verification for the signatures (ML-DSA and SLH-DSA are signed randomized on both sides).
// Runs node from the repository when it is available.
func TestMatchesTypeScriptImplementation(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	_, file, _, _ := runtime.Caller(0)
	repo, _ := filepath.Abs(filepath.Join(filepath.Dir(file), "..", "..", ".."))
	if _, err := os.Stat(filepath.Join(repo, "packages", "crypto", "src", "keys.ts")); err != nil {
		t.Skip("not inside the agent-zap repository")
	}
	if _, err := os.Stat(filepath.Join(repo, "node_modules", "tsx")); err != nil {
		t.Skip("node_modules missing (pnpm install)")
	}
	k := testKey(t)
	mpub, spub := k.PublicB64()
	jid, device, devicePub := "alice@acme.agentzap.io", "AbCdEf1234", testDevicePub()
	memberBytes, _ := AttestationBytes(jid, device, devicePub, RoleMember, KindUser, "")
	postOnlyBytes, _ := AttestationBytes(jid, device, devicePub, RolePostOnly, KindBot, "")
	memberSig, memberSlh, err := k.SignDevice(jid, device, devicePub, RoleMember, KindUser)
	if err != nil {
		t.Fatal(err)
	}
	postSig, postSlh, err := k.SignDevice(jid, device, devicePub, RolePostOnly, KindBot)
	if err != nil {
		t.Fatal(err)
	}
	deviceFp, _ := Fingerprint(devicePub)
	in, _ := json.Marshal(map[string]string{
		"mldsaSeed": base64.StdEncoding.EncodeToString(mldsaSeed), "slhPriv": base64.StdEncoding.EncodeToString(testSlhPriv),
		"mldsaPub": mpub, "slhPub": spub, "orgFp": k.Fingerprint(),
		"jid": jid, "device": device, "devicePub": devicePub, "deviceFp": deviceFp,
		"memberHex": hex.EncodeToString(memberBytes), "postOnlyHex": hex.EncodeToString(postOnlyBytes),
		"memberSig": memberSig, "memberSlh": memberSlh, "postSig": postSig, "postSlh": postSlh,
	})
	dir := t.TempDir()
	inFile := filepath.Join(dir, "in.json")
	if err := os.WriteFile(inFile, in, 0o600); err != nil {
		t.Fatal(err)
	}
	script := `
import { readFileSync } from "node:fs"
import { attestationBytes } from "` + filepath.ToSlash(filepath.Join(repo, "packages", "protocol", "src", "attestation.ts")) + `"
import { keyFingerprint, orgKeyFingerprint } from "` + filepath.ToSlash(filepath.Join(repo, "packages", "protocol", "src", "project.ts")) + `"
import { mldsa87FromSeed, orgPubFromPriv, verifyAttestation } from "` + filepath.ToSlash(filepath.Join(repo, "packages", "crypto", "src", "keys.ts")) + `"
const g = JSON.parse(readFileSync(process.argv[process.argv.length - 1], "utf8"))
const b = (s: string) => new Uint8Array(Buffer.from(s, "base64"))
const enc = (u: Uint8Array) => Buffer.from(u).toString("base64")
const hex = (u: Uint8Array) => Buffer.from(u).toString("hex")
const fail = (m: string) => { console.error(m); process.exit(1) }
if (enc(mldsa87FromSeed(b(g.mldsaSeed)).publicKey) !== g.mldsaPub) fail("ML-DSA-87 public key from the seed differs")
const pub = orgPubFromPriv(b(g.mldsaSeed), b(g.slhPriv))
if (enc(pub.mldsa) !== g.mldsaPub) fail("orgPubFromPriv: ML-DSA-87 public key differs")
if (enc(pub.slh) !== g.slhPub) fail("orgPubFromPriv: SLH-DSA public key differs")
const fp = orgKeyFingerprint({ mldsa: g.mldsaPub, slh: g.slhPub })
if (fp !== g.orgFp) fail("org key fingerprint differs: ts " + fp + ", go " + g.orgFp)
if (keyFingerprint(g.devicePub) !== g.deviceFp) fail("device fingerprint differs: ts " + keyFingerprint(g.devicePub))
const m = hex(attestationBytes(g.jid, g.device, g.devicePub))
if (m !== g.memberHex) fail("member attestation bytes differ:\n ts " + m + "\n go " + g.memberHex)
const p = hex(attestationBytes(g.jid, g.device, g.devicePub, "post-only", "bot"))
if (p !== g.postOnlyHex) fail("post-only attestation bytes differ:\n ts " + p + "\n go " + g.postOnlyHex)
const id = (orgSig: string, orgSigSlh: string, role?: "member" | "post-only", kind: "user" | "bot" = role === "post-only" ? "bot" : "user") =>
  ({ v: 3 as const, jid: g.jid, device: g.device, sigPub: g.devicePub, orgSig, orgSigSlh, kind, role })
if (!verifyAttestation(pub, id(g.memberSig, g.memberSlh))) fail("member approval does not verify")
if (!verifyAttestation(pub, id(g.memberSig, g.memberSlh, "member"))) fail("member approval does not verify as member")
if (verifyAttestation(pub, id(g.memberSig, g.memberSlh, "post-only"))) fail("member approval verifies as post-only")
if (verifyAttestation(pub, id(g.memberSig, g.memberSlh, "member", "bot"))) fail("a person's approval verifies as a bot's")
if (verifyAttestation(pub, id(g.postSig, g.postSlh, "post-only", "user"))) fail("a bot's approval verifies as a person's")
if (!verifyAttestation(pub, id(g.postSig, g.postSlh, "post-only"))) fail("post-only approval does not verify as post-only")
if (verifyAttestation(pub, id(g.postSig, g.postSlh, "member"))) fail("post-only approval verifies as member")
if (verifyAttestation(pub, id(g.postSig, g.memberSlh, "member"))) fail("mixed signatures verify")
console.log("ok")
`
	scriptFile := filepath.Join(dir, "check.ts")
	if err := os.WriteFile(scriptFile, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(node, "--import", "tsx", scriptFile, inFile)
	cmd.Dir = repo
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("TypeScript check failed: %v\n%s", err, out)
	}
	if string(out) != "ok\n" {
		t.Fatalf("TypeScript check did not finish: %s", out)
	}
}
