package client

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

const (
	skDomain = "acme.agentzap.io"
	skNow    = int64(1796400000)
	day      = int64(86400)
)

// a root key, a sub-key certified for 90 days from skNow (all roles and kinds), and a device approved by the sub-key
type skFixture struct {
	root    *OrgKey
	sub     *SigningKey
	cert    Certificate
	renewal Certificate
	revoke  *Revocation
	id      *Identity
}

var (
	skOnce sync.Once
	skFix  skFixture
)

func fixture(t *testing.T) *skFixture {
	t.Helper()
	skOnce.Do(func() {
		root := testKey(t)
		sub, err := GenerateSigningKey("acme", skDomain, "ci")
		if err != nil {
			t.Fatal(err)
		}
		c, err := sub.NewCertificate(AllRoles, AllKinds, 90, time.Unix(skNow, 0))
		if err != nil {
			t.Fatal(err)
		}
		if err := root.SignCertificate(c); err != nil {
			t.Fatal(err)
		}
		sub.Cert = *c
		r, _ := sub.NewCertificate(AllRoles, AllKinds, 90, time.Unix(skNow+80*day, 0))
		if err := root.SignCertificate(r); err != nil {
			t.Fatal(err)
		}
		rev, err := root.SignRevocation(skDomain, sub.ID, skNow+day)
		if err != nil {
			t.Fatal(err)
		}
		pub := testDevicePub()
		sig, slh, signer, err := sub.SignDevice("bot1@"+skDomain, "dev1", pub, RolePostOnly, "bot", time.Unix(skNow, 0))
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := base64.StdEncoding.DecodeString(pub)
		s1, _ := base64.StdEncoding.DecodeString(sig)
		s2, _ := base64.StdEncoding.DecodeString(slh)
		skFix = skFixture{root: root, sub: sub, cert: *c, renewal: *r, revoke: rev,
			id: &Identity{Jid: "bot1@" + skDomain, Device: "dev1", Kind: "bot", Role: RolePostOnly, Signer: signer, SigPub: raw, OrgSig: s1, OrgSigSlh: s2}}
	})
	return &skFix
}

func rootPub(k *OrgKey) RootPublic {
	m, s := k.PublicB64()
	r, _ := RootPublicFromB64(m, s)
	return r
}

func setWith(t *testing.T, f *skFixture, certs ...*Certificate) *SigningKeySet {
	t.Helper()
	s := NewSigningKeySet(skDomain, rootPub(f.root))
	for _, c := range certs {
		if err := s.AddCertificate(c); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func wantErr(t *testing.T, err error, sub string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), sub) {
		t.Fatalf("want error containing %q, got %v", sub, err)
	}
}

func TestSigningKeyApproval(t *testing.T) {
	f := fixture(t)
	s := setWith(t, f, &f.cert)
	if err := s.ApprovalError(f.id, skNow); err != nil {
		t.Fatal(err)
	}
	// round trip through the binary identity
	dec, err := DecodeIdentity(EncodeIdentity(f.id))
	if err != nil || s.ApprovalError(dec, skNow) != nil || dec.Signer != f.sub.ID || dec.Kind != "bot" || dec.Role != RolePostOnly {
		t.Fatalf("decode: %+v %v", dec, err)
	}
	wantErr(t, s.ApprovalError(f.id, f.cert.NotBefore-1), "not valid before")
	wantErr(t, s.ApprovalError(f.id, f.cert.NotAfter), "expired")
	// the kind and the role are signed
	other := *f.id
	other.Kind = "user"
	wantErr(t, s.ApprovalError(&other, skNow), "signature invalid")
	other = *f.id
	other.Role = RoleMember
	wantErr(t, s.ApprovalError(&other, skNow), "signature invalid")
	// the signer is signed too: another id is unknown
	other = *f.id
	other.Signer = strings.Repeat("0", 32)
	wantErr(t, s.ApprovalError(&other, skNow), "unknown signing key")
	// one signature broken
	other = *f.id
	other.OrgSigSlh = append([]byte{}, f.id.OrgSigSlh...)
	other.OrgSigSlh[10] ^= 1
	wantErr(t, s.ApprovalError(&other, skNow), "signature invalid")
	other = *f.id
	other.OrgSig = append([]byte{}, f.id.OrgSig...)
	other.OrgSig[10] ^= 1
	wantErr(t, s.ApprovalError(&other, skNow), "signature invalid")
	// another organisation
	other = *f.id
	other.Jid = "bot1@evil.example"
	wantErr(t, s.ApprovalError(&other, skNow), "not this organisation")
}

func TestRenewalKeepsApprovalsAndRevocationBeatsIt(t *testing.T) {
	f := fixture(t)
	s := setWith(t, f, &f.cert)
	after := f.cert.NotAfter + 1
	wantErr(t, s.ApprovalError(f.id, after), "expired")
	if err := s.AddCertificate(&f.renewal); err != nil {
		t.Fatal(err)
	}
	if err := s.ApprovalError(f.id, after); err != nil {
		t.Fatalf("renewed: %v", err)
	}
	// an older certificate does not replace the newer one
	_ = s.AddCertificate(&f.cert)
	if s.Certificate(f.sub.ID).IssuedAt != f.renewal.IssuedAt {
		t.Fatal("went back to the older certificate")
	}
	if err := s.AddRevocation(f.revoke); err != nil {
		t.Fatal(err)
	}
	wantErr(t, s.ApprovalError(f.id, skNow), "revoked")
	// the revocation (issued before the renewal) still wins over the renewal
	wantErr(t, s.ApprovalError(f.id, after), "revoked")
}

func TestScope(t *testing.T) {
	f := fixture(t)
	c, _ := f.sub.NewCertificate([]string{RolePostOnly}, []string{"bot"}, 30, time.Unix(skNow+day, 0))
	if err := f.root.SignCertificate(c); err != nil {
		t.Fatal(err)
	}
	s := setWith(t, f, c)
	if err := s.ApprovalError(f.id, skNow+day); err != nil {
		t.Fatal(err)
	}
	wantErr(t, s.SignerError(f.sub.ID, RoleMember, "bot", skNow+day), "may not approve")
	wantErr(t, s.SignerError(f.sub.ID, RolePostOnly, "user", skNow+day), "may not approve")
	// the key itself refuses to sign outside its scope
	k := *f.sub
	k.Cert = *c
	if _, _, _, err := k.SignDevice("alice@"+skDomain, "d", testDevicePub(), RoleMember, "user", time.Unix(skNow+day, 0)); err == nil {
		t.Fatal("signed outside its scope")
	}
	if _, _, _, err := k.SignDevice("bot@"+skDomain, "d", testDevicePub(), RolePostOnly, "bot", time.Unix(skNow+60*day, 0)); err == nil || !strings.Contains(err.Error(), "renew it with the root key") {
		t.Fatalf("expired key: %v", err)
	}
	// non-canonical scopes are malformed
	for _, roles := range [][]string{{}, {RolePostOnly, RoleMember}, {RoleMember, RoleMember}, {"admin"}} {
		bad := *c
		bad.Roles = roles
		wantErr(t, VerifyCertificate(rootPub(f.root), skDomain, &bad), "roles")
	}
}

func TestCertificateRefusals(t *testing.T) {
	f := fixture(t)
	root := rootPub(f.root)
	if err := VerifyCertificate(root, skDomain, &f.cert); err != nil {
		t.Fatal(err)
	}
	wantErr(t, VerifyCertificate(root, "other.agentzap.io", &f.cert), "not other.agentzap.io")
	// tampered
	for _, mut := range []func(c *Certificate){
		func(c *Certificate) { c.NotAfter++ },
		func(c *Certificate) { c.Name = "other" },
		func(c *Certificate) { c.Kinds = []string{"bot"} },
	} {
		c := f.cert
		mut(&c)
		wantErr(t, VerifyCertificate(root, skDomain, &c), "not signed")
	}
	// one signature from another certificate
	c := f.cert
	c.SigSlh = f.renewal.SigSlh
	wantErr(t, VerifyCertificate(root, skDomain, &c), "not signed")
	c = f.cert
	c.Sig = f.renewal.Sig
	wantErr(t, VerifyCertificate(root, skDomain, &c), "not signed")
	// wrong id
	c = f.cert
	c.ID = strings.Repeat("a", 32)
	wantErr(t, VerifyCertificate(root, skDomain, &c), "id does not match")
	// too long
	c = f.cert
	c.NotAfter = c.NotBefore + SigningKeyMaxValidity + 1
	wantErr(t, VerifyCertificate(root, skDomain, &c), "more than a year")
	// name with a newline
	c = f.cert
	c.Name = "a\nroles=member"
	wantErr(t, VerifyCertificate(root, skDomain, &c), "name")
	// a sub-key can't certify a sub-key: a certificate signed by the sub-key (as if it were a root) is refused
	other, _ := GenerateSigningKey("acme", skDomain, "child")
	oc, _ := other.NewCertificate(AllRoles, AllKinds, 30, time.Unix(skNow, 0))
	asRoot := &OrgKey{mldsa: f.sub.mldsa, slh: f.sub.slh}
	if err := asRoot.SignCertificate(oc); err != nil {
		t.Fatal(err)
	}
	wantErr(t, VerifyCertificate(root, skDomain, oc), "not signed by the organisation key")
	// and a revocation by the sub-key is refused too
	rev, _ := asRoot.SignRevocation(skDomain, f.sub.ID, skNow)
	wantErr(t, VerifyRevocation(root, skDomain, rev), "not signed")
	// a revocation for another domain
	wantErr(t, VerifyRevocation(root, "other.agentzap.io", f.revoke), "not other.agentzap.io")
}

func TestParseKeyFiles(t *testing.T) {
	f := fixture(t)
	raw, err := f.sub.File(time.Unix(skNow, 0))
	if err != nil {
		t.Fatal(err)
	}
	a, err := ParseApprovalKey(string(raw))
	if err != nil || a.Signing == nil || a.Signing.ID != f.sub.ID || a.Signing.Cert.IssuedAt != f.cert.IssuedAt {
		t.Fatalf("signing key file: %v", err)
	}
	if strings.Contains(a.Describe(), "mldsaSeed") || !strings.Contains(a.Describe(), f.sub.ID) {
		t.Fatal(a.Describe())
	}
	r, err := ParseApprovalKey(testKeyFile(t))
	if err != nil || r.Root == nil || r.Signing != nil {
		t.Fatalf("org key file: %v", err)
	}
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	mut := func(k string, v any) string {
		c := map[string]any{}
		for kk, vv := range m {
			c[kk] = vv
		}
		c[k] = v
		b, _ := json.Marshal(c)
		return string(b)
	}
	other, _ := GenerateSigningKey("acme", skDomain, "x")
	op, _ := other.File(time.Unix(skNow, 0))
	var om map[string]any
	_ = json.Unmarshal(op, &om)
	for name, s := range map[string]string{
		"v":          mut("v", 2),
		"id":         mut("id", strings.Repeat("b", 32)),
		"pub":        mut("mldsaPub", om["mldsaPub"]),
		"slhPriv":    mut("slhPriv", om["slhPriv"]),
		"cert":       mut("certificate", nil),
		"other cert": mut("certificate", map[string]any{"v": 1}),
		"domain":     mut("domain", "other.agentzap.io"),
	} {
		if _, err := ParseApprovalKey(s); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
}

// ---- cross-language vectors (docs/signing-keys.md, "Tests") ------------------------------------------------------

type vectorFile struct {
	Producer         string            `json:"producer"`
	Domain           string            `json:"domain"`
	Root             map[string]string `json:"root"`
	SigningKey       map[string]string `json:"signingKey"`
	Certificate      Certificate       `json:"certificate"`
	CertificateBytes string            `json:"certificateBytes"`
	Renewal          Certificate       `json:"renewal"`
	Approval         struct {
		Fields           map[string]string `json:"fields"`
		Encoded          string            `json:"encoded"`
		AttestationBytes string            `json:"attestationBytes"`
	} `json:"approval"`
	RootApproval struct {
		Fields           map[string]string `json:"fields"`
		Encoded          string            `json:"encoded"`
		AttestationBytes string            `json:"attestationBytes"`
	} `json:"rootApproval"`
	Revocation      Revocation       `json:"revocation"`
	RevocationBytes string           `json:"revocationBytes"`
	Times           map[string]int64 `json:"times"`
}

const vectorDir = "testdata/signing-keys"

// AGENTZAP_WRITE_VECTORS=1 go test ./internal/client -run TestWriteGoVectors writes go.json.
func TestWriteGoVectors(t *testing.T) {
	if os.Getenv("AGENTZAP_WRITE_VECTORS") == "" {
		t.Skip("AGENTZAP_WRITE_VECTORS not set")
	}
	const domain, now = "vectors.zap.local", int64(1796400000)
	root := testKey(t)
	sub, err := GenerateSigningKey("vectors", domain, "ci (vectors, go)")
	if err != nil {
		t.Fatal(err)
	}
	c, _ := sub.NewCertificate([]string{RolePostOnly}, []string{"bot"}, 90, time.Unix(now, 0))
	if err := root.SignCertificate(c); err != nil {
		t.Fatal(err)
	}
	sub.Cert = *c
	r, _ := sub.NewCertificate([]string{RolePostOnly}, []string{"bot"}, 90, time.Unix(now+80*day, 0))
	if err := root.SignCertificate(r); err != nil {
		t.Fatal(err)
	}
	rev, err := root.SignRevocation(domain, sub.ID, now+100*day)
	if err != nil {
		t.Fatal(err)
	}
	jid, pub := "deploy-bot@"+domain, testDevicePub()
	sig, slh, signer, err := sub.SignDevice(jid, "flux-1", pub, RolePostOnly, "bot", time.Unix(now, 0))
	if err != nil {
		t.Fatal(err)
	}
	dec := base64.StdEncoding.DecodeString
	rawPub, _ := dec(pub)
	s1, _ := dec(sig)
	s2, _ := dec(slh)
	enc := EncodeIdentity(&Identity{Jid: jid, Device: "flux-1", Kind: "bot", Role: RolePostOnly, Signer: signer, SigPub: rawPub, OrgSig: s1, OrgSigSlh: s2})
	att, _ := AttestationBytes(jid, "flux-1", pub, RolePostOnly, KindBot, signer)
	// a root approval of a member bot device: the kind is signed by the root too
	var xi [32]byte
	xi[0] = 43
	rpk, _ := mldsa87.NewKeyFromSeed(&xi)
	rootPub := base64.StdEncoding.EncodeToString(rpk.Bytes())
	ra, rb, err := root.SignDevice(jid, "ci-1", rootPub, RoleMember, KindBot)
	if err != nil {
		t.Fatal(err)
	}
	r1, _ := dec(ra)
	r2, _ := dec(rb)
	rootEnc := EncodeIdentity(&Identity{Jid: jid, Device: "ci-1", Kind: KindBot, Role: RoleMember, SigPub: rpk.Bytes(), OrgSig: r1, OrgSigSlh: r2})
	rootAtt, _ := AttestationBytes(jid, "ci-1", rootPub, RoleMember, KindBot, "")
	m, s := root.PublicB64()
	sm, ss := sub.publicRaw()
	out := map[string]any{
		"producer": "go", "domain": domain,
		"root":             map[string]string{"mldsa": m, "slh": s},
		"signingKey":       map[string]string{"id": sub.ID, "mldsaPub": base64.StdEncoding.EncodeToString(sm), "slhPub": base64.StdEncoding.EncodeToString(ss)},
		"certificate":      c,
		"certificateBytes": string(CertificateBytes(c)),
		"renewal":          r,
		"approval": map[string]any{
			"fields":           map[string]string{"jid": jid, "device": "flux-1", "kind": "bot", "role": RolePostOnly, "signer": signer, "sigPub": pub},
			"encoded":          base64.StdEncoding.EncodeToString(enc),
			"attestationBytes": string(att),
		},
		"rootApproval": map[string]any{
			"fields":           map[string]string{"jid": jid, "device": "ci-1", "kind": KindBot, "role": RoleMember, "sigPub": rootPub},
			"encoded":          base64.StdEncoding.EncodeToString(rootEnc),
			"attestationBytes": string(rootAtt),
		},
		"revocation":      rev,
		"revocationBytes": string(RevocationBytes(rev)),
		"times":           map[string]int64{"valid": now, "beforeStart": c.NotBefore - 1, "afterFirstExpiry": c.NotAfter + 1, "afterRenewalExpiry": r.NotAfter},
	}
	b, _ := json.MarshalIndent(out, "", " ")
	if err := os.WriteFile(filepath.Join(vectorDir, "go.json"), append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestVectors(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join(vectorDir, "*.json"))
	have := map[string]bool{}
	for _, f := range files {
		have[filepath.Base(f)] = true
	}
	for _, need := range []string{"ts.json", "go.json", "rust.json"} {
		if !have[need] {
			t.Fatalf("%s/%s is missing", vectorDir, need)
		}
	}
	for _, f := range files {
		t.Run(filepath.Base(f), func(t *testing.T) { checkVector(t, f) })
	}
}

func checkVector(t *testing.T, file string) {
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var v vectorFile
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	root, err := RootPublicFromB64(v.Root["mldsa"], v.Root["slh"])
	if err != nil {
		t.Fatal(err)
	}
	m, _ := base64.StdEncoding.DecodeString(v.SigningKey["mldsaPub"])
	s, _ := base64.StdEncoding.DecodeString(v.SigningKey["slhPub"])
	if SigningKeyID(m, s) != v.SigningKey["id"] || v.Certificate.ID != v.SigningKey["id"] || v.Renewal.ID != v.SigningKey["id"] {
		t.Fatal("id derivation differs")
	}
	if string(CertificateBytes(&v.Certificate)) != v.CertificateBytes {
		t.Fatalf("certificate bytes differ:\n%s\n%s", CertificateBytes(&v.Certificate), v.CertificateBytes)
	}
	if string(RevocationBytes(&v.Revocation)) != v.RevocationBytes {
		t.Fatal("revocation bytes differ")
	}
	for _, c := range []*Certificate{&v.Certificate, &v.Renewal} {
		if err := VerifyCertificate(root, v.Domain, c); err != nil {
			t.Fatal(err)
		}
	}
	wantErr(t, VerifyCertificate(root, "other."+v.Domain, &v.Certificate), "not other.")
	if err := VerifyRevocation(root, v.Domain, &v.Revocation); err != nil {
		t.Fatal(err)
	}
	encoded, _ := base64.StdEncoding.DecodeString(v.Approval.Encoded)
	id, err := DecodeIdentity(encoded)
	if err != nil {
		t.Fatal(err)
	}
	fl := v.Approval.Fields
	if id.Jid != fl["jid"] || id.Device != fl["device"] || id.Kind != fl["kind"] || id.Role != fl["role"] || id.Signer != fl["signer"] || base64.StdEncoding.EncodeToString(id.SigPub) != fl["sigPub"] {
		t.Fatalf("decoded identity differs: %+v", id)
	}
	if string(EncodeIdentity(id)) != string(encoded) {
		t.Fatal("identity encoding differs")
	}
	att, _ := AttestationBytes(id.Jid, id.Device, fl["sigPub"], id.Role, id.Kind, id.Signer)
	if string(att) != v.Approval.AttestationBytes {
		t.Fatal("attestation bytes differ")
	}
	set := NewSigningKeySet(v.Domain, root)
	if err := set.AddCertificate(&v.Certificate); err != nil {
		t.Fatal(err)
	}
	if err := set.ApprovalError(id, v.Times["valid"]); err != nil {
		t.Fatalf("valid: %v", err)
	}
	wantErr(t, set.ApprovalError(id, v.Times["beforeStart"]), "not valid before")
	wantErr(t, set.ApprovalError(id, v.Times["afterFirstExpiry"]), "expired")
	if err := set.AddCertificate(&v.Renewal); err != nil {
		t.Fatal(err)
	}
	if err := set.ApprovalError(id, v.Times["afterFirstExpiry"]); err != nil {
		t.Fatalf("renewed: %v", err)
	}
	wantErr(t, set.ApprovalError(id, v.Times["afterRenewalExpiry"]), "expired")
	member := *id
	member.Role = RoleMember
	// (the newest certificate counts: after the renewal, it decides, also about scope)
	wantErr(t, set.ApprovalError(&member, v.Times["afterFirstExpiry"]), "may not approve")
	if err := set.AddRevocation(&v.Revocation); err != nil {
		t.Fatal(err)
	}
	wantErr(t, set.ApprovalError(id, v.Times["afterFirstExpiry"]), "revoked")
	// the root's approval: its kind is signed too
	rEncoded, _ := base64.StdEncoding.DecodeString(v.RootApproval.Encoded)
	rid, err := DecodeIdentity(rEncoded)
	if err != nil {
		t.Fatal(err)
	}
	rf := v.RootApproval.Fields
	if rid.Jid != rf["jid"] || rid.Device != rf["device"] || rid.Kind != rf["kind"] || roleOrMember(rid.Role) != rf["role"] || rid.Signer != "" || base64.StdEncoding.EncodeToString(rid.SigPub) != rf["sigPub"] {
		t.Fatalf("decoded root approval differs: %+v", rid)
	}
	if string(EncodeIdentity(rid)) != string(rEncoded) {
		t.Fatal("root approval encoding differs")
	}
	if ratt, _ := AttestationBytes(rid.Jid, rid.Device, rf["sigPub"], rid.Role, rid.Kind, ""); string(ratt) != v.RootApproval.AttestationBytes {
		t.Fatal("root attestation bytes differ")
	}
	if err := set.ApprovalError(rid, v.Times["valid"]); err != nil {
		t.Fatalf("root approval: %v", err)
	}
	flipped := *rid
	flipped.Kind = map[string]string{KindUser: KindBot, KindBot: KindUser}[rid.Kind]
	wantErr(t, set.ApprovalError(&flipped, v.Times["valid"]), "signature invalid")
}

func roleOrMember(role string) string {
	if role == "" {
		return RoleMember
	}
	return role
}
