package client

// Signing keys: sub-keys of the organisation key for day-to-day device approvals (docs/signing-keys.md in the
// agent-zap repository; packages/protocol/src/signing-keys.ts and packages/crypto/src/signing-keys.ts).
//
// The root org key (both halves) certifies a sub-key (its own ML-DSA-87 + SLH-DSA-SHA2-256s pair) for a limited time
// and scope. A device approved by the sub-key names it; verifiers accept it only with the newest root-signed
// certificate for that id, valid now, whose scope allows the device's role and kind, and no root-signed revocation of
// the id. Certificates and revocations verify only against the root, so a sub-key can never certify another.

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"
)

var (
	certificateContext = []byte("agentzap-signing-key-certificate")
	revocationContext  = []byte("agentzap-signing-key-revocation")
	signingKeyIDRe     = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// AllRoles and AllKinds in their canonical order (the order a certificate's scope lists them in).
var (
	AllRoles = []string{RoleMember, RolePostOnly, RoleViewer, RoleCustodial}
	AllKinds = []string{"user", "bot"}
)

const (
	// SigningKeyMaxValidity is the longest validity a verifier accepts: a year, plus a day for a backdated start.
	SigningKeyMaxValidity = 366 * 86400
	slhPubLen             = 64
)

// SigningKeyID is the hex of the first 16 bytes of SHA-256("agentzap-signing-key-v1" || 0x00 || mldsaPub || slhPub).
func SigningKeyID(mldsaPub, slhPub []byte) string {
	h := sha256.New()
	h.Write([]byte("agentzap-signing-key-v1"))
	h.Write([]byte{0})
	h.Write(mldsaPub)
	h.Write(slhPub)
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// ValidSigningKeyName: 1–128 bytes of UTF-8 without control characters (one line of the signed bytes).
func ValidSigningKeyName(name string) bool {
	if len(name) < 1 || len(name) > 128 || !utf8.ValidString(name) {
		return false
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// Certificate is a root-signed certificate for a signing key (its JSON form).
type Certificate struct {
	V         int      `json:"v"`
	Domain    string   `json:"domain"`
	ID        string   `json:"id"`
	Mldsa     string   `json:"mldsa"`
	Slh       string   `json:"slh"`
	Name      string   `json:"name"`
	Roles     []string `json:"roles"`
	Kinds     []string `json:"kinds"`
	NotBefore int64    `json:"notBefore"`
	NotAfter  int64    `json:"notAfter"`
	IssuedAt  int64    `json:"issuedAt"`
	Sig       string   `json:"sig"`
	SigSlh    string   `json:"sigSlh"`
}

// Revocation is a root-signed revocation of a signing key.
type Revocation struct {
	V         int    `json:"v"`
	Domain    string `json:"domain"`
	ID        string `json:"id"`
	RevokedAt int64  `json:"revokedAt"`
	Sig       string `json:"sig"`
	SigSlh    string `json:"sigSlh"`
}

// CertificateBytes is what both halves of the root key sign for a certificate.
func CertificateBytes(c *Certificate) []byte {
	return []byte(strings.Join([]string{
		"agentzap-signing-key-cert-v1",
		"domain=" + c.Domain,
		"id=" + c.ID,
		"mldsa=" + c.Mldsa,
		"slh=" + c.Slh,
		"name=" + c.Name,
		"roles=" + strings.Join(c.Roles, ","),
		"kinds=" + strings.Join(c.Kinds, ","),
		"notBefore=" + strconv.FormatInt(c.NotBefore, 10),
		"notAfter=" + strconv.FormatInt(c.NotAfter, 10),
		"issuedAt=" + strconv.FormatInt(c.IssuedAt, 10),
	}, "\n"))
}

// RevocationBytes is what both halves of the root key sign for a revocation.
func RevocationBytes(r *Revocation) []byte {
	return []byte(strings.Join([]string{
		"agentzap-signing-key-revocation-v1",
		"domain=" + r.Domain,
		"id=" + r.ID,
		"revokedAt=" + strconv.FormatInt(r.RevokedAt, 10),
	}, "\n"))
}

// canonical: non-empty, every entry known, in the order of `all`, no repeats.
func canonical(all, list []string) bool {
	if len(list) == 0 {
		return false
	}
	last := -1
	for _, x := range list {
		i := slices.Index(all, x)
		if i <= last {
			return false
		}
		last = i
	}
	return true
}

func validSeconds(s int64) bool { return s >= 0 && s <= 1<<40 }

// certificateShapeError: the structural rules before any signature is checked.
func certificateShapeError(c *Certificate) error {
	switch {
	case c.V != 1:
		return errors.New("malformed certificate: version")
	case len(c.Domain) < 1 || len(c.Domain) > 253:
		return errors.New("malformed certificate: domain")
	case !signingKeyIDRe.MatchString(c.ID):
		return errors.New("malformed certificate: id")
	case !ValidSigningKeyName(c.Name):
		return errors.New("malformed certificate: name: 1–128 bytes, no control characters")
	case !canonical(AllRoles, c.Roles):
		return errors.New("malformed certificate: roles: non-empty, canonical order")
	case !canonical(AllKinds, c.Kinds):
		return errors.New("malformed certificate: kinds: non-empty, canonical order")
	case !validSeconds(c.NotBefore) || !validSeconds(c.NotAfter) || !validSeconds(c.IssuedAt):
		return errors.New("malformed certificate: times")
	}
	mldsa, err1 := base64.StdEncoding.DecodeString(c.Mldsa)
	slh, err2 := base64.StdEncoding.DecodeString(c.Slh)
	if err1 != nil || err2 != nil {
		return errors.New("malformed certificate: keys are not base64")
	}
	if len(mldsa) != mldsa87.PublicKeySize || len(slh) != slhPubLen {
		return errors.New("malformed certificate: wrong key sizes")
	}
	if SigningKeyID(mldsa, slh) != c.ID {
		return errors.New("certificate id does not match its keys")
	}
	if c.NotAfter <= c.NotBefore {
		return errors.New("certificate ends before it starts")
	}
	if c.NotAfter-c.NotBefore > SigningKeyMaxValidity {
		return errors.New("certificate is valid for more than a year")
	}
	return nil
}

// RootPublic is the root org key's public halves, as a verifier pins them.
type RootPublic struct {
	Mldsa []byte
	Slh   []byte
}

// RootPublicFromB64 decodes the portal's orgPub form.
func RootPublicFromB64(mldsa, slh string) (RootPublic, error) {
	m, err1 := base64.StdEncoding.DecodeString(mldsa)
	s, err2 := base64.StdEncoding.DecodeString(slh)
	if err1 != nil || err2 != nil {
		return RootPublic{}, errors.New("org public key is not base64")
	}
	return RootPublic{Mldsa: m, Slh: s}, nil
}

// verifyBothSigs: both signatures must verify; malformed keys or signatures are a failure.
func verifyBothSigs(mldsaPub, slhPub, msg, ctx []byte, sigB64, sigSlhB64 string) bool {
	sig, err1 := base64.StdEncoding.DecodeString(sigB64)
	sigSlh, err2 := base64.StdEncoding.DecodeString(sigSlhB64)
	if err1 != nil || err2 != nil || len(slhPub) != slhPubLen {
		return false
	}
	var mpk mldsa87.PublicKey
	if err := mpk.UnmarshalBinary(mldsaPub); err != nil {
		return false
	}
	if !mldsa87.Verify(&mpk, msg, ctx, sig) {
		return false
	}
	spk := slhdsa.PublicKey{ID: slhdsa.SHA2_256s}
	if err := spk.UnmarshalBinary(slhPub); err != nil {
		return false
	}
	return slhdsa.Verify(&spk, slhdsa.NewMessage(msg), sigSlh, ctx)
}

// VerifyCertificate checks that the root key signed a well-formed certificate for `domain` (not its validity window:
// see SigningKeySet).
func VerifyCertificate(root RootPublic, domain string, c *Certificate) error {
	if err := certificateShapeError(c); err != nil {
		return err
	}
	if c.Domain != domain {
		return fmt.Errorf("certificate is for %s, not %s", c.Domain, domain)
	}
	if !verifyBothSigs(root.Mldsa, root.Slh, CertificateBytes(c), certificateContext, c.Sig, c.SigSlh) {
		return errors.New("certificate is not signed by the organisation key")
	}
	return nil
}

// VerifyRevocation checks that the root key signed a revocation for `domain`.
func VerifyRevocation(root RootPublic, domain string, r *Revocation) error {
	if r.V != 1 || !signingKeyIDRe.MatchString(r.ID) || !validSeconds(r.RevokedAt) || len(r.Domain) < 1 || len(r.Domain) > 253 {
		return errors.New("malformed revocation")
	}
	if r.Domain != domain {
		return fmt.Errorf("revocation is for %s, not %s", r.Domain, domain)
	}
	if !verifyBothSigs(root.Mldsa, root.Slh, RevocationBytes(r), revocationContext, r.Sig, r.SigSlh) {
		return errors.New("revocation is not signed by the organisation key")
	}
	return nil
}

// CertificateStatus is "active", "expired" or "not-yet-valid" at `now` (Unix seconds).
func CertificateStatus(c *Certificate, now int64) string {
	switch {
	case now < c.NotBefore:
		return "not-yet-valid"
	case now >= c.NotAfter:
		return "expired"
	}
	return "active"
}

func kindOrUser(kind string) string {
	if kind == "" {
		return "user"
	}
	return kind
}

// permitError: whether a certificate lets its key approve a device of this role and kind at `now`.
func permitError(c *Certificate, role, kind string, now int64) error {
	if role == "" {
		role = RoleMember
	}
	kind = kindOrUser(kind)
	switch CertificateStatus(c, now) {
	case "expired":
		return fmt.Errorf("the signing key %q (%s) expired on %s; renew it with the root key (web app → Organisation key → Signing keys, or `agentzap admin signing-key renew`)",
			c.Name, c.ID, time.Unix(c.NotAfter, 0).UTC().Format(time.RFC3339))
	case "not-yet-valid":
		return fmt.Errorf("the signing key %q (%s) is not valid before %s", c.Name, c.ID, time.Unix(c.NotBefore, 0).UTC().Format(time.RFC3339))
	}
	if !slices.Contains(c.Roles, role) || !slices.Contains(c.Kinds, kind) {
		return fmt.Errorf("the signing key %q (%s) may not approve a %s device as %s (its scope: roles %s; kinds %s)",
			c.Name, c.ID, kind, role, strings.Join(c.Roles, ", "), strings.Join(c.Kinds, ", "))
	}
	return nil
}

// SigningKeySet is what a verifier knows about one org's signing keys: the newest root-signed certificate per id and
// every root-signed revocation. It only grows.
type SigningKeySet struct {
	Domain  string
	Root    RootPublic
	certs   map[string]*Certificate
	revoked map[string]*Revocation
}

func NewSigningKeySet(domain string, root RootPublic) *SigningKeySet {
	return &SigningKeySet{Domain: domain, Root: root, certs: map[string]*Certificate{}, revoked: map[string]*Revocation{}}
}

// AddCertificate keeps the certificate if the root signed it and it is newer than the one known for its id.
func (s *SigningKeySet) AddCertificate(c *Certificate) error {
	if have := s.certs[c.ID]; have != nil && have.IssuedAt >= c.IssuedAt {
		return nil
	}
	if err := VerifyCertificate(s.Root, s.Domain, c); err != nil {
		return err
	}
	cc := *c
	s.certs[c.ID] = &cc
	return nil
}

// AddRevocation keeps the revocation if the root signed it.
func (s *SigningKeySet) AddRevocation(r *Revocation) error {
	if err := VerifyRevocation(s.Root, s.Domain, r); err != nil {
		return err
	}
	if s.revoked[r.ID] == nil {
		rr := *r
		s.revoked[r.ID] = &rr
	}
	return nil
}

// Certificate is the newest certificate known for the id.
func (s *SigningKeySet) Certificate(id string) *Certificate { return s.certs[id] }

// Revoked tells whether a revocation of the id is known.
func (s *SigningKeySet) Revoked(id string) bool { return s.revoked[id] != nil }

// SignerError: whether the sub-key may approve a device of this role and kind at `now`.
func (s *SigningKeySet) SignerError(id, role, kind string, now int64) error {
	if s.revoked[id] != nil {
		return errors.New("signing key revoked")
	}
	c := s.certs[id]
	if c == nil {
		return errors.New("unknown signing key")
	}
	return permitError(c, role, kind, now)
}

// ApprovalError checks a device identity's approval at `now`: by the root directly, or by a signing key of this set.
func (s *SigningKeySet) ApprovalError(id *Identity, now int64) error {
	if !strings.HasSuffix(id.Jid, "@"+s.Domain) || strings.Contains(id.Jid, "/") {
		return errors.New("not this organisation")
	}
	sigPub := base64.StdEncoding.EncodeToString(id.SigPub)
	sig, sigSlh := base64.StdEncoding.EncodeToString(id.OrgSig), base64.StdEncoding.EncodeToString(id.OrgSigSlh)
	if id.Signer == "" {
		msg, err := AttestationBytes(id.Jid, id.Device, sigPub, id.Role)
		if err != nil {
			return err
		}
		if !verifyBothSigs(s.Root.Mldsa, s.Root.Slh, msg, attestationContext, sig, sigSlh) {
			return errors.New("org attestation signature invalid")
		}
		return nil
	}
	if err := s.SignerError(id.Signer, id.Role, id.Kind, now); err != nil {
		return err
	}
	c := s.certs[id.Signer]
	msg, err := SignerAttestationBytes(id.Jid, id.Device, sigPub, id.Role, id.Kind, id.Signer)
	if err != nil {
		return err
	}
	mpk, _ := base64.StdEncoding.DecodeString(c.Mldsa)
	spk, _ := base64.StdEncoding.DecodeString(c.Slh)
	if !verifyBothSigs(mpk, spk, msg, attestationContext, sig, sigSlh) {
		return errors.New("signing key's attestation signature invalid")
	}
	return nil
}

// SignerAttestationBytes is what a signing key signs to approve a device: the root attestation bytes, then the kind
// and the signer's id.
func SignerAttestationBytes(bareJid, deviceID, sigPubB64, role, kind, signer string) ([]byte, error) {
	b, err := AttestationBytes(bareJid, deviceID, sigPubB64, role)
	if err != nil {
		return nil, err
	}
	kind = kindOrUser(kind)
	if kind != "user" && kind != "bot" {
		return nil, fmt.Errorf("unknown device kind %q", kind)
	}
	return append(b, []byte("\nkind="+kind+"\nsigner="+signer)...), nil
}

// Identity is a decoded device identity (packages/protocol attestation.ts encodeIdentity).
type Identity struct {
	Jid, Device, Kind, Role, Signer string
	SigPub, OrgSig, OrgSigSlh       []byte
}

const (
	flagBot       = 1
	flagPostOnly  = 2
	flagViewer    = 4
	flagCustodial = 8
	flagSigner    = 16
)

// DecodeIdentity decodes the binary identity: "AZ", 3, flags, then five (six with a signer) u32-length fields.
func DecodeIdentity(b []byte) (*Identity, error) {
	if len(b) <= 4 || b[0] != 'A' || b[1] != 'Z' || b[2] != 3 {
		return nil, errors.New("not a v3 device identity")
	}
	flags := b[3]
	var fields [][]byte
	for o := 4; o < len(b); {
		if o+4 > len(b) {
			return nil, errors.New("truncated identity")
		}
		n := int(binary.BigEndian.Uint32(b[o:]))
		if n > len(b)-o-4 {
			return nil, errors.New("truncated identity")
		}
		fields = append(fields, b[o+4:o+4+n])
		o += 4 + n
	}
	signed := flags&flagSigner != 0
	want := 5
	if signed {
		want = 6
	}
	roleBits := flags & (flagPostOnly | flagViewer | flagCustodial)
	if len(fields) != want || flags&^(flagBot|flagPostOnly|flagViewer|flagCustodial|flagSigner) != 0 || roleBits&(roleBits-1) != 0 {
		return nil, errors.New("bad identity")
	}
	id := &Identity{Jid: string(fields[0]), Device: string(fields[1]), SigPub: fields[2], OrgSig: fields[3], OrgSigSlh: fields[4], Kind: "user", Role: RoleMember}
	if flags&flagBot != 0 {
		id.Kind = "bot"
	}
	switch roleBits {
	case flagPostOnly:
		id.Role = RolePostOnly
	case flagViewer:
		id.Role = RoleViewer
	case flagCustodial:
		id.Role = RoleCustodial
	}
	if signed {
		id.Signer = string(fields[5])
		if !signingKeyIDRe.MatchString(id.Signer) {
			return nil, errors.New("bad identity: signer")
		}
	}
	return id, nil
}

// EncodeIdentity is the inverse of DecodeIdentity.
func EncodeIdentity(id *Identity) []byte {
	var flags byte
	if id.Kind == "bot" {
		flags |= flagBot
	}
	switch id.Role {
	case RolePostOnly:
		flags |= flagPostOnly
	case RoleViewer:
		flags |= flagViewer
	case RoleCustodial:
		flags |= flagCustodial
	}
	fields := [][]byte{[]byte(id.Jid), []byte(id.Device), id.SigPub, id.OrgSig, id.OrgSigSlh}
	if id.Signer != "" {
		flags |= flagSigner
		fields = append(fields, []byte(id.Signer))
	}
	out := []byte{'A', 'Z', 3, flags}
	for _, f := range fields {
		out = binary.BigEndian.AppendUint32(out, uint32(len(f)))
		out = append(out, f...)
	}
	return out
}

// ---- keys that sign -----------------------------------------------------------------------------------------------

func signBoth(mk *mldsa87.PrivateKey, sk *slhdsa.PrivateKey, msg, ctx []byte) (string, string, error) {
	sig := make([]byte, mldsa87.SignatureSize)
	if err := mldsa87.SignTo(mk, msg, ctx, true, sig); err != nil {
		return "", "", err
	}
	slhSig, err := slhdsa.SignRandomized(sk, rand.Reader, slhdsa.NewMessage(msg), ctx)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(sig), base64.StdEncoding.EncodeToString(slhSig), nil
}

// SignCertificate: the root key signs a certificate (sets Sig and SigSlh).
func (k *OrgKey) SignCertificate(c *Certificate) error {
	if err := certificateShapeError(c); err != nil {
		return err
	}
	var err error
	c.Sig, c.SigSlh, err = signBoth(k.mldsa, k.slh, CertificateBytes(c), certificateContext)
	return err
}

// SignRevocation: the root key revokes a signing key.
func (k *OrgKey) SignRevocation(domain, id string, revokedAt int64) (*Revocation, error) {
	r := &Revocation{V: 1, Domain: domain, ID: id, RevokedAt: revokedAt}
	var err error
	r.Sig, r.SigSlh, err = signBoth(k.mldsa, k.slh, RevocationBytes(r), revocationContext)
	return r, err
}

// SigningKey is a sub-key file: the sub-key's two private halves and the certificate the root signed for it.
type SigningKey struct {
	ID, Name, Org, Domain string
	seed                  [mldsa87.SeedSize]byte
	mldsa                 *mldsa87.PrivateKey
	slh                   *slhdsa.PrivateKey
	// Cert is the certificate the approvals are checked against: the file's, or a newer one from the portal
	// (UseCertificate)
	Cert Certificate
}

// GenerateSigningKey makes a fresh sub-key (not yet certified: set Cert, e.g. with NewCertificate and SignCertificate).
func GenerateSigningKey(org, domain, name string) (*SigningKey, error) {
	k := &SigningKey{Name: name, Org: org, Domain: domain}
	if _, err := rand.Read(k.seed[:]); err != nil {
		return nil, err
	}
	_, k.mldsa = mldsa87.NewKeyFromSeed(&k.seed)
	_, sk, err := slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_256s)
	if err != nil {
		return nil, err
	}
	k.slh = &sk
	m, s := k.publicRaw()
	k.ID = SigningKeyID(m, s)
	return k, nil
}

func (k *SigningKey) publicRaw() (mldsa, slh []byte) {
	pub := k.slh.PublicKey()
	s, _ := pub.MarshalBinary()
	return k.mldsa.Public().(*mldsa87.PublicKey).Bytes(), s
}

// NewCertificate is an unsigned certificate for this key: valid from 5 minutes before now for `days` days.
func (k *SigningKey) NewCertificate(roles, kinds []string, days int, now time.Time) (*Certificate, error) {
	if days < 1 || days > 365 {
		return nil, errors.New("validity: 1–365 days")
	}
	m, s := k.publicRaw()
	t := now.Unix()
	c := &Certificate{
		V: 1, Domain: k.Domain, ID: k.ID, Mldsa: base64.StdEncoding.EncodeToString(m), Slh: base64.StdEncoding.EncodeToString(s), Name: k.Name,
		Roles: roles, Kinds: kinds, NotBefore: t - 300, NotAfter: t + int64(days)*86400, IssuedAt: t,
	}
	return c, certificateShapeError(c)
}

// File is the sub-key file (docs/signing-keys.md, "Key file"). It holds the private halves: never log it.
func (k *SigningKey) File(createdAt time.Time) ([]byte, error) {
	m, s := k.publicRaw()
	priv, err := k.slh.MarshalBinary()
	if err != nil {
		return nil, err
	}
	enc := base64.StdEncoding.EncodeToString
	return json.MarshalIndent(map[string]any{
		"type": "agentzap-signing-key", "v": 1, "org": k.Org, "domain": k.Domain, "id": k.ID, "name": k.Name,
		"mldsaSeed": enc(k.seed[:]), "mldsaPub": enc(m), "slhPriv": enc(priv), "slhPub": enc(s),
		"certificate": k.Cert, "createdAt": createdAt.UTC().Format(time.RFC3339),
	}, "", "  ")
}

// UseCertificate switches to a newer certificate for the same key (e.g. a renewal the portal serves), after checking
// that the root signed it.
func (k *SigningKey) UseCertificate(root RootPublic, c *Certificate) error {
	if c.ID != k.ID {
		return errors.New("certificate is for another signing key")
	}
	if err := VerifyCertificate(root, k.Domain, c); err != nil {
		return err
	}
	if c.IssuedAt > k.Cert.IssuedAt {
		k.Cert = *c
	}
	return nil
}

// SignDevice approves a device with the sub-key, after checking its certificate allows it at `now`: both halves sign
// SignerAttestationBytes. Returns both signatures and the signer id the approval names.
func (k *SigningKey) SignDevice(bareJid, deviceID, sigPubB64, role, kind string, now time.Time) (orgSig, orgSigSlh, signer string, err error) {
	if err := permitError(&k.Cert, role, kind, now.Unix()); err != nil {
		return "", "", "", err
	}
	msg, err := SignerAttestationBytes(bareJid, deviceID, sigPubB64, role, kind, k.ID)
	if err != nil {
		return "", "", "", err
	}
	orgSig, orgSigSlh, err = signBoth(k.mldsa, k.slh, msg, attestationContext)
	return orgSig, orgSigSlh, k.ID, err
}

// signDeviceUnchecked signs without the certificate check (tests: a verifier must refuse what this makes).
func (k *SigningKey) signDeviceUnchecked(bareJid, deviceID, sigPubB64, role, kind string) (string, string, error) {
	msg, err := SignerAttestationBytes(bareJid, deviceID, sigPubB64, role, kind, k.ID)
	if err != nil {
		return "", "", err
	}
	return signBoth(k.mldsa, k.slh, msg, attestationContext)
}

// ParseSigningKey accepts the sub-key file the web app and `agentzap admin signing-key create` write:
//
//	{"type":"agentzap-signing-key","v":1,"org":…,"domain":…,"id":…,"name":…,"mldsaSeed":…,"mldsaPub":…,
//	 "slhPriv":…,"slhPub":…,"certificate":{…},"createdAt":…}
func ParseSigningKey(s string) (*SigningKey, error) {
	var f struct {
		Type        string          `json:"type"`
		V           int             `json:"v"`
		Org         string          `json:"org"`
		Domain      string          `json:"domain"`
		ID          string          `json:"id"`
		Name        string          `json:"name"`
		MldsaSeed   string          `json:"mldsaSeed"`
		MldsaPub    string          `json:"mldsaPub"`
		SlhPriv     string          `json:"slhPriv"`
		SlhPub      string          `json:"slhPub"`
		Certificate json.RawMessage `json:"certificate"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(s)), &f); err != nil {
		return nil, fmt.Errorf("signing key: not a key file: %w", err)
	}
	if f.Type != "agentzap-signing-key" || f.V != 1 {
		return nil, errors.New("signing key: expected a signing key file (type \"agentzap-signing-key\", v 1)")
	}
	seed, err := base64.StdEncoding.DecodeString(f.MldsaSeed)
	if err != nil || len(seed) != mldsa87.SeedSize {
		return nil, errors.New("signing key: mldsaSeed is not 32 bytes of base64 (an ML-DSA-87 seed)")
	}
	k := &SigningKey{Name: f.Name, Org: f.Org, Domain: f.Domain}
	copy(k.seed[:], seed)
	_, k.mldsa = mldsa87.NewKeyFromSeed(&k.seed)
	raw, err := base64.StdEncoding.DecodeString(f.SlhPriv)
	if err != nil {
		return nil, errors.New("signing key: slhPriv is not base64")
	}
	sk := slhdsa.PrivateKey{ID: slhdsa.SHA2_256s}
	if err := sk.UnmarshalBinary(raw); err != nil {
		return nil, errors.New("signing key: slhPriv is not an SLH-DSA-SHA2-256s secret key")
	}
	k.slh = &sk
	m, sl := k.publicRaw()
	if f.MldsaPub != base64.StdEncoding.EncodeToString(m) || f.SlhPub != base64.StdEncoding.EncodeToString(sl) {
		return nil, errors.New("signing key: the key file's public keys do not match its private keys")
	}
	k.ID = SigningKeyID(m, sl)
	if f.ID != k.ID {
		return nil, errors.New("signing key: the key file's id does not match its keys")
	}
	if len(f.Certificate) == 0 {
		return nil, errors.New("signing key: the key file has no certificate")
	}
	dec := json.NewDecoder(bytes.NewReader(f.Certificate))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&k.Cert); err != nil {
		return nil, fmt.Errorf("signing key: malformed certificate: %w", err)
	}
	if err := certificateShapeError(&k.Cert); err != nil {
		return nil, fmt.Errorf("signing key: %w", err)
	}
	if k.Cert.ID != k.ID || k.Cert.Domain != f.Domain {
		return nil, errors.New("signing key: the embedded certificate is for another key or organisation")
	}
	return k, nil
}

// ApprovalKey is what the provider approves devices with: the root org key, or a signing key.
type ApprovalKey struct {
	Root    *OrgKey
	Signing *SigningKey
}

// ParseApprovalKey accepts either key file, told apart by its "type".
func ParseApprovalKey(s string) (*ApprovalKey, error) {
	var probe struct {
		Type string `json:"type"`
	}
	if t := strings.TrimSpace(s); strings.HasPrefix(t, "{") && json.Unmarshal([]byte(t), &probe) == nil && probe.Type == "agentzap-signing-key" {
		k, err := ParseSigningKey(t)
		if err != nil {
			return nil, err
		}
		return &ApprovalKey{Signing: k}, nil
	}
	k, err := ParseOrgKey(s)
	if err != nil {
		return nil, err
	}
	return &ApprovalKey{Root: k}, nil
}

// Describe names the key in messages (never its private halves).
func (a *ApprovalKey) Describe() string {
	if a.Signing != nil {
		return fmt.Sprintf("signing key %q (%s)", a.Signing.Name, a.Signing.ID)
	}
	return "org key " + a.Root.Fingerprint()
}
