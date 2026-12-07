package client

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"
)

// OrgKey is the organisation's signing key. Device approvals are signatures by it over the device's attestation
// bytes; the portal only verifies them against the public half. It has two halves from two unrelated families, and
// both sign every approval (packages/crypto/src/keys.ts):
//   - ML-DSA-87 (FIPS 204, module lattices, category 5), kept as its 32-byte seed;
//   - SLH-DSA-SHA2-256s (FIPS 205, stateless hash-based, category 5), a 128-byte secret key.
type OrgKey struct {
	mldsa *mldsa87.PrivateKey
	slh   *slhdsa.PrivateKey
}

// attestationContext is the FIPS 204/205 context of org attestations (packages/crypto ATTESTATION_CONTEXT).
var attestationContext = []byte("agentzap-device-attestation")

// orgKeyFileVersion is the only key file version: post-quantum only. v1 (Ed25519) and v2 (hybrid) files are refused.
const orgKeyFileVersion = 3

// errOldKey is returned for key files from before the post-quantum-only release.
var errOldKey = errors.New("org key: this key file is from before the post-quantum-only release of agent-zap (Ed25519 or hybrid). " +
	"Create a new org key in the web app's Org key page and configure the new key file (\"v\": 3)")

// ParseOrgKey accepts the key file the web app's Org key page downloads:
//
//	{"type":"agentzap-org-key","v":3,"org":…,"mldsaSeed":…,"mldsaPub":…,"slhPriv":…,"slhPub":…,"createdAt":…}
//
// with base64 fields. Older files (v1/v2, the dev tool's {slug, priv, pub}, bare Ed25519 keys) are refused.
func ParseOrgKey(s string) (*OrgKey, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty org key")
	}
	if !strings.HasPrefix(s, "{") {
		// a bare base64 Ed25519 seed / PKCS#8 key, as earlier versions accepted
		return nil, errOldKey
	}
	var f struct {
		Type      string `json:"type"`
		V         int    `json:"v"`
		Org       string `json:"org"`
		MldsaSeed string `json:"mldsaSeed"`
		MldsaPub  string `json:"mldsaPub"`
		SlhPriv   string `json:"slhPriv"`
		SlhPub    string `json:"slhPub"`
		// fields of the older formats, to recognise them
		Pkcs8 string          `json:"pkcs8"`
		Priv  string          `json:"priv"`
		Pq    json.RawMessage `json:"pq"`
	}
	if err := json.Unmarshal([]byte(s), &f); err != nil {
		return nil, fmt.Errorf("org key: not a key file: %w", err)
	}
	if f.Pkcs8 != "" || f.Priv != "" || len(f.Pq) > 0 || (f.V != 0 && f.V < orgKeyFileVersion) {
		return nil, errOldKey
	}
	if f.Type != "agentzap-org-key" || f.V != orgKeyFileVersion {
		return nil, fmt.Errorf("org key: expected the web app's key file (type \"agentzap-org-key\", v %d)", orgKeyFileVersion)
	}
	if f.MldsaSeed == "" || f.SlhPriv == "" {
		return nil, errors.New("org key: the key file has no private keys (mldsaSeed, slhPriv)")
	}
	seed, err := base64.StdEncoding.DecodeString(f.MldsaSeed)
	if err != nil || len(seed) != mldsa87.SeedSize {
		return nil, errors.New("org key: mldsaSeed is not 32 bytes of base64 (an ML-DSA-87 seed)")
	}
	var xi [mldsa87.SeedSize]byte
	copy(xi[:], seed)
	_, mk := mldsa87.NewKeyFromSeed(&xi)
	raw, err := base64.StdEncoding.DecodeString(f.SlhPriv)
	if err != nil {
		return nil, errors.New("org key: slhPriv is not base64")
	}
	sk := slhdsa.PrivateKey{ID: slhdsa.SHA2_256s}
	if err := sk.UnmarshalBinary(raw); err != nil {
		return nil, fmt.Errorf("org key: slhPriv is not an SLH-DSA-SHA2-256s secret key: %w", err)
	}
	k := &OrgKey{mldsa: mk, slh: &sk}
	m, sl := k.PublicB64()
	if (f.MldsaPub != "" && f.MldsaPub != m) || (f.SlhPub != "" && f.SlhPub != sl) {
		return nil, errors.New("org key: the key file's public keys do not match its private keys")
	}
	return k, nil
}

// PublicB64 returns both public halves (ML-DSA-87, SLH-DSA-SHA2-256s) in base64, as the portal's orgPub has them.
func (k *OrgKey) PublicB64() (mldsa, slh string) {
	pub := k.slh.PublicKey()
	slhPub, _ := pub.MarshalBinary()
	return base64.StdEncoding.EncodeToString(k.mldsa.Public().(*mldsa87.PublicKey).Bytes()), base64.StdEncoding.EncodeToString(slhPub)
}

// Fingerprint is the org key's fingerprint, as the web app, the CLI and project.json show it.
func (k *OrgKey) Fingerprint() string {
	m, s := k.PublicB64()
	fp, _ := OrgKeyFingerprint(m, s)
	return fp
}

// Device roles (packages/protocol DeviceRole): a member joins MLS groups and reads its rooms; a post-only device
// (a write-only sealed sender such as the inbound-mail bridge) may post sealed messages, but clients refuse to add
// it to any MLS group. The role is part of what the org signs.
// A viewer (a read-only browser) and a custodial device (simple mode's hosted device) are approved in the web app,
// never by the provider, but verifiers here (signing key checks, test vectors) know their bytes.
const (
	RoleMember    = "member"
	RolePostOnly  = "post-only"
	RoleViewer    = "viewer"
	RoleCustodial = "custodial"
)

// ValidateRole accepts the roles the provider approves: "" (member), "member" and "post-only".
func ValidateRole(role string) error {
	if role == RoleViewer || role == RoleCustodial {
		return fmt.Errorf("device role %q is approved in the web app, not by the provider (expected %q or %q)", role, RoleMember, RolePostOnly)
	}
	_, err := roleSuffix(role)
	return err
}

// roleSuffix is appended to the attestation bytes for roles other than member.
func roleSuffix(role string) (string, error) {
	switch role {
	case "", RoleMember:
		return "", nil
	case RolePostOnly, RoleViewer, RoleCustodial:
		return "\nrole=" + role, nil
	}
	return "", fmt.Errorf("unknown device role %q (expected %q or %q)", role, RoleMember, RolePostOnly)
}

// AttestationBytes is what both halves of the org key sign to approve a device (packages/protocol/src/attestation.ts),
// with the role suffix for a non-member role. sigPubB64 is the device's ML-DSA-87 public key.
func AttestationBytes(bareJid, deviceID, sigPubB64, role string) ([]byte, error) {
	suffix, err := roleSuffix(role)
	if err != nil {
		return nil, err
	}
	return []byte("agentzap-device-v3\n" + bareJid + "\n" + deviceID + "\n" + sigPubB64 + suffix), nil
}

// SignDevice returns the two base64 approval signatures for a device with the given role: orgSig (ML-DSA-87) and
// orgSigSlh (SLH-DSA-SHA2-256s), both with the attestation context. SLH-DSA takes about a second.
func (k *OrgKey) SignDevice(bareJid, deviceID, sigPubB64, role string) (orgSig, orgSigSlh string, err error) {
	msg, err := AttestationBytes(bareJid, deviceID, sigPubB64, role)
	if err != nil {
		return "", "", err
	}
	sig := make([]byte, mldsa87.SignatureSize)
	if err := mldsa87.SignTo(k.mldsa, msg, attestationContext, true, sig); err != nil {
		return "", "", err
	}
	slhSig, err := slhdsa.SignRandomized(k.slh, rand.Reader, slhdsa.NewMessage(msg), attestationContext)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(sig), base64.StdEncoding.EncodeToString(slhSig), nil
}

// OrgKeyFingerprint covers both halves of the org key (packages/protocol orgKeyFingerprint): the SHA-256 of
// "agentzap-orgkey-v3" || 0x00 || ML-DSA-87 public key || SLH-DSA public key, first 32 hex characters in groups of
// four.
func OrgKeyFingerprint(mldsaB64, slhB64 string) (string, error) {
	h := sha256.New()
	h.Write([]byte("agentzap-orgkey-v3"))
	h.Write([]byte{0})
	for _, s := range []string{mldsaB64, slhB64} {
		raw, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return "", err
		}
		h.Write(raw)
	}
	return group(hex.EncodeToString(h.Sum(nil))[:32]), nil
}

// Fingerprint is what the CLI, the web app and the portal show for a device key: the first 32 hex characters of the
// SHA-256 of the raw key, in groups of four (packages/protocol keyFingerprint).
func Fingerprint(pubB64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(raw)
	return group(hex.EncodeToString(h[:])[:32]), nil
}

func group(x string) string {
	parts := make([]string, 0, len(x)/4)
	for i := 0; i < len(x); i += 4 {
		parts = append(parts, x[i:i+4])
	}
	return strings.Join(parts, " ")
}

// NormalizeFingerprint accepts "4782 2f06 …", "47822f06…" or with colons/dashes, and returns the grouped form.
func NormalizeFingerprint(s string) (string, error) {
	x := strings.ToLower(strings.NewReplacer(" ", "", ":", "", "-", "").Replace(strings.TrimSpace(s)))
	if len(x) != 32 {
		return "", fmt.Errorf("a key fingerprint has 32 hex characters (as `agentzap login` prints it), got %d", len(x))
	}
	if _, err := hex.DecodeString(x); err != nil {
		return "", errors.New("a key fingerprint is hexadecimal")
	}
	return group(x), nil
}
