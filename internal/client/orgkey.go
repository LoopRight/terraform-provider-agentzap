package client

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/slhdsa"
)

// OrgKey is the organisation's signing key. Device approvals are signatures by it over the device's attestation
// bytes; the portal only verifies them against the public half. An upgraded (hybrid, post-quantum) key also has an
// ML-DSA-65 and an SLH-DSA-SHA2-128s half: v2 approvals carry all three signatures (docs/post-quantum.md).
type OrgKey struct {
	priv ed25519.PrivateKey
	pq   *orgPqKey
}

type orgPqKey struct {
	mldsa *mldsa65.PrivateKey
	slh   *slhdsa.PrivateKey
}

// PQ_CONTEXT is the FIPS 204/205 context of org attestations (packages/crypto PQ_ATTESTATION_CONTEXT).
var pqContext = []byte("agentzap-device-attestation")

func parsePq(mldsaSeedB64, slhPrivB64 string) (*orgPqKey, error) {
	seed, err := base64.StdEncoding.DecodeString(mldsaSeedB64)
	if err != nil || len(seed) != mldsa65.SeedSize {
		return nil, errors.New("org key: the ML-DSA-65 seed is not 32 bytes of base64")
	}
	var s [mldsa65.SeedSize]byte
	copy(s[:], seed)
	_, mk := mldsa65.NewKeyFromSeed(&s)
	raw, err := base64.StdEncoding.DecodeString(slhPrivB64)
	if err != nil {
		return nil, errors.New("org key: the SLH-DSA key is not base64")
	}
	sk := slhdsa.PrivateKey{ID: slhdsa.SHA2_128s}
	if err := sk.UnmarshalBinary(raw); err != nil {
		return nil, fmt.Errorf("org key: SLH-DSA-SHA2-128s secret key: %w", err)
	}
	return &orgPqKey{mldsa: mk, slh: &sk}, nil
}

// HasPq reports whether the key has its post-quantum halves.
func (k *OrgKey) HasPq() bool { return k.pq != nil }

// PqPublicB64 returns the post-quantum public halves (ML-DSA-65, SLH-DSA) as the portal stores them.
func (k *OrgKey) PqPublicB64() (mldsa, slh string) {
	if k.pq == nil {
		return "", ""
	}
	pub := k.pq.slh.PublicKey()
	slhPub, _ := pub.MarshalBinary()
	return base64.StdEncoding.EncodeToString(k.pq.mldsa.Public().(*mldsa65.PublicKey).Bytes()), base64.StdEncoding.EncodeToString(slhPub)
}

// AttestationBytesV2 is what all three halves of a hybrid org key sign (packages/protocol/src/attestation.ts),
// with the role suffix for a non-member role.
func AttestationBytesV2(bareJid, deviceID, sigPubB64, sigPubPqB64, role string) ([]byte, error) {
	suffix, err := roleSuffix(role)
	if err != nil {
		return nil, err
	}
	return []byte("agentzap-device-v2\n" + bareJid + "\n" + deviceID + "\n" + sigPubB64 + "\n" + sigPubPqB64 + suffix), nil
}

// SignDeviceV2 returns the three base64 signatures (Ed25519, ML-DSA-65, SLH-DSA) of a v2 approval for the given
// role. SLH-DSA takes about a second.
func (k *OrgKey) SignDeviceV2(bareJid, deviceID, sigPubB64, sigPubPqB64, role string) (orgSig, orgSigPq, orgSigSlh string, err error) {
	if k.pq == nil {
		return "", "", "", errors.New("the org key has no post-quantum halves: use the upgraded key file")
	}
	msg, err := AttestationBytesV2(bareJid, deviceID, sigPubB64, sigPubPqB64, role)
	if err != nil {
		return "", "", "", err
	}
	pqSig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(k.pq.mldsa, msg, pqContext, true, pqSig); err != nil {
		return "", "", "", err
	}
	slhSig, err := slhdsa.SignRandomized(k.pq.slh, rand.Reader, slhdsa.NewMessage(msg), pqContext)
	if err != nil {
		return "", "", "", err
	}
	enc := base64.StdEncoding.EncodeToString
	return enc(ed25519.Sign(k.priv, msg)), enc(pqSig), enc(slhSig), nil
}

// FingerprintV2 covers all three halves of a hybrid org key (packages/protocol keyFingerprintV2).
func FingerprintV2(pubB64, mldsaB64, slhB64 string) (string, error) {
	h := sha256.New()
	h.Write([]byte("agentzap-orgkey-v2"))
	h.Write([]byte{0})
	for _, s := range []string{pubB64, mldsaB64, slhB64} {
		raw, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return "", err
		}
		h.Write(raw)
	}
	x := hex.EncodeToString(h.Sum(nil))[:32]
	parts := make([]string, 0, 8)
	for i := 0; i < len(x); i += 4 {
		parts = append(parts, x[i:i+4])
	}
	return strings.Join(parts, " "), nil
}

// pkcs8Prefix wraps a raw 32-byte Ed25519 seed as PKCS#8 (RFC 8410), as the web app's key file stores it.
var pkcs8Prefix = []byte{0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20}

// ParseOrgKey accepts the key file the web app's Org key page downloads ({"type":"agentzap-org-key","pkcs8":…}),
// the dev tool's file ({"priv": base64 seed}), or a bare base64 seed / PKCS#8 / 64-byte private key.
func ParseOrgKey(s string) (*OrgKey, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty org key")
	}
	var raw []byte
	if strings.HasPrefix(s, "{") {
		var f struct {
			Type  string `json:"type"`
			Pkcs8 string `json:"pkcs8"`
			Priv  string `json:"priv"`
			Pub   string `json:"pub"`
			// the web app's upgraded key file
			Pq *struct {
				MldsaSeed string `json:"mldsaSeed"`
				MldsaPub  string `json:"mldsaPub"`
				SlhPriv   string `json:"slhPriv"`
				SlhPub    string `json:"slhPub"`
			} `json:"pq"`
			// the dev tool's upgraded key file
			MldsaSeed string `json:"mldsaSeed"`
			SlhPriv   string `json:"slhPriv"`
		}
		if err := json.Unmarshal([]byte(s), &f); err != nil {
			return nil, fmt.Errorf("org key: not a key file: %w", err)
		}
		switch {
		case f.Pkcs8 != "":
			s = f.Pkcs8
		case f.Priv != "":
			s = f.Priv
		default:
			return nil, errors.New("org key: the key file has no private key (pkcs8 or priv)")
		}
		k, err := ParseOrgKey(s)
		if err != nil {
			return nil, err
		}
		if f.Pub != "" && f.Pub != k.PublicKeyB64() {
			return nil, errors.New("org key: the key file's public key does not match its private key")
		}
		switch {
		case f.Pq != nil:
			if k.pq, err = parsePq(f.Pq.MldsaSeed, f.Pq.SlhPriv); err != nil {
				return nil, err
			}
			if m, sl := k.PqPublicB64(); (f.Pq.MldsaPub != "" && m != f.Pq.MldsaPub) || (f.Pq.SlhPub != "" && sl != f.Pq.SlhPub) {
				return nil, errors.New("org key: the key file's post-quantum public keys do not match its private keys")
			}
		case f.MldsaSeed != "" && f.SlhPriv != "":
			if k.pq, err = parsePq(f.MldsaSeed, f.SlhPriv); err != nil {
				return nil, err
			}
		}
		return k, nil
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		if raw, err = base64.RawURLEncoding.DecodeString(s); err != nil {
			return nil, errors.New("org key: expected a key file (JSON) or base64")
		}
	}
	switch {
	case len(raw) == 48 && bytes.Equal(raw[:16], pkcs8Prefix):
		return &OrgKey{priv: ed25519.NewKeyFromSeed(raw[16:])}, nil
	case len(raw) == ed25519.SeedSize:
		return &OrgKey{priv: ed25519.NewKeyFromSeed(raw)}, nil
	case len(raw) == ed25519.PrivateKeySize:
		return &OrgKey{priv: ed25519.PrivateKey(raw)}, nil
	}
	return nil, fmt.Errorf("org key: %d bytes is not an Ed25519 key", len(raw))
}

func (k *OrgKey) PublicKeyB64() string {
	return base64.StdEncoding.EncodeToString(k.priv.Public().(ed25519.PublicKey))
}

// Device roles (packages/protocol DeviceRole): a member joins MLS groups and reads its rooms; a post-only device
// (a write-only sealed sender such as the inbound-mail bridge) may post sealed messages, but clients refuse to add
// it to any MLS group. The role is part of what the org signs.
const (
	RoleMember   = "member"
	RolePostOnly = "post-only"
)

// ValidateRole accepts "" (member), "member" and "post-only".
func ValidateRole(role string) error {
	_, err := roleSuffix(role)
	return err
}

// roleSuffix is appended to the attestation bytes for roles other than member: member keeps the original bytes,
// so every existing attestation stays valid.
func roleSuffix(role string) (string, error) {
	switch role {
	case "", RoleMember:
		return "", nil
	case RolePostOnly:
		return "\nrole=" + role, nil
	}
	return "", fmt.Errorf("unknown device role %q (expected %q or %q)", role, RoleMember, RolePostOnly)
}

// AttestationBytes is what the org key signs to approve a device (packages/protocol/src/attestation.ts), with the
// role suffix for a non-member role.
func AttestationBytes(bareJid, deviceID, sigPubB64, role string) ([]byte, error) {
	suffix, err := roleSuffix(role)
	if err != nil {
		return nil, err
	}
	return []byte("agentzap-device-v1\n" + bareJid + "\n" + deviceID + "\n" + sigPubB64 + suffix), nil
}

// SignDevice returns the base64 approval signature for a device with the given role.
func (k *OrgKey) SignDevice(bareJid, deviceID, sigPubB64, role string) (string, error) {
	msg, err := AttestationBytes(bareJid, deviceID, sigPubB64, role)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(ed25519.Sign(k.priv, msg)), nil
}

// Fingerprint is what the CLI, the web app and the portal show for a key: the first 32 hex characters of the
// SHA-256 of the raw key, in groups of four.
func Fingerprint(pubB64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(raw)
	x := hex.EncodeToString(h[:])[:32]
	parts := make([]string, 0, 8)
	for i := 0; i < len(x); i += 4 {
		parts = append(parts, x[i:i+4])
	}
	return strings.Join(parts, " "), nil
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
	parts := make([]string, 0, 8)
	for i := 0; i < 32; i += 4 {
		parts = append(parts, x[i:i+4])
	}
	return strings.Join(parts, " "), nil
}
