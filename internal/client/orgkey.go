package client

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// OrgKey is the organisation's Ed25519 signing key. Device approvals are signatures by it over the device's
// attestation bytes; the portal only verifies them against the public half.
type OrgKey struct {
	priv ed25519.PrivateKey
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

// AttestationBytes is what the org key signs to approve a device (packages/protocol/src/attestation.ts).
func AttestationBytes(bareJid, deviceID, sigPubB64 string) []byte {
	return []byte("agentzap-device-v1\n" + bareJid + "\n" + deviceID + "\n" + sigPubB64)
}

// SignDevice returns the base64 approval signature for a device.
func (k *OrgKey) SignDevice(bareJid, deviceID, sigPubB64 string) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(k.priv, AttestationBytes(bareJid, deviceID, sigPubB64)))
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
