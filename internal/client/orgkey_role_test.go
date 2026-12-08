package client

import (
	"strings"
	"testing"
)

const (
	roleJid    = "mail@acme.agentzap.io"
	roleDevice = "MaIlBrIdGe01"
)

func TestAttestationBytesRole(t *testing.T) {
	pub := "UFVC"
	member := "agentzap-device-v3\n" + roleJid + "\n" + roleDevice + "\n" + pub
	for _, role := range []string{"", RoleMember} {
		if b, err := AttestationBytes(roleJid, roleDevice, pub, role, KindUser, ""); err != nil || string(b) != member+"\nkind=user" {
			t.Fatalf("%q: %q %v", role, b, err)
		}
	}
	if b, err := AttestationBytes(roleJid, roleDevice, pub, RolePostOnly, KindBot, ""); err != nil || string(b) != member+"\nrole=post-only\nkind=bot" {
		t.Fatalf("post-only: %q %v", b, err)
	}
	for _, bad := range []string{"admin", "Post-Only", "post-only\n", " member"} {
		if _, err := AttestationBytes(roleJid, roleDevice, pub, bad, KindUser, ""); err == nil {
			t.Fatalf("accepted role %q", bad)
		}
		if err := ValidateRole(bad); err == nil {
			t.Fatalf("ValidateRole accepted %q", bad)
		}
	}
	if _, _, err := testKey(t).SignDevice(roleJid, roleDevice, pub, "admin", KindUser); err == nil {
		t.Fatal("SignDevice signed an unknown role")
	}
}

// a post-only signature is not a member signature (and vice versa): the role cannot be stripped or added
func TestPostOnlySignatureIsBoundToRole(t *testing.T) {
	k := testKey(t)
	devicePub := testDevicePub()
	orgSig, orgSigSlh, err := k.SignDevice(roleJid, roleDevice, devicePub, RolePostOnly, KindBot)
	if err != nil {
		t.Fatal(err)
	}
	postOnly, _ := AttestationBytes(roleJid, roleDevice, devicePub, RolePostOnly, KindBot, "")
	member, _ := AttestationBytes(roleJid, roleDevice, devicePub, RoleMember, KindBot, "")
	if !verifyBoth(t, k, postOnly, orgSig, orgSigSlh, attestationContext) {
		t.Fatal("post-only signatures do not verify as post-only")
	}
	if verifyML(t, k, member, orgSig, attestationContext) || verifySLH(t, k, member, orgSigSlh, attestationContext) {
		t.Fatal("a post-only signature verifies as member")
	}
}

// the kind is signed by the root too: a person's approval is not a bot's (and vice versa)
func TestRootSignatureIsBoundToKind(t *testing.T) {
	k := testKey(t)
	devicePub := testDevicePub()
	orgSig, orgSigSlh, err := k.SignDevice(roleJid, roleDevice, devicePub, RoleMember, KindUser)
	if err != nil {
		t.Fatal(err)
	}
	user, _ := AttestationBytes(roleJid, roleDevice, devicePub, RoleMember, KindUser, "")
	bot, _ := AttestationBytes(roleJid, roleDevice, devicePub, RoleMember, KindBot, "")
	if !verifyBoth(t, k, user, orgSig, orgSigSlh, attestationContext) {
		t.Fatal("a person's approval does not verify")
	}
	if verifyML(t, k, bot, orgSig, attestationContext) || verifySLH(t, k, bot, orgSigSlh, attestationContext) {
		t.Fatal("a person's approval verifies as a bot's")
	}
	for _, kind := range []string{"", "admin", "Bot", "bot\n"} {
		if _, _, err := k.SignDevice(roleJid, roleDevice, devicePub, RoleMember, kind); err == nil {
			t.Fatalf("signed kind %q", kind)
		}
	}
}

// no field boundary can move: a jid or device id outside the safe charset is refused
func TestAttestationBytesRefuseUnsafeFields(t *testing.T) {
	b, err := AttestationBytes("a@x", "d", "S", RoleMember, KindUser, "0123456789abcdef0123456789abcdef")
	if err != nil || string(b) != "agentzap-device-v3\na@x\nd\nS\nkind=user\nsigner=0123456789abcdef0123456789abcdef" {
		t.Fatalf("%q %v", b, err)
	}
	for _, jid := range []string{"a\n@x", "a@x\nd", "a@x/r", "a b@x", "a@x\x00", "ä@x", "@x", "a@", "ax", "a@x_y"} {
		if _, err := AttestationBytes(jid, "d", "S", RoleMember, KindUser, ""); err == nil || !strings.Contains(err.Error(), "jid") {
			t.Fatalf("jid %q: %v", jid, err)
		}
	}
	for _, dev := range []string{"d\nS", "d\r", "", "d/e", "d e", "d\x07", strings.Repeat("x", 65)} {
		if _, err := AttestationBytes("a@x", dev, "S", RoleMember, KindUser, ""); err == nil || !strings.Contains(err.Error(), "device id") {
			t.Fatalf("device %q: %v", dev, err)
		}
	}
	if _, err := AttestationBytes("a@x", "d", "S\nrole=viewer", RoleMember, KindUser, ""); err == nil {
		t.Fatal("accepted a newline in the device key")
	}
	if _, err := AttestationBytes("a@x", "d", "S", RoleMember, KindUser, "nope"); err == nil {
		t.Fatal("accepted a malformed signer id")
	}
	// verification refuses such an identity
	set := NewSigningKeySet("x", RootPublic{})
	if err := set.ApprovalError(&Identity{Jid: "a@x", Device: "d\nx", Kind: KindUser, SigPub: []byte{1}}, 0); err == nil || !strings.Contains(err.Error(), "device id") {
		t.Fatalf("verification: %v", err)
	}
}
