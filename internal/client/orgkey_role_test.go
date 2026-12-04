package client

import "testing"

const (
	roleJid    = "mail@acme.agentzap.io"
	roleDevice = "MaIlBrIdGe01"
)

func TestAttestationBytesRole(t *testing.T) {
	pub := "UFVC"
	member := "agentzap-device-v3\n" + roleJid + "\n" + roleDevice + "\n" + pub
	for _, role := range []string{"", RoleMember} {
		if b, err := AttestationBytes(roleJid, roleDevice, pub, role); err != nil || string(b) != member {
			t.Fatalf("%q: %q %v", role, b, err)
		}
	}
	if b, err := AttestationBytes(roleJid, roleDevice, pub, RolePostOnly); err != nil || string(b) != member+"\nrole=post-only" {
		t.Fatalf("post-only: %q %v", b, err)
	}
	for _, bad := range []string{"admin", "Post-Only", "post-only\n", " member"} {
		if _, err := AttestationBytes(roleJid, roleDevice, pub, bad); err == nil {
			t.Fatalf("accepted role %q", bad)
		}
		if err := ValidateRole(bad); err == nil {
			t.Fatalf("ValidateRole accepted %q", bad)
		}
	}
	if _, _, err := testKey(t).SignDevice(roleJid, roleDevice, pub, "admin"); err == nil {
		t.Fatal("SignDevice signed an unknown role")
	}
}

// a post-only signature is not a member signature (and vice versa): the role cannot be stripped or added
func TestPostOnlySignatureIsBoundToRole(t *testing.T) {
	k := testKey(t)
	devicePub := testDevicePub()
	orgSig, orgSigSlh, err := k.SignDevice(roleJid, roleDevice, devicePub, RolePostOnly)
	if err != nil {
		t.Fatal(err)
	}
	postOnly, _ := AttestationBytes(roleJid, roleDevice, devicePub, RolePostOnly)
	member, _ := AttestationBytes(roleJid, roleDevice, devicePub, RoleMember)
	if !verifyBoth(t, k, postOnly, orgSig, orgSigSlh, attestationContext) {
		t.Fatal("post-only signatures do not verify as post-only")
	}
	if verifyML(t, k, member, orgSig, attestationContext) || verifySLH(t, k, member, orgSigSlh, attestationContext) {
		t.Fatal("a post-only signature verifies as member")
	}
}
