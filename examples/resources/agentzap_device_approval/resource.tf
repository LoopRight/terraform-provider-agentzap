# `agentzap login` prints the fingerprint: "Device key fingerprint: 4782 2f06 ab1d a62f 1d3d 1714 2290 0ecb"
resource "agentzap_device_approval" "alice_laptop" {
  username    = "alice"
  fingerprint = "4782 2f06 ab1d a62f 1d3d 1714 2290 0ecb"
}

# The inbound-mail bridge registers as a post-only device: a write-only sealed sender that may post sealed messages
# but is never added to an MLS group, so it cannot read any channel. The role is signed with the org key and must be
# declared: approving it without `role = "post-only"` fails, as does declaring post-only for a regular device.
resource "agentzap_device_approval" "mail_bridge" {
  username    = "mail"
  fingerprint = "9c1e 07ad 52b4 e8f3 6a20 d1c9 3f7b 845e"
  role        = "post-only"
  kind        = "bot" # the bridge's user is a bot; the kind is signed too
}
