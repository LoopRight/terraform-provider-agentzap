# `agentzap login` prints the fingerprint: "Device key fingerprint: 4782 2f06 ab1d a62f 1d3d 1714 2290 0ecb"
resource "agentzap_device_approval" "alice_laptop" {
  username    = "alice"
  fingerprint = "4782 2f06 ab1d a62f 1d3d 1714 2290 0ecb"
}
