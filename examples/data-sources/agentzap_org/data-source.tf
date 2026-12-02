data "agentzap_org" "this" {}

output "org_key_fingerprint" {
  value = data.agentzap_org.this.org_key_fingerprint
}
