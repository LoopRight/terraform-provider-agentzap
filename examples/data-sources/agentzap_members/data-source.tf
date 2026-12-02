data "agentzap_members" "all" {}

output "admins" {
  value = [for m in data.agentzap_members.all.members : m.username if m.admin]
}
