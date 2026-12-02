data "agentzap_channels" "all" {}

output "routing" {
  value = { for c in data.agentzap_channels.all.channels : c.name => c.repos if length(c.repos) > 0 }
}
