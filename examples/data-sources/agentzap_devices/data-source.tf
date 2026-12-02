data "agentzap_devices" "pending" {
  status = "pending"
}

output "pending" {
  value = [for d in data.agentzap_devices.pending.devices : "${d.username} ${d.name}: ${d.fingerprint}"]
}
