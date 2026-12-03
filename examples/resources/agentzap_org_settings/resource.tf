# Keep the encrypted message archive on the server for 30 days; machines keep their own history.
resource "agentzap_org_settings" "this" {
  message_retention_days = 30
  local_retention        = false
}
