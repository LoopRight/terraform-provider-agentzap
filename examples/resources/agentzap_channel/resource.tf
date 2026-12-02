resource "agentzap_channel" "deploys" {
  name      = "deploys"
  topic     = "Deploys and rollbacks"
  is_public = true
}
