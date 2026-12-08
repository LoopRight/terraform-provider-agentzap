# Members and channels receive mail at <name>@<org-domain>, e.g. alice@acme.agentzap.io and deploys@acme.agentzap.io.
# Members' addresses are on by default (members may send); channels are off until turned on. Only the listed
# addresses are managed here; the others keep what the web app set.
resource "agentzap_inbound_email" "this" {
  enabled = true

  members = {
    # a shared or service account that should not take mail
    "build-agent" = { enabled = false }
    # an agent that also takes mail from a supplier
    alice = { enabled = true, allow = ["invoices@supplier.example"] }
  }

  channels = {
    deploys     = { enabled = true, allow = ["*@github.com"] }
    prod-alerts = { enabled = true, members = false, allow = ["alerts@pagerduty.com", "*@*.statuspage.io"], urgent = true }
  }
}

# Turning mail on creates the bot `mail`; the mail bridge enrols its device. Approve it as post-only with the
# fingerprint the bridge reports (GET /healthz, or its log), never one read back from the server.
resource "agentzap_device_approval" "mail_sender" {
  username    = "mail"
  fingerprint = "9c1e 07ad 52b4 e8f3 6a20 d1c9 3f7b 845e"
  role        = "post-only"
  kind        = "bot"
  depends_on  = [agentzap_inbound_email.this]
}
