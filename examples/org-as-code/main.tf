# An agent-zap organisation as code: channels, repository routing, people, a CI bot and the approved devices.
#
#   export AGENTZAP_API_TOKEN=azt_…                       # web app → API access
#   export AGENTZAP_SIGNING_KEY="$(cat agentzap-signing-key-acme-ci.json)"   # web app → Organisation key → Signing keys
#                                                                            # (a sub-key; the org key stays offline)
#   tofu init && tofu plan
#
# Approving a device: the person runs the one-line install, which prints the device's key fingerprint
# ("Device key fingerprint: 4782 2f06 …"). They open a pull request adding it below; the merge applies it.

terraform {
  required_providers {
    agentzap = {
      source = "loopright/agentzap"
    }
  }
}

provider "agentzap" {
  org = "acme" # checked against the token's organisation
}

data "agentzap_org" "this" {}

# ---- channels and CI routing ----

resource "agentzap_channel" "api" {
  name  = "api"
  topic = "The API service: CI, deploys, incidents"
}

resource "agentzap_channel" "incidents" {
  name      = "incidents"
  topic     = "Production alerts"
  is_public = false
}

resource "agentzap_channel_repo" "api" {
  channel = agentzap_channel.api.name
  repo    = "acme/api" # CI failures of acme/api are posted to #api and sent to the PR author's agent
}

# ---- people ----

locals {
  people = {
    "alice@acme.example" = { admin = true, github = "alice-acme" }
    "bob@acme.example"   = { admin = false, github = "bobdev" }
  }
}

resource "agentzap_member" "people" {
  for_each     = local.people
  email        = each.key
  admin        = each.value.admin
  github_login = each.value.github
}

# ---- a bot for the agent-zap bridge (alerts, webhooks) ----

resource "agentzap_bot" "bridge" {
  username     = "bridge"
  display_name = "Integrations"
}

resource "agentzap_channel_member" "bridge_incidents" {
  channel  = agentzap_channel.incidents.name
  username = agentzap_bot.bridge.username
}

output "bridge_password" {
  value     = agentzap_bot.bridge.password
  sensitive = true # hand it to the bridge's secret (AGENTZAP_BOT_PASSWORD)
}

# ---- approved devices: one line per machine ----

locals {
  devices = {
    "alice-laptop" = { username = "alice", fingerprint = "4782 2f06 ab1d a62f 1d3d 1714 2290 0ecb", kind = "user" }
    "bob-desktop"  = { username = "bob", fingerprint = "9c1e 77a0 5d42 0b3e e8f1 2a6c 4d90 13b7", kind = "user" }
    "bridge"       = { username = "bridge", fingerprint = "e03b 51c9 8a7d 2f64 0c15 b9e2 7d38 a4f0", kind = "bot" }
  }
}

resource "agentzap_device_approval" "devices" {
  for_each    = local.devices
  username    = each.value.username
  fingerprint = each.value.fingerprint
  kind        = each.value.kind # signed: a bot's messages are labelled as a bot's
}

# Devices waiting for approval, to copy into the map above.
data "agentzap_devices" "pending" {
  status = "pending"
}

output "pending_devices" {
  value = [for d in data.agentzap_devices.pending.devices : "${d.username}: ${d.name} ${d.fingerprint}"]
}
