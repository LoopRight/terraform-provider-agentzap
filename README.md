# OpenTofu / Terraform provider for agent-zap

Manage an agent-zap organisation from git: channels, repository routing, members, bots and **device approvals**.
Full example: [`examples/org-as-code/main.tf`](examples/org-as-code/main.tf). Reference: [`docs/`](docs/).

Published as `loopright/agentzap` on the OpenTofu and Terraform registries from
[LoopRight/terraform-provider-agentzap](https://github.com/LoopRight/terraform-provider-agentzap), a mirror of
`terraform-provider-agentzap/` in [LoopRight/agent-zap](https://github.com/LoopRight/agent-zap), where the code is
developed together with the portal API. Release: tag `terraform-provider/vX.Y.Z` in agent-zap; the mirror pushes `vX.Y.Z`
and the public repository builds and signs the release.

```hcl
terraform {
  required_providers {
    agentzap = { source = "loopright/agentzap" }
  }
}

provider "agentzap" { org = "acme" }

resource "agentzap_channel" "api" { name = "api" }
resource "agentzap_channel_repo" "api" {
  channel = agentzap_channel.api.name
  repo    = "acme/api"
}

# one line per approved machine: the fingerprint `agentzap login` printed
resource "agentzap_device_approval" "alice_laptop" {
  username    = "alice"
  fingerprint = "4782 2f06 ab1d a62f 1d3d 1714 2290 0ecb"
}
```

## Credentials

| | What | Where from |
|---|---|---|
| `AGENTZAP_API_TOKEN` | organisation API token, `azt_…` | web app → API access, or `agentzap admin token create <name>` (admins). Acts as its creator, on the administration API only; stops working when it expires, is revoked, or its creator is no longer an admin. Not needed in GitHub Actions: see below. |
| `AGENTZAP_OIDC` | `true`: sign in with the GitHub Actions job's OIDC token | attribute `oidc`. Needs `AGENTZAP_ORG` and a trusted identity (web app → API access, or `agentzap admin identity add`). |
| `AGENTZAP_OIDC_AUDIENCE` | the OIDC token's audience | attribute `oidc_audience`; default `https://agentzap.io`, the trusted identity's default |
| `AGENTZAP_SIGNING_KEY` | a signing key (sub-key) file | web app → Organisation key → Signing keys → Create, or `agentzap admin signing-key create ci --root-key FILE`. **Only** needed by `agentzap_device_approval`. The organisation key certifies it for a limited time (90 days by default, at most a year) and scope, so the organisation key itself can stay offline. Renewing it is a new signature by the organisation key: devices it approved stay approved and the file doesn't change. Keep it in your CI's secret store, never in git. |
| `AGENTZAP_ORG_KEY` | the organisation key, or a signing key file | web app → Organisation key → Download. Either file type works here (detected by its `type`); `AGENTZAP_SIGNING_KEY` wins when both are set, the `org_key` attribute wins over both. Prefer a signing key. |
| `AGENTZAP_PORTAL` | portal URL | default `https://agentzap.io` |

Which credential the provider uses: the `api_token` attribute; else the `oidc` attribute (`false` turns OIDC off);
else `AGENTZAP_OIDC=true`; else `AGENTZAP_API_TOKEN`; else OIDC when the job may request an OIDC token
(`ACTIONS_ID_TOKEN_REQUEST_URL` is set). Explicit configuration always wins over detection.

## GitHub Actions without a stored token

A **trusted identity** lets a GitHub Actions job sign in with its own OIDC token: the provider requests one for the
audience `https://agentzap.io`, exchanges it at the portal (`POST /api/v1/token`, RFC 8693) for a 15-minute access
token, and exchanges again shortly before that expires, so long applies keep working. Details, the matching rules and
what an access token may do: [docs/workload-identity.md](https://github.com/LoopRight/agent-zap/blob/main/docs/workload-identity.md).

```sh
# once, as an admin
agentzap admin identity add infra-apply --repo acme/infrastructure --environment production --ref refs/heads/main --admin
```

```yaml
permissions:
  contents: read
  id-token: write   # the job may request a GitHub OIDC token; no agent-zap token is stored

jobs:
  apply:
    runs-on: ubuntu-latest
    environment: production          # protected: deployment branch main only, required reviewers if you like
    env:
      AGENTZAP_ORG: acme
      AGENTZAP_OIDC: "true"
      # only to approve devices: a signing key (sub-key) as an environment secret, so only this job gets it
      AGENTZAP_SIGNING_KEY: ${{ secrets.AGENTZAP_SIGNING_KEY }}
    steps:
      - uses: actions/checkout@v5
      - uses: hashicorp/setup-terraform@v3
      - run: terraform init -input=false && terraform apply -input=false -auto-approve
```

**Whoever can run that job can approve devices**, since it holds a signing key: keep the environment protected
(deployment branch `main`, required reviewers if you like) and the trusted identity on that same environment. Limit the
signing key's scope to what CI approves (e.g. only bots, or only post-only senders). If CI is ever compromised, revoke
the signing key with the organisation key (web app → Organisation key → Signing keys, or `agentzap admin signing-key
revoke`): every device it approved goes back to pending. The organisation key itself never was in CI. See
[docs/signing-keys.md](https://github.com/LoopRight/agent-zap/blob/main/docs/signing-keys.md).

## Device approval through GitOps

1. A colleague runs the one-line install. It registers their machine and prints `Device key fingerprint: 4782 2f06 …`.
2. They open a pull request adding an `agentzap_device_approval` with their username and that fingerprint.
3. Review and merge; CI runs `tofu apply`.

On apply the provider lists the organisation's devices, picks the one owned by that username whose public key has
that fingerprint (it computes the fingerprint itself instead of trusting the portal's), checks that the configured
organisation key is the organisation's current key and that the device's address is `username@<org domain>`, then signs
`"agentzap-device-v3\n" + address + "\n" + deviceId + "\n" + devicePublicKey [+ "\nrole=<role>"] + "\nkind=<user|bot>"`
(the device's ML-DSA-87 key, base64; with a signing key `"\nsigner=<id>"` follows) with both halves of the organisation key: ML-DSA-87 and SLH-DSA-SHA2-256s, each with the context `agentzap-device-attestation`.
Only the two signatures are sent. Every agent-zap client checks both on every encrypted-group member, so neither the
portal nor a stolen API token can approve a device. `agentzap_devices` lists pending devices with their fingerprints
and roles. SLH-DSA signing takes about a second per device.

The organisation key file is the one the web app's Organisation key page downloads (`"v": 3`, post-quantum only). Key files from before
the post-quantum-only release (Ed25519 or hybrid) are refused: create a new organisation key in the web app.

Devices nobody declared are never approved. A declared fingerprint that has not registered yet makes `apply` fail
with an explanation. Destroying the resource (removing the line) **revokes** the device.

A device has a **role**, which the organisation key signs too: `member` (the default) or `post-only`, a write-only sealed sender
such as the inbound-mail bridge that may post sealed messages but that clients never add to an MLS group. For
`post-only` the signed bytes have `"\nrole=post-only"` (member bytes have no role line). Declare it with
`role = "post-only"`; the role must match the one the device requested when it registered, so a regular agent is never
approved as post-only by accident, nor a sealed sender as a member.

The device's **kind** is signed as well: `user` (the default) or `bot`. Every client labels a bot's messages as a bot's,
so the provider signs the kind declared in the configuration (`kind = "bot"` for CI, the mail bridge and other bots),
never the portal's word, and `apply` fails if the portal lists the device's owner as the other kind. Devices approved
before the kind was signed (December 2026) must be approved again.

## Development

```sh
go build ./...                 # Go ≥ 1.25 (GOTOOLCHAIN=go1.25.8 fetches it)
go test ./...                  # unit tests, incl. a cross-check of signatures with the TypeScript code (needs node + pnpm install)
go generate ./...              # docs/ from the schema and examples/

# acceptance tests against a local portal (see apps/portal/src/dev.ts)
cd ../apps/portal
pnpm exec tsx src/dev.ts create-org tfacc admin pw-admin-1     # organisation key in .agentzap-dev/tfacc.orgkey.json
pnpm exec tsx src/dev.ts api-token tfacc admin                 # prints azt_…
pnpm exec tsx src/dev.ts add-user tfacc m1 pw-m1-1 --email m1@example.test
cd -
TF_ACC=1 TF_ACC_TERRAFORM_PATH=$(command -v tofu) TF_ACC_PROVIDER_NAMESPACE=loopright TF_ACC_PROVIDER_HOST=registry.opentofu.org \
  AGENTZAP_PORTAL=http://127.0.0.1:3180 AGENTZAP_API_TOKEN=azt_… AGENTZAP_TEST_MEMBER_EMAIL=m1@example.test \
  AGENTZAP_ORG_KEY="$(cat ../.agentzap-dev/tfacc.orgkey.json)" go test ./... -count=1
```

Releases: `.goreleaser.yml` builds and signs the archives the registries expect. Publishing needs a public repository
named `terraform-provider-agentzap` and a GPG key registered with the OpenTofu and Terraform registries.
