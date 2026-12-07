provider "agentzap" {
  # portal  = "https://agentzap.io"   # or AGENTZAP_PORTAL
  org = "acme" # or AGENTZAP_ORG; checked against the token's organisation
  # api_token = …                     # AGENTZAP_API_TOKEN: web app → API access
  # oidc      = true                  # AGENTZAP_OIDC: in GitHub Actions, no stored token: the job's OIDC token is
  #                                   # exchanged for 15-minute access tokens (web app → API access)
  # org_key   = …                     # AGENTZAP_SIGNING_KEY or AGENTZAP_ORG_KEY: only to approve devices; a signing
  #                                   # key (sub-key) file or the org key file; never commit it
}
