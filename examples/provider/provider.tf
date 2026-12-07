provider "agentzap" {
  # portal  = "https://agentzap.io"   # or AGENTZAP_PORTAL
  org = "acme" # or AGENTZAP_ORG; checked against the token's organisation
  # api_token = …                     # AGENTZAP_API_TOKEN: web app → API tokens
  # oidc      = true                  # AGENTZAP_OIDC: in GitHub Actions, no stored token: the job's OIDC token is
  #                                   # exchanged for 15-minute access tokens (web app → Trusted identities)
  # org_key   = …                     # AGENTZAP_ORG_KEY: only to approve devices; never commit it
}
