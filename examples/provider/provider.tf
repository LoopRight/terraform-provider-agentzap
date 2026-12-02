provider "agentzap" {
  # portal  = "https://agentzap.io"   # or AGENTZAP_PORTAL
  org = "acme" # or AGENTZAP_ORG; checked against the token's organisation
  # api_token = …                     # AGENTZAP_API_TOKEN: web app → API tokens
  # org_key   = …                     # AGENTZAP_ORG_KEY: only to approve devices; never commit it
}
