package provider

import (
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"
)

func TestChooseAuth(t *testing.T) {
	actions := map[string]string{"ACTIONS_ID_TOKEN_REQUEST_URL": "https://runtime/token?api-version=2.0", "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "rt"}
	with := func(base map[string]string, kv ...string) map[string]string {
		m := map[string]string{}
		for k, v := range base {
			m[k] = v
		}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	model := func(token string, oidc *bool, aud string) providerModel {
		m := providerModel{APIToken: types.StringNull(), OIDC: types.BoolNull(), OIDCAudience: types.StringNull()}
		if token != "" {
			m.APIToken = types.StringValue(token)
		}
		if oidc != nil {
			m.OIDC = types.BoolValue(*oidc)
		}
		if aud != "" {
			m.OIDCAudience = types.StringValue(aud)
		}
		return m
	}
	on, off := true, false
	cases := []struct {
		name    string
		m       providerModel
		org     string
		env     map[string]string
		mode    string
		token   string
		aud     string
		errLike string
	}{
		{"api_token attribute", model("azt_attr", nil, ""), "acme", with(actions, "AGENTZAP_API_TOKEN", "azt_env"), authAPIToken, "azt_attr", "", ""},
		{"api_token attribute beats AGENTZAP_OIDC", model("azt_attr", nil, ""), "acme", with(actions, "AGENTZAP_OIDC", "true"), authAPIToken, "azt_attr", "", ""},
		{"api_token and oidc attributes conflict", model("azt_attr", &on, ""), "acme", actions, "", "", "", "not both"},
		{"oidc attribute beats the env token", model("", &on, ""), "acme", with(actions, "AGENTZAP_API_TOKEN", "azt_env"), authOIDC, "", "https://agentzap.io", ""},
		{"oidc attribute with an audience", model("", &on, "https://zap.example.com"), "acme", with(actions, "AGENTZAP_OIDC_AUDIENCE", "https://ignored"), authOIDC, "", "https://zap.example.com", ""},
		{"oidc = false keeps the env token", model("", &off, ""), "acme", with(actions, "AGENTZAP_API_TOKEN", "azt_env", "AGENTZAP_OIDC", "true"), authAPIToken, "azt_env", "", ""},
		{"oidc = false and no token", model("", &off, ""), "acme", actions, "", "", "", "set api_token"},
		{"AGENTZAP_OIDC beats the env token", model("", nil, ""), "acme", with(actions, "AGENTZAP_API_TOKEN", "azt_env", "AGENTZAP_OIDC", "1", "AGENTZAP_OIDC_AUDIENCE", "https://aud"), authOIDC, "", "https://aud", ""},
		{"env token beats detection", model("", nil, ""), "acme", with(actions, "AGENTZAP_API_TOKEN", "azt_env"), authAPIToken, "azt_env", "", ""},
		{"detected in GitHub Actions", model("", nil, ""), "acme", actions, authOIDC, "", "https://agentzap.io", ""},
		{"AGENTZAP_OIDC=false turns detection off", model("", nil, ""), "acme", with(actions, "AGENTZAP_OIDC", "false"), "", "", "", "set api_token"},
		{"not detected outside Actions", model("", nil, ""), "acme", map[string]string{}, "", "", "", "set api_token"},
		{"oidc needs the org", model("", &on, ""), "", actions, "", "", "", "AGENTZAP_ORG"},
		{"oidc needs id-token: write", model("", &on, ""), "acme", map[string]string{}, "", "", "", "id-token: write"},
		{"AGENTZAP_OIDC without the Actions runtime", model("", nil, ""), "acme", map[string]string{"AGENTZAP_OIDC": "true", "AGENTZAP_API_TOKEN": "azt_env"}, "", "", "", "id-token: write"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a, err := chooseAuth(c.m, c.org, func(k string) string { return c.env[k] })
			if c.errLike != "" {
				if err == nil || !strings.Contains(err.Error(), c.errLike) {
					t.Fatalf("want an error like %q, got %v (%+v)", c.errLike, err, a)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if a.mode != c.mode || a.token != c.token || a.audience != c.aud {
				t.Fatalf("got %+v, want mode=%s token=%s aud=%s", a, c.mode, c.token, c.aud)
			}
		})
	}
}
