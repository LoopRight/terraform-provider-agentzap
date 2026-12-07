// Package provider implements the agentzap OpenTofu/Terraform provider.
package provider

import (
	"context"
	"errors"
	"os"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/LoopRight/terraform-provider-agentzap/internal/client"
)

const defaultPortal = "https://agentzap.io"

type agentzapProvider struct{ version string }

type providerModel struct {
	Portal       types.String `tfsdk:"portal"`
	Org          types.String `tfsdk:"org"`
	APIToken     types.String `tfsdk:"api_token"`
	OIDC         types.Bool   `tfsdk:"oidc"`
	OIDCAudience types.String `tfsdk:"oidc_audience"`
	OrgKey       types.String `tfsdk:"org_key"`
}

func New(version string) func() provider.Provider {
	return func() provider.Provider { return &agentzapProvider{version: version} }
}

func (p *agentzapProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "agentzap"
	resp.Version = p.version
}

func (p *agentzapProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manage an [agent-zap](https://agentzap.io) organisation from git: members, bots, channels, " +
			"repository routing and **device approvals**.\n\n" +
			"Authenticate with an organisation API token (web app → API tokens), which acts as the admin who created it, " +
			"or, in GitHub Actions, with no stored secret at all: `oidc = true` trades the job's OIDC token for " +
			"15-minute access tokens of a **trusted identity** (web app → Trusted identities). " +
			"Approving devices additionally needs the **org signing key**: the provider signs each approval locally, " +
			"and only the signature is sent; the portal never sees the key.",
		Attributes: map[string]schema.Attribute{
			"portal": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Portal URL. Default `https://agentzap.io`; or `AGENTZAP_PORTAL`.",
			},
			"org": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Organisation slug, checked against the token's organisation; required with `oidc`. Or `AGENTZAP_ORG`.",
			},
			"api_token": schema.StringAttribute{
				Optional:            true,
				Sensitive:           true,
				MarkdownDescription: "Organisation API token (`azt_…`). Or `AGENTZAP_API_TOKEN`. Set here, it wins over `oidc`.",
			},
			"oidc": schema.BoolAttribute{
				Optional: true,
				MarkdownDescription: "Sign in with the GitHub Actions job's OIDC token (the job needs `permissions: id-token: write`): " +
					"the provider exchanges it at the portal for a 15-minute access token, and again before that expires. " +
					"Or `AGENTZAP_OIDC=true`. Default: on when no API token is set and the job can request an OIDC token " +
					"(`ACTIONS_ID_TOKEN_REQUEST_URL`); `false` turns that off.",
			},
			"oidc_audience": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "The audience to request the OIDC token for; must be the trusted identity's. Default `https://agentzap.io`; or `AGENTZAP_OIDC_AUDIENCE`.",
			},
			"org_key": schema.StringAttribute{
				Optional:  true,
				Sensitive: true,
				MarkdownDescription: "The org signing key, needed only by `agentzap_device_approval`: the key file the " +
					"web app's Org key page downloads (its JSON content: an ML-DSA-87 and an SLH-DSA-SHA2-256s private key). " +
					"Or `AGENTZAP_ORG_KEY`. Key files from before the post-quantum-only release are refused. " +
					"Keep it in a secret store, never in git.",
			},
		},
	}
}

func pick(v types.String, env, def string) string {
	if !v.IsNull() && !v.IsUnknown() && v.ValueString() != "" {
		return v.ValueString()
	}
	if e := os.Getenv(env); e != "" {
		return e
	}
	return def
}

const (
	authAPIToken = "api_token"
	authOIDC     = "oidc"
)

type auth struct {
	mode     string
	token    string // api_token
	audience string // oidc
}

func truthy(v string) (on, set bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true, true
	case "0", "false", "no", "off":
		return false, true
	}
	return false, false
}

// chooseAuth picks how the provider signs in. Explicit configuration wins over the environment, and an explicit
// choice over detection:
//  1. the api_token attribute;
//  2. the oidc attribute (true: OIDC; false: never OIDC);
//  3. AGENTZAP_OIDC=true, then AGENTZAP_API_TOKEN;
//  4. a GitHub Actions job that may request an OIDC token (ACTIONS_ID_TOKEN_REQUEST_URL and _TOKEN), unless
//     oidc = false or AGENTZAP_OIDC=false.
func chooseAuth(m providerModel, org string, getenv func(string) string) (auth, error) {
	oidc := func() (auth, error) {
		if org == "" {
			return auth{}, errors.New("signing in with OIDC needs the organisation: set org or AGENTZAP_ORG")
		}
		if getenv("ACTIONS_ID_TOKEN_REQUEST_URL") == "" || getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN") == "" {
			return auth{}, errors.New("oidc is on but this is not a GitHub Actions job that may request an OIDC token: give the job `permissions: id-token: write`")
		}
		aud := ""
		if !m.OIDCAudience.IsNull() && !m.OIDCAudience.IsUnknown() {
			aud = m.OIDCAudience.ValueString()
		}
		if aud == "" {
			aud = getenv("AGENTZAP_OIDC_AUDIENCE")
		}
		if aud == "" {
			aud = client.DefaultOIDCAudience
		}
		return auth{mode: authOIDC, audience: aud}, nil
	}
	if !m.APIToken.IsNull() && !m.APIToken.IsUnknown() && m.APIToken.ValueString() != "" {
		if !m.OIDC.IsNull() && !m.OIDC.IsUnknown() && m.OIDC.ValueBool() {
			return auth{}, errors.New("set either api_token or oidc = true, not both")
		}
		return auth{mode: authAPIToken, token: m.APIToken.ValueString()}, nil
	}
	oidcOff := false
	if !m.OIDC.IsNull() && !m.OIDC.IsUnknown() {
		if m.OIDC.ValueBool() {
			return oidc()
		}
		oidcOff = true
	}
	envOn, envSet := truthy(getenv("AGENTZAP_OIDC"))
	if envSet && envOn && !oidcOff {
		return oidc()
	}
	if t := getenv("AGENTZAP_API_TOKEN"); t != "" {
		return auth{mode: authAPIToken, token: t}, nil
	}
	if !oidcOff && !envSet && getenv("ACTIONS_ID_TOKEN_REQUEST_URL") != "" && getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN") != "" {
		return oidc()
	}
	return auth{}, errors.New("set api_token or AGENTZAP_API_TOKEN to an organisation API token (web app → API tokens), " +
		"or in GitHub Actions sign in without a secret: oidc = true (or AGENTZAP_OIDC=true), org, and a trusted identity " +
		"for the repository (web app → Trusted identities)")
}

func (p *agentzapProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var m providerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	portal, org := pick(m.Portal, "AGENTZAP_PORTAL", defaultPortal), pick(m.Org, "AGENTZAP_ORG", "")
	a, err := chooseAuth(m, org, os.Getenv)
	if err != nil {
		resp.Diagnostics.AddError("No agent-zap credentials", err.Error())
		return
	}
	ua := "terraform-provider-agentzap/" + p.version
	var tokens client.TokenSource = client.StaticToken(a.token)
	if a.mode == authOIDC {
		tokens = &client.OIDCTokenSource{
			Portal: portal, Org: org, Audience: a.audience,
			RequestURL: os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL"), RequestToken: os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN"),
			UserAgent: ua,
		}
	}
	c := client.NewWithTokens(portal, org, tokens)
	c.UserAgent = ua
	if key := pick(m.OrgKey, "AGENTZAP_ORG_KEY", ""); key != "" {
		k, err := client.ParseOrgKey(key)
		if err != nil {
			resp.Diagnostics.AddError("Invalid org key", err.Error())
			return
		}
		c.OrgKey = k
	}
	resp.ResourceData = c
	resp.DataSourceData = c
}

func (p *agentzapProvider) Resources(context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		NewDeviceApprovalResource,
		NewMemberResource,
		NewBotResource,
		NewChannelResource,
		NewChannelMemberResource,
		NewChannelRepoResource,
		NewOrgSettingsResource,
		NewInboundEmailResource,
	}
}

func (p *agentzapProvider) DataSources(context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{
		NewOrgDataSource,
		NewDevicesDataSource,
		NewMembersDataSource,
		NewChannelsDataSource,
	}
}
