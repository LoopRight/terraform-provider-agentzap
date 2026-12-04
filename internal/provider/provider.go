// Package provider implements the agentzap OpenTofu/Terraform provider.
package provider

import (
	"context"
	"os"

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
	Portal   types.String `tfsdk:"portal"`
	Org      types.String `tfsdk:"org"`
	APIToken types.String `tfsdk:"api_token"`
	OrgKey   types.String `tfsdk:"org_key"`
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
			"Authenticate with an organisation API token (web app → API tokens). It acts as the admin who created it. " +
			"Approving devices additionally needs the **org signing key**: the provider signs each approval locally, " +
			"and only the signature is sent; the portal never sees the key.",
		Attributes: map[string]schema.Attribute{
			"portal": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Portal URL. Default `https://agentzap.io`; or `AGENTZAP_PORTAL`.",
			},
			"org": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Organisation slug, checked against the token's organisation. Or `AGENTZAP_ORG`.",
			},
			"api_token": schema.StringAttribute{
				Optional:            true,
				Sensitive:           true,
				MarkdownDescription: "Organisation API token (`azt_…`). Or `AGENTZAP_API_TOKEN`.",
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

func (p *agentzapProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var m providerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	token := pick(m.APIToken, "AGENTZAP_API_TOKEN", "")
	if token == "" {
		resp.Diagnostics.AddError("Missing API token", "Set api_token or AGENTZAP_API_TOKEN to an organisation API token (web app → API tokens).")
		return
	}
	c := client.New(pick(m.Portal, "AGENTZAP_PORTAL", defaultPortal), pick(m.Org, "AGENTZAP_ORG", ""), token)
	c.UserAgent = "terraform-provider-agentzap/" + p.version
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
