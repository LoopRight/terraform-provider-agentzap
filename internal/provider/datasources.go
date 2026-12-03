package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/LoopRight/terraform-provider-agentzap/internal/client"
)

// ---- agentzap_org ----

type orgDataSource struct{ c *client.Client }

type orgModel struct {
	Slug              types.String `tfsdk:"slug"`
	Name              types.String `tfsdk:"name"`
	Domain            types.String `tfsdk:"domain"`
	OrgKeyFingerprint types.String `tfsdk:"org_key_fingerprint"`
}

func NewOrgDataSource() datasource.DataSource { return &orgDataSource{} }

func (d *orgDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_org"
}

func (d *orgDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.c = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (d *orgDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "The organisation the API token belongs to.",
		Attributes: map[string]schema.Attribute{
			"slug":                schema.StringAttribute{Computed: true, MarkdownDescription: "Slug."},
			"name":                schema.StringAttribute{Computed: true, MarkdownDescription: "Name."},
			"domain":              schema.StringAttribute{Computed: true, MarkdownDescription: "Its address domain (`<slug>.agentzap.io`)."},
			"org_key_fingerprint": schema.StringAttribute{Computed: true, MarkdownDescription: "Fingerprint of the current org signing key (null before one was created)."},
		},
	}
}

func (d *orgDataSource) Read(ctx context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	o, err := d.c.Org_(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Reading the organisation failed", err.Error())
		return
	}
	m := orgModel{Slug: types.StringValue(o.Slug), Name: types.StringValue(o.Name), Domain: types.StringValue(o.Domain), OrgKeyFingerprint: types.StringPointerValue(o.OrgKeyFingerprint)}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// ---- agentzap_devices ----

type devicesDataSource struct{ c *client.Client }

type deviceItem struct {
	ID          types.String `tfsdk:"id"`
	Name        types.String `tfsdk:"name"`
	Username    types.String `tfsdk:"username"`
	Kind        types.String `tfsdk:"kind"`
	Status      types.String `tfsdk:"status"`
	Fingerprint types.String `tfsdk:"fingerprint"`
	CreatedAt   types.String `tfsdk:"created_at"`
	LastSeenAt  types.String `tfsdk:"last_seen_at"`
	Role        types.String `tfsdk:"role"`
}

type devicesModel struct {
	Status   types.String `tfsdk:"status"`
	Username types.String `tfsdk:"username"`
	Devices  []deviceItem `tfsdk:"devices"`
}

func NewDevicesDataSource() datasource.DataSource { return &devicesDataSource{} }

func (d *devicesDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_devices"
}

func (d *devicesDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.c = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (d *devicesDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "The organisation's devices with their key fingerprints, e.g. the pending ones to copy into " +
			"`agentzap_device_approval` resources. Fingerprints are computed by the provider from each device's public key.",
		Attributes: map[string]schema.Attribute{
			"status":   schema.StringAttribute{Optional: true, MarkdownDescription: "Only `pending`, `approved` or `revoked` devices."},
			"username": schema.StringAttribute{Optional: true, MarkdownDescription: "Only this person's devices."},
			"devices": schema.ListNestedAttribute{
				Computed: true,
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"id":           schema.StringAttribute{Computed: true},
					"name":         schema.StringAttribute{Computed: true},
					"username":     schema.StringAttribute{Computed: true},
					"kind":         schema.StringAttribute{Computed: true, MarkdownDescription: "`user` or `bot`."},
					"status":       schema.StringAttribute{Computed: true},
					"fingerprint":  schema.StringAttribute{Computed: true},
					"created_at":   schema.StringAttribute{Computed: true},
					"last_seen_at": schema.StringAttribute{Computed: true},
					"role": schema.StringAttribute{Computed: true, MarkdownDescription: "`member` or `post-only` (a write-only sealed sender such as " +
						"the inbound-mail bridge). For a pending device the role it requested at registration, for an approved one the attested role: " +
						"copy it into the `agentzap_device_approval`'s `role`."},
				}},
			},
		},
	}
}

func (d *devicesDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var m devicesModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	devs, err := d.c.Devices(ctx, m.Status.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Listing devices failed", err.Error())
		return
	}
	m.Devices = []deviceItem{}
	for _, x := range devs {
		if !m.Username.IsNull() && x.Username != m.Username.ValueString() {
			continue
		}
		fp, err := client.Fingerprint(x.SigPub)
		if err != nil {
			continue
		}
		m.Devices = append(m.Devices, deviceItem{
			ID: types.StringValue(x.ID), Name: types.StringValue(x.Name), Username: types.StringValue(x.Username), Kind: types.StringValue(x.Kind),
			Status: types.StringValue(x.Status), Fingerprint: types.StringValue(fp), CreatedAt: types.StringValue(x.CreatedAt), LastSeenAt: types.StringPointerValue(x.LastSeenAt),
			Role: types.StringValue(x.RoleOrMember()),
		})
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// ---- agentzap_members ----

type membersDataSource struct{ c *client.Client }

type memberItem struct {
	Username    types.String `tfsdk:"username"`
	Jid         types.String `tfsdk:"jid"`
	DisplayName types.String `tfsdk:"display_name"`
	Email       types.String `tfsdk:"email"`
	Kind        types.String `tfsdk:"kind"`
	Admin       types.Bool   `tfsdk:"admin"`
	GithubLogin types.String `tfsdk:"github_login"`
	Devices     types.Int64  `tfsdk:"devices"`
}

type membersModel struct {
	Members []memberItem `tfsdk:"members"`
}

func NewMembersDataSource() datasource.DataSource { return &membersDataSource{} }

func (d *membersDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_members"
}

func (d *membersDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.c = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (d *membersDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Everyone in the organisation (people and bots).",
		Attributes: map[string]schema.Attribute{
			"members": schema.ListNestedAttribute{
				Computed: true,
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"username":     schema.StringAttribute{Computed: true},
					"jid":          schema.StringAttribute{Computed: true},
					"display_name": schema.StringAttribute{Computed: true},
					"email":        schema.StringAttribute{Computed: true},
					"kind":         schema.StringAttribute{Computed: true},
					"admin":        schema.BoolAttribute{Computed: true},
					"github_login": schema.StringAttribute{Computed: true},
					"devices":      schema.Int64Attribute{Computed: true, MarkdownDescription: "Devices that are not revoked."},
				}},
			},
		},
	}
}

func (d *membersDataSource) Read(ctx context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	ms, err := d.c.Members(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Listing members failed", err.Error())
		return
	}
	m := membersModel{Members: []memberItem{}}
	for _, x := range ms {
		m.Members = append(m.Members, memberItem{
			Username: types.StringValue(x.Username), Jid: types.StringValue(x.Jid), DisplayName: types.StringValue(x.DisplayName), Email: types.StringPointerValue(x.Email),
			Kind: types.StringValue(x.Kind), Admin: types.BoolValue(x.IsAdmin), GithubLogin: types.StringPointerValue(x.GithubLogin), Devices: types.Int64Value(int64(x.Devices)),
		})
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// ---- agentzap_channels ----

type channelsDataSource struct{ c *client.Client }

type channelItem struct {
	Name     types.String   `tfsdk:"name"`
	Jid      types.String   `tfsdk:"jid"`
	Topic    types.String   `tfsdk:"topic"`
	IsPublic types.Bool     `tfsdk:"is_public"`
	Archived types.Bool     `tfsdk:"archived"`
	Members  []types.String `tfsdk:"members"`
	Repos    []types.String `tfsdk:"repos"`
}

type channelsModel struct {
	Channels []channelItem `tfsdk:"channels"`
}

func NewChannelsDataSource() datasource.DataSource { return &channelsDataSource{} }

func (d *channelsDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_channels"
}

func (d *channelsDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.c = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (d *channelsDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "All channels, including private and archived ones, with their members and routed repositories.",
		Attributes: map[string]schema.Attribute{
			"channels": schema.ListNestedAttribute{
				Computed: true,
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"name":      schema.StringAttribute{Computed: true},
					"jid":       schema.StringAttribute{Computed: true},
					"topic":     schema.StringAttribute{Computed: true},
					"is_public": schema.BoolAttribute{Computed: true},
					"archived":  schema.BoolAttribute{Computed: true},
					"members":   schema.ListAttribute{Computed: true, ElementType: types.StringType},
					"repos":     schema.ListAttribute{Computed: true, ElementType: types.StringType},
				}},
			},
		},
	}
}

func strs(xs []string) []types.String {
	out := make([]types.String, 0, len(xs))
	for _, x := range xs {
		out = append(out, types.StringValue(x))
	}
	return out
}

func (d *channelsDataSource) Read(ctx context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	cs, err := d.c.Channels(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Listing channels failed", err.Error())
		return
	}
	m := channelsModel{Channels: []channelItem{}}
	for _, x := range cs {
		m.Channels = append(m.Channels, channelItem{
			Name: types.StringValue(x.Name), Jid: types.StringValue(x.Jid), Topic: types.StringValue(x.Topic), IsPublic: types.BoolValue(x.IsPublic),
			Archived: types.BoolValue(x.Archived), Members: strs(x.Members), Repos: strs(x.Repos),
		})
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

var (
	_ datasource.DataSourceWithConfigure = &orgDataSource{}
	_ datasource.DataSourceWithConfigure = &devicesDataSource{}
	_ datasource.DataSourceWithConfigure = &membersDataSource{}
	_ datasource.DataSourceWithConfigure = &channelsDataSource{}
)
