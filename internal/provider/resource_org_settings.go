package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/LoopRight/terraform-provider-agentzap/internal/client"
)

const (
	retentionDefaultDays = 90
	retentionMinDays     = 7
	retentionMaxDays     = 3650
)

// agentzap_org_settings: organisation-wide settings (one per organisation). Today: message retention.
// Destroying it puts the defaults back (90 days, local history kept).
type orgSettingsResource struct{ c *client.Client }

type orgSettingsModel struct {
	ID                   types.String `tfsdk:"id"`
	MessageRetentionDays types.Int64  `tfsdk:"message_retention_days"`
	KeepMessagesForever  types.Bool   `tfsdk:"keep_messages_forever"`
	LocalRetention       types.Bool   `tfsdk:"local_retention"`
}

func NewOrgSettingsResource() resource.Resource { return &orgSettingsResource{} }

func (r *orgSettingsResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_org_settings"
}

func (r *orgSettingsResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.c = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (r *orgSettingsResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Organisation-wide settings. Declare it once per organisation. Destroying it restores the defaults " +
			"(messages kept 90 days on the server, machines keep their local history).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{Computed: true, MarkdownDescription: "Always `org`.", PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			"message_retention_days": schema.Int64Attribute{
				Optional: true, Computed: true, Default: int64default.StaticInt64(retentionDefaultDays),
				MarkdownDescription: fmt.Sprintf("Days the server keeps the organisation's (end-to-end encrypted) message archive, %d–%d. "+
					"Older messages are deleted from the server for everyone; a machine offline for longer is re-added to its rooms "+
					"when it returns. Default %d. Ignored when `keep_messages_forever` is true.", retentionMinDays, retentionMaxDays, retentionDefaultDays),
			},
			"keep_messages_forever": schema.BoolAttribute{
				Optional: true, Computed: true, Default: booldefault.StaticBool(false),
				MarkdownDescription: "Keep the archive forever (no server-side retention). Default `false`.",
			},
			"local_retention": schema.BoolAttribute{
				Optional: true, Computed: true, Default: booldefault.StaticBool(false),
				MarkdownDescription: "Machines also delete their local, decrypted history older than the window. Default `false`.",
			},
		},
	}
}

func (m *orgSettingsModel) days() (*int64, error) {
	if m.KeepMessagesForever.ValueBool() {
		return nil, nil
	}
	d := m.MessageRetentionDays.ValueInt64()
	if d < retentionMinDays || d > retentionMaxDays {
		return nil, fmt.Errorf("message_retention_days must be between %d and %d (or set keep_messages_forever)", retentionMinDays, retentionMaxDays)
	}
	return &d, nil
}

func (m *orgSettingsModel) fill(r *client.Retention) {
	m.ID = types.StringValue("org")
	m.LocalRetention = types.BoolValue(r.LocalRetention)
	if r.MessageRetentionDays == nil {
		m.KeepMessagesForever = types.BoolValue(true)
		if m.MessageRetentionDays.IsNull() || m.MessageRetentionDays.IsUnknown() {
			m.MessageRetentionDays = types.Int64Value(retentionDefaultDays)
		}
	} else {
		m.KeepMessagesForever = types.BoolValue(false)
		m.MessageRetentionDays = types.Int64Value(*r.MessageRetentionDays)
	}
}

func (r *orgSettingsResource) apply(ctx context.Context, m *orgSettingsModel) error {
	days, err := m.days()
	if err != nil {
		return err
	}
	res, err := r.c.SetRetention(ctx, days, m.LocalRetention.ValueBool())
	if err != nil {
		return err
	}
	m.fill(res)
	return nil
}

func (r *orgSettingsResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var m orgSettingsModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.apply(ctx, &m); err != nil {
		resp.Diagnostics.AddError("Setting the organisation's settings failed", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *orgSettingsResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var m orgSettingsModel
	resp.Diagnostics.Append(req.State.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	res, err := r.c.Retention(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Reading the organisation's settings failed", err.Error())
		return
	}
	m.fill(res)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *orgSettingsResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var m orgSettingsModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.apply(ctx, &m); err != nil {
		resp.Diagnostics.AddError("Updating the organisation's settings failed", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *orgSettingsResource) Delete(ctx context.Context, _ resource.DeleteRequest, resp *resource.DeleteResponse) {
	d := int64(retentionDefaultDays)
	if _, err := r.c.SetRetention(ctx, &d, false); err != nil {
		resp.Diagnostics.AddError("Restoring the default settings failed", err.Error())
	}
}

// ImportState: `tofu import agentzap_org_settings.this org`
func (r *orgSettingsResource) ImportState(ctx context.Context, _ resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.Append(resp.State.Set(ctx, &orgSettingsModel{
		ID: types.StringValue("org"), MessageRetentionDays: types.Int64Null(), KeepMessagesForever: types.BoolValue(false), LocalRetention: types.BoolValue(false),
	})...)
}
