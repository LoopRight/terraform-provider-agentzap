package provider

import (
	"context"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/LoopRight/agent-zap/terraform-provider-agentzap/internal/client"
)

// agentzap_channel: a channel. Destroying it archives it (its history stays); declaring it again un-archives it.
type channelResource struct{ c *client.Client }

type channelModel struct {
	ID       types.String `tfsdk:"id"`
	Name     types.String `tfsdk:"name"`
	Topic    types.String `tfsdk:"topic"`
	IsPublic types.Bool   `tfsdk:"is_public"`
	Jid      types.String `tfsdk:"jid"`
}

func NewChannelResource() resource.Resource { return &channelResource{} }

func (r *channelResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_channel"
}

func (r *channelResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.c = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (r *channelResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	keep := []planmodifier.String{stringplanmodifier.UseStateForUnknown()}
	resp.Schema = schema.Schema{
		MarkdownDescription: "A channel. Destroying it **archives** it (messages stay in the archive); declaring an archived " +
			"channel again brings it back.",
		Attributes: map[string]schema.Attribute{
			"id":        schema.StringAttribute{Computed: true, MarkdownDescription: "The channel name.", PlanModifiers: keep},
			"name":      schema.StringAttribute{Required: true, MarkdownDescription: "Name without `#` (lower case, digits, dashes).", PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()}},
			"topic":     schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString(""), MarkdownDescription: "Topic."},
			"is_public": schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(true), MarkdownDescription: "Anyone in the organisation can join. Default `true`."},
			"jid":       schema.StringAttribute{Computed: true, MarkdownDescription: "The channel's room address.", PlanModifiers: keep},
		},
	}
}

func chanName(s types.String) string { return strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s.ValueString())), "#") }

func (r *channelResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var m channelModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	name := chanName(m.Name)
	existing, err := r.c.Channel(ctx, name)
	switch {
	case err != nil && !client.IsNotFound(err):
		resp.Diagnostics.AddError("Reading the channel failed", err.Error())
		return
	case err == nil && !existing.Archived:
		resp.Diagnostics.AddError("Channel exists", fmt.Sprintf("#%s exists already; import it: tofu import agentzap_channel.<name> %s", name, name))
		return
	case err == nil: // archived: bring it back, as declared
		if err := r.c.ArchiveChannel(ctx, name, false); err != nil {
			resp.Diagnostics.AddError("Un-archiving the channel failed", err.Error())
			return
		}
		t, p := m.Topic.ValueString(), m.IsPublic.ValueBool()
		if err := r.c.UpdateChannel(ctx, name, &t, &p); err != nil {
			resp.Diagnostics.AddError("Updating the channel failed", err.Error())
			return
		}
	default:
		if err := r.c.CreateChannel(ctx, name, m.Topic.ValueString(), m.IsPublic.ValueBool()); err != nil {
			resp.Diagnostics.AddError("Creating the channel failed", err.Error())
			return
		}
	}
	ch, err := r.c.Channel(ctx, name)
	if err != nil {
		resp.Diagnostics.AddError("Reading the channel failed", err.Error())
		return
	}
	m.ID, m.Jid = types.StringValue(ch.Name), types.StringValue(ch.Jid)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *channelResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var m channelModel
	resp.Diagnostics.Append(req.State.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	ch, err := r.c.Channel(ctx, m.ID.ValueString())
	if client.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Reading the channel failed", err.Error())
		return
	}
	if ch.Archived {
		resp.State.RemoveResource(ctx)
		return
	}
	m.Name, m.Topic, m.IsPublic, m.Jid = types.StringValue(ch.Name), types.StringValue(ch.Topic), types.BoolValue(ch.IsPublic), types.StringValue(ch.Jid)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *channelResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var m channelModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	t, p := m.Topic.ValueString(), m.IsPublic.ValueBool()
	if err := r.c.UpdateChannel(ctx, m.ID.ValueString(), &t, &p); err != nil {
		resp.Diagnostics.AddError("Updating the channel failed", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *channelResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var m channelModel
	resp.Diagnostics.Append(req.State.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.c.ArchiveChannel(ctx, m.ID.ValueString(), true); err != nil && !client.IsNotFound(err) {
		resp.Diagnostics.AddError("Archiving the channel failed", err.Error())
	}
}

// ImportState: `tofu import agentzap_channel.x deploys`
func (r *channelResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	name := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(req.ID)), "#")
	resp.Diagnostics.Append(resp.State.Set(ctx, &channelModel{
		ID: types.StringValue(name), Name: types.StringValue(name), Topic: types.StringValue(""), IsPublic: types.BoolValue(true), Jid: types.StringNull(),
	})...)
}

var (
	_ resource.ResourceWithConfigure   = &channelResource{}
	_ resource.ResourceWithImportState = &channelResource{}
)
