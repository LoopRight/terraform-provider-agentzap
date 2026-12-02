package provider

import (
	"context"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/LoopRight/agent-zap/terraform-provider-agentzap/internal/client"
)

// agentzap_bot: a non-human member (CI bridge, integrations). Its password is returned once, at creation, and
// kept (sensitive) in the state so it can be handed to the bridge's secret.
type botResource struct{ c *client.Client }

type botModel struct {
	ID          types.String `tfsdk:"id"`
	Username    types.String `tfsdk:"username"`
	DisplayName types.String `tfsdk:"display_name"`
	Password    types.String `tfsdk:"password"`
	Jid         types.String `tfsdk:"jid"`
}

func NewBotResource() resource.Resource { return &botResource{} }

func (r *botResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_bot"
}

func (r *botResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.c = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (r *botResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	keep := []planmodifier.String{stringplanmodifier.UseStateForUnknown()}
	resp.Schema = schema.Schema{
		MarkdownDescription: "A bot: a non-human member such as the agent-zap bridge or a CI notifier. `password` is known only " +
			"when the bot is created by this resource (it is shown once); it is stored in the state, so treat the state as a " +
			"secret. Its device still needs approving: declare an `agentzap_device_approval` for it.",
		Attributes: map[string]schema.Attribute{
			"id":           schema.StringAttribute{Computed: true, MarkdownDescription: "The username.", PlanModifiers: keep},
			"username":     schema.StringAttribute{Required: true, MarkdownDescription: "Username (lower case, digits, dashes).", PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()}},
			"display_name": schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString(""), MarkdownDescription: "Display name.", PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()}},
			"password":     schema.StringAttribute{Computed: true, Sensitive: true, MarkdownDescription: "The bot's password (only when created by this resource).", PlanModifiers: keep},
			"jid":          schema.StringAttribute{Computed: true, MarkdownDescription: "The bot's agent-zap address.", PlanModifiers: keep},
		},
	}
}

func (r *botResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var m botModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	b, err := r.c.CreateBot(ctx, m.Username.ValueString(), m.DisplayName.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Creating the bot failed", err.Error()+" (an existing bot can be imported: tofu import agentzap_bot.<name> <username>)")
		return
	}
	m.ID, m.Password, m.Jid = types.StringValue(b.Username), types.StringValue(b.Password), types.StringValue(b.Jid)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *botResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var m botModel
	resp.Diagnostics.Append(req.State.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	mem, err := r.c.MemberByUsername(ctx, m.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Listing members failed", err.Error())
		return
	}
	if mem == nil || mem.Kind != "bot" {
		resp.State.RemoveResource(ctx)
		return
	}
	m.Username, m.Jid, m.DisplayName = types.StringValue(mem.Username), types.StringValue(mem.Jid), types.StringValue(mem.DisplayName)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *botResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var m botModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *botResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var m botModel
	resp.Diagnostics.Append(req.State.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.c.RemoveMember(ctx, m.ID.ValueString()); err != nil && !client.IsNotFound(err) {
		resp.Diagnostics.AddError("Removing the bot failed", err.Error())
	}
}

// ImportState: `tofu import agentzap_bot.x ci-bot` (the password stays unknown: it was shown once)
func (r *botResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	u := strings.TrimSpace(req.ID)
	mem, err := r.c.MemberByUsername(ctx, u)
	if err != nil {
		resp.Diagnostics.AddError("Listing members failed", err.Error())
		return
	}
	if mem == nil || mem.Kind != "bot" {
		resp.Diagnostics.AddError("No such bot", u)
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &botModel{
		ID: types.StringValue(u), Username: types.StringValue(u), DisplayName: types.StringValue(mem.DisplayName), Password: types.StringNull(), Jid: types.StringValue(mem.Jid),
	})...)
}

var (
	_ resource.ResourceWithConfigure   = &botResource{}
	_ resource.ResourceWithImportState = &botResource{}
)
