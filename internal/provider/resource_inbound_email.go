package provider

import (
	"context"
	"fmt"
	"sort"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/LoopRight/terraform-provider-agentzap/internal/client"
)

// agentzap_inbound_email: the organisation's inbound e-mail (one per organisation). Members and channels receive mail
// at <name>@<org-domain>; turning it on creates the bot `mail`, the post-only mail sender the bridge enrols (approve
// it with agentzap_device_approval, role = "post-only"). `members` and `channels` manage the listed addresses only;
// the others keep what the web app set. Destroying it turns inbound e-mail off and puts the listed addresses back to
// their defaults.
type inboundEmailResource struct{ c *client.Client }

type inboundEmailModel struct {
	ID             types.String            `tfsdk:"id"`
	Enabled        types.Bool              `tfsdk:"enabled"`
	Members        map[string]addressModel `tfsdk:"members"`
	Channels       map[string]addressModel `tfsdk:"channels"`
	Domain         types.String            `tfsdk:"domain"`
	SenderJid      types.String            `tfsdk:"sender_jid"`
	SenderDeviceID types.String            `tfsdk:"sender_device_id"`
	SenderStatus   types.String            `tfsdk:"sender_status"`
}

type addressModel struct {
	Enabled types.Bool   `tfsdk:"enabled"`
	Anyone  types.Bool   `tfsdk:"anyone"`
	Members types.Bool   `tfsdk:"members"`
	Allow   types.List   `tfsdk:"allow"`
	Urgent  types.Bool   `tfsdk:"urgent"`
	Address types.String `tfsdk:"address"`
}

func NewInboundEmailResource() resource.Resource { return &inboundEmailResource{} }

func (r *inboundEmailResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_inbound_email"
}

func (r *inboundEmailResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.c = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func addressSchema(kind string, defaultOn bool) schema.MapNestedAttribute {
	return schema.MapNestedAttribute{
		Optional: true,
		MarkdownDescription: fmt.Sprintf("%s addresses to manage, by %s. Only the listed ones are managed; removing one puts its defaults back "+
			"(%s).", kind, map[bool]string{true: "username", false: "channel name (without #)"}[defaultOn], map[bool]string{true: "on, members may send", false: "off, members may send"}[defaultOn]),
		NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
			"enabled": schema.BoolAttribute{Required: true, MarkdownDescription: "The address receives mail (once the organisation's inbound e-mail is on)."},
			"anyone": schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(false),
				MarkdownDescription: "Any authenticated sender (SPF/DKIM/DMARC) may send. Default `false`."},
			"members": schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(true),
				MarkdownDescription: "The organisation's members (from the address they signed up with) may send. Default `true`."},
			"allow": schema.ListAttribute{ElementType: types.StringType, Optional: true, Computed: true, Default: listdefault.StaticValue(types.ListValueMust(types.StringType, []attr.Value{})),
				MarkdownDescription: "Further senders: `alerts@pagerduty.com`, `*@example.com`, or `*@*.example.com` for subdomains."},
			"urgent": schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(false),
				MarkdownDescription: "Wake the agent for each mail. Default `false`."},
			"address": schema.StringAttribute{Computed: true, MarkdownDescription: "The address (`<name>@<org-domain>`, `channel.<name>@…` for a channel whose name a member had); empty for a reserved name.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
		}},
	}
}

func (r *inboundEmailResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "The organisation's inbound e-mail: members and channels receive mail at the address the app shows, " +
			"`<name>@<org-domain>`. Turning it on creates the bot `mail`, the organisation's post-only mail sender; the mail bridge " +
			"enrols its device and an admin approves it as post-only (`agentzap_device_approval` with `role = \"post-only\"`, " +
			"device ID in `sender_device_id`). Declare it once per organisation. Destroying it turns inbound e-mail off.",
		Attributes: map[string]schema.Attribute{
			"id":       schema.StringAttribute{Computed: true, MarkdownDescription: "Always `org`.", PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			"enabled":  schema.BoolAttribute{Required: true, MarkdownDescription: "The organisation receives e-mail."},
			"members":  addressSchema("Members'", true),
			"channels": addressSchema("Channels'", false),
			"domain":   schema.StringAttribute{Computed: true, MarkdownDescription: "The mail domain (the organisation's agent-zap domain).", PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			"sender_jid": schema.StringAttribute{Computed: true, MarkdownDescription: "The mail sender's address, `mail@<org-domain>`.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			"sender_device_id": schema.StringAttribute{Computed: true, MarkdownDescription: "The mail sender's device once the bridge enrolled it (empty before): approve it as post-only."},
			"sender_status":    schema.StringAttribute{Computed: true, MarkdownDescription: "`none` (the bridge hasn't enrolled it yet), `pending`, `approved` or `revoked`."},
		},
	}
}

func policyOf(a addressModel) client.InboundPolicy {
	p := client.InboundPolicy{Anyone: a.Anyone.ValueBool(), Members: a.Members.IsNull() || a.Members.IsUnknown() || a.Members.ValueBool(), Urgent: a.Urgent.ValueBool(), Allow: []string{}}
	for _, v := range a.Allow.Elements() {
		if s, ok := v.(types.String); ok {
			p.Allow = append(p.Allow, s.ValueString())
		}
	}
	return p
}

func fillAddress(a *addressModel, s *client.InboundAddress) {
	a.Enabled = types.BoolValue(s.Enabled)
	a.Anyone = types.BoolValue(s.Policy.Anyone)
	a.Members = types.BoolValue(s.Policy.Members)
	a.Urgent = types.BoolValue(s.Policy.Urgent)
	vals := make([]attr.Value, 0, len(s.Policy.Allow))
	for _, x := range s.Policy.Allow {
		vals = append(vals, types.StringValue(x))
	}
	a.Allow = types.ListValueMust(types.StringType, vals)
	a.Address = types.StringValue(strPtr(s.Address))
}

func (m *inboundEmailModel) fill(s *client.InboundEmail) {
	m.ID = types.StringValue("org")
	m.Enabled = types.BoolValue(s.Enabled)
	m.Domain = types.StringValue(s.Domain)
	m.SenderJid = types.StringValue(s.Sender.Jid)
	m.SenderDeviceID = types.StringValue(strPtr(s.Sender.DeviceID))
	m.SenderStatus = types.StringValue(s.Sender.Status)
}

func sortedKeys(m map[string]addressModel) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// apply sets the switch and every listed address; addresses dropped from the config (in prior, not in m) get their
// defaults back.
func (r *inboundEmailResource) apply(ctx context.Context, m *inboundEmailModel, prior *inboundEmailModel) error {
	if _, err := r.c.SetInboundEmail(ctx, m.Enabled.ValueBool()); err != nil {
		return err
	}
	for _, g := range []struct {
		kind      string
		want      map[string]addressModel
		had       map[string]addressModel
		defaultOn bool
	}{{"member", m.Members, priorMap(prior, true), true}, {"channel", m.Channels, priorMap(prior, false), false}} {
		for _, name := range sortedKeys(g.want) {
			a := g.want[name]
			res, err := r.c.SetInboundAddress(ctx, g.kind, name, a.Enabled.ValueBool(), policyOf(a))
			if err != nil {
				return fmt.Errorf("%s %s: %w", g.kind, name, err)
			}
			fillAddress(&a, res)
			g.want[name] = a
		}
		for _, name := range sortedKeys(g.had) {
			if _, still := g.want[name]; still {
				continue
			}
			if _, err := r.c.SetInboundAddress(ctx, g.kind, name, g.defaultOn, client.InboundPolicy{Members: true}); err != nil && !client.IsNotFound(err) {
				return fmt.Errorf("%s %s: restoring its defaults: %w", g.kind, name, err)
			}
		}
	}
	s, err := r.c.InboundEmail(ctx)
	if err != nil {
		return err
	}
	m.fill(s)
	return nil
}

func priorMap(prior *inboundEmailModel, members bool) map[string]addressModel {
	if prior == nil {
		return nil
	}
	if members {
		return prior.Members
	}
	return prior.Channels
}

func (r *inboundEmailResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var m inboundEmailModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.apply(ctx, &m, nil); err != nil {
		resp.Diagnostics.AddError("Setting inbound e-mail failed", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *inboundEmailResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var m inboundEmailModel
	resp.Diagnostics.Append(req.State.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	s, err := r.c.InboundEmail(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Reading inbound e-mail failed", err.Error())
		return
	}
	m.fill(s)
	for _, g := range []struct {
		kind string
		mp   map[string]addressModel
	}{{"member", m.Members}, {"channel", m.Channels}} {
		for name, a := range g.mp {
			found := s.Find(g.kind, name)
			if found == nil {
				delete(g.mp, name) // the member or channel is gone: planned again
				continue
			}
			fillAddress(&a, found)
			g.mp[name] = a
		}
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *inboundEmailResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var m, prior inboundEmailModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.apply(ctx, &m, &prior); err != nil {
		resp.Diagnostics.AddError("Updating inbound e-mail failed", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *inboundEmailResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var prior inboundEmailModel
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}
	off := inboundEmailModel{Enabled: types.BoolValue(false)}
	if err := r.apply(ctx, &off, &prior); err != nil {
		resp.Diagnostics.AddError("Turning inbound e-mail off failed", err.Error())
	}
}

// ImportState: `tofu import agentzap_inbound_email.this org` (the listed addresses are read on the next refresh)
func (r *inboundEmailResource) ImportState(ctx context.Context, _ resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.Append(resp.State.Set(ctx, &inboundEmailModel{
		ID: types.StringValue("org"), Enabled: types.BoolValue(false), Domain: types.StringNull(), SenderJid: types.StringNull(), SenderDeviceID: types.StringNull(), SenderStatus: types.StringNull(),
	})...)
}
